use super::*;
use ::rust_s3::{Bucket, Region, creds::Credentials, error::S3Error};
use std::{env, fs::File};

pub(super) struct S3Backend {
    id: String,
    name: String,
    region: Region,
    path_style: bool,
    prefix: String,
    access_env: String,
    secret_env: String,
    access_secret: String,
    secret_secret: String,
}

impl S3Backend {
    pub(super) fn new(cfg: &StorageConfig) -> Result<Self> {
        let name = required(cfg, &cfg.s3_bucket, "s3_bucket")?;
        let region = cfg.s3_region.as_deref().unwrap_or("us-east-1");
        let (region, path_style) = if let Some(endpoint) = &cfg.s3_endpoint {
            let authority = endpoint
                .split_once("://")
                .map_or(endpoint.as_str(), |(_, rest)| rest);
            let host = authority.split('/').next().unwrap_or_default();
            if endpoint.is_empty() || host.is_empty() || host.contains('@') {
                return Err(storage_error(&cfg.id, "invalid S3 endpoint"));
            }
            let aws = host.ends_with(".amazonaws.com") || host.ends_with(".amazonaws.com.cn");
            (
                Region::Custom {
                    region: region.into(),
                    endpoint: endpoint.clone(),
                },
                !aws,
            )
        } else {
            let region = region
                .parse()
                .map_err(|error| storage_error(&cfg.id, error))?;
            (region, false)
        };
        let prefix = sanitize_prefix(cfg.s3_prefix.as_deref().unwrap_or("").trim_matches('/'))?;
        Ok(Self {
            id: cfg.id.clone(),
            name,
            region,
            path_style,
            prefix: if prefix.is_empty() {
                prefix
            } else {
                format!("{prefix}/")
            },
            access_env: cfg
                .s3_access_key_env
                .as_deref()
                .unwrap_or("ZKEEP_S3_ACCESS_KEY")
                .into(),
            secret_env: cfg
                .s3_secret_key_env
                .as_deref()
                .unwrap_or("ZKEEP_S3_SECRET_KEY")
                .into(),
            access_secret: cfg
                .s3_access_key_secret
                .clone()
                .unwrap_or_else(|| format!("{}/access_key", cfg.id)),
            secret_secret: cfg
                .s3_secret_key_secret
                .clone()
                .unwrap_or_else(|| format!("{}/secret_key", cfg.id)),
        })
    }

    fn credentials_available(&self) -> bool {
        let has_access = crate::secrets::has_secret_configured_with_default_config(
            &self.access_secret,
            Some(&self.access_env),
        ) || env::var("AWS_ACCESS_KEY_ID").is_ok_and(|v| !v.is_empty());
        let has_secret = crate::secrets::has_secret_configured_with_default_config(
            &self.secret_secret,
            Some(&self.secret_env),
        ) || env::var("AWS_SECRET_ACCESS_KEY").is_ok_and(|v| !v.is_empty());
        has_access && has_secret
    }

    fn credentials(&self) -> Result<(zeroize::Zeroizing<String>, zeroize::Zeroizing<String>)> {
        let access = crate::secrets::resolve_secret_with_default_config(
            &self.access_secret,
            Some(&self.access_env),
        )?
        .or_else(|| {
            env::var("AWS_ACCESS_KEY_ID")
                .ok()
                .filter(|v| !v.is_empty())
                .map(zeroize::Zeroizing::new)
        })
        .ok_or_else(|| {
            storage_error(
                &self.id,
                format!(
                    "S3 access key unavailable (run `zkeep secret set {}` or export {})",
                    self.access_secret, self.access_env
                ),
            )
        })?;
        let secret = crate::secrets::resolve_secret_with_default_config(
            &self.secret_secret,
            Some(&self.secret_env),
        )?
        .or_else(|| {
            env::var("AWS_SECRET_ACCESS_KEY")
                .ok()
                .filter(|v| !v.is_empty())
                .map(zeroize::Zeroizing::new)
        })
        .ok_or_else(|| {
            storage_error(
                &self.id,
                format!(
                    "S3 secret key unavailable (run `zkeep secret set {}` or export {})",
                    self.secret_secret, self.secret_env
                ),
            )
        })?;
        Ok((access, secret))
    }

    fn bucket(&self) -> Result<Box<Bucket>> {
        let (access, secret) = self.credentials()?;
        let token = env::var("AWS_SESSION_TOKEN").ok();
        let credentials = Credentials::new(
            Some(access.as_str()),
            Some(secret.as_str()),
            None,
            token.as_deref(),
            None,
        )
        .map_err(|error| storage_error(&self.id, error))?;
        let bucket = self.request(Bucket::new(&self.name, self.region.clone(), credentials))?;
        Ok(if self.path_style {
            bucket.with_path_style()
        } else {
            bucket
        })
    }

    fn request<T>(&self, response: std::result::Result<T, S3Error>) -> Result<T> {
        response.map_err(|error| storage_error(&self.id, error))
    }

    fn check(&self, status: u16) -> Result<()> {
        if (200..300).contains(&status) {
            Ok(())
        } else {
            Err(storage_error(
                &self.id,
                format!("S3 returned HTTP {status}"),
            ))
        }
    }

    fn key(&self, key: &str) -> String {
        format!("{}{key}", self.prefix)
    }

    fn digest(&self, bucket: &Bucket, key: &str) -> Result<Option<String>> {
        let response = match bucket.get_object(format!("{key}.blake3")) {
            Err(S3Error::HttpFailWithBody(404, _)) => return Ok(None),
            result => self.request(result)?,
        };
        let status = response.status_code();
        if status == 404 {
            return Ok(None);
        }
        self.check(status)?;
        let text = std::str::from_utf8(response.as_slice())
            .map_err(|error| storage_error(&self.id, error))?;
        Ok(Some(sidecar_hash(text)?.to_owned()))
    }
}

impl StorageBackend for S3Backend {
    fn id(&self) -> &str {
        &self.id
    }

    fn kind(&self) -> StorageKind {
        StorageKind::S3
    }

    fn endpoint_display(&self) -> String {
        format!("s3://{}/{}", self.name, self.prefix)
    }

    fn is_available(&self) -> bool {
        self.credentials_available()
    }

    fn healthcheck(&self) -> Result<String> {
        let bucket = self.bucket()?;
        let (_, status) =
            self.request(bucket.list_page(self.prefix.clone(), None, None, None, Some(1)))?;
        self.check(status)?;
        Ok("S3 bucket reachable".into())
    }

    fn upload(&self, local_file: &Path, remote_key: &str, expected_blake3: &str) -> Result<()> {
        let key = sanitize_remote_key(remote_key)?;
        let (digest, _) = verify_file(local_file, expected_blake3)?;
        let bucket = self.bucket()?;
        let target = self.key(&key);
        let status =
            self.request(bucket.put_object_stream(&mut File::open(local_file)?, &target))?;
        self.check(status)?;
        let sidecar = sidecar_text(&key, &digest);
        let response =
            self.request(bucket.put_object(format!("{target}.blake3"), sidecar.as_bytes()))?;
        self.check(response.status_code())
    }

    fn download(&self, remote_key: &str, dest_file: &Path) -> Result<()> {
        let key = self.key(&sanitize_remote_key(remote_key)?);
        let bucket = self.bucket()?;
        let mut temp = temp_for(dest_file)?;
        let status = self.request(bucket.get_object_to_writer(&key, temp.as_file_mut()))?;
        self.check(status)?;
        if let Some(digest) = self.digest(&bucket, &key)? {
            verify_file(temp.path(), &digest)?;
        }
        publish(temp, dest_file)
    }

    fn list(&self, prefix: &str) -> Result<Vec<RemoteObject>> {
        let prefix = sanitize_prefix(prefix)?;
        let bucket = self.bucket()?;
        let mut objects = Vec::new();
        let mut continuation = None;
        let descendants = format!("{prefix}/");
        loop {
            let (page, status) =
                self.request(bucket.list_page(self.key(&prefix), None, continuation, None, None))?;
            self.check(status)?;
            for object in page.contents {
                let Some(key) = object.key.strip_prefix(&self.prefix) else {
                    continue;
                };
                if key.is_empty()
                    || key.ends_with('/')
                    || is_internal(key)
                    || (!prefix.is_empty() && key != prefix && !key.starts_with(&descendants))
                {
                    continue;
                }
                sanitize_remote_key(key)?;
                objects.push(RemoteObject {
                    key: key.to_owned(),
                    size_bytes: object.size,
                    modified_at: Some(object.last_modified),
                    blake3: None,
                });
            }
            continuation = page.next_continuation_token;
            if continuation.is_none() {
                break;
            }
        }
        objects.sort_by(|a, b| a.key.cmp(&b.key));
        Ok(objects)
    }

    fn delete(&self, remote_key: &str) -> Result<()> {
        let key = self.key(&sanitize_remote_key(remote_key)?);
        let bucket = self.bucket()?;
        let sidecar = format!("{key}.blake3");
        for target in [key, sidecar] {
            match bucket.delete_object(target) {
                Err(S3Error::HttpFailWithBody(404, _)) => {}
                result => {
                    let status = self.request(result)?.status_code();
                    if status != 404 {
                        self.check(status)?;
                    }
                }
            }
        }
        Ok(())
    }
}
