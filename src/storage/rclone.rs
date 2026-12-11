use super::*;
use serde::Deserialize;
use std::ffi::OsStr;
use std::fs;
use std::io::Write;
use std::process::{Command, Output, Stdio};

pub(super) struct RcloneBackend {
    id: String,
    remote: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Entry {
    path: String,
    size: i64,
    mod_time: Option<String>,
    is_dir: bool,
}

impl RcloneBackend {
    pub(super) fn new(cfg: &StorageConfig) -> Result<Self> {
        Ok(Self {
            id: cfg.id.clone(),
            remote: required(cfg, &cfg.remote, "remote")?
                .trim_end_matches('/')
                .to_owned(),
        })
    }

    fn target(&self, key: &str) -> String {
        if key.is_empty() {
            self.remote.clone()
        } else if self.remote.ends_with(':') {
            format!("{}{key}", self.remote)
        } else {
            format!("{}/{key}", self.remote)
        }
    }

    fn run(&self, command: &str, args: &[&OsStr], allow_missing: bool) -> Result<Option<Output>> {
        let extra: &[&str] = match command {
            "lsjson" => &["--recursive", "--fast-list"],
            "copyto" => &["--ignore-times", "--drive-chunk-size", "64M"],
            _ => &[],
        };
        let output = Command::new("rclone")
            .arg(command)
            .args(extra)
            .arg("--")
            .args(args)
            .output()
            .map_err(|error| storage_error(&self.id, error))?;
        if output.status.success() {
            return Ok(Some(output));
        }
        let stderr = String::from_utf8_lossy(&output.stderr);
        if allow_missing
            && (matches!(output.status.code(), Some(3 | 4))
                || stderr.to_ascii_lowercase().contains("directory not found"))
        {
            return Ok(None);
        }
        Err(storage_error(
            &self.id,
            format!(
                "rclone {command} exited with {}: {}",
                output.status,
                stderr.trim()
            ),
        ))
    }
}

impl StorageBackend for RcloneBackend {
    fn id(&self) -> &str {
        &self.id
    }

    fn kind(&self) -> StorageKind {
        StorageKind::Rclone
    }

    fn endpoint_display(&self) -> String {
        self.remote.clone()
    }

    fn is_available(&self) -> bool {
        Command::new("rclone")
            .arg("version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|status| status.success())
    }

    fn healthcheck(&self) -> Result<String> {
        self.run("mkdir", &[OsStr::new(&self.remote)], false)?;
        Ok("rclone remote reachable".into())
    }

    fn upload(&self, local_file: &Path, remote_key: &str, expected_blake3: &str) -> Result<()> {
        let key = sanitize_remote_key(remote_key)?;
        let (digest, _) = verify_file(local_file, expected_blake3)?;
        let target = self.target(&key);
        let source = fs::canonicalize(local_file)?;
        self.run("copyto", &[source.as_os_str(), OsStr::new(&target)], false)?;
        let mut sidecar = tempfile::NamedTempFile::new()?;
        sidecar.write_all(sidecar_text(&key, &digest).as_bytes())?;
        self.run(
            "copyto",
            &[
                sidecar.path().as_os_str(),
                OsStr::new(&format!("{target}.blake3")),
            ],
            false,
        )?;
        Ok(())
    }

    fn download(&self, remote_key: &str, dest_file: &Path) -> Result<()> {
        let target = self.target(&sanitize_remote_key(remote_key)?);
        let temp = temp_for(dest_file)?;
        // rclone may replace its output path with its own temporary file.
        let temp_path = temp.into_temp_path();
        let output = fs::canonicalize(&temp_path)?;
        self.run("copyto", &[OsStr::new(&target), output.as_os_str()], false)?;
        let sidecar = tempfile::NamedTempFile::new()?;
        if self
            .run(
                "copyto",
                &[
                    OsStr::new(&format!("{target}.blake3")),
                    sidecar.path().as_os_str(),
                ],
                true,
            )?
            .is_some()
        {
            verify_file(&output, sidecar_hash(&fs::read_to_string(sidecar.path())?)?)?;
        }
        fs::File::open(&output)?.sync_all()?;
        temp_path.persist(dest_file).map_err(|error| error.error)?;
        Ok(())
    }

    fn list(&self, prefix: &str) -> Result<Vec<RemoteObject>> {
        let prefix = sanitize_prefix(prefix)?;
        let target = self.target(&prefix);
        let Some(output) = self.run("lsjson", &[OsStr::new(&target)], true)? else {
            return Ok(Vec::new());
        };
        let entries: Vec<Entry> = serde_json::from_slice(&output.stdout)?;
        let mut objects = Vec::new();
        for entry in entries {
            if entry.is_dir || is_internal(&entry.path) {
                continue;
            }
            let relative = sanitize_remote_key(&entry.path)?;
            objects.push(RemoteObject {
                key: if prefix.is_empty() {
                    relative
                } else {
                    format!("{prefix}/{relative}")
                },
                size_bytes: u64::try_from(entry.size).unwrap_or_default(),
                modified_at: entry.mod_time.filter(|time| !time.is_empty()),
                blake3: None,
            });
        }
        objects.sort_by(|a, b| a.key.cmp(&b.key));
        Ok(objects)
    }

    fn delete(&self, remote_key: &str) -> Result<()> {
        let target = self.target(&sanitize_remote_key(remote_key)?);
        self.run("deletefile", &[OsStr::new(&target)], true)?;
        self.run(
            "deletefile",
            &[OsStr::new(&format!("{target}.blake3"))],
            true,
        )?;
        Ok(())
    }
}
