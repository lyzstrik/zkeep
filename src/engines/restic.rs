use crate::config::{Config, ProfileConfig, StorageConfig, expand_path};
use crate::engines::{
    BackupEngine, create_ciphertext_staging_file, resolve_profile_keys, resolve_profile_storages,
    scrub_file_with_zeros,
};
use crate::error::{Result, ZkeepError};
use crate::storage::{StorageBackend, hash_file, stage_for_pending};
use crate::types::{BackupReport, EngineKind, RestoreReport, SnapshotRecord, StorageKind};
use serde::Deserialize;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Cursor, Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;
use walkdir::WalkDir;
use zeroize::Zeroizing;

#[derive(Debug, Default)]
pub struct ResticEngine;

#[derive(Clone)]
pub struct ResticRepoSpec {
    pub uri: String,
    pub extra_args: Vec<String>,
    pub extra_env: Vec<(String, Zeroizing<String>)>,
}

impl std::fmt::Debug for ResticRepoSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResticRepoSpec")
            .field("uri", &self.uri)
            .field("extra_args", &self.extra_args)
            .field(
                "extra_env_keys",
                &self.extra_env.iter().map(|(k, _)| k).collect::<Vec<_>>(),
            )
            .finish()
    }
}

struct ScrubbedPasswordFile {
    tmp: tempfile::NamedTempFile,
}

impl ScrubbedPasswordFile {
    fn create(password: &str) -> Result<Self> {
        let tmp = create_ciphertext_staging_file("zkeep-pw-", ".pass")?;
        let mut f = OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(tmp.path())?;
        f.write_all(password.as_bytes())?;
        f.sync_all()?;
        Ok(Self { tmp })
    }

    fn path(&self) -> &Path {
        self.tmp.path()
    }
}

impl Drop for ScrubbedPasswordFile {
    fn drop(&mut self) {
        let _ = scrub_file_with_zeros(self.tmp.path());
    }
}

impl BackupEngine for ResticEngine {
    fn kind(&self) -> EngineKind {
        EngineKind::Restic
    }

    fn backup(&self, cfg: &Config, profile: &ProfileConfig) -> Result<BackupReport> {
        let started = Instant::now();
        let keys = resolve_profile_keys(cfg, profile)?;
        let storages = resolve_profile_storages(cfg, profile)?;
        let paths = resolve_existing_paths(profile)?;

        let state_dir = Config::state_dir();
        let local_key_path = local_restic_key_path(&state_dir, &profile.id);
        let remote_key_path = remote_restic_key_path(&profile.id);

        let mut reachable: Vec<(StorageConfig, Box<dyn StorageBackend>)> = Vec::new();
        let mut queued_offline = Vec::new();

        for (scfg, backend) in storages {
            if !backend.is_available() {
                if scfg.optional_when_unplugged {
                    queued_offline.push(scfg.id);
                    continue;
                }
                return Err(ZkeepError::Storage {
                    backend: scfg.id,
                    message: format!(
                        "required storage ({}) is unavailable",
                        backend.endpoint_display()
                    ),
                });
            }
            reachable.push((scfg, backend));
        }

        if reachable.is_empty() && queued_offline.is_empty() {
            return Err(ZkeepError::Config(format!(
                "profile '{}' has no configured storages",
                profile.id
            )));
        }

        // Fetch existing repo key from reachable storage if missing locally; otherwise generate a new one.
        let freshly_generated_pw =
            ensure_local_restic_key(&local_key_path, &remote_key_path, &keys, &reachable)?;

        let (key_blake3, _, _) = hash_file(&local_key_path)?;

        let mut init_cache = load_restic_init_cache();
        let mut init_cache_dirty = false;

        // Stage encrypted repo key for offline optional storages.
        for offline_id in &queued_offline {
            stage_for_pending(
                &profile.id,
                offline_id,
                &local_key_path,
                &remote_key_path,
                &key_blake3,
            )?;
        }

        if reachable.is_empty() {
            return Err(ZkeepError::Storage {
                backend: profile.id.clone(),
                message: "all restic storages are currently unavailable".into(),
            });
        }

        let password = match freshly_generated_pw {
            Some(pw) => pw,
            None => unlock_restic_password_from_file(cfg, profile, &local_key_path, None)?,
        };
        let pw_file = ScrubbedPasswordFile::create(&password)?;

        let mut uploaded_to = Vec::new();
        let mut primary_snapshot_id = String::new();
        let mut total_source_bytes = 0u64;
        let mut total_added_bytes = 0u64;
        let mut reachable_backends: Vec<Box<dyn StorageBackend>> =
            Vec::with_capacity(reachable.len());

        for (scfg, backend) in reachable {
            if let Some(limit_bytes) = scfg.max_storage_bytes {
                let current_bytes: u64 = backend
                    .list("")?
                    .iter()
                    .map(|o| o.size_bytes)
                    .fold(0u64, u64::saturating_add);
                if current_bytes >= limit_bytes {
                    return Err(ZkeepError::Storage {
                        backend: scfg.id.clone(),
                        message: format!(
                            "free-tier quota reached before restic backup: current {} >= limit {} (run `zkeep prune` or adjust with `zkeep quota`)",
                            crate::config::format_decimal_bytes(current_bytes),
                            crate::config::format_decimal_bytes(limit_bytes),
                        ),
                    });
                }
            }
            let spec = build_restic_repo_spec(&scfg, &profile.id)?;
            let cache_key = format!("{}::{}::{}", profile.id, scfg.id, spec.uri);
            let cached_ready =
                init_cache.get(&cache_key).map(String::as_str) == Some(key_blake3.as_str());

            if !cached_ready {
                ensure_remote_restic_key(
                    backend.as_ref(),
                    &local_key_path,
                    &remote_key_path,
                    &key_blake3,
                )?;
                ensure_restic_repo_initialized(&spec, pw_file.path())?;
            }

            let mut args: Vec<String> = vec![
                "-r".into(),
                spec.uri.clone(),
                "--password-file".into(),
                pw_file.path().display().to_string(),
            ];
            args.extend(spec.extra_args.clone());
            args.push("backup".into());
            args.push("--json".into());
            for ex in &profile.excludes {
                args.push("--exclude".into());
                args.push(ex.clone());
            }
            for p in &paths {
                args.push(p.display().to_string());
            }

            let stdout = match run_restic_command(&args, &spec.extra_env) {
                Ok(out) => out,
                Err(err) if cached_ready && is_uninitialized_repo_error(&err) => {
                    ensure_remote_restic_key(
                        backend.as_ref(),
                        &local_key_path,
                        &remote_key_path,
                        &key_blake3,
                    )?;
                    ensure_restic_repo_initialized(&spec, pw_file.path())?;
                    run_restic_command(&args, &spec.extra_env)?
                }
                Err(err) => return Err(err),
            };
            if !cached_ready {
                init_cache.insert(cache_key, key_blake3.clone());
                init_cache_dirty = true;
            }
            let (snap_id, processed, added) = parse_restic_backup_json(&stdout)?;
            if primary_snapshot_id.is_empty() {
                primary_snapshot_id = snap_id;
                total_source_bytes = processed;
                total_added_bytes = added;
            }

            uploaded_to.push(scfg.id);
            reachable_backends.push(backend);
        }
        if init_cache_dirty {
            save_restic_init_cache(&init_cache);
        }

        let recovery_kit_pushed =
            crate::recovery::push_recovery_kit(cfg, profile, &reachable_backends)?;

        if let Some(keep) = profile.retention_keep_last
            && keep > 0
        {
            let _ = self.prune(cfg, profile, keep);
        }

        Ok(BackupReport {
            profile: profile.id.clone(),
            engine: EngineKind::Restic,
            snapshot_id: primary_snapshot_id,
            archive_name: None,
            source_bytes: total_source_bytes,
            encrypted_bytes: total_added_bytes,
            blake3: key_blake3,
            uploaded_to,
            queued_offline,
            recovery_kit_pushed,
            duration_ms: started.elapsed().as_millis() as u64,
        })
    }

    fn restore(
        &self,
        cfg: &Config,
        profile: &ProfileConfig,
        snapshot_id: Option<&str>,
        destination: &Path,
        override_identity: Option<&Path>,
    ) -> Result<RestoreReport> {
        let storages = resolve_profile_storages(cfg, profile)?;
        let scfg = pick_first_reachable_storage(&storages, &profile.id)?;
        let password = unlock_restic_password(cfg, &profile.id, override_identity)?;
        let pw_file = ScrubbedPasswordFile::create(&password)?;
        let spec = build_restic_repo_spec(&scfg, &profile.id)?;

        fs::create_dir_all(destination)?;
        let target_id = snapshot_id.unwrap_or("latest");

        let mut args: Vec<String> = vec![
            "-r".into(),
            spec.uri.clone(),
            "--password-file".into(),
            pw_file.path().display().to_string(),
        ];
        args.extend(spec.extra_args.clone());
        args.extend([
            "restore".into(),
            target_id.to_string(),
            "--target".into(),
            destination.display().to_string(),
        ]);

        run_restic_command(&args, &spec.extra_env)?;

        let restored_bytes = sum_directory_bytes(destination);
        Ok(RestoreReport {
            profile: profile.id.clone(),
            engine: EngineKind::Restic,
            snapshot_id: target_id.to_string(),
            destination: destination.display().to_string(),
            used_key_id: override_identity
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| profile.keys.first().cloned().unwrap_or_default()),
            verified_blake3: false,
            restored_bytes,
        })
    }

    fn list_snapshots(
        &self,
        cfg: &Config,
        profile: &ProfileConfig,
        override_identity: Option<&Path>,
    ) -> Result<Vec<SnapshotRecord>> {
        let storages = resolve_profile_storages(cfg, profile)?;
        let password = unlock_restic_password(cfg, &profile.id, override_identity)?;
        let pw_file = ScrubbedPasswordFile::create(&password)?;

        let mut all_records = Vec::new();
        let mut reachable_count = 0usize;

        for (scfg, backend) in storages {
            if !backend.is_available() {
                if scfg.optional_when_unplugged {
                    continue;
                }
                return Err(ZkeepError::Storage {
                    backend: scfg.id,
                    message: format!(
                        "required storage ({}) is unavailable",
                        backend.endpoint_display()
                    ),
                });
            }
            reachable_count += 1;

            let spec = build_restic_repo_spec(&scfg, &profile.id)?;
            let mut args: Vec<String> = vec![
                "-r".into(),
                spec.uri.clone(),
                "--password-file".into(),
                pw_file.path().display().to_string(),
            ];
            args.extend(spec.extra_args.clone());
            args.extend(["snapshots".into(), "--json".into()]);

            let stdout = run_restic_command(&args, &spec.extra_env)?;
            all_records.extend(parse_restic_snapshots_json(&stdout, &profile.id, &scfg.id)?);
        }

        if reachable_count == 0 {
            return Err(ZkeepError::Storage {
                backend: profile.id.clone(),
                message: "no configured storage backend is currently available".into(),
            });
        }

        all_records.sort_by(|a, b| b.created_at.cmp(&a.created_at));
        Ok(all_records)
    }

    fn prune(&self, cfg: &Config, profile: &ProfileConfig, keep_last: usize) -> Result<usize> {
        if keep_last == 0 {
            return Err(ZkeepError::Config(
                "retention keep_last must be at least 1".into(),
            ));
        }

        let storages = resolve_profile_storages(cfg, profile)?;
        let password = unlock_restic_password(cfg, &profile.id, None)?;
        let pw_file = ScrubbedPasswordFile::create(&password)?;

        let mut total_removed = 0usize;
        for (scfg, backend) in storages {
            if !backend.is_available() {
                if scfg.optional_when_unplugged {
                    continue;
                }
                return Err(ZkeepError::Storage {
                    backend: scfg.id,
                    message: format!(
                        "required storage ({}) is unavailable",
                        backend.endpoint_display()
                    ),
                });
            }

            let spec = build_restic_repo_spec(&scfg, &profile.id)?;
            let mut args: Vec<String> = vec![
                "-r".into(),
                spec.uri.clone(),
                "--password-file".into(),
                pw_file.path().display().to_string(),
            ];
            args.extend(spec.extra_args.clone());
            args.extend([
                "forget".into(),
                "--keep-last".into(),
                keep_last.to_string(),
                "--prune".into(),
                "--json".into(),
            ]);

            let stdout = run_restic_command(&args, &spec.extra_env)?;
            total_removed += parse_restic_forget_json(&stdout)?;
        }

        Ok(total_removed)
    }
}

/// Decrypts the `restic` repository password encrypted by `age` for `--password-command`.
pub fn unlock_restic_password(
    cfg: &Config,
    profile_id: &str,
    override_identity: Option<&Path>,
) -> Result<Zeroizing<String>> {
    let profile = cfg.find_profile(profile_id)?;
    if profile.engine != EngineKind::Restic {
        return Err(ZkeepError::Engine(format!(
            "profile '{}' uses {:?} engine; restic unlock requires EngineKind::Restic",
            profile.id, profile.engine
        )));
    }

    let local_key_path = local_restic_key_path(&Config::state_dir(), &profile.id);
    if !local_key_path.exists() {
        let storages = resolve_profile_storages(cfg, profile)?;
        let remote_key_path = remote_restic_key_path(&profile.id);
        let mut fetched = false;
        for (_scfg, backend) in &storages {
            if !backend.is_available() {
                continue;
            }
            if let Ok(objs) = backend.list(&remote_key_path)
                && objs.iter().any(|o| o.key == remote_key_path)
            {
                download_key_atomically(backend.as_ref(), &remote_key_path, &local_key_path)?;
                fetched = true;
                break;
            }
        }
        if !fetched {
            return Err(ZkeepError::Engine(format!(
                "restic key '{}' does not exist locally or on any reachable storage",
                local_key_path.display()
            )));
        }
    }

    unlock_restic_password_from_file(cfg, profile, &local_key_path, override_identity)
}

fn unlock_restic_password_from_file(
    cfg: &Config,
    profile: &ProfileConfig,
    local_key_path: &Path,
    override_identity: Option<&Path>,
) -> Result<Zeroizing<String>> {
    let file = File::open(local_key_path)?;
    let mut plaintext = Zeroizing::new(Vec::new());
    let (_used_key, _len) =
        crate::keys::decrypt_stream(cfg, &profile.keys, override_identity, file, &mut *plaintext)?;
    let raw_str = std::str::from_utf8(&plaintext)
        .map_err(|e| ZkeepError::Crypto(format!("restic key plaintext is not UTF-8: {e}")))?;
    let trimmed = Zeroizing::new(raw_str.trim().to_string());
    if trimmed.is_empty() {
        return Err(ZkeepError::Crypto(
            "decrypted restic repository key is empty".into(),
        ));
    }
    Ok(trimmed)
}

/// Maps a `StorageConfig` and `profile_id` to a `restic` repository URI, CLI args, and env vars.
pub fn build_restic_repo_spec(scfg: &StorageConfig, profile_id: &str) -> Result<ResticRepoSpec> {
    match scfg.kind {
        StorageKind::Local => {
            let raw = scfg.path.as_deref().ok_or_else(|| {
                ZkeepError::Config(format!("local storage '{}' missing 'path'", scfg.id))
            })?;
            let root = expand_path(raw, None);
            let uri = root.join("restic").join(profile_id).display().to_string();
            Ok(ResticRepoSpec {
                uri,
                extra_args: Vec::new(),
                extra_env: Vec::new(),
            })
        }
        StorageKind::Rclone => {
            let raw = scfg
                .remote
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    ZkeepError::Config(format!("rclone storage '{}' missing 'remote'", scfg.id))
                })?;
            let uri = if raw.ends_with(':') {
                format!("rclone:{raw}restic/{profile_id}")
            } else {
                format!("rclone:{}/restic/{profile_id}", raw.trim_end_matches('/'))
            };
            Ok(ResticRepoSpec {
                uri,
                extra_args: vec![
                    "--option".into(),
                    "rclone.args=serve restic --stdio --drive-chunk-size 64M --fast-list --transfers 8 --checkers 16".into(),
                ],
                extra_env: Vec::new(),
            })
        }
        StorageKind::S3 => {
            let bucket = scfg
                .s3_bucket
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    ZkeepError::Config(format!("s3 storage '{}' missing 's3_bucket'", scfg.id))
                })?;
            let endpoint = match scfg
                .s3_endpoint
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(ep) => ep.trim_end_matches('/').to_string(),
                None => match scfg
                    .s3_region
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    Some(reg) => format!("https://s3.{reg}.amazonaws.com"),
                    None => "https://s3.amazonaws.com".to_string(),
                },
            };
            let prefix = scfg
                .s3_prefix
                .as_deref()
                .map(|p| p.trim_matches('/'))
                .filter(|p| !p.is_empty());
            let uri = match prefix {
                Some(p) => format!("s3:{endpoint}/{bucket}/{p}/restic/{profile_id}"),
                None => format!("s3:{endpoint}/{bucket}/restic/{profile_id}"),
            };

            let mut extra_env = Vec::new();
            if let Some(region) = scfg
                .s3_region
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                extra_env.push((
                    "AWS_DEFAULT_REGION".to_string(),
                    Zeroizing::new(region.to_string()),
                ));
            }
            let access_secret = scfg
                .s3_access_key_secret
                .clone()
                .unwrap_or_else(|| format!("{}/access_key", scfg.id));
            if let Some(val) = crate::secrets::resolve_secret_with_default_config(
                &access_secret,
                scfg.s3_access_key_env.as_deref(),
            )? {
                extra_env.push(("AWS_ACCESS_KEY_ID".to_string(), val));
            } else if let Some(var_name) = scfg.s3_access_key_env.as_deref() {
                return Err(ZkeepError::Storage {
                    backend: scfg.id.clone(),
                    message: format!(
                        "S3 access key unavailable (run `zkeep secret set {access_secret}` or export {var_name})"
                    ),
                });
            }
            let secret_secret = scfg
                .s3_secret_key_secret
                .clone()
                .unwrap_or_else(|| format!("{}/secret_key", scfg.id));
            if let Some(val) = crate::secrets::resolve_secret_with_default_config(
                &secret_secret,
                scfg.s3_secret_key_env.as_deref(),
            )? {
                extra_env.push(("AWS_SECRET_ACCESS_KEY".to_string(), val));
            } else if let Some(var_name) = scfg.s3_secret_key_env.as_deref() {
                return Err(ZkeepError::Storage {
                    backend: scfg.id.clone(),
                    message: format!(
                        "S3 secret key unavailable (run `zkeep secret set {secret_secret}` or export {var_name})"
                    ),
                });
            }

            Ok(ResticRepoSpec {
                uri,
                extra_args: Vec::new(),
                extra_env,
            })
        }
        StorageKind::Sftp => {
            let host = scfg
                .sftp_host
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    ZkeepError::Config(format!("sftp storage '{}' missing 'sftp_host'", scfg.id))
                })?;
            let user = scfg
                .sftp_user
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    ZkeepError::Config(format!("sftp storage '{}' missing 'sftp_user'", scfg.id))
                })?;
            let raw_path = scfg
                .sftp_path
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    ZkeepError::Config(format!("sftp storage '{}' missing 'sftp_path'", scfg.id))
                })?;
            let port = scfg.sftp_port.unwrap_or(22);
            let trimmed_end = raw_path.trim_end_matches('/');
            // For absolute paths (`/srv/backups`), `/{trimmed_end}` produces `//srv/backups`,
            // which restic's `sftp://` parser requires to distinguish absolute vs home-relative paths.
            let uri = format!("sftp://{user}@{host}:{port}/{trimmed_end}/restic/{profile_id}");

            let mut extra_args = Vec::new();
            if let Some(key_path) = scfg.sftp_key_path.as_deref() {
                let expanded = expand_path(key_path, None);
                extra_args.push("-o".to_string());
                extra_args.push(format!("sftp.args=-i {}", expanded.display()));
            }

            Ok(ResticRepoSpec {
                uri,
                extra_args,
                extra_env: Vec::new(),
            })
        }
    }
}

/// Generates 32 CSPRNG bytes from `/dev/urandom` encoded as 64 lowercase hex characters in zeroized memory.
pub fn generate_hex_secret_32() -> Result<Zeroizing<String>> {
    let mut raw = Zeroizing::new([0u8; 32]);
    let mut rng = File::open("/dev/urandom")?;
    rng.read_exact(&mut *raw)?;

    let mut hex = Zeroizing::new(String::with_capacity(64));
    for byte in raw.iter() {
        use std::fmt::Write as _;
        let _ = write!(&mut *hex, "{byte:02x}");
    }
    Ok(hex)
}

pub fn local_restic_key_path(state_dir: &Path, profile_id: &str) -> PathBuf {
    state_dir
        .join("restic-keys")
        .join(format!("{profile_id}.age"))
}

pub fn remote_restic_key_path(profile_id: &str) -> String {
    format!("restic-keys/{profile_id}.age")
}

fn ensure_local_restic_key(
    local_key_path: &Path,
    remote_key_path: &str,
    keys: &[crate::config::KeyConfig],
    reachable: &[(StorageConfig, Box<dyn StorageBackend>)],
) -> Result<Option<Zeroizing<String>>> {
    if local_key_path.is_file() {
        return Ok(None);
    }

    for (_scfg, backend) in reachable {
        if let Ok(objs) = backend.list(remote_key_path)
            && objs.iter().any(|o| o.key == remote_key_path)
        {
            download_key_atomically(backend.as_ref(), remote_key_path, local_key_path)?;
            return Ok(None);
        }
    }

    // Neither local nor remote key exists: create a fresh CSPRNG password and encrypt it.
    let password = generate_hex_secret_32()?;
    if let Some(parent) = local_key_path.parent() {
        fs::create_dir_all(parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
    }

    let tmp_path = local_key_path.with_extension("age.tmp");
    {
        let mut tmp_file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&tmp_path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600))?;
        }
        crate::keys::encrypt_stream(keys, Cursor::new(password.as_bytes()), &mut tmp_file)?;
        tmp_file.sync_all()?;
    }
    fs::rename(&tmp_path, local_key_path)?;

    Ok(Some(password))
}

fn ensure_remote_restic_key(
    backend: &dyn StorageBackend,
    local_key_path: &Path,
    remote_key_path: &str,
    key_blake3: &str,
) -> Result<()> {
    let exists = backend
        .list(remote_key_path)?
        .into_iter()
        .any(|o| o.key == remote_key_path);
    if !exists {
        backend.upload(local_key_path, remote_key_path, key_blake3)?;
    }
    Ok(())
}

fn download_key_atomically(
    backend: &dyn StorageBackend,
    remote_key_path: &str,
    local_key_path: &Path,
) -> Result<()> {
    if let Some(parent) = local_key_path.parent() {
        fs::create_dir_all(parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
    }
    let tmp_path = local_key_path.with_extension("age.dl.tmp");
    backend.download(remote_key_path, &tmp_path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600))?;
    }
    fs::rename(&tmp_path, local_key_path)?;
    Ok(())
}

fn restic_init_cache_path() -> PathBuf {
    Config::state_dir().join("restic-init-cache.json")
}

fn load_restic_init_cache() -> std::collections::BTreeMap<String, String> {
    fs::read(restic_init_cache_path())
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default()
}

fn save_restic_init_cache(cache: &std::collections::BTreeMap<String, String>) {
    let path = restic_init_cache_path();
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(bytes) = serde_json::to_vec_pretty(cache) {
        let _ = fs::write(&path, bytes);
    }
}

fn is_uninitialized_repo_error(err: &ZkeepError) -> bool {
    let lower = err.to_string().to_ascii_lowercase();
    lower.contains("is there a repository")
        || lower.contains("unable to open config file")
        || lower.contains("config file does not exist")
}

fn ensure_restic_repo_initialized(spec: &ResticRepoSpec, pw_file: &Path) -> Result<()> {
    let mut check_args = vec![
        "-r".to_string(),
        spec.uri.clone(),
        "--password-file".to_string(),
        pw_file.display().to_string(),
    ];
    check_args.extend(spec.extra_args.clone());
    check_args.push("cat".to_string());
    check_args.push("config".to_string());

    if run_restic_command(&check_args, &spec.extra_env).is_ok() {
        return Ok(());
    }

    let mut init_args = vec![
        "-r".to_string(),
        spec.uri.clone(),
        "--password-file".to_string(),
        pw_file.display().to_string(),
    ];
    init_args.extend(spec.extra_args.clone());
    init_args.push("init".to_string());

    run_restic_command(&init_args, &spec.extra_env)?;
    Ok(())
}

fn run_restic_command(
    args: &[String],
    extra_env: &[(String, Zeroizing<String>)],
) -> Result<String> {
    let mut cmd = Command::new("restic");
    cmd.args(args);
    for (k, v) in extra_env {
        cmd.env(k, v.as_str());
    }

    let output = cmd.output().map_err(|e| {
        if e.kind() == io::ErrorKind::NotFound {
            ZkeepError::ExternalTool {
                tool: "restic".into(),
                hint: "install restic (`sudo pacman -S restic`)".into(),
            }
        } else {
            ZkeepError::Io(e)
        }
    })?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(ZkeepError::Engine(format!(
            "restic exited with {}: {stderr}",
            output.status
        )));
    }

    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn pick_first_reachable_storage(
    storages: &[(StorageConfig, Box<dyn StorageBackend>)],
    profile_id: &str,
) -> Result<StorageConfig> {
    for (scfg, backend) in storages {
        if backend.is_available() {
            return Ok(scfg.clone());
        }
    }
    Err(ZkeepError::Storage {
        backend: profile_id.to_string(),
        message: "no configured storage backend is currently available".into(),
    })
}

fn resolve_existing_paths(profile: &ProfileConfig) -> Result<Vec<PathBuf>> {
    if profile.paths.is_empty() {
        return Err(ZkeepError::Config(format!(
            "profile '{}' has no configured paths",
            profile.id
        )));
    }
    let resolved: Vec<PathBuf> = profile
        .paths
        .iter()
        .map(|raw| expand_path(raw, None))
        .filter(|p| p.exists())
        .collect();
    if resolved.is_empty() {
        return Err(ZkeepError::Engine(format!(
            "none of the configured paths for profile '{}' exist on disk",
            profile.id
        )));
    }
    Ok(resolved)
}

fn sum_directory_bytes(root: &Path) -> u64 {
    let mut total = 0u64;
    for entry in WalkDir::new(root).follow_links(false).into_iter().flatten() {
        if entry.file_type().is_file()
            && let Ok(meta) = entry.metadata()
        {
            total = total.saturating_add(meta.len());
        }
    }
    total
}

#[derive(Debug, Deserialize)]
struct ResticBackupEvent {
    message_type: String,
    snapshot_id: Option<String>,
    total_bytes_processed: Option<u64>,
    data_added: Option<u64>,
    data_added_packed: Option<u64>,
}

/// Parses `restic backup --json` NDJSON output and returns `(snapshot_id, source_bytes, added_bytes)`.
pub fn parse_restic_backup_json(stdout: &str) -> Result<(String, u64, u64)> {
    for line in stdout.lines().rev() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(ev) = serde_json::from_str::<ResticBackupEvent>(trimmed)
            && ev.message_type == "summary"
        {
            let snap_id = ev
                .snapshot_id
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "unknown".to_string());
            let source_bytes = ev.total_bytes_processed.unwrap_or(0);
            let added_bytes = ev.data_added_packed.or(ev.data_added).unwrap_or(0);
            return Ok((snap_id, source_bytes, added_bytes));
        }
    }

    Err(ZkeepError::Engine(
        "restic backup --json did not emit a summary message".into(),
    ))
}

#[derive(Debug, Deserialize)]
struct ResticSnapshotSummary {
    total_bytes_processed: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct ResticSnapshotJson {
    id: Option<String>,
    short_id: Option<String>,
    time: String,
    #[serde(default)]
    paths: Vec<String>,
    summary: Option<ResticSnapshotSummary>,
}

/// Parses `restic snapshots --json` output into `SnapshotRecord` entries.
pub fn parse_restic_snapshots_json(
    stdout: &str,
    profile_id: &str,
    storage_id: &str,
) -> Result<Vec<SnapshotRecord>> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() || trimmed == "null" {
        return Ok(Vec::new());
    }

    let items: Vec<ResticSnapshotJson> = serde_json::from_str(trimmed)?;
    Ok(items
        .into_iter()
        .map(|s| SnapshotRecord {
            id: s.short_id.or(s.id).unwrap_or_else(|| "unknown".into()),
            profile: profile_id.to_string(),
            engine: EngineKind::Restic,
            created_at: s.time,
            size_bytes: s
                .summary
                .and_then(|sum| sum.total_bytes_processed)
                .unwrap_or(0),
            blake3: None,
            storage_id: storage_id.to_string(),
            paths: s.paths,
        })
        .collect())
}

#[derive(Debug, Deserialize)]
struct ResticForgetGroup {
    #[serde(default)]
    remove: Option<Vec<serde_json::Value>>,
}

/// Parses `restic forget --prune --json` output and returns total deleted snapshot count.
pub fn parse_restic_forget_json(stdout: &str) -> Result<usize> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() || trimmed == "null" {
        return Ok(0);
    }

    let groups: Vec<ResticForgetGroup> = serde_json::from_str(trimmed)?;
    Ok(groups
        .into_iter()
        .map(|g| g.remove.map(|v| v.len()).unwrap_or(0))
        .sum())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_storage(id: &str, kind: StorageKind) -> StorageConfig {
        StorageConfig::new(id, kind)
    }

    #[test]
    fn restic_repo_uri_mapping_covers_local_rclone_s3_sftp() {
        let mut local = base_storage("usb", StorageKind::Local);
        local.path = Some("/mnt/backup/".into());
        let local_spec = build_restic_repo_spec(&local, "docs").unwrap();
        assert_eq!(local_spec.uri, "/mnt/backup/restic/docs");

        let mut rclone = base_storage("gdrive", StorageKind::Rclone);
        rclone.remote = Some("gdrive:ZeroKnowledge/zkeep/".into());
        let rclone_spec = build_restic_repo_spec(&rclone, "docs").unwrap();
        assert_eq!(
            rclone_spec.uri,
            "rclone:gdrive:ZeroKnowledge/zkeep/restic/docs"
        );

        let mut rclone_root = base_storage("gdrive-root", StorageKind::Rclone);
        rclone_root.remote = Some("gdrive:".into());
        assert_eq!(
            build_restic_repo_spec(&rclone_root, "docs").unwrap().uri,
            "rclone:gdrive:restic/docs"
        );

        let mut s3 = base_storage("b2", StorageKind::S3);
        s3.s3_endpoint = Some("https://s3.eu-central-003.backblazeb2.com/".into());
        s3.s3_region = Some("eu-central-003".into());
        s3.s3_bucket = Some("my-zkeep-bucket".into());
        s3.s3_prefix = Some("/arch/".into());
        let s3_spec = build_restic_repo_spec(&s3, "docs").unwrap();
        assert_eq!(
            s3_spec.uri,
            "s3:https://s3.eu-central-003.backblazeb2.com/my-zkeep-bucket/arch/restic/docs"
        );
        assert_eq!(s3_spec.extra_env.len(), 1);
        assert_eq!(s3_spec.extra_env[0].0, "AWS_DEFAULT_REGION");

        let mut sftp = base_storage("nas", StorageKind::Sftp);
        sftp.sftp_user = Some("lyzi".into());
        sftp.sftp_host = Some("nas.local".into());
        sftp.sftp_port = Some(2222);
        sftp.sftp_path = Some("/srv/backups/".into());
        sftp.sftp_key_path = Some("/tmp/id_ed25519_nas".into());
        let sftp_spec = build_restic_repo_spec(&sftp, "docs").unwrap();
        assert_eq!(
            sftp_spec.uri,
            "sftp://lyzi@nas.local:2222//srv/backups/restic/docs"
        );
        assert_eq!(
            sftp_spec.extra_args,
            vec!["-o", "sftp.args=-i /tmp/id_ed25519_nas"]
        );
    }

    #[test]
    fn generate_hex_secret_32_produces_distinct_64_char_hex_strings() {
        let a = generate_hex_secret_32().unwrap();
        let b = generate_hex_secret_32().unwrap();
        assert_eq!(a.len(), 64);
        assert_eq!(b.len(), 64);
        assert_ne!(a.as_str(), b.as_str());
        assert!(
            a.chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        );
    }

    #[test]
    fn scrubbed_password_file_uses_0600_and_cleans_up_on_drop() {
        let pw_path;
        {
            let pw_file = ScrubbedPasswordFile::create("0123456789abcdef").unwrap();
            pw_path = pw_file.path().to_path_buf();
            assert_eq!(fs::read_to_string(&pw_path).unwrap(), "0123456789abcdef");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = fs::metadata(&pw_path).unwrap().permissions().mode() & 0o777;
                assert_eq!(mode, 0o600);
            }
        }
        assert!(!pw_path.exists());
    }

    #[test]
    fn restic_json_parsers_handle_backup_snapshots_and_forget() {
        let backup_out = r#"{"message_type":"status","percent_done":0.5}
{"message_type":"summary","files_new":4,"data_added":4096,"data_added_packed":1536,"total_bytes_processed":10240,"snapshot_id":"a1b2c3d4"}"#;
        let (snap_id, proc_bytes, added) = parse_restic_backup_json(backup_out).unwrap();
        assert_eq!(snap_id, "a1b2c3d4");
        assert_eq!(proc_bytes, 10240);
        assert_eq!(added, 1536);

        let snaps_out = r#"[{"id":"a1b2c3d4e5","short_id":"a1b2c3d4","time":"2026-12-06T12:00:00Z","paths":["/home/lyzi/Documents"],"summary":{"total_bytes_processed":10240}}]"#;
        let recs = parse_restic_snapshots_json(snaps_out, "docs", "gdrive").unwrap();
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].id, "a1b2c3d4");
        assert_eq!(recs[0].size_bytes, 10240);
        assert_eq!(recs[0].storage_id, "gdrive");

        assert!(
            parse_restic_snapshots_json("null", "docs", "gdrive")
                .unwrap()
                .is_empty()
        );

        let forget_out = r#"[{"remove":[{"id":"111"},{"id":"222"}]},{"remove":null}]"#;
        assert_eq!(parse_restic_forget_json(forget_out).unwrap(), 2);
    }

    #[test]
    fn restic_repo_uri_mapping_validates_required_fields() {
        assert!(build_restic_repo_spec(&base_storage("l", StorageKind::Local), "p").is_err());
        assert!(build_restic_repo_spec(&base_storage("r", StorageKind::Rclone), "p").is_err());
        assert!(build_restic_repo_spec(&base_storage("s3", StorageKind::S3), "p").is_err());
        assert!(build_restic_repo_spec(&base_storage("sftp", StorageKind::Sftp), "p").is_err());

        let mut s3_missing_env = base_storage("b2", StorageKind::S3);
        s3_missing_env.s3_bucket = Some("bucket".into());
        s3_missing_env.s3_access_key_env = Some("ZKEEP_NONEXISTENT_TEST_S3_KEY_VAR_12345".into());
        assert!(build_restic_repo_spec(&s3_missing_env, "p").is_err());
    }
}
