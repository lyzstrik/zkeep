#[cfg(feature = "restic")]
pub mod restic;
#[cfg(feature = "vault")]
pub mod vault;

use crate::config::{Config, ProfileConfig};
#[cfg(any(feature = "vault", feature = "restic"))]
use crate::config::{KeyConfig, StorageConfig};
use crate::error::{Result, ZkeepError};
#[cfg(any(feature = "vault", feature = "restic"))]
use crate::storage::StorageBackend;
use crate::types::{BackupReport, EngineKind, RestoreReport, SnapshotRecord};
#[cfg(any(feature = "vault", feature = "restic"))]
use std::fs::{self, OpenOptions};
#[cfg(any(feature = "vault", feature = "restic"))]
use std::io::Write;
use std::path::Path;
#[cfg(feature = "vault")]
use walkdir::WalkDir;

pub trait BackupEngine: Send + Sync {
    fn kind(&self) -> EngineKind;
    fn backup(&self, cfg: &Config, profile: &ProfileConfig) -> Result<BackupReport>;
    fn restore(
        &self,
        cfg: &Config,
        profile: &ProfileConfig,
        snapshot_id: Option<&str>,
        destination: &Path,
        override_identity: Option<&Path>,
    ) -> Result<RestoreReport>;
    fn list_snapshots(
        &self,
        cfg: &Config,
        profile: &ProfileConfig,
        override_identity: Option<&Path>,
    ) -> Result<Vec<SnapshotRecord>>;
    fn prune(&self, cfg: &Config, profile: &ProfileConfig, keep_last: usize) -> Result<usize>;
}

/// Returns the configured engine implementation for `kind`.
pub fn engine_for(kind: EngineKind) -> Result<Box<dyn BackupEngine>> {
    match kind {
        EngineKind::Vault => {
            #[cfg(feature = "vault")]
            {
                Ok(Box::new(vault::VaultEngine))
            }
            #[cfg(not(feature = "vault"))]
            {
                Err(ZkeepError::Engine(
                    "vault engine feature is disabled".into(),
                ))
            }
        }
        EngineKind::Restic => {
            #[cfg(feature = "restic")]
            {
                Ok(Box::new(restic::ResticEngine))
            }
            #[cfg(not(feature = "restic"))]
            {
                Err(ZkeepError::Engine(
                    "restic engine feature is disabled".into(),
                ))
            }
        }
    }
}

pub fn run_backup(cfg: &Config, profile_id: &str) -> Result<BackupReport> {
    let profile = cfg.find_profile(profile_id)?;
    let engine = engine_for(profile.engine)?;
    engine.backup(cfg, profile)
}

pub fn run_restore(
    cfg: &Config,
    profile_id: &str,
    snapshot_id: Option<&str>,
    destination: &Path,
    override_identity: Option<&Path>,
) -> Result<RestoreReport> {
    let profile = cfg.find_profile(profile_id)?;
    let engine = engine_for(profile.engine)?;
    engine.restore(cfg, profile, snapshot_id, destination, override_identity)
}

pub fn list_profile_snapshots(
    cfg: &Config,
    profile_id: &str,
    override_identity: Option<&Path>,
) -> Result<Vec<SnapshotRecord>> {
    let profile = cfg.find_profile(profile_id)?;
    let engine = engine_for(profile.engine)?;
    engine.list_snapshots(cfg, profile, override_identity)
}

pub fn prune_profile(cfg: &Config, profile_id: &str, keep_last: usize) -> Result<usize> {
    let profile = cfg.find_profile(profile_id)?;
    let engine = engine_for(profile.engine)?;
    engine.prune(cfg, profile, keep_last)
}

/// Unpacks a `vault` profile strictly in `/dev/shm` (`0700`), launches `$EDITOR` or a subshell,
/// and re-encrypts + pushes if changes were saved, securely wiping `/dev/shm` afterwards.
pub fn vault_edit_in_ram(
    cfg: &Config,
    profile_id: &str,
    override_identity: Option<&Path>,
) -> Result<Option<BackupReport>> {
    #[cfg(feature = "vault")]
    {
        vault::vault_edit_in_ram(cfg, profile_id, override_identity)
    }
    #[cfg(not(feature = "vault"))]
    {
        let _ = (cfg, profile_id, override_identity);
        Err(ZkeepError::Engine(
            "vault engine feature is disabled".into(),
        ))
    }
}

/// Decrypts the `restic` repository password encrypted by `age` for `--password-command`.
pub fn unlock_restic_password(
    cfg: &Config,
    profile_id: &str,
    override_identity: Option<&Path>,
) -> Result<zeroize::Zeroizing<String>> {
    #[cfg(feature = "restic")]
    {
        restic::unlock_restic_password(cfg, profile_id, override_identity)
    }
    #[cfg(not(feature = "restic"))]
    {
        let _ = (cfg, profile_id, override_identity);
        Err(ZkeepError::Engine(
            "restic engine feature is disabled".into(),
        ))
    }
}

#[cfg(any(feature = "vault", feature = "restic"))]
pub(crate) fn resolve_profile_keys(
    cfg: &Config,
    profile: &ProfileConfig,
) -> Result<Vec<KeyConfig>> {
    if profile.keys.is_empty() {
        return Err(ZkeepError::Config(format!(
            "profile '{}' has no configured keys",
            profile.id
        )));
    }
    let mut keys = Vec::with_capacity(profile.keys.len());
    for key_id in &profile.keys {
        keys.push(cfg.find_key(key_id)?.clone());
    }
    Ok(keys)
}

#[cfg(any(feature = "vault", feature = "restic"))]
pub(crate) fn resolve_profile_storages(
    cfg: &Config,
    profile: &ProfileConfig,
) -> Result<Vec<(StorageConfig, Box<dyn StorageBackend>)>> {
    if profile.storages.is_empty() {
        return Err(ZkeepError::Config(format!(
            "profile '{}' has no configured storages",
            profile.id
        )));
    }
    let mut out = Vec::with_capacity(profile.storages.len());
    for storage_id in &profile.storages {
        let scfg = cfg.find_storage(storage_id)?.clone();
        let backend = crate::storage::build_backend(&scfg)?;
        out.push((scfg, backend));
    }
    Ok(out)
}

/// Creates a `0600` temporary staging file in `/dev/shm` if writable, else in `Config::state_dir()/staging`.
#[cfg(any(feature = "vault", feature = "restic"))]
pub(crate) fn create_ciphertext_staging_file(
    prefix: &str,
    suffix: &str,
) -> Result<tempfile::NamedTempFile> {
    let shm = Path::new("/dev/shm");
    if shm.is_dir()
        && let Ok(tmp) = tempfile::Builder::new()
            .prefix(prefix)
            .suffix(suffix)
            .tempfile_in(shm)
    {
        enforce_mode_0600(tmp.path())?;
        return Ok(tmp);
    }

    let staging_dir = Config::state_dir().join("staging");
    fs::create_dir_all(&staging_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&staging_dir, fs::Permissions::from_mode(0o700));
    }
    let tmp = tempfile::Builder::new()
        .prefix(prefix)
        .suffix(suffix)
        .tempfile_in(&staging_dir)?;
    enforce_mode_0600(tmp.path())?;
    Ok(tmp)
}

#[cfg(any(feature = "vault", feature = "restic"))]
fn enforce_mode_0600(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

/// Overwrites a file with zeros, syncs pages, and removes it.
#[cfg(any(feature = "vault", feature = "restic"))]
pub(crate) fn scrub_file_with_zeros(path: &Path) -> Result<()> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
    };

    if meta.file_type().is_symlink() {
        fs::remove_file(path)?;
        return Ok(());
    }

    if meta.is_file() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
        }

        let len = meta.len();
        if len > 0
            && let Ok(mut f) = OpenOptions::new().write(true).open(path)
        {
            let zeros = [0u8; 64 * 1024];
            let mut remaining = len;
            while remaining > 0 {
                let chunk = remaining.min(zeros.len() as u64) as usize;
                f.write_all(&zeros[..chunk])?;
                remaining -= chunk as u64;
            }
            f.flush()?;
            let _ = f.sync_all();
        }
        fs::remove_file(path)?;
    }

    Ok(())
}

/// Securely overwrites all files inside `dir` with zeros and removes every child entry.
#[cfg(feature = "vault")]
pub(crate) fn scrub_directory_tree(dir: &Path) -> Result<()> {
    if !dir.exists() {
        return Ok(());
    }

    // First make sure every directory is owner-rwx so read-only subdirs can be walked & unlinked.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for entry in WalkDir::new(dir).follow_links(false).into_iter().flatten() {
            if entry.file_type().is_dir() {
                let _ = fs::set_permissions(entry.path(), fs::Permissions::from_mode(0o700));
            }
        }
    }

    for entry in WalkDir::new(dir)
        .follow_links(false)
        .contents_first(true)
        .into_iter()
        .flatten()
    {
        if entry.depth() == 0 {
            continue;
        }
        let path = entry.path();
        if entry.file_type().is_dir() {
            let _ = fs::remove_dir(path);
        } else if entry.file_type().is_file() {
            let _ = scrub_file_with_zeros(path);
        } else {
            let _ = fs::remove_file(path);
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::KeyKind;

    #[test]
    #[cfg(all(feature = "vault", feature = "restic"))]
    fn engine_for_dispatches_vault_and_restic() {
        assert_eq!(
            engine_for(EngineKind::Vault).unwrap().kind(),
            EngineKind::Vault
        );
        assert_eq!(
            engine_for(EngineKind::Restic).unwrap().kind(),
            EngineKind::Restic
        );
    }

    #[test]
    #[cfg(any(feature = "vault", feature = "restic"))]
    fn resolve_profile_keys_rejects_empty_and_resolves_configured() {
        let cfg = Config {
            keys: vec![KeyConfig {
                id: "k1".into(),
                label: "Key 1".into(),
                kind: KeyKind::AgeClassicOffline,
                recipient: "age1example".into(),
                identity_file: None,
                usb_match: None,
                serial: None,
            }],
            storages: vec![],
            profiles: vec![],
            ..Config::default()
        };

        let empty_prof = ProfileConfig {
            id: "empty".into(),
            description: String::new(),
            engine: EngineKind::Vault,
            keys: vec![],
            storages: vec![],
            paths: vec![],
            excludes: vec![],
            compression_level: None,
            retention_keep_last: None,
            source: None,
        };
        assert!(resolve_profile_keys(&cfg, &empty_prof).is_err());

        let valid_prof = ProfileConfig {
            keys: vec!["k1".into()],
            ..empty_prof
        };
        let resolved = resolve_profile_keys(&cfg, &valid_prof).unwrap();
        assert_eq!(resolved.len(), 1);
        assert_eq!(resolved[0].id, "k1");
    }

    #[test]
    #[cfg(feature = "vault")]
    fn scrub_directory_tree_cleans_readonly_nested_files_and_staging_has_0600() {
        let staging = create_ciphertext_staging_file("zkeep-test-", ".bin").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(staging.path()).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let dir = tempfile::tempdir().unwrap();
        let ro_dir = dir.path().join("locked");
        fs::create_dir_all(&ro_dir).unwrap();
        let ro_file = ro_dir.join("secret.bin");
        fs::write(&ro_file, vec![0xAA; 4096]).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&ro_file, fs::Permissions::from_mode(0o400)).unwrap();
            fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o500)).unwrap();
        }

        scrub_directory_tree(dir.path()).unwrap();
        assert!(!ro_file.exists());
        assert!(!ro_dir.exists());
    }
}
