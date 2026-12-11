use crate::config::{Config, ProfileConfig, StorageConfig, expand_path};
use crate::engines::{
    BackupEngine, create_ciphertext_staging_file, resolve_profile_keys, resolve_profile_storages,
    scrub_directory_tree,
};
use crate::error::{Result, ZkeepError};
use crate::storage::{StorageBackend, hash_file, stage_for_pending_in};
use crate::types::{BackupReport, EngineKind, RemoteObject, RestoreReport, SnapshotRecord};
use chrono::{DateTime, NaiveDateTime, Utc};
use globset::{GlobBuilder, GlobSet, GlobSetBuilder};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, IsTerminal, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::time::Instant;
use walkdir::WalkDir;

#[derive(Debug, Default)]
pub struct VaultEngine;

#[derive(Debug, Clone)]
pub enum ArchiveSource {
    /// Expands host paths and stores them under sanitized relative archive paths (no leading `/`).
    HostPath(PathBuf),
    /// Packs everything inside the given root directory relative to that root (used by `/dev/shm` RAM edit).
    StrippedDir(PathBuf),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct VaultLatestMetadata {
    snapshot_id: String,
    archive_key: String,
    blake3: String,
    sha256: String,
    source_bytes: u64,
    encrypted_bytes: u64,
    created_at: String,
    paths: Vec<String>,
}

/// Glob exclusion matcher supporting both plain directory/file names (`node_modules`, `.git`)
/// and glob expressions (`*.log`, `target/**`, `build/*.o`).
#[derive(Debug, Clone)]
pub struct ExcludeMatcher {
    full_path_set: GlobSet,
    rel_path_set: GlobSet,
}

impl ExcludeMatcher {
    pub fn empty() -> Self {
        Self {
            full_path_set: GlobSet::empty(),
            rel_path_set: GlobSet::empty(),
        }
    }

    pub fn from_patterns(patterns: &[String]) -> Result<Self> {
        let mut full_builder = GlobSetBuilder::new();
        let mut rel_builder = GlobSetBuilder::new();

        for raw in patterns {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            let expanded = if trimmed.starts_with("~/") {
                expand_path(trimmed, None).to_string_lossy().into_owned()
            } else {
                trimmed.to_string()
            };
            let pat = if expanded.len() > 1 {
                expanded.trim_end_matches('/')
            } else {
                expanded.as_str()
            };
            if pat.is_empty() {
                continue;
            }

            if pat.starts_with('/') {
                add_glob(&mut full_builder, pat)?;
                add_glob(&mut full_builder, &format!("{pat}/**"))?;
                let no_lead = pat.trim_start_matches('/');
                if !no_lead.is_empty() {
                    add_glob(&mut rel_builder, no_lead)?;
                    add_glob(&mut rel_builder, &format!("{no_lead}/**"))?;
                }
                continue;
            }

            let pat = pat.trim_start_matches("./");
            if pat.is_empty() {
                continue;
            }

            add_glob(&mut rel_builder, pat)?;
            add_glob(&mut rel_builder, &format!("{pat}/**"))?;
            add_glob(&mut rel_builder, &format!("**/{pat}"))?;
            add_glob(&mut rel_builder, &format!("**/{pat}/**"))?;
        }

        let full_path_set = full_builder
            .build()
            .map_err(|e| ZkeepError::Config(format!("invalid exclude pattern: {e}")))?;
        let rel_path_set = rel_builder
            .build()
            .map_err(|e| ZkeepError::Config(format!("invalid exclude pattern: {e}")))?;

        Ok(Self {
            full_path_set,
            rel_path_set,
        })
    }

    pub fn is_excluded(
        &self,
        path: &Path,
        root: Option<&Path>,
        is_dir: bool,
        is_root_entry: bool,
    ) -> bool {
        if self.full_path_set.is_match(path) {
            return true;
        }
        if is_root_entry && is_dir {
            return false;
        }

        if let Some(root_dir) = root
            && let Ok(rel) = path.strip_prefix(root_dir)
            && !rel.as_os_str().is_empty()
            && self.rel_path_set.is_match(rel)
        {
            return true;
        }

        let sanitized = sanitize_archive_path(path);
        if self.rel_path_set.is_match(&sanitized) {
            return true;
        }

        if let Some(name) = path.file_name()
            && self.rel_path_set.is_match(Path::new(name))
        {
            return true;
        }

        false
    }
}

fn add_glob(builder: &mut GlobSetBuilder, pat: &str) -> Result<()> {
    let glob = GlobBuilder::new(pat)
        .literal_separator(true)
        .build()
        .map_err(|e| ZkeepError::Config(format!("invalid exclude glob '{pat}': {e}")))?;
    builder.add(glob);
    Ok(())
}

/// Converts any host path into a clean relative archive path without leading `/`, `.` or `..` traversal.
pub fn sanitize_archive_path(path: &Path) -> PathBuf {
    let mut parts = Vec::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(_) | Component::RootDir | Component::CurDir => {}
            Component::ParentDir => {
                parts.pop();
            }
            Component::Normal(seg) => parts.push(seg.to_os_string()),
        }
    }

    if parts.is_empty() {
        return PathBuf::from("root");
    }

    let mut out = PathBuf::new();
    for seg in parts {
        out.push(seg);
    }
    out
}

/// Ephemeral `0700` directory strictly inside `/dev/shm` whose contents are zero-wiped on drop.
pub struct RamWorkDir {
    dir: tempfile::TempDir,
}

impl RamWorkDir {
    pub fn create_in_dev_shm() -> Result<Self> {
        Self::create_in_base(Path::new("/dev/shm"))
    }

    pub fn create_in_base(shm_base: &Path) -> Result<Self> {
        if !shm_base.is_dir() {
            return Err(ZkeepError::Engine(format!(
                "{} is not available; refusing to unpack plaintext secrets onto SSD",
                shm_base.display()
            )));
        }

        let dir = tempfile::Builder::new()
            .prefix("zkeep-ram-")
            .tempdir_in(shm_base)
            .map_err(|e| {
                ZkeepError::Engine(format!(
                    "failed to create ephemeral RAM workspace in {}: {e}",
                    shm_base.display()
                ))
            })?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700))?;
        }

        Ok(Self { dir })
    }

    pub fn path(&self) -> &Path {
        self.dir.path()
    }
}

impl Drop for RamWorkDir {
    fn drop(&mut self) {
        let _ = scrub_directory_tree(self.dir.path());
    }
}

impl BackupEngine for VaultEngine {
    fn kind(&self) -> EngineKind {
        EngineKind::Vault
    }

    fn backup(&self, cfg: &Config, profile: &ProfileConfig) -> Result<BackupReport> {
        let keys = resolve_profile_keys(cfg, profile)?;
        let storages = resolve_profile_storages(cfg, profile)?;

        let mut _ram_guard: Option<RamWorkDir> = None;
        let mut sources = Vec::new();
        if let Some(src_cfg) = &profile.source {
            let ram_dir = RamWorkDir::create_in_dev_shm()?;
            let provider = crate::sources::build_source(src_cfg)?;
            let summary = provider.export_to_ram(ram_dir.path())?;
            eprintln!(
                "-> Exported {} ({} B in RAM)",
                summary.detail, summary.total_bytes
            );
            sources.push(ArchiveSource::StrippedDir(ram_dir.path().to_path_buf()));
            _ram_guard = Some(ram_dir);
        }
        if !profile.paths.is_empty() {
            sources.extend(resolve_profile_sources(profile)?);
        }
        if sources.is_empty() {
            return Err(ZkeepError::Config(format!(
                "profile '{}' has neither configured paths nor a dynamic source",
                profile.id
            )));
        }

        let report = vault_backup_with(
            cfg,
            profile,
            &sources,
            storages,
            &Config::state_dir(),
            |reader, writer| crate::keys::encrypt_stream(&keys, reader, writer),
            true,
        )?;
        // Drop RAM directory immediately so plaintext is scrubbed with zeros before pruning/returning.
        drop(_ram_guard);

        if let Some(keep) = profile.retention_keep_last
            && keep > 0
        {
            let _ = self.prune(cfg, profile, keep);
        }

        Ok(report)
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
        vault_restore_with(
            profile,
            snapshot_id,
            destination,
            storages,
            |reader, writer| {
                crate::keys::decrypt_stream(cfg, &profile.keys, override_identity, reader, writer)
            },
        )
    }

    fn list_snapshots(
        &self,
        cfg: &Config,
        profile: &ProfileConfig,
        _override_identity: Option<&Path>,
    ) -> Result<Vec<SnapshotRecord>> {
        let storages = resolve_profile_storages(cfg, profile)?;
        vault_list_with(profile, storages)
    }

    fn prune(&self, cfg: &Config, profile: &ProfileConfig, keep_last: usize) -> Result<usize> {
        let storages = resolve_profile_storages(cfg, profile)?;
        vault_prune_with(profile, storages, keep_last)
    }
}

/// Unpacks a `vault` profile strictly in `/dev/shm` (`0700`), launches `$EDITOR` or an interactive
/// subshell, and re-encrypts + pushes if changes were saved, securely wiping `/dev/shm` afterwards.
pub fn vault_edit_in_ram(
    cfg: &Config,
    profile_id: &str,
    override_identity: Option<&Path>,
) -> Result<Option<BackupReport>> {
    let profile = cfg.find_profile(profile_id)?;
    if profile.engine != EngineKind::Vault {
        return Err(ZkeepError::Engine(format!(
            "profile '{}' uses {:?} engine; vault edit requires EngineKind::Vault",
            profile.id, profile.engine
        )));
    }

    let keys = resolve_profile_keys(cfg, profile)?;
    let ram_dir = RamWorkDir::create_in_dev_shm()?;

    let existing = VaultEngine.list_snapshots(cfg, profile, override_identity)?;
    if existing.is_empty() {
        let secrets_dir = ram_dir.path().join("secrets");
        fs::create_dir_all(&secrets_dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&secrets_dir, fs::Permissions::from_mode(0o700))?;
        }
        let readme = secrets_dir.join("README.txt");
        fs::write(
            &readme,
            format!(
                "zkeep RAM vault for profile '{}'\nAdd or edit secret files in this directory; save and exit to encrypt.\n",
                profile.id
            ),
        )?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&readme, fs::Permissions::from_mode(0o600))?;
        }
    } else {
        VaultEngine.restore(cfg, profile, None, ram_dir.path(), override_identity)?;
    }

    let before_hash = hash_directory_tree(ram_dir.path())?;
    launch_ram_editor_or_shell(ram_dir.path())?;
    let after_hash = hash_directory_tree(ram_dir.path())?;

    if before_hash == after_hash {
        return Ok(None);
    }

    let storages = resolve_profile_storages(cfg, profile)?;
    let sources = vec![ArchiveSource::StrippedDir(ram_dir.path().to_path_buf())];
    let report = vault_backup_with(
        cfg,
        profile,
        &sources,
        storages,
        &Config::state_dir(),
        |reader, writer| crate::keys::encrypt_stream(&keys, reader, writer),
        true,
    )?;

    if let Some(keep) = profile.retention_keep_last
        && keep > 0
    {
        let _ = VaultEngine.prune(cfg, profile, keep);
    }

    Ok(Some(report))
}

fn launch_ram_editor_or_shell(ram_root: &Path) -> Result<()> {
    let regular_files = collect_regular_files(ram_root)?;
    let editor_env = std::env::var("EDITOR")
        .or_else(|_| std::env::var("VISUAL"))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let status = if regular_files.len() == 1
        && let Some(editor) = editor_env
    {
        Command::new("sh")
            .arg("-c")
            .arg(format!("{editor} \"$ZKEEP_VAULT_TARGET_FILE\""))
            .current_dir(ram_root)
            .env("ZKEEP_VAULT_RAM_DIR", ram_root)
            .env("ZKEEP_VAULT_TARGET_FILE", &regular_files[0])
            .status()?
    } else if io::stdin().is_terminal() {
        let shell = std::env::var("SHELL")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "/bin/sh".to_string());
        Command::new(shell)
            .current_dir(ram_root)
            .env("ZKEEP_VAULT_RAM_DIR", ram_root)
            .status()?
    } else {
        return Err(ZkeepError::Engine(
            "vault edit requires an interactive TTY (or $EDITOR with a single file)".into(),
        ));
    };

    if !status.success() {
        return Err(ZkeepError::Engine(format!(
            "editor/shell exited with status {status}; changes discarded"
        )));
    }
    Ok(())
}

fn collect_regular_files(root: &Path) -> Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    for entry in WalkDir::new(root).follow_links(false) {
        let entry = entry.map_err(|e| ZkeepError::Engine(format!("walkdir error: {e}")))?;
        if entry.file_type().is_file() {
            files.push(entry.into_path());
        }
    }
    files.sort();
    Ok(files)
}

/// Computes a deterministic BLAKE3 hash of a directory tree (relative paths, file types, modes, and bytes).
pub fn hash_directory_tree(root: &Path) -> Result<String> {
    let mut entries: Vec<walkdir::DirEntry> = Vec::new();
    for entry in WalkDir::new(root).follow_links(false) {
        let entry = entry.map_err(|e| ZkeepError::Engine(format!("walkdir error: {e}")))?;
        if entry.depth() > 0 {
            entries.push(entry);
        }
    }
    entries.sort_by(|a, b| a.path().cmp(b.path()));

    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; 64 * 1024];

    for entry in entries {
        let rel = entry
            .path()
            .strip_prefix(root)
            .unwrap_or(entry.path())
            .to_string_lossy();
        hasher.update(rel.as_bytes());
        hasher.update(b"\0");

        let ft = entry.file_type();
        #[cfg(unix)]
        if let Ok(meta) = entry.metadata() {
            use std::os::unix::fs::PermissionsExt;
            hasher.update(&meta.permissions().mode().to_le_bytes());
        }

        if ft.is_dir() {
            hasher.update(b"D");
        } else if ft.is_symlink() {
            hasher.update(b"L");
            let target = fs::read_link(entry.path())?;
            hasher.update(target.to_string_lossy().as_bytes());
        } else if ft.is_file() {
            hasher.update(b"F");
            let mut file = File::open(entry.path())?;
            loop {
                let n = file.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
            }
        }
        hasher.update(b"\n");
    }

    Ok(hasher.finalize().to_hex().to_string())
}

fn resolve_profile_sources(profile: &ProfileConfig) -> Result<Vec<ArchiveSource>> {
    if profile.paths.is_empty() {
        return Err(ZkeepError::Config(format!(
            "profile '{}' has no configured paths",
            profile.id
        )));
    }

    let mut sources = Vec::new();
    for raw in &profile.paths {
        let resolved = expand_path(raw, None);
        if resolved.exists() || fs::symlink_metadata(&resolved).is_ok() {
            sources.push(ArchiveSource::HostPath(resolved));
        }
    }

    if sources.is_empty() {
        return Err(ZkeepError::Engine(format!(
            "none of the configured paths for profile '{}' exist on disk",
            profile.id
        )));
    }
    Ok(sources)
}

pub(crate) fn vault_backup_with<F>(
    cfg: &Config,
    profile: &ProfileConfig,
    sources: &[ArchiveSource],
    storages: Vec<(StorageConfig, Box<dyn StorageBackend>)>,
    state_dir: &Path,
    encrypt_fn: F,
    push_kit: bool,
) -> Result<BackupReport>
where
    F: FnOnce(&mut io::PipeReader, &mut File) -> Result<u64> + Send,
{
    let started = Instant::now();
    let excludes = ExcludeMatcher::from_patterns(&profile.excludes)?;
    let level = profile.compression_level.unwrap_or(3);

    let staging = create_ciphertext_staging_file("zkeep-vault-", ".tar.zst.age")?;
    let enc_path = staging.path().to_path_buf();
    let mut enc_writer = OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(&enc_path)?;

    let source_bytes = stream_tar_zstd_encrypt(sources, &excludes, level, |pipe_reader| {
        encrypt_fn(pipe_reader, &mut enc_writer)
    })?;
    enc_writer.sync_all()?;
    drop(enc_writer);

    let (blake3, sha256, encrypted_bytes) = hash_file(&enc_path)?;
    let now = Utc::now();
    let snapshot_id = now.format("%Y%m%dT%H%M%SZ").to_string();
    let archive_name = format!("{snapshot_id}.tar.zst.age");
    let remote_key = format!("vaults/{}/{}", profile.id, archive_name);

    let meta = VaultLatestMetadata {
        snapshot_id: snapshot_id.clone(),
        archive_key: remote_key.clone(),
        blake3: blake3.clone(),
        sha256,
        source_bytes,
        encrypted_bytes,
        created_at: now.to_rfc3339(),
        paths: profile.paths.clone(),
    };
    let meta_json = serde_json::to_vec_pretty(&meta)?;
    let meta_tmp = create_ciphertext_staging_file("zkeep-latest-", ".json")?;
    fs::write(meta_tmp.path(), &meta_json)?;
    let (meta_b3, _, _) = hash_file(meta_tmp.path())?;
    let meta_remote_key = format!("vaults/{}/latest.json", profile.id);

    let mut uploaded_to = Vec::new();
    let mut queued_offline = Vec::new();
    let mut reachable_backends: Vec<Box<dyn StorageBackend>> = Vec::new();

    for (scfg, backend) in storages {
        if !backend.is_available() {
            if scfg.optional_when_unplugged {
                stage_for_pending_in(
                    state_dir,
                    &profile.id,
                    &scfg.id,
                    &enc_path,
                    &remote_key,
                    &blake3,
                )?;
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

        backend.upload(&enc_path, &remote_key, &blake3)?;
        let _ = backend.upload(meta_tmp.path(), &meta_remote_key, &meta_b3);
        uploaded_to.push(scfg.id);
        reachable_backends.push(backend);
    }

    let recovery_kit_pushed = if push_kit && !reachable_backends.is_empty() {
        crate::recovery::push_recovery_kit(cfg, profile, &reachable_backends)?
    } else {
        Vec::new()
    };

    Ok(BackupReport {
        profile: profile.id.clone(),
        engine: EngineKind::Vault,
        snapshot_id,
        archive_name: Some(archive_name),
        source_bytes,
        encrypted_bytes,
        blake3,
        uploaded_to,
        queued_offline,
        recovery_kit_pushed,
        duration_ms: started.elapsed().as_millis() as u64,
    })
}

pub(crate) fn vault_restore_with<F>(
    profile: &ProfileConfig,
    snapshot_id: Option<&str>,
    destination: &Path,
    storages: Vec<(StorageConfig, Box<dyn StorageBackend>)>,
    decrypt_fn: F,
) -> Result<RestoreReport>
where
    F: FnOnce(&mut File, &mut io::PipeWriter) -> Result<(String, u64)> + Send,
{
    let prefix = format!("vaults/{}/", profile.id);
    let (backend, target_obj) = find_snapshot_object(&prefix, snapshot_id, &storages)?;

    let expected_blake3 = match target_obj.blake3.clone() {
        Some(h) => Some(h),
        None => fetch_latest_json_blake3(backend, &prefix, &target_obj.key),
    };

    let tmp_enc = create_ciphertext_staging_file("zkeep-restore-", ".tar.zst.age")?;
    backend.download(&target_obj.key, tmp_enc.path())?;

    let verified_blake3 = if let Some(expected) = expected_blake3 {
        let (actual, _, _) = hash_file(tmp_enc.path())?;
        if actual != expected {
            return Err(ZkeepError::IntegrityMismatch {
                item: target_obj.key,
                expected,
                actual,
            });
        }
        true
    } else {
        false
    };

    let mut enc_reader = File::open(tmp_enc.path())?;
    let (used_key_id, restored_bytes) = stream_decrypt_zstd_untar(destination, |pipe_writer| {
        decrypt_fn(&mut enc_reader, pipe_writer)
    })?;

    let resolved_id =
        parse_vault_snapshot_id(&target_obj.key).unwrap_or_else(|| target_obj.key.clone());

    Ok(RestoreReport {
        profile: profile.id.clone(),
        engine: EngineKind::Vault,
        snapshot_id: resolved_id,
        destination: destination.display().to_string(),
        used_key_id,
        verified_blake3,
        restored_bytes,
    })
}

pub(crate) fn vault_list_with(
    profile: &ProfileConfig,
    storages: Vec<(StorageConfig, Box<dyn StorageBackend>)>,
) -> Result<Vec<SnapshotRecord>> {
    let prefix = format!("vaults/{}/", profile.id);
    let mut records = Vec::new();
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

        for obj in backend.list(&prefix)? {
            if let Some(id) = parse_vault_snapshot_id(&obj.key) {
                let created_at = parse_snapshot_rfc3339(&id)
                    .or_else(|| obj.modified_at.clone())
                    .unwrap_or_else(|| id.clone());
                records.push(SnapshotRecord {
                    id,
                    profile: profile.id.clone(),
                    engine: EngineKind::Vault,
                    created_at,
                    size_bytes: obj.size_bytes,
                    blake3: obj.blake3,
                    storage_id: scfg.id.clone(),
                    paths: profile.paths.clone(),
                });
            }
        }
    }

    if reachable_count == 0 {
        return Err(ZkeepError::Storage {
            backend: profile.id.clone(),
            message: "no configured storage backend is currently available".into(),
        });
    }

    records.sort_by(|a, b| {
        b.id.cmp(&a.id)
            .then_with(|| a.storage_id.cmp(&b.storage_id))
    });
    Ok(records)
}

pub(crate) fn vault_prune_with(
    profile: &ProfileConfig,
    storages: Vec<(StorageConfig, Box<dyn StorageBackend>)>,
    keep_last: usize,
) -> Result<usize> {
    if keep_last == 0 {
        return Err(ZkeepError::Config(
            "retention keep_last must be at least 1".into(),
        ));
    }

    let prefix = format!("vaults/{}/", profile.id);
    let mut deleted = 0usize;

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

        let mut archives: Vec<(String, String)> = backend
            .list(&prefix)?
            .into_iter()
            .filter_map(|obj| parse_vault_snapshot_id(&obj.key).map(|id| (id, obj.key)))
            .collect();

        // Sort oldest first; %Y%m%dT%H%M%SZ is lexicographically chronological.
        archives.sort_by(|a, b| a.0.cmp(&b.0));

        if archives.len() > keep_last {
            let to_remove = archives.len() - keep_last;
            for (_id, key) in archives.into_iter().take(to_remove) {
                backend.delete(&key)?;
                deleted += 1;
            }
        }
    }

    Ok(deleted)
}

fn find_snapshot_object<'a>(
    prefix: &str,
    snapshot_id: Option<&str>,
    storages: &'a [(StorageConfig, Box<dyn StorageBackend>)],
) -> Result<(&'a dyn StorageBackend, RemoteObject)> {
    let mut saw_reachable = false;

    for (scfg, backend) in storages {
        if !backend.is_available() {
            if scfg.optional_when_unplugged {
                continue;
            }
            return Err(ZkeepError::Storage {
                backend: scfg.id.clone(),
                message: format!(
                    "required storage ({}) is unavailable",
                    backend.endpoint_display()
                ),
            });
        }
        saw_reachable = true;

        let mut archives: Vec<(String, RemoteObject)> = backend
            .list(prefix)?
            .into_iter()
            .filter_map(|obj| parse_vault_snapshot_id(&obj.key).map(|id| (id, obj)))
            .collect();

        if archives.is_empty() {
            continue;
        }

        if let Some(target_id) = snapshot_id {
            if let Some((_, obj)) = archives.into_iter().find(|(id, _)| id == target_id) {
                return Ok((backend.as_ref(), obj));
            }
        } else {
            archives.sort_by(|a, b| a.0.cmp(&b.0));
            if let Some((_, obj)) = archives.pop() {
                return Ok((backend.as_ref(), obj));
            }
        }
    }

    if !saw_reachable {
        return Err(ZkeepError::Storage {
            backend: prefix.to_string(),
            message: "no configured storage backend is currently available".into(),
        });
    }

    match snapshot_id {
        Some(id) => Err(ZkeepError::Engine(format!(
            "snapshot '{id}' not found on any reachable storage"
        ))),
        None => Err(ZkeepError::Engine(format!(
            "no vault snapshots found under '{prefix}'"
        ))),
    }
}

fn fetch_latest_json_blake3(
    backend: &dyn StorageBackend,
    prefix: &str,
    archive_key: &str,
) -> Option<String> {
    let tmp = tempfile::NamedTempFile::new().ok()?;
    let meta_key = format!("{prefix}latest.json");
    backend.download(&meta_key, tmp.path()).ok()?;
    let raw = fs::read(tmp.path()).ok()?;
    let meta: VaultLatestMetadata = serde_json::from_slice(&raw).ok()?;
    if meta.archive_key == archive_key {
        Some(meta.blake3)
    } else {
        None
    }
}

pub(crate) fn parse_vault_snapshot_id(remote_key: &str) -> Option<String> {
    let filename = remote_key.rsplit('/').next()?;
    let id = filename.strip_suffix(".tar.zst.age")?;
    if id.is_empty() {
        None
    } else {
        Some(id.to_string())
    }
}

fn parse_snapshot_rfc3339(id: &str) -> Option<String> {
    let naive = NaiveDateTime::parse_from_str(id, "%Y%m%dT%H%M%SZ").ok()?;
    let dt = DateTime::<Utc>::from_naive_utc_and_offset(naive, Utc);
    Some(dt.to_rfc3339())
}

/// Streams `sources` -> `tar::Builder` -> `zstd::Encoder` -> OS pipe -> `encrypt_fn` with zero plaintext on disk.
pub fn stream_tar_zstd_encrypt<F>(
    sources: &[ArchiveSource],
    excludes: &ExcludeMatcher,
    compression_level: i32,
    encrypt_fn: F,
) -> Result<u64>
where
    F: FnOnce(&mut io::PipeReader) -> Result<u64> + Send,
{
    let (mut pipe_reader, pipe_writer) = io::pipe()?;

    std::thread::scope(|scope| {
        let producer = scope.spawn(move || -> Result<u64> {
            let encoder = zstd::stream::write::Encoder::new(pipe_writer, compression_level)?;
            let mut builder = tar::Builder::new(encoder);
            builder.follow_symlinks(false);

            let mut source_bytes = 0u64;
            let mut seen_archive_paths = HashSet::new();

            for src in sources {
                match src {
                    ArchiveSource::HostPath(root) => {
                        append_host_path(
                            &mut builder,
                            root,
                            excludes,
                            &mut seen_archive_paths,
                            &mut source_bytes,
                        )?;
                    }
                    ArchiveSource::StrippedDir(root) => {
                        append_stripped_dir(
                            &mut builder,
                            root,
                            excludes,
                            &mut seen_archive_paths,
                            &mut source_bytes,
                        )?;
                    }
                }
            }

            builder.finish()?;
            let encoder = builder.into_inner()?;
            let pipe_writer = encoder.finish()?;
            drop(pipe_writer);
            Ok(source_bytes)
        });

        let consumer = scope.spawn(move || -> Result<u64> { encrypt_fn(&mut pipe_reader) });

        let prod_res = producer
            .join()
            .map_err(|_| ZkeepError::Engine("tar+zstd stream thread panicked".into()))?;
        let cons_res = consumer
            .join()
            .map_err(|_| ZkeepError::Engine("encryption stream thread panicked".into()))?;

        match (prod_res, cons_res) {
            (Ok(src_bytes), Ok(_)) => Ok(src_bytes),
            (Err(prod_err), Ok(_)) => Err(prod_err),
            (Ok(_), Err(cons_err)) => Err(cons_err),
            (Err(prod_err), Err(cons_err)) => {
                if is_broken_pipe(&prod_err) {
                    Err(cons_err)
                } else {
                    Err(prod_err)
                }
            }
        }
    })
}

fn append_host_path<W: Write>(
    builder: &mut tar::Builder<W>,
    root: &Path,
    excludes: &ExcludeMatcher,
    seen: &mut HashSet<PathBuf>,
    source_bytes: &mut u64,
) -> Result<()> {
    let meta = fs::symlink_metadata(root)?;
    if meta.is_dir() {
        let walker = WalkDir::new(root)
            .follow_links(false)
            .sort_by_file_name()
            .into_iter()
            .filter_entry(|entry| {
                !excludes.is_excluded(
                    entry.path(),
                    Some(root),
                    entry.file_type().is_dir(),
                    entry.depth() == 0,
                )
            });

        for entry in walker {
            let entry = entry.map_err(|e| ZkeepError::Engine(format!("walkdir error: {e}")))?;
            if !is_archivable_filetype(&entry.file_type()) {
                continue;
            }
            let archive_path = sanitize_archive_path(entry.path());
            if !seen.insert(archive_path.clone()) {
                continue;
            }
            if entry.file_type().is_file()
                && let Ok(m) = entry.metadata()
            {
                *source_bytes = source_bytes.saturating_add(m.len());
            }
            builder.append_path_with_name(entry.path(), &archive_path)?;
        }
    } else if is_archivable_filetype(&meta.file_type())
        && !excludes.is_excluded(root, None, false, true)
    {
        let archive_path = sanitize_archive_path(root);
        if seen.insert(archive_path.clone()) {
            if meta.is_file() {
                *source_bytes = source_bytes.saturating_add(meta.len());
            }
            builder.append_path_with_name(root, &archive_path)?;
        }
    }
    Ok(())
}

fn append_stripped_dir<W: Write>(
    builder: &mut tar::Builder<W>,
    root: &Path,
    excludes: &ExcludeMatcher,
    seen: &mut HashSet<PathBuf>,
    source_bytes: &mut u64,
) -> Result<()> {
    let walker = WalkDir::new(root)
        .follow_links(false)
        .sort_by_file_name()
        .into_iter()
        .filter_entry(|entry| {
            if entry.depth() == 0 {
                return true;
            }
            !excludes.is_excluded(entry.path(), Some(root), entry.file_type().is_dir(), false)
        });

    for entry in walker {
        let entry = entry.map_err(|e| ZkeepError::Engine(format!("walkdir error: {e}")))?;
        if entry.depth() == 0 || !is_archivable_filetype(&entry.file_type()) {
            continue;
        }
        let rel = entry
            .path()
            .strip_prefix(root)
            .map_err(|e| ZkeepError::Engine(format!("failed stripping root prefix: {e}")))?;
        let archive_path = sanitize_archive_path(rel);
        if !seen.insert(archive_path.clone()) {
            continue;
        }
        if entry.file_type().is_file()
            && let Ok(m) = entry.metadata()
        {
            *source_bytes = source_bytes.saturating_add(m.len());
        }
        builder.append_path_with_name(entry.path(), &archive_path)?;
    }
    Ok(())
}

fn is_archivable_filetype(ft: &fs::FileType) -> bool {
    ft.is_file() || ft.is_dir() || ft.is_symlink()
}

/// Streams `decrypt_fn` -> OS pipe -> `zstd::Decoder` -> `tar::Archive` safely into `destination`.
pub fn stream_decrypt_zstd_untar<F>(destination: &Path, decrypt_fn: F) -> Result<(String, u64)>
where
    F: FnOnce(&mut io::PipeWriter) -> Result<(String, u64)> + Send,
{
    fs::create_dir_all(destination)?;
    let (pipe_reader, mut pipe_writer) = io::pipe()?;

    std::thread::scope(|scope| {
        let producer = scope.spawn(move || -> Result<(String, u64)> {
            let res = decrypt_fn(&mut pipe_writer)?;
            pipe_writer.flush()?;
            drop(pipe_writer);
            Ok(res)
        });

        let consumer = scope.spawn(move || -> Result<u64> {
            let decoder = zstd::stream::read::Decoder::new(pipe_reader)?;
            unpack_tar_safely(decoder, destination)
        });

        let prod_res = producer
            .join()
            .map_err(|_| ZkeepError::Engine("decryption stream thread panicked".into()))?;
        let cons_res = consumer
            .join()
            .map_err(|_| ZkeepError::Engine("zstd+tar unpack thread panicked".into()))?;

        match (prod_res, cons_res) {
            (Ok((key_id, _)), Ok(restored_bytes)) => Ok((key_id, restored_bytes)),
            (Err(prod_err), _) => Err(prod_err),
            (Ok(_), Err(cons_err)) => Err(cons_err),
        }
    })
}

/// Unpacks a tar stream into `destination` while enforcing strict path-traversal rejection.
pub fn unpack_tar_safely<R: Read>(reader: R, destination: &Path) -> Result<u64> {
    fs::create_dir_all(destination)?;
    let mut archive = tar::Archive::new(reader);
    archive.set_preserve_permissions(true);
    archive.set_preserve_mtime(true);
    archive.set_unpack_xattrs(false);

    let mut restored_bytes = 0u64;
    #[cfg(unix)]
    let mut deferred_dir_modes: Vec<(PathBuf, u32)> = Vec::new();

    for entry_res in archive.entries()? {
        let mut entry = entry_res?;
        let entry_path = entry.path()?.into_owned();
        validate_safe_archive_path(&entry_path, "entry")?;

        if let Some(link_name) = entry.link_name()?
            && entry.header().entry_type().is_hard_link()
        {
            validate_safe_archive_path(&link_name, "hardlink target")?;
        }

        let is_dir = entry.header().entry_type().is_dir();
        #[cfg(unix)]
        let mode = entry.header().mode().ok();
        let entry_size = entry.header().size().unwrap_or(0);

        if is_dir {
            let target_dir = destination.join(&entry_path);
            fs::create_dir_all(&target_dir)?;
            #[cfg(unix)]
            if let Some(m) = mode {
                // Keep owner rwx while children extract; restore final mode afterwards.
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&target_dir, fs::Permissions::from_mode(m | 0o700));
                deferred_dir_modes.push((target_dir, m));
            }
        } else {
            let _ = entry.unpack_in(destination)?;
            restored_bytes = restored_bytes.saturating_add(entry_size);
        }
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // Apply deepest directories first so read-only parents don't block children.
        deferred_dir_modes.sort_by_key(|a| std::cmp::Reverse(a.0.components().count()));
        for (dir_path, mode) in deferred_dir_modes {
            let _ = fs::set_permissions(dir_path, fs::Permissions::from_mode(mode));
        }
    }

    Ok(restored_bytes)
}

fn validate_safe_archive_path(path: &Path, label: &str) -> Result<()> {
    if path.is_absolute() {
        return Err(ZkeepError::Engine(format!(
            "refusing unsafe absolute archive {label} path: {}",
            path.display()
        )));
    }
    for comp in path.components() {
        if matches!(
            comp,
            Component::ParentDir | Component::Prefix(_) | Component::RootDir
        ) {
            return Err(ZkeepError::Engine(format!(
                "refusing unsafe archive {label} path traversal: {}",
                path.display()
            )));
        }
    }
    Ok(())
}

fn is_broken_pipe(err: &ZkeepError) -> bool {
    matches!(err, ZkeepError::Io(io_err) if io_err.kind() == io::ErrorKind::BrokenPipe)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::KeyConfig;
    use crate::types::{KeyKind, StorageKind};
    use std::collections::HashMap;
    use std::iter;
    use std::sync::{Arc, Mutex};

    #[derive(Clone, Default)]
    struct MockStorage {
        id: String,
        available: bool,
        objects: Arc<Mutex<HashMap<String, Vec<u8>>>>,
    }

    impl MockStorage {
        fn new(id: &str, available: bool) -> Self {
            Self {
                id: id.to_string(),
                available,
                objects: Arc::new(Mutex::new(HashMap::new())),
            }
        }
    }

    impl StorageBackend for MockStorage {
        fn id(&self) -> &str {
            &self.id
        }
        fn kind(&self) -> StorageKind {
            StorageKind::Local
        }
        fn endpoint_display(&self) -> String {
            format!("mock://{}", self.id)
        }
        fn is_available(&self) -> bool {
            self.available
        }
        fn healthcheck(&self) -> Result<String> {
            Ok("ok".into())
        }
        fn upload(&self, local_file: &Path, remote_key: &str, expected_blake3: &str) -> Result<()> {
            let bytes = fs::read(local_file)?;
            let actual = blake3::hash(&bytes).to_hex().to_string();
            if actual != expected_blake3 {
                return Err(ZkeepError::IntegrityMismatch {
                    item: remote_key.to_string(),
                    expected: expected_blake3.to_string(),
                    actual,
                });
            }
            self.objects
                .lock()
                .unwrap()
                .insert(remote_key.to_string(), bytes);
            Ok(())
        }
        fn download(&self, remote_key: &str, dest_file: &Path) -> Result<()> {
            let map = self.objects.lock().unwrap();
            let bytes = map.get(remote_key).ok_or_else(|| ZkeepError::Storage {
                backend: self.id.clone(),
                message: format!("missing {remote_key}"),
            })?;
            fs::write(dest_file, bytes)?;
            Ok(())
        }
        fn list(&self, prefix: &str) -> Result<Vec<RemoteObject>> {
            let map = self.objects.lock().unwrap();
            Ok(map
                .iter()
                .filter(|(k, _)| k.starts_with(prefix))
                .map(|(k, v)| RemoteObject {
                    key: k.clone(),
                    size_bytes: v.len() as u64,
                    modified_at: None,
                    blake3: Some(blake3::hash(v).to_hex().to_string()),
                })
                .collect())
        }
        fn delete(&self, remote_key: &str) -> Result<()> {
            self.objects.lock().unwrap().remove(remote_key);
            Ok(())
        }
    }

    #[test]
    fn sanitize_archive_path_strips_root_and_traversal() {
        assert_eq!(
            sanitize_archive_path(Path::new("/home/lyzi/.ssh/allowed_signers")),
            PathBuf::from("home/lyzi/.ssh/allowed_signers")
        );
        assert_eq!(
            sanitize_archive_path(Path::new("/tmp/./a/../b/c.txt")),
            PathBuf::from("tmp/b/c.txt")
        );
        assert_eq!(
            sanitize_archive_path(Path::new("../../etc/passwd")),
            PathBuf::from("etc/passwd")
        );
        assert_eq!(sanitize_archive_path(Path::new("/")), PathBuf::from("root"));
    }

    #[test]
    fn exclude_matcher_handles_names_globs_and_subpaths() {
        let matcher = ExcludeMatcher::from_patterns(&[
            "node_modules".into(),
            ".git".into(),
            "*.log".into(),
            "build/*.tmp".into(),
            "target/".into(),
        ])
        .unwrap();

        let root = Path::new("/home/lyzi/project");
        assert!(matcher.is_excluded(&root.join("node_modules"), Some(root), true, false));
        assert!(matcher.is_excluded(
            &root.join("packages/web/node_modules/pkg/index.js"),
            Some(root),
            false,
            false
        ));
        assert!(matcher.is_excluded(&root.join(".git/HEAD"), Some(root), false, false));
        assert!(matcher.is_excluded(&root.join("logs/debug.log"), Some(root), false, false));
        assert!(matcher.is_excluded(&root.join("build/out.tmp"), Some(root), false, false));
        assert!(matcher.is_excluded(&root.join("target/debug/bin"), Some(root), false, false));

        // Non-excluded files stay included (including root directory itself).
        assert!(!matcher.is_excluded(root, Some(root), true, true));
        assert!(!matcher.is_excluded(&root.join("src/main.rs"), Some(root), false, false));
        assert!(!matcher.is_excluded(&root.join("build/nested/out.tmp"), Some(root), false, false));
    }

    #[test]
    fn streaming_tar_zstd_age_roundtrip_preserves_permissions_and_excludes() {
        let src_dir = tempfile::tempdir().unwrap();
        let proj = src_dir.path().join("vault-data");
        fs::create_dir_all(proj.join("nested")).unwrap();
        fs::create_dir_all(proj.join("node_modules/evil")).unwrap();
        fs::write(proj.join("secret.key"), b"super-secret-payload").unwrap();
        fs::write(proj.join("nested/note.txt"), b"hello zkeep").unwrap();
        fs::write(proj.join("debug.log"), b"ignore me").unwrap();
        fs::write(proj.join("node_modules/evil/pkg.js"), b"ignore me too").unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(proj.join("secret.key"), fs::Permissions::from_mode(0o600))
                .unwrap();
        }

        let identity = age::pq::Identity::generate();
        let recipient = identity.to_public();

        let excludes =
            ExcludeMatcher::from_patterns(&["node_modules".into(), "*.log".into()]).unwrap();
        let enc_tmp = tempfile::NamedTempFile::new().unwrap();
        let mut enc_writer = OpenOptions::new().write(true).open(enc_tmp.path()).unwrap();

        let source_bytes = stream_tar_zstd_encrypt(
            &[ArchiveSource::StrippedDir(proj.clone())],
            &excludes,
            3,
            |pipe_reader| {
                let recipients: Vec<&dyn age::Recipient> = vec![&recipient];
                let encryptor = age::Encryptor::with_recipients(recipients.into_iter())
                    .map_err(|e| ZkeepError::Crypto(e.to_string()))?;
                let mut age_writer = encryptor
                    .wrap_output(&mut enc_writer)
                    .map_err(|e| ZkeepError::Crypto(e.to_string()))?;
                let copied = io::copy(pipe_reader, &mut age_writer)?;
                age_writer
                    .finish()
                    .map_err(|e| ZkeepError::Crypto(e.to_string()))?;
                Ok(copied)
            },
        )
        .unwrap();
        enc_writer.sync_all().unwrap();
        assert_eq!(
            source_bytes,
            b"super-secret-payload".len() as u64 + b"hello zkeep".len() as u64
        );

        let dest_dir = tempfile::tempdir().unwrap();
        let mut enc_reader = File::open(enc_tmp.path()).unwrap();
        let (key_id, restored_bytes) = stream_decrypt_zstd_untar(dest_dir.path(), |pipe_writer| {
            let decryptor = age::Decryptor::new(&mut enc_reader)
                .map_err(|e| ZkeepError::Crypto(e.to_string()))?;
            let mut age_reader = decryptor
                .decrypt(iter::once(&identity as &dyn age::Identity))
                .map_err(|e| ZkeepError::Crypto(e.to_string()))?;
            let copied = io::copy(&mut age_reader, pipe_writer)?;
            Ok(("test-x25519".to_string(), copied))
        })
        .unwrap();

        assert_eq!(key_id, "test-x25519");
        assert_eq!(restored_bytes, source_bytes);
        assert_eq!(
            fs::read(dest_dir.path().join("secret.key")).unwrap(),
            b"super-secret-payload"
        );
        assert_eq!(
            fs::read(dest_dir.path().join("nested/note.txt")).unwrap(),
            b"hello zkeep"
        );
        assert!(!dest_dir.path().join("debug.log").exists());
        assert!(!dest_dir.path().join("node_modules").exists());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(dest_dir.path().join("secret.key"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[test]
    fn unpack_tar_safely_rejects_path_traversal() {
        // Construct raw GNU tar header directly with `../escape.txt` to test unpack_tar_safely independent of Builder.
        let mut raw_header = tar::Header::new_gnu();
        let payload = b"evil";
        raw_header.set_size(payload.len() as u64);
        raw_header.set_mode(0o644);
        let name_bytes = b"../escape.txt";
        raw_header.as_gnu_mut().unwrap().name[..name_bytes.len()].copy_from_slice(name_bytes);
        raw_header.set_cksum();

        let mut raw_tar = Vec::new();
        raw_tar.extend_from_slice(raw_header.as_bytes());
        let mut padded_payload = [0u8; 512];
        padded_payload[..payload.len()].copy_from_slice(payload);
        raw_tar.extend_from_slice(&padded_payload);
        raw_tar.extend_from_slice(&[0u8; 1024]);

        let dest = tempfile::tempdir().unwrap();
        let err = unpack_tar_safely(&raw_tar[..], dest.path()).unwrap_err();
        assert!(err.to_string().contains("unsafe archive"));
        assert!(!dest.path().parent().unwrap().join("escape.txt").exists());
    }

    #[test]
    fn ram_workdir_creates_0700_in_dev_shm_and_scrubs_readonly_files_on_drop() {
        let ram = RamWorkDir::create_in_dev_shm().unwrap();
        let ram_path = ram.path().to_path_buf();
        assert!(ram_path.starts_with("/dev/shm"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&ram_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700);
        }

        let ro_file = ram_path.join("ro_secret.key");
        fs::write(&ro_file, b"TOP_SECRET_IN_RAM").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&ro_file, fs::Permissions::from_mode(0o400)).unwrap();
        }

        let h1 = hash_directory_tree(&ram_path).unwrap();
        fs::write(ram_path.join("extra.txt"), b"modified").unwrap();
        let h2 = hash_directory_tree(&ram_path).unwrap();
        assert_ne!(h1, h2);

        drop(ram);
        assert!(!ram_path.exists());
    }

    #[test]
    fn vault_backup_restore_list_and_prune_with_mock_storage_and_offline_queue() {
        let src_dir = tempfile::tempdir().unwrap();
        let secret_file = src_dir.path().join("token.txt");
        fs::write(&secret_file, b"my-api-token-value").unwrap();

        let identity = age::pq::Identity::generate();
        let recipient = identity.to_public();

        let cfg = Config {
            keys: vec![KeyConfig {
                id: "local-x25519".into(),
                label: "Test Key".into(),
                kind: KeyKind::AgeClassicOffline,
                recipient: recipient.to_string(),
                identity_file: None,
                usb_match: None,
                serial: None,
            }],
            storages: vec![
                {
                    let mut s = StorageConfig::new("online", StorageKind::Local);
                    s.path = Some("/tmp/online".into());
                    s
                },
                {
                    let mut s = StorageConfig::new("usb-offline", StorageKind::Local);
                    s.optional_when_unplugged = true;
                    s.path = Some("/mnt/usb".into());
                    s
                },
            ],
            profiles: vec![ProfileConfig {
                id: "vault-test".into(),
                description: "Unit test vault".into(),
                engine: EngineKind::Vault,
                keys: vec!["local-x25519".into()],
                storages: vec!["online".into(), "usb-offline".into()],
                paths: vec![secret_file.display().to_string()],
                excludes: vec![],
                compression_level: Some(3),
                retention_keep_last: Some(1),
                source: None,
            }],
            ..Config::default()
        };

        let online_backend = MockStorage::new("online", true);
        let offline_backend = MockStorage::new("usb-offline", false);

        let report = vault_backup_with(
            &cfg,
            &cfg.profiles[0],
            &[ArchiveSource::HostPath(secret_file.clone())],
            vec![
                (cfg.storages[0].clone(), Box::new(online_backend.clone())),
                (cfg.storages[1].clone(), Box::new(offline_backend.clone())),
            ],
            &src_dir.path().join("state"),
            |pipe_reader, enc_writer| {
                let recipients: Vec<&dyn age::Recipient> = vec![&recipient];
                let encryptor = age::Encryptor::with_recipients(recipients.into_iter())
                    .map_err(|e| ZkeepError::Crypto(e.to_string()))?;
                let mut age_writer = encryptor
                    .wrap_output(enc_writer)
                    .map_err(|e| ZkeepError::Crypto(e.to_string()))?;
                let copied = io::copy(pipe_reader, &mut age_writer)?;
                age_writer
                    .finish()
                    .map_err(|e| ZkeepError::Crypto(e.to_string()))?;
                Ok(copied)
            },
            true,
        )
        .unwrap();

        assert_eq!(report.uploaded_to, vec!["online"]);
        assert_eq!(report.queued_offline, vec!["usb-offline"]);
        assert_eq!(report.recovery_kit_pushed, vec!["online"]);

        let listed = vault_list_with(
            &cfg.profiles[0],
            vec![(cfg.storages[0].clone(), Box::new(online_backend.clone()))],
        )
        .unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, report.snapshot_id);

        // Add a second older snapshot to test prune(keep_last = 1)
        online_backend.objects.lock().unwrap().insert(
            "vaults/vault-test/20200101T000000Z.tar.zst.age".into(),
            b"old-archive".to_vec(),
        );
        let pruned = vault_prune_with(
            &cfg.profiles[0],
            vec![(cfg.storages[0].clone(), Box::new(online_backend.clone()))],
            1,
        )
        .unwrap();
        assert_eq!(pruned, 1);

        let restore_dest = tempfile::tempdir().unwrap();
        let restore_report = vault_restore_with(
            &cfg.profiles[0],
            None,
            restore_dest.path(),
            vec![(cfg.storages[0].clone(), Box::new(online_backend))],
            |enc_reader, pipe_writer| {
                let decryptor = age::Decryptor::new(enc_reader)
                    .map_err(|e| ZkeepError::Crypto(e.to_string()))?;
                let mut age_reader = decryptor
                    .decrypt(iter::once(&identity as &dyn age::Identity))
                    .map_err(|e| ZkeepError::Crypto(e.to_string()))?;
                let copied = io::copy(&mut age_reader, pipe_writer)?;
                Ok(("local-x25519".to_string(), copied))
            },
        )
        .unwrap();

        assert!(restore_report.verified_blake3);
        let restored_path = restore_dest
            .path()
            .join(sanitize_archive_path(&secret_file));
        assert_eq!(fs::read(restored_path).unwrap(), b"my-api-token-value");
    }

    #[test]
    fn vault_restore_detects_corrupted_ciphertext_blake3_mismatch() {
        let backend = MockStorage::new("online", true);
        let corrupted = b"corrupted-ciphertext".to_vec();
        backend
            .objects
            .lock()
            .unwrap()
            .insert("vaults/p1/20261206T120000Z.tar.zst.age".into(), corrupted);

        // Wrap MockStorage with a tampered RemoteObject blake3 to verify IntegrityMismatch check.
        struct TamperedStorage(MockStorage);
        impl StorageBackend for TamperedStorage {
            fn id(&self) -> &str {
                self.0.id()
            }
            fn kind(&self) -> StorageKind {
                self.0.kind()
            }
            fn endpoint_display(&self) -> String {
                self.0.endpoint_display()
            }
            fn is_available(&self) -> bool {
                self.0.is_available()
            }
            fn healthcheck(&self) -> Result<String> {
                self.0.healthcheck()
            }
            fn upload(&self, l: &Path, r: &str, b: &str) -> Result<()> {
                self.0.upload(l, r, b)
            }
            fn download(&self, r: &str, d: &Path) -> Result<()> {
                self.0.download(r, d)
            }
            fn delete(&self, r: &str) -> Result<()> {
                self.0.delete(r)
            }
            fn list(&self, prefix: &str) -> Result<Vec<RemoteObject>> {
                let mut list = self.0.list(prefix)?;
                for obj in &mut list {
                    obj.blake3 = Some("0".repeat(64));
                }
                Ok(list)
            }
        }

        let mut scfg = StorageConfig::new("online", StorageKind::Local);
        scfg.path = Some("/tmp".into());
        let prof = ProfileConfig {
            id: "p1".into(),
            description: String::new(),
            engine: EngineKind::Vault,
            keys: vec!["k1".into()],
            storages: vec!["online".into()],
            paths: vec![],
            excludes: vec![],
            compression_level: None,
            retention_keep_last: None,
            source: None,
        };

        let dest = tempfile::tempdir().unwrap();
        let err = vault_restore_with(
            &prof,
            None,
            dest.path(),
            vec![(scfg, Box::new(TamperedStorage(backend)))],
            |_enc, _pipe| Ok(("k1".into(), 0)),
        )
        .unwrap_err();
        assert!(matches!(err, ZkeepError::IntegrityMismatch { .. }));
    }
}
