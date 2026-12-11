use crate::config::{Config, KeyConfig, ProfileConfig, StorageConfig, expand_path};
use crate::error::{Result, ZkeepError};
use crate::storage::{StorageBackend, hash_file};
use crate::types::{EngineKind, KeyKind, StorageKind};
use chrono::Utc;
use serde::Serialize;
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

const SECRET_MARKERS: &[&str] = &[
    "AGE-SECRET-KEY-",
    "BEGIN OPENSSH PRIVATE KEY",
    "BEGIN RSA PRIVATE KEY",
    "BEGIN EC PRIVATE KEY",
    "BEGIN DSA PRIVATE KEY",
    "BEGIN PRIVATE KEY",
    "BEGIN ENCRYPTED PRIVATE KEY",
];

#[derive(Debug, Serialize)]
struct RecoveryManifest {
    version: String,
    profile_id: String,
    description: String,
    engine: EngineKind,
    generated_at: String,
    keys: Vec<RecoveryKeyEntry>,
    storages: Vec<RecoveryStorageEntry>,
    paths: Vec<String>,
    excludes: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct RecoveryKeyEntry {
    id: String,
    label: String,
    kind: KeyKind,
    recipient: String,
    post_quantum: bool,
    identity_stub: Option<String>,
}

#[derive(Debug, Serialize)]
struct RecoveryStorageEntry {
    id: String,
    kind: StorageKind,
    endpoint_hint: String,
}

/// Generates a zero-lock-in `recovery-kit/` directory (`RECOVERY.md`, `recipients.txt`,
/// non-sensitive `*.identity` files, `manifest.json`) and uploads it to reachable backends.
pub fn push_recovery_kit(
    cfg: &Config,
    profile: &ProfileConfig,
    backends: &[Box<dyn StorageBackend>],
) -> Result<Vec<String>> {
    let available: Vec<&dyn StorageBackend> = backends
        .iter()
        .map(std::convert::AsRef::as_ref)
        .filter(|b| b.is_available())
        .collect();
    if available.is_empty() {
        return Ok(Vec::new());
    }

    let fingerprint = compute_recovery_fingerprint(cfg, profile)?;
    let mut cache = load_recovery_cache();
    let stale: Vec<&dyn StorageBackend> = available
        .into_iter()
        .filter(|b| {
            let k = recovery_cache_key(&profile.id, b.id(), &b.endpoint_display());
            cache.get(&k).map(String::as_str) != Some(fingerprint.as_str())
        })
        .collect();

    if stale.is_empty() {
        return Ok(Vec::new());
    }

    let tmp = tempfile::Builder::new()
        .prefix("zkeep-recovery-")
        .tempdir()?;
    let generated_files = build_recovery_kit_files(cfg, profile, tmp.path())?;

    let mut hashed_files: Vec<(PathBuf, String, String)> =
        Vec::with_capacity(generated_files.len());
    for file_path in generated_files {
        let name = file_path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| ZkeepError::Engine("invalid recovery kit filename".into()))?
            .to_string();
        let (blake3, _sha256, _size) = hash_file(&file_path)?;
        let remote_key = format!("recovery-kit/{}/{name}", profile.id);
        hashed_files.push((file_path, remote_key, blake3));
    }

    let mut pushed = Vec::with_capacity(stale.len());
    for backend in stale {
        for (local_path, remote_key, blake3) in &hashed_files {
            backend.upload(local_path, remote_key, blake3)?;
        }
        let k = recovery_cache_key(&profile.id, backend.id(), &backend.endpoint_display());
        cache.insert(k, fingerprint.clone());
        pushed.push(backend.id().to_string());
    }
    save_recovery_cache(&cache);

    Ok(pushed)
}

fn recovery_cache_key(profile_id: &str, backend_id: &str, endpoint: &str) -> String {
    format!("{profile_id}::{backend_id}::{endpoint}")
}

fn recovery_cache_path() -> PathBuf {
    Config::state_dir().join("recovery-kit-cache.json")
}

fn load_recovery_cache() -> std::collections::BTreeMap<String, String> {
    fs::read(recovery_cache_path())
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default()
}

fn save_recovery_cache(cache: &std::collections::BTreeMap<String, String>) {
    let path = recovery_cache_path();
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(bytes) = serde_json::to_vec_pretty(cache) {
        let _ = fs::write(&path, bytes);
    }
}

fn compute_recovery_fingerprint(cfg: &Config, profile: &ProfileConfig) -> Result<String> {
    let mut hasher = blake3::Hasher::new();
    hasher.update(crate::version().as_bytes());
    hasher.update(b"\0");
    hasher.update(profile.id.as_bytes());
    hasher.update(b"\0");
    hasher.update(format!("{:?}", profile.engine).as_bytes());
    hasher.update(b"\0");
    hasher.update(profile.description.as_bytes());
    for p in &profile.paths {
        hasher.update(b"\x1fp");
        hasher.update(p.as_bytes());
    }
    for e in &profile.excludes {
        hasher.update(b"\x1fe");
        hasher.update(e.as_bytes());
    }
    let config_dir = Config::config_dir();
    for key_id in &profile.keys {
        let key = cfg.find_key(key_id)?;
        hasher.update(b"\x1fk");
        hasher.update(key.id.as_bytes());
        hasher.update(key.label.as_bytes());
        hasher.update(format!("{:?}", key.kind).as_bytes());
        hasher.update(key.recipient.trim().as_bytes());
        if key.kind.is_hardware()
            && let Some(raw_identity) = key.identity_file.as_deref()
        {
            let resolved = expand_path(raw_identity, Some(&config_dir));
            if resolved.is_file()
                && let Ok(raw_content) = fs::read_to_string(&resolved)
                && let Ok(Some(sanitized)) = sanitize_hardware_identity_stub(&raw_content)
            {
                hasher.update(b"\x1fs");
                hasher.update(sanitized.as_bytes());
            }
        }
    }
    for storage_id in &profile.storages {
        let scfg = cfg.find_storage(storage_id)?;
        hasher.update(b"\x1fd");
        hasher.update(scfg.id.as_bytes());
        hasher.update(storage_endpoint_hint(scfg, profile.engine, &profile.id).as_bytes());
    }
    Ok(hasher.finalize().to_hex().to_string())
}

/// Builds all recovery kit files into `out_dir` and returns their paths.
///
/// Strictly omits secret key material (`AGE-SECRET-KEY-*`, SSH/PEM private keys).
pub fn build_recovery_kit_files(
    cfg: &Config,
    profile: &ProfileConfig,
    out_dir: &Path,
) -> Result<Vec<PathBuf>> {
    fs::create_dir_all(out_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(out_dir, fs::Permissions::from_mode(0o700));
    }

    let mut keys = Vec::with_capacity(profile.keys.len());
    for key_id in &profile.keys {
        keys.push(cfg.find_key(key_id)?.clone());
    }

    let mut storages = Vec::with_capacity(profile.storages.len());
    for storage_id in &profile.storages {
        storages.push(cfg.find_storage(storage_id)?.clone());
    }

    let mut files = Vec::new();
    let config_dir = Config::config_dir();

    // 1. Safe hardware plugin identity stubs (<key_id>.identity).
    let mut key_entries = Vec::with_capacity(keys.len());
    for key in &keys {
        validate_no_secret_material(&key.recipient, &format!("recipient for key '{}'", key.id))?;
        let mut stub_filename = None;

        if key.kind.is_hardware()
            && let Some(raw_identity) = key.identity_file.as_deref()
        {
            let resolved = expand_path(raw_identity, Some(&config_dir));
            if resolved.is_file() {
                let raw_content = fs::read_to_string(&resolved)?;
                if let Some(sanitized) = sanitize_hardware_identity_stub(&raw_content)? {
                    let safe_name = format!("{}.identity", sanitize_filename_component(&key.id));
                    let dest = out_dir.join(&safe_name);
                    write_restricted_file(&dest, sanitized.as_bytes())?;
                    files.push(dest);
                    stub_filename = Some(safe_name);
                }
            }
        }

        key_entries.push(RecoveryKeyEntry {
            id: key.id.clone(),
            label: key.label.clone(),
            kind: key.kind,
            recipient: key.recipient.clone(),
            post_quantum: is_post_quantum_key(key),
            identity_stub: stub_filename,
        });
    }

    // 2. recipients.txt
    let recipients_txt = render_recipients_txt(profile, &keys)?;
    let recipients_path = out_dir.join("recipients.txt");
    write_restricted_file(&recipients_path, recipients_txt.as_bytes())?;
    files.push(recipients_path);

    // 3. RECOVERY.md (bilingual EN + FR zero-lock-in runbook)
    let recovery_md = render_recovery_markdown(profile, &keys, &storages, &key_entries)?;
    validate_no_secret_material(&recovery_md, "RECOVERY.md")?;
    let recovery_path = out_dir.join("RECOVERY.md");
    write_restricted_file(&recovery_path, recovery_md.as_bytes())?;
    files.push(recovery_path);

    // 4. manifest.json
    let storage_entries: Vec<RecoveryStorageEntry> = storages
        .iter()
        .map(|s| RecoveryStorageEntry {
            id: s.id.clone(),
            kind: s.kind,
            endpoint_hint: storage_endpoint_hint(s, profile.engine, &profile.id),
        })
        .collect();
    let manifest = RecoveryManifest {
        version: crate::version().to_string(),
        profile_id: profile.id.clone(),
        description: profile.description.clone(),
        engine: profile.engine,
        generated_at: Utc::now().to_rfc3339(),
        keys: key_entries,
        storages: storage_entries,
        paths: profile.paths.clone(),
        excludes: profile.excludes.clone(),
    };
    let manifest_json = serde_json::to_string_pretty(&manifest)?;
    validate_no_secret_material(&manifest_json, "manifest.json")?;
    let manifest_path = out_dir.join("manifest.json");
    write_restricted_file(&manifest_path, manifest_json.as_bytes())?;
    files.push(manifest_path);

    Ok(files)
}

/// Validates and extracts only non-secret hardware plugin stub lines (`#` comments and `AGE-PLUGIN-...`).
///
/// Returns `Ok(None)` if any secret key marker is found or if no `AGE-PLUGIN-` line exists.
pub fn sanitize_hardware_identity_stub(raw: &str) -> Result<Option<String>> {
    let upper = raw.to_ascii_uppercase();
    for marker in SECRET_MARKERS {
        if upper.contains(marker) {
            return Ok(None);
        }
    }

    let mut kept = Vec::new();
    let mut has_plugin_line = false;

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            kept.push(line);
        } else if trimmed.starts_with("AGE-PLUGIN-") {
            has_plugin_line = true;
            kept.push(trimmed);
        }
    }

    if !has_plugin_line {
        return Ok(None);
    }

    let mut out = kept.join("\n");
    out.push('\n');
    Ok(Some(out))
}

/// Renders `recipients.txt` listing all profile public recipients with explanatory comments.
pub fn render_recipients_txt(profile: &ProfileConfig, keys: &[KeyConfig]) -> Result<String> {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "# zkeep recovery-kit public recipients for profile '{}'",
        profile.id
    );
    let _ = writeln!(out, "# Generated at {}", Utc::now().to_rfc3339());
    let _ = writeln!(
        out,
        "# Safe to store alongside encrypted backups (public keys only — NO private keys)."
    );
    out.push('\n');

    for key in keys {
        validate_no_secret_material(&key.recipient, &format!("recipient for key '{}'", key.id))?;
        let pq_tag = if is_post_quantum_key(key) {
            "post-quantum"
        } else {
            "classic"
        };
        let label = if key.label.is_empty() {
            &key.id
        } else {
            &key.label
        };
        let _ = writeln!(out, "# {} [{}] ({:?}, {})", key.id, label, key.kind, pq_tag);
        let _ = writeln!(out, "{}", key.recipient.trim());
    }

    Ok(out)
}

/// Renders a concrete bilingual (EN + FR) disaster-recovery runbook for Arch Linux Live ISO
/// requiring zero `zkeep` binaries.
pub fn render_recovery_markdown(
    profile: &ProfileConfig,
    keys: &[KeyConfig],
    storages: &[StorageConfig],
    key_entries: &[RecoveryKeyEntry],
) -> Result<String> {
    let mut packages = BTreeSet::from(["age", "zstd", "tar"]);
    if profile.engine == EngineKind::Restic {
        packages.insert("restic");
    }
    for s in storages {
        if s.kind == StorageKind::Rclone {
            packages.insert("rclone");
        }
    }
    for k in keys {
        if let Some(bin) = k.kind.plugin_binary() {
            packages.insert(bin);
        }
    }
    let pkg_line = packages.into_iter().collect::<Vec<_>>().join(" ");

    let first_hw_stub = key_entries
        .iter()
        .find_map(|k| k.identity_stub.as_deref())
        .unwrap_or("<key-id>.identity");

    let first_storage_hint = storages
        .first()
        .map(|s| storage_endpoint_hint(s, profile.engine, &profile.id))
        .unwrap_or_else(|| format!("/mnt/backup/restic/{}", profile.id));

    let mut out = String::new();
    let _ = writeln!(
        out,
        "# Disaster Recovery Runbook / Guide de Récupération d'Urgence — `{}`",
        profile.id
    );
    out.push('\n');
    if !profile.description.is_empty() {
        let _ = writeln!(
            out,
            "> **Profile**: `{}` — {}",
            profile.id, profile.description
        );
    } else {
        let _ = writeln!(out, "> **Profile**: `{}`", profile.id);
    }
    let _ = writeln!(out, "> **Engine / Moteur**: `{:?}`", profile.engine);
    let _ = writeln!(
        out,
        "> **Generated / Généré**: `{}`",
        Utc::now().to_rfc3339()
    );
    out.push('\n');
    let _ = writeln!(
        out,
        "This recovery kit contains **only public keys and hardware plugin stubs** (never any private/secret key). You can decrypt every backup on any bare Arch Linux Live ISO without `zkeep` installed."
    );
    out.push('\n');
    let _ = writeln!(
        out,
        "Ce kit de récupération contient **uniquement les clés publiques et les pointeurs matériels** (aucune clé secrète). Vous pouvez déchiffrer toutes vos sauvegardes depuis un Live ISO Arch Linux nu sans installer `zkeep`."
    );
    out.push('\n');

    // Keys & storages summary
    out.push_str("## Configured Keys & Storages / Clés et Stockages Configurés\n\n");
    out.push_str("### Keys / Clés\n");
    for entry in key_entries {
        let pq = if entry.post_quantum { "PQ" } else { "classic" };
        let stub_note = entry
            .identity_stub
            .as_deref()
            .map(|f| format!(", stub: `{f}`"))
            .unwrap_or_default();
        let _ = writeln!(
            out,
            "- `{}` ({}, `{:?}`, {}{}) — `{}`",
            entry.id, entry.label, entry.kind, pq, stub_note, entry.recipient
        );
    }
    out.push('\n');

    out.push_str("### Storages / Destinations\n");
    for s in storages {
        let _ = writeln!(
            out,
            "- `{}` (`{:?}`): `{}`",
            s.id,
            s.kind,
            storage_endpoint_hint(s, profile.engine, &profile.id)
        );
    }
    out.push('\n');

    // English Section
    out.push_str("---\n\n## English — Recovery Procedure (Bare Arch Linux Live ISO)\n\n");
    out.push_str("### 1. Install Standard Tools\n\n```bash\n");
    let _ = writeln!(out, "pacman -Sy --needed {pkg_line}");
    out.push_str("```\n\n");
    out.push_str("If using hardware tokens (YubiKey / FIDO2 / TKey), ensure `pcscd` is running:\n\n```bash\nsystemctl start pcscd\n```\n\n");

    match profile.engine {
        EngineKind::Vault => {
            out.push_str("### 2A. Decrypt Using a Hardware Token (`*.identity` stub)\n\n");
            out.push_str("Plug in your hardware token, enter your PIN/touch when prompted, and stream-decrypt directly:\n\n```bash\n");
            let _ = writeln!(out, "mkdir -p ./restored-{}", profile.id);
            let _ = writeln!(
                out,
                "age -d -i ./{first_hw_stub} ../vaults/{}/<SNAPSHOT_ID>.tar.zst.age | zstd -d | tar -xvf - -C ./restored-{}",
                profile.id, profile.id
            );
            out.push_str("```\n\n");

            out.push_str("### 2B. Decrypt Using an Offline / Paper Recovery Key\n\n");
            out.push_str("Replace `/mnt/usb/recovery.key` with the path to your sealed offline or post-quantum paper recovery key file:\n\n```bash\n");
            let _ = writeln!(out, "mkdir -p ./restored-{}", profile.id);
            let _ = writeln!(
                out,
                "age -d -i /mnt/usb/recovery.key ../vaults/{}/<SNAPSHOT_ID>.tar.zst.age | zstd -d | tar -xvf - -C ./restored-{}",
                profile.id, profile.id
            );
            out.push_str("```\n\n");
        }
        EngineKind::Restic => {
            out.push_str("### 2A. Unlock the Restic Repository Key in RAM (`/dev/shm`)\n\n");
            out.push_str("Decrypt `restic-keys/<profile>.age` strictly into tmpfs RAM (`/dev/shm`), never on SSD:\n\n```bash\n");
            let _ = writeln!(
                out,
                "# With hardware token:\nage -d -i ./{first_hw_stub} ../restic-keys/{}.age > /dev/shm/repo.pass\n",
                profile.id
            );
            let _ = writeln!(
                out,
                "# OR with offline recovery key file:\nage -d -i /mnt/usb/recovery.key ../restic-keys/{}.age > /dev/shm/repo.pass",
                profile.id
            );
            out.push_str("chmod 600 /dev/shm/repo.pass\n```\n\n");

            out.push_str("### 2B. List and Restore Snapshots with Standard `restic`\n\n```bash\n");
            let _ = writeln!(out, "mkdir -p ./restored-{}", profile.id);
            let _ = writeln!(
                out,
                "restic -r '{first_storage_hint}' --password-file /dev/shm/repo.pass snapshots"
            );
            let _ = writeln!(
                out,
                "restic -r '{first_storage_hint}' --password-file /dev/shm/repo.pass restore latest --target ./restored-{}",
                profile.id
            );
            out.push_str("shred -u /dev/shm/repo.pass\n```\n\n");
        }
    }

    // French Section
    out.push_str("---\n\n## Français — Procédure de Récupération (Live ISO Arch Linux Nu)\n\n");
    out.push_str("### 1. Installer les Outils Standards\n\n```bash\n");
    let _ = writeln!(out, "pacman -Sy --needed {pkg_line}");
    out.push_str("```\n\n");
    out.push_str("Pour les clés matérielles (YubiKey / FIDO2 / TKey), démarrez `pcscd` :\n\n```bash\nsystemctl start pcscd\n```\n\n");

    match profile.engine {
        EngineKind::Vault => {
            out.push_str("### 2A. Déchiffrer avec une Clé Matérielle (fichier `*.identity`)\n\n");
            out.push_str("Branchez votre clé matérielle, saisissez le code PIN / touchez la clé, puis déchiffrez en flux direct :\n\n```bash\n");
            let _ = writeln!(out, "mkdir -p ./restored-{}", profile.id);
            let _ = writeln!(
                out,
                "age -d -i ./{first_hw_stub} ../vaults/{}/<SNAPSHOT_ID>.tar.zst.age | zstd -d | tar -xvf - -C ./restored-{}",
                profile.id, profile.id
            );
            out.push_str("```\n\n");

            out.push_str("### 2B. Déchiffrer avec une Clé de Secours Hors-Ligne / Papier\n\n");
            out.push_str("Remplacez `/mnt/usb/recovery.key` par le chemin vers votre fichier clé de secours papier ou post-quantique hors-ligne :\n\n```bash\n");
            let _ = writeln!(out, "mkdir -p ./restored-{}", profile.id);
            let _ = writeln!(
                out,
                "age -d -i /mnt/usb/recovery.key ../vaults/{}/<SNAPSHOT_ID>.tar.zst.age | zstd -d | tar -xvf - -C ./restored-{}",
                profile.id, profile.id
            );
            out.push_str("```\n\n");
        }
        EngineKind::Restic => {
            out.push_str("### 2A. Déverrouiller la Clé du Dépôt Restic en RAM (`/dev/shm`)\n\n");
            out.push_str("Déchiffrez `restic-keys/<profile>.age` uniquement en RAM (`/dev/shm`), jamais sur SSD :\n\n```bash\n");
            let _ = writeln!(
                out,
                "# Avec clé matérielle :\nage -d -i ./{first_hw_stub} ../restic-keys/{}.age > /dev/shm/repo.pass\n",
                profile.id
            );
            let _ = writeln!(
                out,
                "# OU avec clé de secours hors-ligne :\nage -d -i /mnt/usb/recovery.key ../restic-keys/{}.age > /dev/shm/repo.pass",
                profile.id
            );
            out.push_str("chmod 600 /dev/shm/repo.pass\n```\n\n");

            out.push_str("### 2B. Lister et Restaurer les Instantanés avec `restic`\n\n```bash\n");
            let _ = writeln!(out, "mkdir -p ./restored-{}", profile.id);
            let _ = writeln!(
                out,
                "restic -r '{first_storage_hint}' --password-file /dev/shm/repo.pass snapshots"
            );
            let _ = writeln!(
                out,
                "restic -r '{first_storage_hint}' --password-file /dev/shm/repo.pass restore latest --target ./restored-{}",
                profile.id
            );
            out.push_str("shred -u /dev/shm/repo.pass\n```\n\n");
        }
    }

    Ok(out)
}

fn is_post_quantum_key(key: &KeyConfig) -> bool {
    key.recipient.starts_with("age1pq1") || key.kind == KeyKind::AgePqOffline
}

fn validate_no_secret_material(text: &str, context: &str) -> Result<()> {
    let upper = text.to_ascii_uppercase();
    for marker in SECRET_MARKERS {
        if upper.contains(marker) {
            return Err(ZkeepError::Crypto(format!(
                "refusing to write secret material ({marker}) into {context}"
            )));
        }
    }
    Ok(())
}

fn sanitize_filename_component(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.') {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() || out == "." || out == ".." {
        "key".to_string()
    } else {
        out
    }
}

fn write_restricted_file(path: &Path, bytes: &[u8]) -> Result<()> {
    fs::write(path, bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

fn storage_endpoint_hint(scfg: &StorageConfig, engine: EngineKind, profile_id: &str) -> String {
    let subdir = match engine {
        EngineKind::Vault => "vaults",
        EngineKind::Restic => "restic",
    };
    match scfg.kind {
        StorageKind::Local => {
            let root = scfg.path.as_deref().unwrap_or("/mnt/backup");
            format!("{}/{subdir}/{profile_id}", root.trim_end_matches('/'))
        }
        StorageKind::Rclone => {
            let remote = scfg.remote.as_deref().unwrap_or("remote:zkeep");
            if remote.ends_with(':') {
                format!("rclone:{remote}{subdir}/{profile_id}")
            } else {
                format!(
                    "rclone:{}/{subdir}/{profile_id}",
                    remote.trim_end_matches('/')
                )
            }
        }
        StorageKind::S3 => {
            let endpoint = scfg
                .s3_endpoint
                .as_deref()
                .unwrap_or("https://s3.amazonaws.com")
                .trim_end_matches('/');
            let bucket = scfg.s3_bucket.as_deref().unwrap_or("<bucket>");
            let prefix = scfg
                .s3_prefix
                .as_deref()
                .map(|p| p.trim_matches('/'))
                .filter(|p| !p.is_empty());
            match prefix {
                Some(p) => format!("s3:{endpoint}/{bucket}/{p}/{subdir}/{profile_id}"),
                None => format!("s3:{endpoint}/{bucket}/{subdir}/{profile_id}"),
            }
        }
        StorageKind::Sftp => {
            let user = scfg.sftp_user.as_deref().unwrap_or("user");
            let host = scfg.sftp_host.as_deref().unwrap_or("host");
            let port = scfg.sftp_port.unwrap_or(22);
            let path = scfg.sftp_path.as_deref().unwrap_or("/backups");
            format!(
                "sftp://{user}@{host}:{port}/{}/{subdir}/{profile_id}",
                path.trim_start_matches('/').trim_end_matches('/')
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::RemoteObject;
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    #[derive(Clone, Default)]
    struct MemoryBackend {
        id: String,
        available: bool,
        objects: Arc<Mutex<HashMap<String, Vec<u8>>>>,
    }

    impl MemoryBackend {
        fn new(id: &str, available: bool) -> Self {
            Self {
                id: id.to_string(),
                available,
                objects: Arc::new(Mutex::new(HashMap::new())),
            }
        }

        fn snapshot(&self) -> HashMap<String, Vec<u8>> {
            self.objects.lock().unwrap().clone()
        }
    }

    impl StorageBackend for MemoryBackend {
        fn id(&self) -> &str {
            &self.id
        }
        fn kind(&self) -> StorageKind {
            StorageKind::Local
        }
        fn endpoint_display(&self) -> String {
            format!("mem://{}", self.id)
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
            assert_eq!(actual, expected_blake3);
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

    fn sample_config(identity_path: Option<String>, secret_offline_path: Option<String>) -> Config {
        Config {
            keys: vec![
                KeyConfig {
                    id: "yk-bio".into(),
                    label: "YubiKey Bio".into(),
                    kind: KeyKind::Fido2Hmac,
                    recipient: "age1fido2hmac1qfakesample000000000000000000000000000000".into(),
                    identity_file: identity_path,
                    usb_match: Some("1050:0402".into()),
                    serial: Some(12345678),
                },
                KeyConfig {
                    id: "paper-pq".into(),
                    label: "Offline PQ Sealed Paper".into(),
                    kind: KeyKind::AgePqOffline,
                    recipient: "age1pq1qfakesamplepostquantum00000000000000000000000000".into(),
                    identity_file: secret_offline_path,
                    usb_match: None,
                    serial: None,
                },
            ],
            storages: vec![{
                let mut s = StorageConfig::new("gdrive", StorageKind::Rclone);
                s.remote = Some("gdrive:ZeroKnowledge/zkeep".into());
                s
            }],
            profiles: vec![
                ProfileConfig {
                    id: "secrets".into(),
                    description: "SSH & GPG vault".into(),
                    engine: EngineKind::Vault,
                    keys: vec!["yk-bio".into(), "paper-pq".into()],
                    storages: vec!["gdrive".into()],
                    paths: vec!["~/.ssh".into()],
                    excludes: vec![".git".into()],
                    compression_level: Some(3),
                    retention_keep_last: Some(5),
                    source: None,
                },
                ProfileConfig {
                    id: "docs".into(),
                    description: "Documents repo".into(),
                    engine: EngineKind::Restic,
                    keys: vec!["yk-bio".into(), "paper-pq".into()],
                    storages: vec!["gdrive".into()],
                    paths: vec!["~/Documents".into()],
                    excludes: vec!["node_modules".into()],
                    compression_level: None,
                    retention_keep_last: Some(10),
                    source: None,
                },
            ],
            ..Config::default()
        }
    }

    #[test]
    fn recovery_kit_builds_bilingual_runbook_and_never_leaks_secrets() {
        let dir = tempfile::tempdir().unwrap();
        let hw_stub = dir.path().join("yk-bio.identity");
        fs::write(
            &hw_stub,
            "# created: 2026-12-06\nAGE-PLUGIN-FIDO2HMAC-1QFAKETOKENSTUBDATA0000000\n",
        )
        .unwrap();

        // Simulate an offline secret file that must NEVER be copied into the recovery kit.
        let offline_secret = dir.path().join("paper-pq.key");
        fs::write(
            &offline_secret,
            "AGE-SECRET-KEY-PQ-1THISSHOULDNEVERAPPEARINRECOVERYKIT\n",
        )
        .unwrap();

        let cfg = sample_config(
            Some(hw_stub.display().to_string()),
            Some(offline_secret.display().to_string()),
        );
        let out_dir = dir.path().join("kit-out");
        let files = build_recovery_kit_files(&cfg, &cfg.profiles[0], &out_dir).unwrap();

        let names: Vec<String> = files
            .iter()
            .map(|p| p.file_name().unwrap().to_string_lossy().to_string())
            .collect();
        assert!(names.contains(&"RECOVERY.md".to_string()));
        assert!(names.contains(&"recipients.txt".to_string()));
        assert!(names.contains(&"manifest.json".to_string()));
        assert!(names.contains(&"yk-bio.identity".to_string()));
        assert!(!names.contains(&"paper-pq.identity".to_string()));

        for f in &files {
            let content = fs::read_to_string(f).unwrap();
            assert!(!content.contains("AGE-SECRET-KEY-"));
            assert!(!content.contains("THISSHOULDNEVERAPPEAR"));
        }

        let recovery_md = fs::read_to_string(out_dir.join("RECOVERY.md")).unwrap();
        assert!(recovery_md.contains("English — Recovery Procedure"));
        assert!(recovery_md.contains("Français — Procédure de Récupération"));
        assert!(recovery_md.contains("age -d -i ./yk-bio.identity"));
        assert!(recovery_md.contains("zstd -d | tar -xvf -"));
        assert!(recovery_md.contains("age-plugin-fido2-hmac"));
    }

    #[test]
    fn sanitize_identity_stub_rejects_secret_keys() {
        let tainted = "# hardware stub\nAGE-PLUGIN-YUBIKEY-1ABC\nAGE-SECRET-KEY-1LEAKEDSECRET\n";
        assert!(sanitize_hardware_identity_stub(tainted).unwrap().is_none());

        let ssh_tainted = "-----BEGIN OPENSSH PRIVATE KEY-----\nblabla\n";
        assert!(
            sanitize_hardware_identity_stub(ssh_tainted)
                .unwrap()
                .is_none()
        );

        let clean = "# YubiKey 5\nAGE-PLUGIN-YUBIKEY-1XYZ123\n";
        let out = sanitize_hardware_identity_stub(clean).unwrap().unwrap();
        assert!(out.contains("AGE-PLUGIN-YUBIKEY-1XYZ123"));
    }

    #[test]
    fn push_recovery_kit_uploads_to_reachable_backends_only() {
        let dir = tempfile::tempdir().unwrap();
        let hw_stub = dir.path().join("yk-bio.identity");
        // Put a tainted line inside the hw stub path to ensure even a misconfigured hw file isn't leaked!
        fs::write(&hw_stub, "AGE-SECRET-KEY-1BAD\n").unwrap();

        let cfg = sample_config(Some(hw_stub.display().to_string()), None);
        let online = MemoryBackend::new("gdrive", true);
        let offline = MemoryBackend::new("usb-cold", false);
        let backends: Vec<Box<dyn StorageBackend>> =
            vec![Box::new(online.clone()), Box::new(offline.clone())];

        let pushed = push_recovery_kit(&cfg, &cfg.profiles[1], &backends).unwrap();
        assert_eq!(pushed, vec!["gdrive"]);
        assert!(offline.snapshot().is_empty());

        let uploaded = online.snapshot();
        assert!(uploaded.contains_key("recovery-kit/docs/RECOVERY.md"));
        assert!(uploaded.contains_key("recovery-kit/docs/recipients.txt"));
        assert!(uploaded.contains_key("recovery-kit/docs/manifest.json"));
        assert!(!uploaded.contains_key("recovery-kit/docs/yk-bio.identity"));

        let md = String::from_utf8(uploaded["recovery-kit/docs/RECOVERY.md"].clone()).unwrap();
        assert!(md.contains("restic -r 'rclone:gdrive:ZeroKnowledge/zkeep/restic/docs'"));
        assert!(md.contains("/dev/shm/repo.pass"));
    }
}
