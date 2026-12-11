use crate::config::{Config, StorageConfig};
use crate::error::{Result, ZkeepError};
use crate::types::{RemoteObject, StorageKind, StorageStatus};
use std::path::Path;

#[cfg(feature = "local")]
mod local;
mod queue;
#[cfg(feature = "rclone")]
mod rclone;
#[cfg(feature = "s3")]
mod s3;
#[cfg(feature = "sftp")]
mod sftp;

pub use queue::{
    enqueue_pending, load_pending_queue, stage_for_pending, stage_for_pending_in, sync_pending,
};

/// Pluggable zero-knowledge storage destination (Local/USB, Rclone, S3, SFTP).
/// Implementations only ever see already-encrypted ciphertext or public recovery-kit metadata.
pub trait StorageBackend: Send + Sync {
    fn id(&self) -> &str;
    fn kind(&self) -> StorageKind;
    fn endpoint_display(&self) -> String;
    /// Fast non-destructive check (e.g. USB mount exists, rclone binary present).
    fn is_available(&self) -> bool;
    /// Connectivity / write-readiness verification.
    fn healthcheck(&self) -> Result<String>;
    /// Uploads `local_file` to `remote_key` (relative to backend root/prefix) and verifies integrity.
    fn upload(&self, local_file: &Path, remote_key: &str, expected_blake3: &str) -> Result<()>;
    /// Downloads `remote_key` to `dest_file` atomically.
    fn download(&self, remote_key: &str, dest_file: &Path) -> Result<()>;
    /// Lists objects under `prefix` (empty string lists all managed objects).
    fn list(&self, prefix: &str) -> Result<Vec<RemoteObject>>;
    /// Deletes `remote_key` (and any sidecar hash file).
    fn delete(&self, remote_key: &str) -> Result<()>;
}

pub fn build_backend(cfg: &StorageConfig) -> Result<Box<dyn StorageBackend>> {
    let inner: Box<dyn StorageBackend> = match cfg.kind {
        #[cfg(feature = "local")]
        StorageKind::Local => Box::new(local::LocalBackend::new(cfg)?),
        #[cfg(feature = "rclone")]
        StorageKind::Rclone => Box::new(rclone::RcloneBackend::new(cfg)?),
        #[cfg(feature = "s3")]
        StorageKind::S3 => Box::new(s3::S3Backend::new(cfg)?),
        #[cfg(feature = "sftp")]
        StorageKind::Sftp => Box::new(sftp::SftpBackend::new(cfg)?),
        #[allow(unreachable_patterns)]
        _ => return Err(storage_error(&cfg.id, "backend feature is disabled")),
    };
    if let Some(limit_bytes) = cfg.max_storage_bytes {
        Ok(Box::new(QuotaBackend { inner, limit_bytes }))
    } else {
        Ok(inner)
    }
}

/// Decorator enforcing an optional client-side storage ceiling (e.g. free-tier hard cap)
/// across any `StorageBackend` before writing a single byte.
struct QuotaBackend {
    inner: Box<dyn StorageBackend>,
    limit_bytes: u64,
}

impl StorageBackend for QuotaBackend {
    fn id(&self) -> &str {
        self.inner.id()
    }

    fn kind(&self) -> StorageKind {
        self.inner.kind()
    }

    fn endpoint_display(&self) -> String {
        self.inner.endpoint_display()
    }

    fn is_available(&self) -> bool {
        self.inner.is_available()
    }

    fn healthcheck(&self) -> Result<String> {
        let msg = self.inner.healthcheck()?;
        Ok(format!(
            "{msg} (hard quota: {})",
            crate::config::format_decimal_bytes(self.limit_bytes)
        ))
    }

    fn upload(&self, local_file: &Path, remote_key: &str, expected_blake3: &str) -> Result<()> {
        let sanitized = sanitize_remote_key(remote_key)?;
        let upload_bytes = std::fs::metadata(local_file)?.len();
        let existing = self.inner.list("")?;
        let current_other_bytes: u64 = existing
            .iter()
            .filter(|obj| {
                sanitize_remote_key(&obj.key)
                    .map(|k| k != sanitized)
                    .unwrap_or(true)
            })
            .map(|obj| obj.size_bytes)
            .fold(0u64, u64::saturating_add);
        let projected = current_other_bytes.saturating_add(upload_bytes);
        if projected > self.limit_bytes {
            return Err(storage_error(
                self.inner.id(),
                format!(
                    "free-tier quota exceeded: current {} + upload {} = {} > limit {} (run `zkeep prune` or adjust with `zkeep quota`)",
                    crate::config::format_decimal_bytes(current_other_bytes),
                    crate::config::format_decimal_bytes(upload_bytes),
                    crate::config::format_decimal_bytes(projected),
                    crate::config::format_decimal_bytes(self.limit_bytes),
                ),
            ));
        }
        self.inner.upload(local_file, remote_key, expected_blake3)
    }

    fn download(&self, remote_key: &str, dest_file: &Path) -> Result<()> {
        self.inner.download(remote_key, dest_file)
    }

    fn list(&self, prefix: &str) -> Result<Vec<RemoteObject>> {
        self.inner.list(prefix)
    }

    fn delete(&self, remote_key: &str) -> Result<()> {
        self.inner.delete(remote_key)
    }
}

pub fn evaluate_storages(cfg: &Config) -> Vec<StorageStatus> {
    let queue = load_pending_queue();
    cfg.storages
        .iter()
        .map(|storage| {
            let (endpoint, available, mut detail) = match build_backend(storage) {
                Ok(backend) => {
                    let available = backend.is_available();
                    let mut detail = if available {
                        "available".to_string()
                    } else {
                        "unavailable".to_string()
                    };
                    if let Some(max_b) = storage.max_storage_bytes {
                        detail.push_str(&format!(
                            " (hard quota: {})",
                            crate::config::format_decimal_bytes(max_b)
                        ));
                    }
                    (backend.endpoint_display(), available, detail)
                }
                Err(error) => (String::new(), false, error.to_string()),
            };
            let pending_uploads = match &queue {
                Ok(items) => items
                    .iter()
                    .filter(|item| item.storage_id == storage.id)
                    .count(),
                Err(error) => {
                    detail.push_str(&format!(". Cannot read pending queue: {error}"));
                    0
                }
            };
            StorageStatus {
                id: storage.id.clone(),
                kind: storage.kind,
                endpoint,
                available,
                optional_when_unplugged: storage.optional_when_unplugged,
                pending_uploads,
                detail,
            }
        })
        .collect()
}

fn storage_error(id: &str, message: impl ToString) -> ZkeepError {
    ZkeepError::Storage {
        backend: id.to_owned(),
        message: message.to_string(),
    }
}

#[cfg(any(
    feature = "local",
    feature = "rclone",
    feature = "s3",
    feature = "sftp"
))]
fn required(cfg: &StorageConfig, value: &Option<String>, name: &str) -> Result<String> {
    value
        .as_ref()
        .filter(|value| !value.trim().is_empty())
        .cloned()
        .ok_or_else(|| storage_error(&cfg.id, format!("{name} is required")))
}

pub fn sanitize_remote_key(remote_key: &str) -> Result<String> {
    if remote_key.starts_with('/')
        || remote_key.contains(['\\', ':'])
        || remote_key.chars().any(char::is_control)
        || remote_key.split('/').any(|part| part == "..")
    {
        return Err(storage_error(
            "remote key",
            "expected a relative object key",
        ));
    }
    let key = remote_key
        .split('/')
        .filter(|part| !part.is_empty() && *part != ".")
        .collect::<Vec<_>>()
        .join("/");
    if key.is_empty() {
        return Err(storage_error("remote key", "object key is empty"));
    }
    if is_internal(&key) {
        return Err(storage_error(
            "remote key",
            "object key uses a reserved name",
        ));
    }
    Ok(key)
}

#[cfg(any(
    feature = "local",
    feature = "rclone",
    feature = "s3",
    feature = "sftp"
))]
fn sanitize_prefix(prefix: &str) -> Result<String> {
    if prefix.is_empty() {
        Ok(String::new())
    } else {
        sanitize_remote_key(prefix)
    }
}

fn verify_file(path: &Path, expected: &str) -> Result<(String, u64)> {
    let (actual, _, size) = hash_file(path)?;
    if !expected.is_empty() && actual != expected {
        return Err(ZkeepError::IntegrityMismatch {
            item: path.display().to_string(),
            expected: expected.to_owned(),
            actual,
        });
    }
    Ok((actual, size))
}

#[cfg(any(
    feature = "local",
    feature = "rclone",
    feature = "s3",
    feature = "sftp"
))]
fn sidecar_text(key: &str, digest: &str) -> String {
    format!("{digest}  {}\n", key.rsplit('/').next().unwrap_or(key))
}

#[cfg(any(
    feature = "local",
    feature = "rclone",
    feature = "s3",
    feature = "sftp"
))]
fn sidecar_hash(contents: &str) -> Result<&str> {
    contents
        .split_whitespace()
        .next()
        .filter(|digest| digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or_else(|| storage_error("integrity", "invalid BLAKE3 sidecar"))
}

fn is_internal(key: &str) -> bool {
    key.split('/')
        .any(|part| part.ends_with(".blake3") || part.contains(".tmp.") || part == ".zkeep-probe")
}

fn temp_for(dest: &Path) -> Result<tempfile::NamedTempFile> {
    let parent = dest
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    Ok(tempfile::Builder::new()
        .prefix(".zkeep.tmp.")
        .tempfile_in(parent)?)
}

fn publish(temp: tempfile::NamedTempFile, dest: &Path) -> Result<()> {
    temp.as_file().sync_all()?;
    temp.persist(dest).map_err(|error| error.error)?;
    Ok(())
}

/// Computes `(blake3_hex, sha256_hex, size_bytes)` of a file on disk in streaming chunks.
pub fn hash_file(path: &Path) -> Result<(String, String, u64)> {
    use sha2::Digest;
    use std::io::Read;

    let mut f = std::fs::File::open(path)?;
    let mut b3 = blake3::Hasher::new();
    let mut s2 = sha2::Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        b3.update(&buf[..n]);
        s2.update(&buf[..n]);
        total += n as u64;
    }
    let sha_bytes = s2.finalize();
    let mut sha_hex = String::with_capacity(64);
    for b in sha_bytes {
        use std::fmt::Write;
        let _ = write!(&mut sha_hex, "{b:02x}");
    }
    Ok((b3.finalize().to_hex().to_string(), sha_hex, total))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_traversal_and_absolute_keys() {
        for key in ["../evil", "/abs/path", "a/../b", "a\\..\\b", ""] {
            assert!(sanitize_remote_key(key).is_err(), "{key}");
        }
        assert_eq!(sanitize_remote_key("a//./b").unwrap(), "a/b");
    }

    #[cfg(feature = "local")]
    #[test]
    fn quota_backend_blocks_overflow_before_upload() {
        let temp = tempfile::tempdir().unwrap();
        let store_dir = temp.path().join("store");
        std::fs::create_dir_all(&store_dir).unwrap();
        let mut sc = StorageConfig::new("capped", StorageKind::Local);
        sc.path = Some(store_dir.display().to_string());
        sc.max_storage_bytes = Some(100);
        let backend = build_backend(&sc).unwrap();

        let f1 = temp.path().join("f1.bin");
        std::fs::write(&f1, vec![b'A'; 60]).unwrap();
        let (h1, _, _) = hash_file(&f1).unwrap();
        backend.upload(&f1, "vaults/p1/a.age", &h1).unwrap();

        // Overwriting the same key with 80 bytes fits within 100 bytes.
        let f1_upd = temp.path().join("f1_upd.bin");
        std::fs::write(&f1_upd, vec![b'B'; 80]).unwrap();
        let (h1u, _, _) = hash_file(&f1_upd).unwrap();
        backend.upload(&f1_upd, "vaults/p1/a.age", &h1u).unwrap();

        // Uploading a second file of 30 bytes (80 + 30 = 110 > 100) MUST fail before writing!
        let f2 = temp.path().join("f2.bin");
        std::fs::write(&f2, vec![b'C'; 30]).unwrap();
        let (h2, _, _) = hash_file(&f2).unwrap();
        let err = backend.upload(&f2, "vaults/p1/b.age", &h2).unwrap_err();
        assert!(err.to_string().contains("free-tier quota exceeded"));
        assert!(!store_dir.join("vaults/p1/b.age").exists());
    }
}
