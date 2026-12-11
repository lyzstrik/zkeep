use super::*;
use crate::config::expand_path;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::PathBuf;

pub(super) struct LocalBackend {
    id: String,
    root: PathBuf,
    optional: bool,
}

impl LocalBackend {
    pub(super) fn new(cfg: &StorageConfig) -> Result<Self> {
        Ok(Self {
            id: cfg.id.clone(),
            root: expand_path(&required(cfg, &cfg.path, "path")?, None),
            optional: cfg.optional_when_unplugged,
        })
    }

    fn mount_dir(&self) -> Option<PathBuf> {
        for (base, depth) in [("/run/media", 2), ("/mnt", 1), ("/media", 1)] {
            if let Ok(relative) = self.root.strip_prefix(base) {
                return Some(
                    relative
                        .components()
                        .take(depth)
                        .fold(PathBuf::from(base), |path, component| path.join(component)),
                );
            }
        }
        None
    }

    fn ensure_available(&self) -> Result<()> {
        if self.is_available() {
            Ok(())
        } else {
            Err(storage_error(&self.id, "local destination is unavailable"))
        }
    }

    fn path(&self, key: &str) -> Result<PathBuf> {
        let mut path = self.root.clone();
        for part in key.split('/').filter(|part| !part.is_empty()) {
            path.push(part);
            match fs::symlink_metadata(&path) {
                Ok(metadata) if metadata.is_symlink() => {
                    return Err(storage_error(&self.id, "symbolic link in object path"));
                }
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
        }
        Ok(path)
    }

    fn digest(&self, key: &str) -> Result<Option<String>> {
        match fs::read_to_string(self.path(&format!("{key}.blake3"))?) {
            Ok(contents) => Ok(Some(sidecar_hash(&contents)?.to_owned())),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error.into()),
        }
    }
}

impl StorageBackend for LocalBackend {
    fn id(&self) -> &str {
        &self.id
    }

    fn kind(&self) -> StorageKind {
        StorageKind::Local
    }

    fn endpoint_display(&self) -> String {
        self.root.display().to_string()
    }

    fn is_available(&self) -> bool {
        if self.root.exists() {
            return true;
        }
        if self.optional
            && let Some(mount) = self.mount_dir()
        {
            return fs::read_dir(mount)
                .is_ok_and(|mut entries| entries.next().is_some_and(|entry| entry.is_ok()));
        }
        self.root.parent().is_some_and(|parent| {
            if parent.as_os_str().is_empty() {
                Path::new(".").exists()
            } else {
                parent.exists()
            }
        })
    }

    fn healthcheck(&self) -> Result<String> {
        self.ensure_available()?;
        fs::create_dir_all(&self.root)?;
        let mut probe = tempfile::Builder::new()
            .prefix(".zkeep-probe.tmp.")
            .tempfile_in(&self.root)?;
        probe.write_all(b"zkeep")?;
        probe.close()?;
        Ok("local directory writable".into())
    }

    fn upload(&self, local_file: &Path, remote_key: &str, expected_blake3: &str) -> Result<()> {
        let key = sanitize_remote_key(remote_key)?;
        self.ensure_available()?;
        let dest = self.path(&key)?;
        let sidecar = self.path(&format!("{key}.blake3"))?;
        let (digest, _) = verify_file(local_file, expected_blake3)?;
        fs::create_dir_all(dest.parent().expect("object has a parent directory"))?;
        let mut temp = temp_for(&dest)?;
        io::copy(&mut File::open(local_file)?, &mut temp)?;
        verify_file(temp.path(), &digest)?;
        publish(temp, &dest)?;
        verify_file(&dest, &digest)?;
        let mut temp = temp_for(&sidecar)?;
        temp.write_all(sidecar_text(&key, &digest).as_bytes())?;
        publish(temp, &sidecar)
    }

    fn download(&self, remote_key: &str, dest_file: &Path) -> Result<()> {
        let key = sanitize_remote_key(remote_key)?;
        let mut temp = temp_for(dest_file)?;
        io::copy(&mut File::open(self.path(&key)?)?, &mut temp)?;
        if let Some(digest) = self.digest(&key)? {
            verify_file(temp.path(), &digest)?;
        }
        publish(temp, dest_file)
    }

    fn list(&self, prefix: &str) -> Result<Vec<RemoteObject>> {
        let path = self.path(&sanitize_prefix(prefix)?)?;
        if !path.try_exists()? {
            return Ok(Vec::new());
        }
        let mut objects = Vec::new();
        for entry in walkdir::WalkDir::new(path)
            .into_iter()
            .filter_entry(|entry| {
                entry.depth() == 0 || !is_internal(&entry.file_name().to_string_lossy())
            })
        {
            let entry = entry.map_err(|error| storage_error(&self.id, error))?;
            if !entry.file_type().is_file() || is_internal(&entry.file_name().to_string_lossy()) {
                continue;
            }
            let key = entry
                .path()
                .strip_prefix(&self.root)
                .expect("walk stays under root");
            let key = key
                .to_str()
                .ok_or_else(|| storage_error(&self.id, "object key is not UTF-8"))?;
            let metadata = entry
                .metadata()
                .map_err(|error| storage_error(&self.id, error))?;
            objects.push(RemoteObject {
                key: key.to_owned(),
                size_bytes: metadata.len(),
                modified_at: metadata
                    .modified()
                    .ok()
                    .map(|time| chrono::DateTime::<chrono::Utc>::from(time).to_rfc3339()),
                blake3: self.digest(key)?,
            });
        }
        objects.sort_by(|a, b| a.key.cmp(&b.key));
        Ok(objects)
    }

    fn delete(&self, remote_key: &str) -> Result<()> {
        let key = sanitize_remote_key(remote_key)?;
        for path in [self.path(&key)?, self.path(&format!("{key}.blake3"))?] {
            match fs::remove_file(path) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_lifecycle_and_corruption_detection() {
        let temp = tempfile::tempdir().unwrap();
        let backend = LocalBackend {
            id: "local".into(),
            root: temp.path().join("store"),
            optional: false,
        };
        let source = temp.path().join("source");
        let downloaded = temp.path().join("download");
        let ciphertext = b"encrypted bytes";
        fs::write(&source, ciphertext).unwrap();
        let (digest, _, size) = hash_file(&source).unwrap();

        assert!(backend.is_available());
        backend.healthcheck().unwrap();
        assert!(matches!(
            backend.upload(&source, "nested/snapshot.enc", &"0".repeat(64)),
            Err(ZkeepError::IntegrityMismatch { .. })
        ));
        backend
            .upload(&source, "nested/snapshot.enc", &digest)
            .unwrap();
        let entries = backend.list("nested/").unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].key, "nested/snapshot.enc");
        assert_eq!(entries[0].size_bytes, size);
        assert_eq!(entries[0].blake3.as_deref(), Some(digest.as_str()));
        chrono::DateTime::parse_from_rfc3339(entries[0].modified_at.as_deref().unwrap()).unwrap();
        backend
            .download("nested/snapshot.enc", &downloaded)
            .unwrap();
        assert_eq!(fs::read(&downloaded).unwrap(), ciphertext);

        let mut corrupt = ciphertext.to_vec();
        corrupt[0] ^= 1;
        fs::write(backend.root.join("nested/snapshot.enc"), corrupt).unwrap();
        assert!(matches!(
            backend.download("nested/snapshot.enc", &downloaded),
            Err(ZkeepError::IntegrityMismatch { .. })
        ));
        assert_eq!(fs::read(&downloaded).unwrap(), ciphertext);
        backend.delete("nested/snapshot.enc").unwrap();
        assert!(backend.list("").unwrap().is_empty());
        assert_eq!(
            fs::read_dir(backend.root.join("nested")).unwrap().count(),
            0
        );
    }

    #[test]
    fn missing_usb_mount_is_unavailable() {
        let temp = tempfile::tempdir().unwrap();
        let device = temp.path().file_name().unwrap();
        let root = Path::new("/run/media")
            .join(device)
            .join("nonexistent-usb/zkeep");
        let backend = LocalBackend {
            id: "usb".into(),
            root,
            optional: true,
        };
        assert!(!backend.is_available());
        assert!(backend.healthcheck().is_err());
        assert!(!backend.root.exists());
    }
}
