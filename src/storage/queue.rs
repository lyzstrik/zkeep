use super::*;
use crate::types::PendingSyncItem;
use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::PathBuf;

pub fn load_pending_queue() -> Result<Vec<PendingSyncItem>> {
    PendingQueue::new(Config::state_dir()).load()
}

pub fn enqueue_pending(item: PendingSyncItem) -> Result<()> {
    PendingQueue::new(Config::state_dir()).enqueue(item)
}

/// Copies ciphertext into private staging and queues it for upload.
pub fn stage_for_pending(
    profile: &str,
    storage_id: &str,
    local_file: &Path,
    remote_key: &str,
    blake3: &str,
) -> Result<PendingSyncItem> {
    stage_for_pending_in(
        &Config::state_dir(),
        profile,
        storage_id,
        local_file,
        remote_key,
        blake3,
    )
}

/// Copies ciphertext into private staging under `state_dir` and queues it for upload.
pub fn stage_for_pending_in(
    state_dir: &Path,
    profile: &str,
    storage_id: &str,
    local_file: &Path,
    remote_key: &str,
    blake3: &str,
) -> Result<PendingSyncItem> {
    PendingQueue::new(state_dir.to_path_buf())
        .stage(profile, storage_id, local_file, remote_key, blake3)
}

/// Flushes queued uploads to available destinations and returns the completed items.
pub fn sync_pending(cfg: &Config) -> Result<Vec<PendingSyncItem>> {
    PendingQueue::new(Config::state_dir()).sync(cfg)
}

struct PendingQueue {
    state: PathBuf,
}

impl PendingQueue {
    fn new(state: PathBuf) -> Self {
        Self { state }
    }

    fn path(&self) -> PathBuf {
        self.state.join("pending_sync.json")
    }

    fn lock(&self) -> Result<File> {
        fs::create_dir_all(&self.state)?;
        let file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(self.state.join("pending_sync.lock"))?;
        file.lock()?;
        Ok(file)
    }

    fn load(&self) -> Result<Vec<PendingSyncItem>> {
        match fs::read(self.path()) {
            Ok(bytes) => Ok(serde_json::from_slice(&bytes)?),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(error) => Err(error.into()),
        }
    }

    fn save(&self, items: &[PendingSyncItem]) -> Result<()> {
        let path = self.path();
        let mut temp = temp_for(&path)?;
        temp.as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))?;
        serde_json::to_writer_pretty(&mut temp, items)?;
        publish(temp, &path)?;
        File::open(&self.state)?.sync_all()?;
        Ok(())
    }

    fn staging(&self) -> PathBuf {
        self.state.join("staging")
    }

    fn enqueue(&self, mut item: PendingSyncItem) -> Result<()> {
        item.remote_key = sanitize_remote_key(&item.remote_key)?;
        let _lock = self.lock()?;
        self.upsert(item)
    }

    fn upsert(&self, item: PendingSyncItem) -> Result<()> {
        let mut items = self.load()?;
        let mut replaced = Vec::new();
        items.retain(|existing| {
            if existing.storage_id == item.storage_id && existing.remote_key == item.remote_key {
                replaced.push(existing.clone());
                false
            } else {
                true
            }
        });
        items.push(item);
        self.save(&items)?;
        self.clean_staging(&items, &replaced)
    }

    fn stage(
        &self,
        profile: &str,
        storage_id: &str,
        local_file: &Path,
        remote_key: &str,
        expected: &str,
    ) -> Result<PendingSyncItem> {
        let remote_key = sanitize_remote_key(remote_key)?;
        let (blake3, size_bytes) = verify_file(local_file, expected)?;
        let _lock = self.lock()?;
        let staging = self.staging();
        match fs::DirBuilder::new().mode(0o700).create(&staging) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error.into()),
        }
        if !fs::symlink_metadata(&staging)?.is_dir() {
            return Err(storage_error(storage_id, "staging must be a directory"));
        }
        fs::set_permissions(&staging, fs::Permissions::from_mode(0o700))?;

        let staged = staging.join(format!("{blake3}.enc"));
        let staged_path = staged
            .to_str()
            .ok_or_else(|| storage_error(storage_id, "staging path is not UTF-8"))?;
        if !fs::symlink_metadata(&staged).is_ok_and(|metadata| metadata.is_file())
            || verify_file(&staged, &blake3).is_err()
        {
            let mut temp = temp_for(&staged)?;
            io::copy(&mut File::open(local_file)?, &mut temp)?;
            verify_file(temp.path(), &blake3)?;
            publish(temp, &staged)?;
            File::open(&staging)?.sync_all()?;
        }
        let item = PendingSyncItem {
            profile: profile.to_owned(),
            storage_id: storage_id.to_owned(),
            staged_path: staged_path.to_owned(),
            remote_key,
            blake3,
            size_bytes,
            queued_at: chrono::Utc::now().to_rfc3339(),
        };
        self.upsert(item.clone())?;
        Ok(item)
    }

    fn sync(&self, cfg: &Config) -> Result<Vec<PendingSyncItem>> {
        if !self.path().exists() {
            return Ok(Vec::new());
        }
        let _lock = self.lock()?;
        let (mut synced, mut remaining) = (Vec::new(), Vec::new());
        for item in self.load()? {
            let uploaded = cfg
                .find_storage(&item.storage_id)
                .and_then(build_backend)
                .is_ok_and(|backend| {
                    backend.is_available()
                        && backend
                            .upload(Path::new(&item.staged_path), &item.remote_key, &item.blake3)
                            .is_ok()
                });
            if uploaded {
                synced.push(item);
            } else {
                remaining.push(item);
            }
        }
        if !synced.is_empty() {
            self.save(&remaining)?;
            self.clean_staging(&remaining, &synced)?;
        }
        Ok(synced)
    }

    fn clean_staging(
        &self,
        remaining: &[PendingSyncItem],
        completed: &[PendingSyncItem],
    ) -> Result<()> {
        let referenced: HashSet<_> = remaining
            .iter()
            .map(|item| Path::new(&item.staged_path))
            .collect();
        let staging = self.staging();
        if !fs::symlink_metadata(&staging).is_ok_and(|metadata| metadata.is_dir()) {
            return Ok(());
        }
        for item in completed {
            let path = Path::new(&item.staged_path);
            if path.parent() == Some(staging.as_path())
                && path.file_name().and_then(|name| name.to_str())
                    == Some(&format!("{}.enc", item.blake3))
                && !referenced.contains(path)
            {
                match fs::remove_file(path) {
                    Ok(()) => {}
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                    Err(error) => return Err(error.into()),
                }
            }
        }
        Ok(())
    }
}

#[cfg(all(test, feature = "local"))]
mod tests {
    use super::*;

    #[test]
    fn stages_deduplicates_and_flushes_when_destination_returns() {
        let temp = tempfile::tempdir().unwrap();
        let queue = PendingQueue::new(temp.path().join("state"));
        let mount = temp.path().join("usb");
        let root = mount.join("zkeep");
        let second_mount = temp.path().join("second-usb");
        let mut storage: StorageConfig =
            toml::from_str("id = 'usb'\nkind = 'local'\noptional_when_unplugged = true").unwrap();
        storage.path = Some(root.display().to_string());
        let mut second_storage = storage.clone();
        second_storage.id = "second".into();
        second_storage.path = Some(second_mount.join("zkeep").display().to_string());
        let cfg = Config {
            storages: vec![storage, second_storage],
            ..Config::default()
        };
        let source = temp.path().join("source");
        fs::write(&source, b"ciphertext").unwrap();
        let (digest, _, _) = hash_file(&source).unwrap();

        assert!(!build_backend(&cfg.storages[0]).unwrap().is_available());
        let first = queue
            .stage("profile", "usb", &source, "backup.enc", &digest)
            .unwrap();
        queue
            .stage("profile", "usb", &source, "./backup.enc", &digest)
            .unwrap();
        let second = queue
            .stage("profile", "second", &source, "backup.enc", &digest)
            .unwrap();
        assert_eq!(first.staged_path, second.staged_path);
        assert_eq!(queue.load().unwrap().len(), 2);
        assert_eq!(fs::read_dir(queue.staging()).unwrap().count(), 1);
        assert_eq!(
            fs::metadata(queue.staging()).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(queue.path()).unwrap().permissions().mode() & 0o777,
            0o600
        );
        fs::remove_file(source).unwrap();

        assert!(queue.sync(&cfg).unwrap().is_empty());
        assert!(!root.exists());
        fs::create_dir(&mount).unwrap();
        let synced = queue.sync(&cfg).unwrap();
        assert_eq!(synced.len(), 1);
        assert_eq!(hash_file(&root.join("backup.enc")).unwrap().0, digest);
        assert_eq!(queue.load().unwrap().len(), 1);
        assert!(Path::new(&first.staged_path).exists());

        fs::create_dir(second_mount).unwrap();
        assert_eq!(queue.sync(&cfg).unwrap().len(), 1);
        assert!(queue.load().unwrap().is_empty());
        assert!(!Path::new(&first.staged_path).exists());
    }
}
