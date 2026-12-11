use crate::config::{SourceConfig, expand_path};
use crate::error::{Result, ZkeepError};
use crate::sources::{SourceExportSummary, SourceProvider, write_ram_file};
use crate::types::SourceKind;
use std::path::{Path, PathBuf};
use std::process::Command;
use walkdir::WalkDir;
use zeroize::Zeroizing;

/// Exports a Unix `pass` or `gopass` password store strictly into `/dev/shm` RAM.
/// - When `decrypt_entries = true` (default): decrypts each `.gpg` entry in RAM into a structured
///   JSON document (`pass-export.json`) so `VaultEngine` re-encrypts it solely under Post-Quantum
///   `age` keys (removing GPG key dependency for disaster recovery).
/// - When `decrypt_entries = false`: copies the raw `.gpg` password-store tree into RAM as-is.
pub struct PassSource {
    kind: SourceKind,
    store_dir: PathBuf,
    decrypt_entries: bool,
}

impl PassSource {
    pub fn new(cfg: &SourceConfig) -> Result<Self> {
        let store_dir = if let Some(raw) = &cfg.store_dir {
            expand_path(raw, None)
        } else if let Ok(env_dir) = std::env::var("PASSWORD_STORE_DIR")
            && !env_dir.is_empty()
        {
            PathBuf::from(env_dir)
        } else {
            expand_path("~/.password-store", None)
        };
        Ok(Self {
            kind: cfg.kind,
            store_dir,
            decrypt_entries: cfg.decrypt_entries,
        })
    }
}

impl SourceProvider for PassSource {
    fn kind(&self) -> SourceKind {
        self.kind
    }

    fn export_to_ram(&self, ram_dir: &Path) -> Result<SourceExportSummary> {
        if self.kind == SourceKind::Gopass && self.decrypt_entries {
            return export_via_gopass(ram_dir);
        }

        if !self.store_dir.is_dir() {
            return Err(ZkeepError::Config(format!(
                "password store directory not found: {}",
                self.store_dir.display()
            )));
        }

        if !self.decrypt_entries {
            let mut files_exported = 0usize;
            let mut total_bytes = 0u64;
            for entry in WalkDir::new(&self.store_dir).into_iter().flatten() {
                if !entry.file_type().is_file() {
                    continue;
                }
                let rel = match entry.path().strip_prefix(&self.store_dir) {
                    Ok(r) => r,
                    Err(_) => continue,
                };
                if rel.components().any(|c| c.as_os_str() == ".git") {
                    continue;
                }
                let bytes = std::fs::read(entry.path())?;
                total_bytes = total_bytes.saturating_add(bytes.len() as u64);
                write_ram_file(&ram_dir.join("password-store").join(rel), &bytes)?;
                files_exported += 1;
            }
            return Ok(SourceExportSummary {
                files_exported,
                total_bytes,
                detail: format!("pass raw store copy ({files_exported} files)"),
            });
        }

        let mut items = Vec::new();
        for entry in WalkDir::new(&self.store_dir).into_iter().flatten() {
            if !entry.file_type().is_file() {
                continue;
            }
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("gpg") {
                continue;
            }
            let rel = path
                .strip_prefix(&self.store_dir)
                .map_err(|e| ZkeepError::Engine(format!("relative path error: {e}")))?;
            if rel.components().any(|c| c.as_os_str() == ".git") {
                continue;
            }
            let entry_name = rel.with_extension("").to_string_lossy().to_string();
            let out = Command::new("gpg")
                .args(["--batch", "--quiet", "--decrypt"])
                .arg(path)
                .output()
                .map_err(|e| {
                    if e.kind() == std::io::ErrorKind::NotFound {
                        ZkeepError::ExternalTool {
                            tool: "gpg".into(),
                            hint: "install GnuPG (`sudo pacman -S gnupg`) or use `--raw` to archive encrypted .gpg files".into(),
                        }
                    } else {
                        ZkeepError::Io(e)
                    }
                })?;
            if !out.status.success() {
                let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
                return Err(ZkeepError::Engine(format!(
                    "failed to decrypt pass entry '{entry_name}' via gpg: {stderr}"
                )));
            }
            let content = Zeroizing::new(String::from_utf8_lossy(&out.stdout).to_string());
            items.push(serde_json::json!({
                "name": entry_name,
                "content": content.as_str(),
            }));
        }

        items.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
        let doc = serde_json::json!({
            "format": "zkeep-pass-export-v1",
            "encrypted": false,
            "entries": items,
        });
        let raw_json = Zeroizing::new(serde_json::to_vec_pretty(&doc)?);
        write_ram_file(&ram_dir.join("pass-export.json"), &raw_json)?;

        Ok(SourceExportSummary {
            files_exported: 1,
            total_bytes: raw_json.len() as u64,
            detail: format!("pass decrypted RAM export ({} entries)", items.len()),
        })
    }
}

fn export_via_gopass(ram_dir: &Path) -> Result<SourceExportSummary> {
    let list = Command::new("gopass")
        .args(["ls", "--flat"])
        .output()
        .map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                ZkeepError::ExternalTool {
                    tool: "gopass".into(),
                    hint: "install gopass (`sudo pacman -S gopass`)".into(),
                }
            } else {
                ZkeepError::Io(e)
            }
        })?;
    if !list.status.success() {
        let stderr = String::from_utf8_lossy(&list.stderr).trim().to_string();
        return Err(ZkeepError::Engine(format!(
            "`gopass ls --flat` failed: {stderr}"
        )));
    }

    let names: Vec<String> = String::from_utf8_lossy(&list.stdout)
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(String::from)
        .collect();

    let mut entries = Vec::with_capacity(names.len());
    for name in &names {
        let out = Command::new("gopass").args(["show", "-n", name]).output()?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(ZkeepError::Engine(format!(
                "`gopass show` failed for '{name}': {stderr}"
            )));
        }
        let content = Zeroizing::new(String::from_utf8_lossy(&out.stdout).to_string());
        entries.push(serde_json::json!({
            "name": name,
            "content": content.as_str(),
        }));
    }

    let doc = serde_json::json!({
        "format": "zkeep-gopass-export-v1",
        "encrypted": false,
        "entries": entries,
    });
    let raw_json = Zeroizing::new(serde_json::to_vec_pretty(&doc)?);
    write_ram_file(&ram_dir.join("gopass-export.json"), &raw_json)?;

    Ok(SourceExportSummary {
        files_exported: 1,
        total_bytes: raw_json.len() as u64,
        detail: format!("gopass decrypted RAM export ({} entries)", names.len()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn raw_pass_store_copy_skips_git_metadata() {
        let dir = TempDir::new().unwrap();
        let store = dir.path().join("store");
        let ram = dir.path().join("ram");
        std::fs::create_dir_all(store.join(".git")).unwrap();
        std::fs::create_dir_all(store.join("email")).unwrap();
        std::fs::write(store.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::write(store.join("email/personal.gpg"), b"fake-pgp-ciphertext").unwrap();

        let cfg = SourceConfig {
            kind: SourceKind::Pass,
            sync: false,
            include_attachments: false,
            organization_id: None,
            server_url: None,
            email: None,
            via_cli: false,
            kdbx_path: None,
            keyfile_path: None,
            store_dir: Some(store.display().to_string()),
            decrypt_entries: false,
            account: None,
            vault: None,
            secret_prefix: None,
            command: Vec::new(),
            output_name: None,
        };
        let src = PassSource::new(&cfg).unwrap();
        let summary = src.export_to_ram(&ram).unwrap();
        assert_eq!(summary.files_exported, 1);
        assert!(ram.join("password-store/email/personal.gpg").is_file());
        assert!(!ram.join("password-store/.git").exists());
    }
}
