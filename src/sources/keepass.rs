use crate::config::{SourceConfig, expand_path};
use crate::error::{Result, ZkeepError};
use crate::sources::{SourceExportSummary, SourceProvider};
#[cfg(feature = "keepass-native")]
use crate::sources::{sanitize_filename, write_ram_file};
use crate::types::SourceKind;
use std::path::{Path, PathBuf};

/// Pure-Rust KeePass (`.kdbx` v3.x / v4.x) exporter powered by the `keepass` crate.
/// Zero external binary (`keepassxc-cli` not required): decrypts the KDBX database directly in
/// RAM, exports all groups, entries, custom fields, TOTP URIs, and optional attachments strictly
/// into `/dev/shm` so `VaultEngine` immediately re-encrypts them under Post-Quantum `age` keys.
#[cfg_attr(not(feature = "keepass-native"), allow(dead_code))]
pub struct KeepassSource {
    kdbx_path: PathBuf,
    keyfile_path: Option<PathBuf>,
    include_attachments: bool,
    secret_prefix: String,
}

impl KeepassSource {
    pub fn new(cfg: &SourceConfig) -> Result<Self> {
        let raw_path = cfg.kdbx_path.as_deref().ok_or_else(|| {
            ZkeepError::Config("KeePass source requires `kdbx_path` (path to .kdbx file)".into())
        })?;
        Ok(Self {
            kdbx_path: expand_path(raw_path, None),
            keyfile_path: cfg.keyfile_path.as_deref().map(|p| expand_path(p, None)),
            include_attachments: cfg.include_attachments,
            secret_prefix: cfg
                .secret_prefix
                .clone()
                .unwrap_or_else(|| "keepass".into()),
        })
    }
}

impl SourceProvider for KeepassSource {
    fn kind(&self) -> SourceKind {
        SourceKind::Keepass
    }

    #[cfg(not(feature = "keepass-native"))]
    fn export_to_ram(&self, _ram_dir: &Path) -> Result<SourceExportSummary> {
        Err(ZkeepError::Engine(
            "zkeep was compiled without the `keepass-native` Cargo feature".into(),
        ))
    }

    #[cfg(feature = "keepass-native")]
    fn export_to_ram(&self, ram_dir: &Path) -> Result<SourceExportSummary> {
        use keepass::{Database, DatabaseKey};
        use std::fs::File;

        if !self.kdbx_path.is_file() {
            return Err(ZkeepError::Config(format!(
                "KeePass database not found: {}",
                self.kdbx_path.display()
            )));
        }

        let password_secret = format!("{}/password", self.secret_prefix);
        let password = match crate::secrets::resolve_secret_with_default_config(
            &password_secret,
            Some("ZKEEP_KEEPASS_PASSWORD"),
        )? {
            Some(pw) => Some(pw),
            None => {
                if self.keyfile_path.is_some() {
                    let entered = crate::secrets::prompt_secret_tty(
                        "KeePass master password (leave empty if keyfile-only): ",
                    )?;
                    if entered.is_empty() {
                        None
                    } else {
                        Some(entered)
                    }
                } else {
                    let entered = crate::secrets::prompt_secret_tty("KeePass master password: ")?;
                    if entered.is_empty() {
                        return Err(ZkeepError::Engine(
                            "KeePass master password cannot be empty without a keyfile".into(),
                        ));
                    }
                    Some(entered)
                }
            }
        };

        let mut db_key = DatabaseKey::new();
        if let Some(pw) = &password {
            db_key = db_key.with_password(pw.as_str());
        }
        if let Some(kf_path) = &self.keyfile_path {
            let mut kf = File::open(kf_path).map_err(|e| {
                ZkeepError::Config(format!(
                    "failed to open KeePass keyfile {}: {e}",
                    kf_path.display()
                ))
            })?;
            db_key = db_key.with_keyfile(&mut kf).map_err(|e| {
                ZkeepError::Engine(format!(
                    "failed to read KeePass keyfile {}: {e}",
                    kf_path.display()
                ))
            })?;
        }

        let mut db_file = File::open(&self.kdbx_path)?;
        let db = Database::open(&mut db_file, db_key).map_err(|e| {
            ZkeepError::Engine(format!(
                "failed to open KeePass database {}: {e}",
                self.kdbx_path.display()
            ))
        })?;

        let mut stats = ExportStats::default();
        let root_json = export_group(db.root(), self.include_attachments, ram_dir, &mut stats)?;

        let doc = serde_json::json!({
            "format": "zkeep-keepass-export-v1",
            "encrypted": false,
            "source_file": self.kdbx_path.file_name().and_then(|s| s.to_str()).unwrap_or("vault.kdbx"),
            "root": root_json,
        });

        let raw_json = zeroize::Zeroizing::new(serde_json::to_vec_pretty(&doc)?);
        let export_path = ram_dir.join("keepass-export.json");
        write_ram_file(&export_path, &raw_json)?;

        Ok(SourceExportSummary {
            files_exported: 1 + stats.attachments,
            total_bytes: raw_json.len() as u64 + stats.attachment_bytes,
            detail: format!(
                "KeePass pure-Rust export ({} groups, {} entries, {} attachments)",
                stats.groups, stats.entries, stats.attachments
            ),
        })
    }
}

#[cfg(feature = "keepass-native")]
#[derive(Default)]
struct ExportStats {
    groups: usize,
    entries: usize,
    attachments: usize,
    attachment_bytes: u64,
}

#[cfg(feature = "keepass-native")]
fn export_group(
    group: keepass::db::GroupRef<'_>,
    include_attachments: bool,
    ram_dir: &Path,
    stats: &mut ExportStats,
) -> Result<serde_json::Value> {
    stats.groups += 1;

    let mut entries_json = Vec::new();
    for entry in group.entries() {
        stats.entries += 1;
        let mut fields = serde_json::Map::new();
        let mut protected_fields = Vec::new();
        for (k, v) in &entry.fields {
            fields.insert(k.clone(), serde_json::Value::String(v.get().clone()));
            if v.is_protected() {
                protected_fields.push(k.clone());
            }
        }
        protected_fields.sort();

        let entry_uuid = entry.id().uuid().to_string();
        let mut attachment_names = Vec::new();
        if include_attachments {
            for (att_name, att_ref) in entry.attachments_named() {
                let safe_entry = sanitize_filename(&entry_uuid);
                let safe_name = sanitize_filename(att_name);
                let att_path = ram_dir
                    .join("attachments")
                    .join(&safe_entry)
                    .join(&safe_name);
                let bytes = att_ref.data.get();
                write_ram_file(&att_path, bytes)?;
                stats.attachments += 1;
                stats.attachment_bytes = stats.attachment_bytes.saturating_add(bytes.len() as u64);
                attachment_names.push(att_name.to_string());
            }
        }

        entries_json.push(serde_json::json!({
            "uuid": entry_uuid,
            "fields": fields,
            "protected_fields": protected_fields,
            "tags": entry.tags,
            "override_url": entry.override_url,
            "attachments": attachment_names,
        }));
    }

    let mut children_json = Vec::new();
    for child in group.groups() {
        children_json.push(export_group(child, include_attachments, ram_dir, stats)?);
    }

    Ok(serde_json::json!({
        "uuid": group.id().uuid().to_string(),
        "name": group.name,
        "notes": group.notes,
        "tags": group.tags,
        "entries": entries_json,
        "groups": children_json,
    }))
}

#[cfg(all(test, feature = "keepass-native"))]
mod tests {
    use super::*;
    use keepass::db::{Value, fields};
    use keepass::{Database, DatabaseKey};
    use std::fs::File;
    use tempfile::TempDir;

    #[test]
    fn pure_rust_keepass_kdbx4_roundtrip_exports_entries_and_attachments() {
        let dir = TempDir::new().unwrap();
        let kdbx_path = dir.path().join("test.kdbx");
        let ram_dir = dir.path().join("ram");
        std::fs::create_dir_all(&ram_dir).unwrap();

        let mut db = Database::new();
        {
            let mut root = db.root_mut();
            root.name = "Root".into();
            let mut sub = root.add_group();
            sub.name = "Infra".into();
            let mut entry = sub.add_entry();
            entry.set_unprotected(fields::TITLE, "Prod Server");
            entry.set_unprotected(fields::USERNAME, "ops");
            entry.set_protected(fields::PASSWORD, "correct-horse-battery-staple");
            entry.set_protected("otp", "otpauth://totp/Example?secret=JBSWY3DPEHPK3PXP");
            entry.tags.push("critical".into());
            entry.add_attachment(
                "id.pub",
                Value::unprotected(b"ssh-ed25519 AAAATEST".to_vec()),
            );
        }

        let key = DatabaseKey::new().with_password("test-master-pass");
        let mut out = File::create(&kdbx_path).unwrap();
        db.save(&mut out, key).unwrap();

        unsafe {
            std::env::set_var("ZKEEP_KEEPASS_PASSWORD", "test-master-pass");
        }
        let cfg = SourceConfig {
            kind: SourceKind::Keepass,
            sync: false,
            include_attachments: true,
            organization_id: None,
            server_url: None,
            email: None,
            via_cli: false,
            kdbx_path: Some(kdbx_path.display().to_string()),
            keyfile_path: None,
            store_dir: None,
            decrypt_entries: true,
            account: None,
            vault: None,
            secret_prefix: Some("keepass-test".into()),
            command: Vec::new(),
            output_name: None,
        };
        let src = KeepassSource::new(&cfg).unwrap();
        let summary = src.export_to_ram(&ram_dir).unwrap();
        unsafe {
            std::env::remove_var("ZKEEP_KEEPASS_PASSWORD");
        }

        assert_eq!(summary.files_exported, 2); // JSON + 1 attachment
        let raw = std::fs::read_to_string(ram_dir.join("keepass-export.json")).unwrap();
        let json: serde_json::Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(json["encrypted"], false);
        let entry = &json["root"]["groups"][0]["entries"][0];
        assert_eq!(entry["fields"]["Title"], "Prod Server");
        assert_eq!(entry["fields"]["Password"], "correct-horse-battery-staple");
        assert_eq!(
            entry["fields"]["otp"],
            "otpauth://totp/Example?secret=JBSWY3DPEHPK3PXP"
        );
    }
}
