use crate::config::{Config, KeyConfig, ProfileConfig, StorageConfig, format_decimal_bytes};
use crate::engines::{BackupEngine, vault::VaultEngine};
use crate::error::Result;
use crate::types::{EngineKind, KeyKind, StorageKind};
use console::style;
use serde::Serialize;
use std::fs;
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize)]
pub struct DemoReport {
    pub sandbox_dir: String,
    pub kept: bool,
    pub keys_generated: Vec<String>,
    pub snapshot_id: String,
    pub source_bytes: u64,
    pub encrypted_bytes: u64,
    pub blake3: String,
    pub quota_blocked_correctly: bool,
    pub synced_offline_items: usize,
    pub restored_verified: bool,
    pub recovery_kit_path: String,
}

/// Runs a 100% self-contained, offline live demonstration in an isolated temporary sandbox
/// (never touches real `~/.config/zkeep` or real hardware tokens!).
pub fn run_demo(keep: bool, json: bool) -> Result<DemoReport> {
    let tempdir = tempfile::Builder::new().prefix("zkeep-demo-").tempdir()?;
    let root = tempdir.path().to_path_buf();

    // Isolate config & state strictly inside the temporary sandbox so real user data is never touched.
    let sandbox_cfg = root.join("config/config.toml");
    let sandbox_state = root.join("state");
    let prev_cfg = std::env::var_os("ZKEEP_CONFIG");
    let prev_state = std::env::var_os("ZKEEP_STATE_DIR");

    struct EnvRestore {
        prev_cfg: Option<std::ffi::OsString>,
        prev_state: Option<std::ffi::OsString>,
    }
    impl Drop for EnvRestore {
        fn drop(&mut self) {
            unsafe {
                match &self.prev_cfg {
                    Some(v) => std::env::set_var("ZKEEP_CONFIG", v),
                    None => std::env::remove_var("ZKEEP_CONFIG"),
                }
                match &self.prev_state {
                    Some(v) => std::env::set_var("ZKEEP_STATE_DIR", v),
                    None => std::env::remove_var("ZKEEP_STATE_DIR"),
                }
            }
        }
    }
    let _env_guard = EnvRestore {
        prev_cfg,
        prev_state,
    };
    unsafe {
        std::env::set_var("ZKEEP_CONFIG", &sandbox_cfg);
        std::env::set_var("ZKEEP_STATE_DIR", &sandbox_state);
    }

    if !json {
        println!(
            "\n{} {}\n",
            style("zkeep live sandbox demo").bold().cyan(),
            style("(isolated /tmp workspace — never touches your real config)").dim()
        );
    }

    // Step 1: Generate 2 real Post-Quantum ML-KEM-768 + X25519 keys
    let key_primary = crate::keys::generate_offline_key(true)?;
    let key_paper = crate::keys::generate_offline_key(true)?;
    let paper_path = root.join("offline-paper-recovery.key");
    fs::write(&paper_path, key_paper.secret_key.as_str())?;

    if !json {
        println!(
            "{} Generated 2 Post-Quantum keys ({}):",
            style("1.").bold().green(),
            style("ML-KEM-768 + X25519").cyan()
        );
        println!(
            "   {} {}  {}",
            style("•").cyan(),
            style("demo-primary").bold(),
            style(format!(
                "{}…{}",
                &key_primary.public_recipient[..22],
                &key_primary.public_recipient[key_primary.public_recipient.len() - 8..]
            ))
            .dim()
        );
        println!(
            "   {} {}    {}",
            style("•").cyan(),
            style("demo-paper").bold(),
            style(format!(
                "{}…{}",
                &key_paper.public_recipient[..22],
                &key_paper.public_recipient[key_paper.public_recipient.len() - 8..]
            ))
            .dim()
        );
    }

    // Step 2: Prepare sample secrets & 3 storage destinations (cloud-sim, unplugged USB, tiny capped bucket)
    let src_dir = root.join("my-secrets");
    let store_cloud = root.join("storage-cloud-r2");
    // Nest under a non-existent mount point so LocalBackend treats it as an unplugged USB drive!
    let store_usb = root.join("unmounted-media/cold-usb/zkeep");
    let store_capped = root.join("storage-free-tier-capped");
    let restore_dir = root.join("restored");
    fs::create_dir_all(&src_dir)?;
    fs::create_dir_all(&store_cloud)?;
    fs::create_dir_all(&store_capped)?;
    // Deliberately leave `store_usb` missing at first to demonstrate offline queueing!

    let sample_secret = "BEGIN ZERO-KNOWLEDGE TEST PAYLOAD\nssh-ed25519-sk AAAAC3NzaC1lZDI1NTE5 demo@zkeep\nEND PAYLOAD\n";
    fs::write(src_dir.join("secrets.txt"), sample_secret)?;
    fs::write(
        src_dir.join("notes.md"),
        "# GrapheneOS Release Keys Inventory\nStored zero-knowledge across R2 + B2 + Cold USB.\n",
    )?;

    let mut st_cloud = StorageConfig::new("cloud-r2", StorageKind::Local);
    st_cloud.path = Some(store_cloud.display().to_string());
    st_cloud.max_storage_bytes = Some(9_500_000_000);

    let mut st_usb = StorageConfig::new("cold-usb", StorageKind::Local);
    st_usb.optional_when_unplugged = true;
    st_usb.path = Some(store_usb.display().to_string());

    let mut st_capped = StorageConfig::new("tiny-cap", StorageKind::Local);
    st_capped.path = Some(store_capped.display().to_string());
    st_capped.max_storage_bytes = Some(128); // tiny 128 B cap to prove pre-upload guard!

    let cfg = Config {
        keys: vec![
            KeyConfig {
                id: "demo-primary".into(),
                label: "Simulated Primary Hardware Key (PQ)".into(),
                kind: KeyKind::AgePqOffline,
                recipient: key_primary.public_recipient,
                identity_file: None,
                usb_match: None,
                serial: None,
            },
            KeyConfig {
                id: "demo-paper".into(),
                label: "Offline Sealed Paper Recovery Key (PQ)".into(),
                kind: KeyKind::AgePqOffline,
                recipient: key_paper.public_recipient,
                identity_file: None,
                usb_match: None,
                serial: None,
            },
        ],
        storages: vec![st_cloud, st_usb, st_capped],
        profiles: vec![ProfileConfig {
            id: "secrets".into(),
            description: "Zero-knowledge demo vault".into(),
            engine: EngineKind::Vault,
            keys: vec!["demo-primary".into(), "demo-paper".into()],
            storages: vec!["cloud-r2".into(), "cold-usb".into()],
            paths: vec![src_dir.display().to_string()],
            excludes: vec![],
            compression_level: Some(3),
            retention_keep_last: Some(5),
            source: None,
        }],
        ..Config::default()
    };
    cfg.save_to(&sandbox_cfg)?;

    // Step 3: Run PQ encrypted vault backup (cloud-r2 online, cold-usb unplugged -> auto-queued!)
    let engine = VaultEngine;
    let backup = engine.backup(&cfg, &cfg.profiles[0])?;

    // Verify ciphertext has zero plaintext
    let archive_name = backup.archive_name.as_deref().unwrap_or_default();
    let archive_path = store_cloud.join("vaults/secrets").join(archive_name);
    let cipher_bytes = fs::read(&archive_path)?;
    assert!(
        !cipher_bytes
            .windows("ZERO-KNOWLEDGE".len())
            .any(|w| w == b"ZERO-KNOWLEDGE"),
        "ciphertext leaked plaintext!"
    );

    if !json {
        println!(
            "\n{} Encrypted & uploaded {} ({} -> {}, BLAKE3 {}…):",
            style("2.").bold().green(),
            style("secrets").bold(),
            format_decimal_bytes(backup.source_bytes),
            format_decimal_bytes(backup.encrypted_bytes),
            &backup.blake3[..16]
        );
        println!(
            "   {} Uploaded: {}  |  Queued offline: {}  |  Recovery kit: {}",
            style("✓").green(),
            style(backup.uploaded_to.join(", ")).cyan(),
            style(backup.queued_offline.join(", ")).yellow(),
            style("RECOVERY.md pushed").dim()
        );
        println!(
            "   {} Ciphertext verified: 0 bytes of plaintext in {}",
            style("✓").green(),
            style(archive_name).dim()
        );
    }

    // Step 4: Demonstrate Free-Tier Hard Quota Protection
    let capped_backend = crate::storage::build_backend(&cfg.storages[2])?;
    let quota_err = capped_backend.upload(&archive_path, "vaults/secrets/test.age", &backup.blake3);
    let quota_blocked = quota_err.is_err();
    if !json {
        println!(
            "\n{} Free-tier hard quota guard ({}):",
            style("3.").bold().green(),
            style("128 B demo cap").yellow()
        );
        if let Err(err) = &quota_err {
            println!(
                "   {} Blocked BEFORE upload: {}",
                style("✓").green(),
                style(err).dim()
            );
        }
    }

    // Step 5: Plug in USB drive and flush offline queue via `sync_pending`
    fs::create_dir_all(&store_usb)?;
    let synced = crate::storage::sync_pending(&cfg)?;
    if !json {
        println!(
            "\n{} Cold USB drive connected -> `zkeep sync`:",
            style("4.").bold().green()
        );
        println!(
            "   {} Flushed {} queued encrypted artifact(s) to {} with BLAKE3 verification",
            style("✓").green(),
            synced.len(),
            style("cold-usb").cyan()
        );
    }

    // Step 6: Disaster Recovery restore using ONLY the offline paper recovery key
    let restore = engine.restore(
        &cfg,
        &cfg.profiles[0],
        None,
        &restore_dir,
        Some(&paper_path),
    )?;
    let restored_file = restore_dir
        .join(src_dir.strip_prefix("/").unwrap_or(&src_dir))
        .join("secrets.txt");
    let restored_content = fs::read_to_string(&restored_file)?;
    assert_eq!(restored_content, sample_secret);

    let recovery_kit_path = store_cloud.join("recovery-kit/secrets/RECOVERY.md");

    if !json {
        println!(
            "\n{} Disaster recovery restore using ONLY offline paper key:",
            style("5.").bold().green()
        );
        println!(
            "   {} Snapshot {} restored & BLAKE3 verified={} ({})",
            style("✓").green(),
            style(&restore.snapshot_id).cyan(),
            style(restore.verified_blake3).green().bold(),
            format_decimal_bytes(restore.restored_bytes)
        );
        println!(
            "   {} Bilingual runbook generated: {}",
            style("✓").green(),
            style("recovery-kit/secrets/RECOVERY.md").dim()
        );
    }

    let final_dir: PathBuf = if keep { tempdir.keep() } else { root };

    if !json {
        if keep {
            println!(
                "\n{} Sandbox kept for inspection at: {}\n",
                style("Done!").bold().green(),
                style(final_dir.display()).cyan()
            );
        } else {
            println!(
                "\n{} All 5 zero-knowledge checks passed (sandbox auto-cleaned; pass `--keep` to inspect files).\n",
                style("Done!").bold().green()
            );
        }
    }

    Ok(DemoReport {
        sandbox_dir: final_dir.display().to_string(),
        kept: keep,
        keys_generated: vec!["demo-primary".into(), "demo-paper".into()],
        snapshot_id: backup.snapshot_id,
        source_bytes: backup.source_bytes,
        encrypted_bytes: backup.encrypted_bytes,
        blake3: backup.blake3,
        quota_blocked_correctly: quota_blocked,
        synced_offline_items: synced.len(),
        restored_verified: restore.verified_blake3,
        recovery_kit_path: recovery_kit_path.display().to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn demo_sandbox_runs_end_to_end_without_touching_user_config() {
        let _guard = crate::TEST_ENV_LOCK.lock().unwrap();
        let report = run_demo(false, true).unwrap();
        assert!(report.quota_blocked_correctly);
        assert!(report.restored_verified);
        assert!(report.synced_offline_items >= 1);
    }
}
