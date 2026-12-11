use assert_cmd::Command;
use serde_json::Value;
use std::fs;
use std::os::unix::fs::PermissionsExt;

fn zkeep_cmd(cfg_path: &std::path::Path, state_dir: &std::path::Path) -> Command {
    let mut cmd = assert_cmd::cargo::cargo_bin_cmd!("zkeep");
    cmd.env("ZKEEP_CONFIG", cfg_path)
        .env("ZKEEP_STATE_DIR", state_dir)
        .arg("--config")
        .arg(cfg_path)
        .arg("--json");
    cmd
}

#[test]
fn end_to_end_pq_vault_backup_offline_usb_sync_and_restore() {
    let temp = tempfile::tempdir().unwrap();
    let cfg_path = temp.path().join("config.toml");
    let state_dir = temp.path().join("state");
    let cloud_dir = temp.path().join("cloud-mirror");
    let usb_mount = temp.path().join("usb-mount");
    let usb_vault = usb_mount.join("zkeep");
    let source_dir = temp.path().join("secrets");
    let restore_dir = temp.path().join("restored");

    fs::create_dir_all(&cloud_dir).unwrap();
    fs::create_dir_all(&source_dir).unwrap();
    let secret_doc = source_dir.join("grapheneos-avb-note.txt");
    fs::write(&secret_doc, b"AVB-ROOT-TEST-PAYLOAD-2026").unwrap();
    fs::set_permissions(&secret_doc, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(source_dir.join("ignore.tmp"), b"ephemeral").unwrap();

    // 1. Initialize config
    zkeep_cmd(&cfg_path, &state_dir)
        .arg("init")
        .assert()
        .success();

    // 2. Generate 2 independent Post-Quantum hybrid keys in RAM (/dev/shm)
    let key1_ram = tempfile::Builder::new()
        .prefix("zkeep-e2e-k1-")
        .tempfile_in("/dev/shm")
        .unwrap();
    let key2_ram = tempfile::Builder::new()
        .prefix("zkeep-e2e-k2-")
        .tempfile_in("/dev/shm")
        .unwrap();
    let k1_path = key1_ram.path().to_path_buf();
    let k2_path = key2_ram.path().to_path_buf();
    drop(key1_ram);
    drop(key2_ram);

    zkeep_cmd(&cfg_path, &state_dir)
        .args([
            "key",
            "gen-recovery",
            "--id",
            "key-primary-pq",
            "--label",
            "Primary PQ Key",
            "--write-ram",
        ])
        .arg(&k1_path)
        .assert()
        .success();

    zkeep_cmd(&cfg_path, &state_dir)
        .args([
            "key",
            "gen-recovery",
            "--id",
            "key-paper-pq",
            "--label",
            "Offline Paper PQ Key",
            "--write-ram",
        ])
        .arg(&k2_path)
        .assert()
        .success();

    // 3. Configure 1 online destination + 1 unplugged optional USB destination
    zkeep_cmd(&cfg_path, &state_dir)
        .args(["storage", "add-local", "--id", "cloud-local", "--path"])
        .arg(&cloud_dir)
        .assert()
        .success();

    zkeep_cmd(&cfg_path, &state_dir)
        .args([
            "storage",
            "add-local",
            "--id",
            "cold-usb",
            "--optional-when-unplugged",
            "--path",
        ])
        .arg(&usb_vault)
        .assert()
        .success();

    // 4. Add a `vault` profile targeting both keys and both storages
    zkeep_cmd(&cfg_path, &state_dir)
        .args([
            "profile",
            "add",
            "--id",
            "tier0",
            "--engine",
            "vault",
            "--keys",
            "key-primary-pq,key-paper-pq",
            "--storages",
            "cloud-local,cold-usb",
            "--paths",
        ])
        .arg(&source_dir)
        .args(["--excludes", "*.tmp"])
        .assert()
        .success();

    // 5. Run backup while `cold-usb` is unplugged -> uploads to `cloud-local` + queues `cold-usb`
    let backup_out = zkeep_cmd(&cfg_path, &state_dir)
        .args(["backup", "tier0"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let backup_json: Value = serde_json::from_slice(&backup_out).unwrap();
    assert_eq!(
        backup_json["uploaded_to"],
        serde_json::json!(["cloud-local"])
    );
    assert_eq!(
        backup_json["queued_offline"],
        serde_json::json!(["cold-usb"])
    );
    assert_eq!(
        backup_json["recovery_kit_pushed"],
        serde_json::json!(["cloud-local"])
    );

    // Verify RECOVERY.md was pushed to cloud-local
    assert!(cloud_dir.join("recovery-kit/tier0/RECOVERY.md").exists());
    assert!(cloud_dir.join("recovery-kit/tier0/recipients.txt").exists());

    // Check `zkeep status --json` shows pending_sync_count == 1
    let status_out = zkeep_cmd(&cfg_path, &state_dir)
        .arg("status")
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let status_json: Value = serde_json::from_slice(&status_out).unwrap();
    assert_eq!(status_json["pending_sync_count"], 1);

    // 6. Simulate plugging in `cold-usb` and running `zkeep sync`
    fs::create_dir_all(&usb_mount).unwrap();
    let sync_out = zkeep_cmd(&cfg_path, &state_dir)
        .arg("sync")
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let sync_json: Value = serde_json::from_slice(&sync_out).unwrap();
    assert_eq!(sync_json["synced_count"], 1);

    // 7. Restore using ONLY the 2nd key (`key-paper-pq`) and verify payload + exclusions
    let restore_out = zkeep_cmd(&cfg_path, &state_dir)
        .args(["restore", "tier0", "--to"])
        .arg(&restore_dir)
        .arg("--identity")
        .arg(&k2_path)
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let restore_json: Value = serde_json::from_slice(&restore_out).unwrap();
    assert_eq!(restore_json["verified_blake3"], true);

    // Locate restored file and verify exact bytes & excluded *.tmp absence
    let mut found_payload = None;
    for entry in walkdir::WalkDir::new(&restore_dir).into_iter().flatten() {
        let name = entry.file_name().to_string_lossy();
        assert_ne!(
            name, "ignore.tmp",
            "excluded *.tmp file must not be archived"
        );
        if name == "grapheneos-avb-note.txt" {
            found_payload = Some(fs::read(entry.path()).unwrap());
        }
    }
    assert_eq!(
        found_payload.as_deref(),
        Some(b"AVB-ROOT-TEST-PAYLOAD-2026".as_slice())
    );

    let _ = fs::remove_file(&k1_path);
    let _ = fs::remove_file(&k2_path);
}

#[test]
fn free_tier_quota_blocks_upload_before_exceeding_limit() {
    let temp = tempfile::tempdir().unwrap();
    let cfg_path = temp.path().join("config.toml");
    let state_dir = temp.path().join("state");
    let store_dir = temp.path().join("capped-store");
    let src_dir = temp.path().join("big-src");
    fs::create_dir_all(&store_dir).unwrap();
    fs::create_dir_all(&src_dir).unwrap();
    fs::write(src_dir.join("payload.bin"), vec![0xABu8; 8 * 1024]).unwrap();

    zkeep_cmd(&cfg_path, &state_dir)
        .arg("init")
        .assert()
        .success();

    let key_ram = tempfile::Builder::new()
        .prefix("zkeep-quota-k-")
        .tempfile_in("/dev/shm")
        .unwrap();
    let k_path = key_ram.path().to_path_buf();
    drop(key_ram);

    zkeep_cmd(&cfg_path, &state_dir)
        .args(["key", "gen-recovery", "--id", "k1", "--write-ram"])
        .arg(&k_path)
        .assert()
        .success();

    zkeep_cmd(&cfg_path, &state_dir)
        .args([
            "storage",
            "add-local",
            "--id",
            "capped",
            "--max-size",
            "1KB",
            "--path",
        ])
        .arg(&store_dir)
        .assert()
        .success();

    zkeep_cmd(&cfg_path, &state_dir)
        .args([
            "profile",
            "add",
            "--id",
            "p-cap",
            "--engine",
            "vault",
            "--keys",
            "k1",
            "--storages",
            "capped",
            "--paths",
        ])
        .arg(&src_dir)
        .assert()
        .success();

    // Backup MUST fail with quota exceeded because the PQ-encrypted archive is ~4.9 KB > 1 KB!
    let failed = zkeep_cmd(&cfg_path, &state_dir)
        .args(["backup", "p-cap"])
        .assert()
        .failure();
    let stderr = String::from_utf8_lossy(&failed.get_output().stderr);
    assert!(
        stderr.contains("free-tier quota exceeded"),
        "expected quota error, got: {stderr}"
    );

    // Raise quota via `zkeep storage set-quota capped --free-tier r2` -> now backup succeeds!
    zkeep_cmd(&cfg_path, &state_dir)
        .args(["storage", "set-quota", "capped", "--free-tier", "r2"])
        .assert()
        .success();

    zkeep_cmd(&cfg_path, &state_dir)
        .args(["backup", "p-cap"])
        .assert()
        .success();

    let _ = fs::remove_file(&k_path);
}

#[test]
fn ram_streamed_source_profile_backup_and_restore_roundtrip() {
    let temp = tempfile::tempdir().unwrap();
    let cfg_path = temp.path().join("config.toml");
    let state_dir = temp.path().join("state");
    let store_dir = temp.path().join("store");
    let restore_dir = temp.path().join("restore");
    fs::create_dir_all(&store_dir).unwrap();

    zkeep_cmd(&cfg_path, &state_dir)
        .arg("init")
        .assert()
        .success();

    let key_ram = tempfile::Builder::new()
        .prefix("zkeep-src-k-")
        .tempfile_in("/dev/shm")
        .unwrap();
    let k_path = key_ram.path().to_path_buf();
    drop(key_ram);

    zkeep_cmd(&cfg_path, &state_dir)
        .args(["key", "gen-recovery", "--id", "k1", "--write-ram"])
        .arg(&k_path)
        .assert()
        .success();

    zkeep_cmd(&cfg_path, &state_dir)
        .args(["storage", "add-local", "--id", "s1", "--path"])
        .arg(&store_dir)
        .assert()
        .success();

    zkeep_cmd(&cfg_path, &state_dir)
        .args([
            "profile",
            "add-source",
            "--id",
            "bw-sim",
            "--source",
            "command",
            "--cmd",
            "sh",
            "--cmd-arg",
            "-c",
            "--cmd-arg",
            "printf '{\"items\":[{\"name\":\"bank\"}]}'",
            "--output-name",
            "bitwarden-vault.json",
            "--keys",
            "k1",
            "--storages",
            "s1",
            "--keep-last",
            "5",
        ])
        .assert()
        .success();

    zkeep_cmd(&cfg_path, &state_dir)
        .args(["backup", "bw-sim"])
        .assert()
        .success();

    zkeep_cmd(&cfg_path, &state_dir)
        .args(["restore", "bw-sim", "--to"])
        .arg(&restore_dir)
        .arg("--identity")
        .arg(&k_path)
        .assert()
        .success();

    assert_eq!(
        fs::read_to_string(restore_dir.join("bitwarden-vault.json")).unwrap(),
        "{\"items\":[{\"name\":\"bank\"}]}"
    );

    let _ = fs::remove_file(&k_path);
}

#[test]
fn demo_and_dynamic_completions_and_secrets_e2e() {
    let temp = tempfile::tempdir().unwrap();
    let cfg_path = temp.path().join("config.toml");
    let state_dir = temp.path().join("state");

    // 1. Live demo command runs cleanly and never touches cfg_path
    let demo_out = zkeep_cmd(&cfg_path, &state_dir)
        .args(["demo"])
        .assert()
        .success();
    let demo_json: serde_json::Value =
        serde_json::from_slice(&demo_out.get_output().stdout).unwrap();
    assert_eq!(demo_json["quota_blocked_correctly"], true);
    assert_eq!(demo_json["restored_verified"], true);
    assert!(
        !cfg_path.exists(),
        "demo must never create or modify user config"
    );

    // 2. Dynamic completions generate valid shell hook for zsh/bash/fish
    for shell in ["zsh", "bash", "fish"] {
        let out = zkeep_cmd(&cfg_path, &state_dir)
            .env("COMPLETE", shell)
            .assert()
            .success();
        let text = String::from_utf8_lossy(&out.get_output().stdout);
        assert!(
            text.contains("zkeep"),
            "expected {shell} dynamic completion output to reference zkeep"
        );
    }

    // 3. Encrypted local secrets.age via `secret set --stdin`
    let key_ram = tempfile::Builder::new()
        .prefix("zkeep-sec-k-")
        .tempfile_in("/dev/shm")
        .unwrap();
    let k_path = key_ram.path().to_path_buf();
    drop(key_ram);

    zkeep_cmd(&cfg_path, &state_dir)
        .args(["add", "recovery", "paper", "--write-ram"])
        .arg(&k_path)
        .assert()
        .success();

    zkeep_cmd(&cfg_path, &state_dir)
        .args(["secret", "set", "r2/access_key", "--stdin"])
        .write_stdin("my-secret-access-key-001\n")
        .assert()
        .success();

    let secrets_age = temp.path().join("secrets.age");
    let raw_cipher = fs::read(&secrets_age).unwrap();
    assert!(
        !raw_cipher
            .windows("my-secret-access-key-001".len())
            .any(|w| w == b"my-secret-access-key-001"),
        "secrets.age must never contain plaintext!"
    );

    let ls_out = zkeep_cmd(&cfg_path, &state_dir)
        .args(["secret", "ls"])
        .assert()
        .success();
    let ls_json: serde_json::Value = serde_json::from_slice(&ls_out.get_output().stdout).unwrap();
    assert_eq!(ls_json[0]["name"], "r2/access_key");
    assert_eq!(ls_json[0]["backend"], "secrets.age");

    let _ = fs::remove_file(&k_path);
}
