use crate::completions::{self, ShellKind};
use crate::config::{
    Config, KeyConfig, ProfileConfig, SourceConfig, StorageConfig, format_decimal_bytes,
    parse_byte_size,
};
use crate::doctor::{self, CheckSeverity};
use crate::error::{Result, ZkeepError};
use crate::secrets;
use crate::types::{EngineKind, KeyKind, SourceKind, StorageKind};
use crate::{hardware, keys, storage};
use clap::{Args, Subcommand, ValueEnum};
use clap_complete::engine::ArgValueCompleter;
use console::style;
use serde::Serialize;
use std::io::{self, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

#[derive(Debug, Subcommand)]
pub enum AddCommands {
    /// Add a Cloudflare R2 S3 storage (auto EU/global endpoint + 9.5 GB free-tier hard cap)
    R2 {
        /// Storage ID (default: r2)
        #[arg(long, default_value = "r2")]
        id: String,
        /// R2 bucket name
        #[arg(long)]
        bucket: String,
        /// Cloudflare Account ID (used to build the R2 S3 endpoint automatically)
        #[arg(long, value_name = "ACCOUNT_ID")]
        account_id: Option<String>,
        /// Custom S3 endpoint URL (overrides --account-id)
        #[arg(long)]
        endpoint: Option<String>,
        /// Use EU jurisdiction endpoint (`<account_id>.eu.r2.cloudflarestorage.com`)
        #[arg(long)]
        eu: bool,
        /// Optional bucket key prefix
        #[arg(long)]
        prefix: Option<String>,
        /// Hard client-side cap (default: 9.5GB; pass `off` to disable)
        #[arg(long, default_value = "9.5GB")]
        cap: String,
    },

    /// Add a Backblaze B2 S3-compatible storage (auto endpoint + 9.5 GB free-tier hard cap)
    B2 {
        /// Storage ID (default: b2)
        #[arg(long, default_value = "b2")]
        id: String,
        /// Backblaze B2 bucket name
        #[arg(long)]
        bucket: String,
        /// Backblaze region (e.g. eu-central-003, us-west-004)
        #[arg(long)]
        region: String,
        /// Custom S3 endpoint URL (overrides https://s3.<region>.backblazeb2.com)
        #[arg(long)]
        endpoint: Option<String>,
        /// Optional bucket key prefix
        #[arg(long)]
        prefix: Option<String>,
        /// Hard client-side cap (default: 9.5GB; pass `off` to disable)
        #[arg(long, default_value = "9.5GB")]
        cap: String,
    },

    /// Add an Oracle Cloud Free Tier S3 storage (19 GB hard cap)
    Oci {
        #[arg(long, default_value = "oci")]
        id: String,
        #[arg(long)]
        bucket: String,
        #[arg(long)]
        endpoint: String,
        #[arg(long)]
        region: String,
        #[arg(long)]
        prefix: Option<String>,
        #[arg(long, default_value = "19GB")]
        cap: String,
    },

    /// Add any S3-compatible object storage (AWS S3, MinIO, Wasabi, Scaleway, Hetzner, Storj...)
    S3 {
        #[arg(long)]
        id: String,
        #[arg(long)]
        bucket: String,
        #[arg(long)]
        endpoint: Option<String>,
        #[arg(long)]
        region: Option<String>,
        #[arg(long)]
        prefix: Option<String>,
        #[arg(long)]
        cap: Option<String>,
    },

    /// Add a Google Drive storage via rclone (e.g. `zkeep add gdrive gdrive:ZeroKnowledge/zkeep`)
    Gdrive {
        /// rclone remote spec (e.g. gdrive:ZeroKnowledge/zkeep)
        remote: String,
        /// Storage ID (default: gdrive)
        #[arg(long, default_value = "gdrive")]
        id: String,
        #[arg(long)]
        cap: Option<String>,
    },

    /// Add any rclone remote (OneDrive, Dropbox, Mega, Proton Drive, WebDAV, etc.)
    Rclone {
        /// Storage ID
        id: String,
        /// rclone remote spec (e.g. proton:Backups/zkeep)
        remote: String,
        #[arg(long)]
        cap: Option<String>,
    },

    /// Add an external USB/cold drive (automatically marked optional when unplugged -> offline queue)
    Usb {
        /// Mount directory path (e.g. /run/media/user/COLD-USB/zkeep)
        path: String,
        /// Storage ID (default: usb)
        #[arg(long, default_value = "usb")]
        id: String,
    },

    /// Add a local directory or NAS mount storage
    Dir {
        /// Storage ID
        id: String,
        /// Directory path
        path: String,
        /// Queue uploads locally when unmounted instead of failing
        #[arg(long)]
        optional_when_unplugged: bool,
        #[arg(long)]
        cap: Option<String>,
    },

    /// Add an SFTP/SSH storage destination
    Sftp {
        #[arg(long)]
        id: String,
        #[arg(long)]
        host: String,
        #[arg(long, default_value_t = 22)]
        port: u16,
        #[arg(long)]
        user: String,
        #[arg(long)]
        path: String,
        #[arg(long)]
        key_path: Option<String>,
        #[arg(long)]
        cap: Option<String>,
    },

    /// Enroll a YubiKey / FIDO2 hardware key (Post-Quantum ML-KEM-768 + X25519 by default)
    #[command(alias = "fido2")]
    Yubikey {
        /// Key ID (e.g. bio, 5nfc, yk-main)
        id: String,
        /// Human-readable label
        #[arg(long)]
        label: Option<String>,
        /// Use classic X25519 instead of Post-Quantum hybrid
        #[arg(long)]
        classic: bool,
        /// Optional USB VID:PID match (e.g. 1050:0402)
        #[arg(long)]
        usb_match: Option<String>,
        /// Optional YubiKey serial number
        #[arg(long)]
        serial: Option<u32>,
    },

    /// Enroll a YubiKey PIV hardware slot (`age-plugin-yubikey`)
    Piv {
        id: String,
        #[arg(long)]
        label: Option<String>,
        #[arg(long)]
        serial: Option<u32>,
    },

    /// Enroll this machine's TPM 2.0 chip (`age-plugin-tpm`, enables zero-touch `secrets.age` unlock)
    Tpm {
        #[arg(default_value = "tpm")]
        id: String,
        #[arg(long)]
        label: Option<String>,
    },

    /// Enroll a Tillitis TKey stateless RISC-V USB security token (`age-plugin-tkey`)
    Tkey {
        #[arg(default_value = "tkey")]
        id: String,
        #[arg(long)]
        label: Option<String>,
    },

    /// Generate an offline Post-Quantum recovery key in RAM (never writes secret to config)
    Recovery {
        #[arg(default_value = "recovery")]
        id: String,
        #[arg(long)]
        label: Option<String>,
        #[arg(long)]
        classic: bool,
        /// Write offline secret strictly to a `/dev/shm` RAM file for immediate printing/engraving
        #[arg(long, value_name = "PATH")]
        write_ram: Option<PathBuf>,
    },

    /// Add an existing public `age1pq1...`, `age1...`, or `ssh-...` recipient key
    Age {
        id: String,
        recipient: String,
        #[arg(long)]
        label: Option<String>,
        #[arg(long)]
        identity_file: Option<String>,
    },

    /// Add a files/folders backup profile (defaults to ALL configured keys & storages)
    Files(AddFilesArgs),

    /// Add a Bitwarden / Vaultwarden password vault backup (pure-Rust native by default, RAM-only)
    Bitwarden {
        /// Profile ID (default: bitwarden)
        #[arg(long, default_value = "bitwarden")]
        id: String,
        /// Server region or URL: `eu`, `us`, or self-hosted `https://bw.example.com`
        #[arg(long, default_value = "eu")]
        server: String,
        /// Account email (optional; auto-read from Bitwarden `/sync` profile)
        #[arg(long)]
        email: Option<String>,
        /// Use external `bw` CLI instead of pure-Rust native Bitwarden sync & decryption
        #[arg(long)]
        via_bw: bool,
        /// Also export attachments in RAM (when using `--via-bw`)
        #[arg(long)]
        include_attachments: bool,
        /// Specific key IDs (defaults to all enrolled keys)
        #[arg(long, value_delimiter = ',', add = ArgValueCompleter::new(completions::complete_keys))]
        keys: Vec<String>,
        /// Specific storage IDs (defaults to all configured storages)
        #[arg(long, value_delimiter = ',', add = ArgValueCompleter::new(completions::complete_storages))]
        storages: Vec<String>,
        #[arg(long, default_value_t = 10)]
        keep_last: usize,
    },

    /// Add a KeePass `.kdbx` (v3/v4) backup profile (100% pure-Rust reader, RAM-only)
    Keepass {
        /// Path to the `.kdbx` database file
        kdbx: String,
        /// Profile ID (default: keepass)
        #[arg(long, default_value = "keepass")]
        id: String,
        /// Optional KeePass keyfile path
        #[arg(long)]
        keyfile: Option<String>,
        /// Export binary entry attachments into RAM too
        #[arg(long)]
        include_attachments: bool,
        #[arg(long, value_delimiter = ',', add = ArgValueCompleter::new(completions::complete_keys))]
        keys: Vec<String>,
        #[arg(long, value_delimiter = ',', add = ArgValueCompleter::new(completions::complete_storages))]
        storages: Vec<String>,
        #[arg(long, default_value_t = 10)]
        keep_last: usize,
    },

    /// Add a Unix `pass` password-store backup profile (RAM-only re-encryption under PQ keys)
    Pass {
        /// Profile ID (default: pass)
        #[arg(long, default_value = "pass")]
        id: String,
        /// Password store directory (defaults to $PASSWORD_STORE_DIR or ~/.password-store)
        #[arg(long)]
        store_dir: Option<String>,
        /// Archive raw .gpg files instead of decrypting entries into RAM JSON
        #[arg(long)]
        raw: bool,
        #[arg(long, value_delimiter = ',', add = ArgValueCompleter::new(completions::complete_keys))]
        keys: Vec<String>,
        #[arg(long, value_delimiter = ',', add = ArgValueCompleter::new(completions::complete_storages))]
        storages: Vec<String>,
        #[arg(long, default_value_t = 10)]
        keep_last: usize,
    },

    /// Add a `gopass` password-store backup profile (RAM-only re-encryption under PQ keys)
    Gopass {
        #[arg(long, default_value = "gopass")]
        id: String,
        #[arg(long)]
        raw: bool,
        #[arg(long, value_delimiter = ',', add = ArgValueCompleter::new(completions::complete_keys))]
        keys: Vec<String>,
        #[arg(long, value_delimiter = ',', add = ArgValueCompleter::new(completions::complete_storages))]
        storages: Vec<String>,
        #[arg(long, default_value_t = 10)]
        keep_last: usize,
    },

    /// Add a 1Password backup profile (via official `op` CLI into `/dev/shm` RAM)
    #[command(name = "1password", alias = "op")]
    OnePassword {
        #[arg(long, default_value = "1password")]
        id: String,
        #[arg(long)]
        account: Option<String>,
        #[arg(long)]
        vault: Option<String>,
        #[arg(long, value_delimiter = ',', add = ArgValueCompleter::new(completions::complete_keys))]
        keys: Vec<String>,
        #[arg(long, value_delimiter = ',', add = ArgValueCompleter::new(completions::complete_storages))]
        storages: Vec<String>,
        #[arg(long, default_value_t = 10)]
        keep_last: usize,
    },

    /// Add a custom stdout-streaming command vault (e.g. `pg_dump`, custom exporter)
    Cmd {
        /// Profile ID
        id: String,
        /// Filename inside the encrypted archive
        #[arg(long, default_value = "export.bin")]
        output_name: String,
        #[arg(long, value_delimiter = ',', add = ArgValueCompleter::new(completions::complete_keys))]
        keys: Vec<String>,
        #[arg(long, value_delimiter = ',', add = ArgValueCompleter::new(completions::complete_storages))]
        storages: Vec<String>,
        #[arg(long, default_value_t = 10)]
        keep_last: usize,
        /// Command and arguments to execute (after `--`)
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
}

#[derive(Debug, Args)]
pub struct AddFilesArgs {
    /// Profile ID (e.g. dotfiles, photos, graphene-keys)
    pub id: String,
    /// One or more files or directories to back up
    #[arg(required = true)]
    pub paths: Vec<String>,
    /// Use deduplicating `restic` engine (recommended for large folders/photos/games)
    #[arg(long)]
    pub dedup: bool,
    /// Specific key IDs (defaults to all enrolled keys)
    #[arg(long, value_delimiter = ',', add = ArgValueCompleter::new(completions::complete_keys))]
    pub keys: Vec<String>,
    /// Specific storage IDs (defaults to all configured storages)
    #[arg(long, value_delimiter = ',', add = ArgValueCompleter::new(completions::complete_storages))]
    pub storages: Vec<String>,
    /// Glob patterns or directory names to exclude
    #[arg(long, value_delimiter = ',')]
    pub excludes: Vec<String>,
    #[arg(long, default_value = "")]
    pub description: String,
    #[arg(long)]
    pub keep_last: Option<usize>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ListTarget {
    All,
    Keys,
    Storages,
    Profiles,
    Secrets,
}

#[derive(Debug, Subcommand)]
pub enum SecretCommands {
    /// Encrypt and store a secret in `secrets.age` (masked TTY prompt or `--stdin`), or register `--cmd`
    Set {
        /// Secret name (e.g. r2/access_key, r2/secret_key, bitwarden/client_id)
        #[arg(add = ArgValueCompleter::new(completions::complete_secrets))]
        name: String,
        /// Read secret value from stdin (for non-interactive scripts; never pass secrets on argv!)
        #[arg(long)]
        stdin: bool,
        /// Override age identity file when re-encrypting an existing `secrets.age`
        #[arg(long, value_name = "FILE")]
        identity: Option<PathBuf>,
        /// Register an external command provider instead of storing in `secrets.age` (after `--`, no shell)
        #[arg(long = "cmd", num_args = 1.., allow_hyphen_values = true, conflicts_with = "stdin")]
        cmd: Vec<String>,
    },

    /// List configured secret names and their backend (`secrets.age` or `cmd`) — never shows values
    #[command(alias = "list")]
    Ls,

    /// Remove a secret from `secrets.age` and/or `[secret_cmds]`
    #[command(alias = "remove")]
    Rm {
        #[arg(add = ArgValueCompleter::new(completions::complete_secrets))]
        name: String,
        #[arg(long, value_name = "FILE")]
        identity: Option<PathBuf>,
    },
}

// ============================================================================
// Handlers
// ============================================================================

fn print_json<T: Serialize>(value: &T) -> Result<()> {
    println!("{}", serde_json::to_string_pretty(value)?);
    Ok(())
}

fn parse_optional_cap(raw: Option<&str>) -> Result<Option<u64>> {
    let Some(s) = raw else {
        return Ok(None);
    };
    let t = s.trim();
    if t.is_empty()
        || t.eq_ignore_ascii_case("off")
        || t.eq_ignore_ascii_case("none")
        || t.eq_ignore_ascii_case("unlimited")
    {
        return Ok(None);
    }
    Ok(Some(parse_byte_size(t)?))
}

fn resolve_explicit_keys(cfg: &Config, requested: Vec<String>) -> Result<Vec<String>> {
    let keys = if requested.is_empty() {
        cfg.keys.iter().map(|k| k.id.clone()).collect()
    } else {
        requested
    };
    if keys.is_empty() {
        return Err(ZkeepError::Config(
            "no keys enrolled yet — run `zkeep setup` or `zkeep add yubikey` / `zkeep add recovery` first".into(),
        ));
    }
    for k in &keys {
        cfg.find_key(k)?;
    }
    Ok(keys)
}

fn resolve_explicit_storages(cfg: &Config, requested: Vec<String>) -> Result<Vec<String>> {
    let storages = if requested.is_empty() {
        cfg.storages.iter().map(|s| s.id.clone()).collect()
    } else {
        requested
    };
    if storages.is_empty() {
        return Err(ZkeepError::Config(
            "no storages configured yet — run `zkeep add r2`, `zkeep add gdrive`, or `zkeep add usb` first".into(),
        ));
    }
    for s in &storages {
        cfg.find_storage(s)?;
    }
    Ok(storages)
}

fn insert_storage(
    config_path: &Path,
    sc: StorageConfig,
    json: bool,
    next_hint: Option<&str>,
) -> Result<()> {
    let mut cfg = Config::load_from(config_path)?;
    if cfg.storages.iter().any(|s| s.id == sc.id) {
        return Err(ZkeepError::Config(format!(
            "storage '{}' already exists (remove it first with `zkeep rm {}`)",
            sc.id, sc.id
        )));
    }
    let id = sc.id.clone();
    let cap_str = sc.max_storage_bytes.map(format_decimal_bytes);
    cfg.storages.push(sc.clone());
    cfg.save_to(config_path)?;

    if json {
        return print_json(&sc);
    }

    let cap_note = cap_str
        .map(|c| format!(" {}", style(format!("[hard cap: {c}]")).yellow()))
        .unwrap_or_default();
    println!(
        "{} Added storage {}{}",
        style("✓").green().bold(),
        style(&id).cyan().bold(),
        cap_note
    );
    if let Some(hint) = next_hint {
        println!("  {}", style(hint).dim());
    }
    Ok(())
}

fn insert_profile(
    config_path: &Path,
    profile: ProfileConfig,
    json: bool,
    next_hint: Option<&str>,
) -> Result<()> {
    let mut cfg = Config::load_from(config_path)?;
    if cfg.profiles.iter().any(|p| p.id == profile.id) {
        return Err(ZkeepError::Config(format!(
            "profile '{}' already exists (remove it first with `zkeep rm {}`)",
            profile.id, profile.id
        )));
    }
    let id = profile.id.clone();
    let key_count = profile.keys.len();
    let storage_count = profile.storages.len();
    let has_recovery = cfg.keys.iter().any(|k| {
        profile.keys.contains(&k.id)
            && matches!(k.kind, KeyKind::AgePqOffline | KeyKind::AgeClassicOffline)
    });
    cfg.profiles.push(profile.clone());
    cfg.save_to(config_path)?;

    if json {
        return print_json(&profile);
    }

    println!(
        "{} Added profile {} ({} key(s), {} storage(s))",
        style("✓").green().bold(),
        style(&id).cyan().bold(),
        key_count,
        storage_count
    );
    if !has_recovery {
        println!(
            "  {} No offline recovery key in this profile — consider `zkeep add recovery`",
            style("!").yellow().bold()
        );
    }
    if storage_count < 2 {
        println!(
            "  {} Only 1 storage destination — add a second for redundancy (`zkeep add r2|b2|usb`)",
            style("!").yellow().bold()
        );
    }
    if let Some(hint) = next_hint {
        println!("  {}", style(hint).dim());
    }
    Ok(())
}

pub fn cmd_add(config_path: &Path, command: AddCommands, json: bool) -> Result<()> {
    match command {
        AddCommands::R2 {
            id,
            bucket,
            account_id,
            endpoint,
            eu,
            prefix,
            cap,
        } => {
            let resolved_endpoint = match (endpoint, account_id) {
                (Some(ep), _) => ep,
                (None, Some(acc)) => {
                    let sub = if eu { ".eu" } else { "" };
                    format!("https://{acc}{sub}.r2.cloudflarestorage.com")
                }
                (None, None) => {
                    return Err(ZkeepError::Config(
                        "Cloudflare R2 requires `--account-id <ID>` or `--endpoint <URL>`".into(),
                    ));
                }
            };
            let mut sc = StorageConfig::new(&id, StorageKind::S3);
            sc.s3_endpoint = Some(resolved_endpoint);
            sc.s3_region = Some("auto".into());
            sc.s3_bucket = Some(bucket);
            sc.s3_prefix = prefix;
            sc.s3_access_key_secret = Some(format!("{id}/access_key"));
            sc.s3_secret_key_secret = Some(format!("{id}/secret_key"));
            sc.s3_access_key_env = Some("R2_ACCESS_KEY_ID".into());
            sc.s3_secret_key_env = Some("R2_SECRET_ACCESS_KEY".into());
            sc.max_storage_bytes = parse_optional_cap(Some(&cap))?;
            let hint = format!(
                "Store credentials encrypted in secrets.age:\n    zkeep secret set {id}/access_key\n    zkeep secret set {id}/secret_key\n  Note: client-side cap protects storage volume, not provider API/egress requests."
            );
            insert_storage(config_path, sc, json, Some(&hint))
        }
        AddCommands::B2 {
            id,
            bucket,
            region,
            endpoint,
            prefix,
            cap,
        } => {
            let resolved_endpoint =
                endpoint.unwrap_or_else(|| format!("https://s3.{region}.backblazeb2.com"));
            let mut sc = StorageConfig::new(&id, StorageKind::S3);
            sc.s3_endpoint = Some(resolved_endpoint);
            sc.s3_region = Some(region);
            sc.s3_bucket = Some(bucket);
            sc.s3_prefix = prefix;
            sc.s3_access_key_secret = Some(format!("{id}/access_key"));
            sc.s3_secret_key_secret = Some(format!("{id}/secret_key"));
            sc.s3_access_key_env = Some("B2_KEY_ID".into());
            sc.s3_secret_key_env = Some("B2_APP_KEY".into());
            sc.max_storage_bytes = parse_optional_cap(Some(&cap))?;
            let hint = format!(
                "Store credentials encrypted in secrets.age:\n    zkeep secret set {id}/access_key\n    zkeep secret set {id}/secret_key"
            );
            insert_storage(config_path, sc, json, Some(&hint))
        }
        AddCommands::Oci {
            id,
            bucket,
            endpoint,
            region,
            prefix,
            cap,
        } => {
            let mut sc = StorageConfig::new(&id, StorageKind::S3);
            sc.s3_endpoint = Some(endpoint);
            sc.s3_region = Some(region);
            sc.s3_bucket = Some(bucket);
            sc.s3_prefix = prefix;
            sc.s3_access_key_secret = Some(format!("{id}/access_key"));
            sc.s3_secret_key_secret = Some(format!("{id}/secret_key"));
            sc.max_storage_bytes = parse_optional_cap(Some(&cap))?;
            let hint = format!(
                "Store credentials encrypted in secrets.age:\n    zkeep secret set {id}/access_key\n    zkeep secret set {id}/secret_key"
            );
            insert_storage(config_path, sc, json, Some(&hint))
        }
        AddCommands::S3 {
            id,
            bucket,
            endpoint,
            region,
            prefix,
            cap,
        } => {
            let mut sc = StorageConfig::new(&id, StorageKind::S3);
            sc.s3_endpoint = endpoint;
            sc.s3_region = region;
            sc.s3_bucket = Some(bucket);
            sc.s3_prefix = prefix;
            sc.s3_access_key_secret = Some(format!("{id}/access_key"));
            sc.s3_secret_key_secret = Some(format!("{id}/secret_key"));
            sc.max_storage_bytes = parse_optional_cap(cap.as_deref())?;
            let hint = format!(
                "Store credentials encrypted in secrets.age:\n    zkeep secret set {id}/access_key\n    zkeep secret set {id}/secret_key"
            );
            insert_storage(config_path, sc, json, Some(&hint))
        }
        AddCommands::Gdrive { remote, id, cap } => {
            let mut sc = StorageConfig::new(&id, StorageKind::Rclone);
            sc.remote = Some(remote);
            sc.max_storage_bytes = parse_optional_cap(cap.as_deref())?;
            insert_storage(
                config_path,
                sc,
                json,
                Some("Verify connectivity with `zkeep doctor`"),
            )
        }
        AddCommands::Rclone { id, remote, cap } => {
            let mut sc = StorageConfig::new(&id, StorageKind::Rclone);
            sc.remote = Some(remote);
            sc.max_storage_bytes = parse_optional_cap(cap.as_deref())?;
            insert_storage(config_path, sc, json, None)
        }
        AddCommands::Usb { path, id } => {
            let mut sc = StorageConfig::new(&id, StorageKind::Local);
            sc.optional_when_unplugged = true;
            sc.path = Some(path);
            insert_storage(
                config_path,
                sc,
                json,
                Some(
                    "Offline queue enabled automatically: backups queue locally when USB is unplugged and flush on `zkeep sync`.",
                ),
            )
        }
        AddCommands::Dir {
            id,
            path,
            optional_when_unplugged,
            cap,
        } => {
            let mut sc = StorageConfig::new(&id, StorageKind::Local);
            sc.optional_when_unplugged = optional_when_unplugged;
            sc.path = Some(path);
            sc.max_storage_bytes = parse_optional_cap(cap.as_deref())?;
            insert_storage(config_path, sc, json, None)
        }
        AddCommands::Sftp {
            id,
            host,
            port,
            user,
            path,
            key_path,
            cap,
        } => {
            let mut sc = StorageConfig::new(&id, StorageKind::Sftp);
            sc.sftp_host = Some(host);
            sc.sftp_port = Some(port);
            sc.sftp_user = Some(user);
            sc.sftp_path = Some(path);
            sc.sftp_key_path = key_path;
            sc.sftp_password_secret = Some(format!("{id}/password"));
            sc.max_storage_bytes = parse_optional_cap(cap.as_deref())?;
            insert_storage(config_path, sc, json, None)
        }
        AddCommands::Yubikey {
            id,
            label,
            classic,
            usb_match,
            serial,
        } => enroll_hw_key(
            config_path,
            id,
            KeyKind::Fido2Hmac,
            label,
            !classic,
            usb_match,
            serial,
            json,
        ),
        AddCommands::Piv { id, label, serial } => enroll_hw_key(
            config_path,
            id,
            KeyKind::YubikeyPiv,
            label,
            false,
            None,
            serial,
            json,
        ),
        AddCommands::Tpm { id, label } => enroll_hw_key(
            config_path,
            id,
            KeyKind::Tpm2,
            label,
            false,
            None,
            None,
            json,
        ),
        AddCommands::Tkey { id, label } => enroll_hw_key(
            config_path,
            id,
            KeyKind::Tkey,
            label,
            false,
            None,
            None,
            json,
        ),
        AddCommands::Recovery {
            id,
            label,
            classic,
            write_ram,
        } => {
            let mut cfg = Config::load_from(config_path)?;
            if cfg.keys.iter().any(|k| k.id == id) {
                return Err(ZkeepError::Config(format!("key '{id}' already exists")));
            }
            if json && write_ram.is_none() {
                return Err(ZkeepError::Config(
                    "refusing to emit offline recovery secret in --json; pass --write-ram /dev/shm/recovery.key"
                        .into(),
                ));
            }
            let generated = keys::generate_offline_key(!classic)?;
            let kc = KeyConfig {
                id: id.clone(),
                label: label.unwrap_or_else(|| {
                    if !classic {
                        "Offline Post-Quantum Recovery Key".into()
                    } else {
                        "Offline Classic Recovery Key".into()
                    }
                }),
                kind: if !classic {
                    KeyKind::AgePqOffline
                } else {
                    KeyKind::AgeClassicOffline
                },
                recipient: generated.public_recipient.clone(),
                identity_file: None,
                usb_match: None,
                serial: None,
            };
            cfg.keys.push(kc.clone());
            cfg.save_to(config_path)?;

            if let Some(ram_path) = &write_ram {
                let s = ram_path.to_string_lossy();
                if !s.starts_with("/dev/shm/") {
                    return Err(ZkeepError::Config(
                        "--write-ram must point strictly inside /dev/shm/ (RAM only)".into(),
                    ));
                }
                crate::sources::write_ram_file(
                    ram_path,
                    format!("{}\n", generated.secret_key.as_str()).as_bytes(),
                )?;
            }

            if json {
                return print_json(&kc);
            }

            println!(
                "{} Generated offline recovery key {} ({})",
                style("✓").green().bold(),
                style(&id).cyan().bold(),
                if !classic {
                    "ML-KEM-768 + X25519 PQ"
                } else {
                    "X25519"
                }
            );
            println!("  Public recipient saved to config (secret NOT stored on disk).");
            if let Some(ram_path) = &write_ram {
                println!(
                    "  Secret written to RAM: {} — print/engrave it, then `shred -u {}`!",
                    style(ram_path.display()).yellow(),
                    ram_path.display()
                );
            } else {
                println!(
                    "\n{}\n{}\n{}",
                    style("--- COPY TO SEALED PAPER / STEEL PLATE (SHOWN ONCE) ---")
                        .yellow()
                        .bold(),
                    generated.secret_key.as_str(),
                    style("--------------------------------------------------------")
                        .yellow()
                        .bold()
                );
            }
            Ok(())
        }
        AddCommands::Age {
            id,
            recipient,
            label,
            identity_file,
        } => {
            let mut cfg = Config::load_from(config_path)?;
            if cfg.keys.iter().any(|k| k.id == id) {
                return Err(ZkeepError::Config(format!("key '{id}' already exists")));
            }
            let kind = if recipient.starts_with("age1pq1") {
                KeyKind::AgePqOffline
            } else if recipient.starts_with("ssh-") {
                KeyKind::Ssh
            } else {
                KeyKind::AgeClassicOffline
            };
            let kc = KeyConfig {
                id: id.clone(),
                label: label.unwrap_or_else(|| id.clone()),
                kind,
                recipient,
                identity_file,
                usb_match: None,
                serial: None,
            };
            cfg.keys.push(kc.clone());
            cfg.save_to(config_path)?;
            if json {
                return print_json(&kc);
            }
            println!(
                "{} Added recipient key {}",
                style("✓").green().bold(),
                style(&id).cyan().bold()
            );
            Ok(())
        }
        AddCommands::Files(args) => {
            let cfg = Config::load_from(config_path)?;
            let keys = resolve_explicit_keys(&cfg, args.keys)?;
            let storages = resolve_explicit_storages(&cfg, args.storages)?;
            let engine = if args.dedup {
                EngineKind::Restic
            } else {
                EngineKind::Vault
            };
            let profile = ProfileConfig {
                id: args.id,
                description: args.description,
                engine,
                keys,
                storages,
                paths: args.paths,
                excludes: args.excludes,
                compression_level: Some(3),
                retention_keep_last: args.keep_last,
                source: None,
            };
            let hint = format!("Run your first backup with `zkeep backup {}`", profile.id);
            insert_profile(config_path, profile, json, Some(&hint))
        }
        AddCommands::Bitwarden {
            id,
            server,
            email,
            via_bw,
            include_attachments,
            keys,
            storages,
            keep_last,
        } => {
            let cfg = Config::load_from(config_path)?;
            let keys = resolve_explicit_keys(&cfg, keys)?;
            let storages = resolve_explicit_storages(&cfg, storages)?;
            let mut src = SourceConfig::new(SourceKind::Bitwarden);
            src.server_url = Some(server);
            src.email = email;
            src.via_cli = via_bw;
            src.include_attachments = include_attachments;
            src.secret_prefix = Some(id.clone());
            let profile = ProfileConfig {
                id: id.clone(),
                description: if via_bw {
                    "Bitwarden CLI RAM-streamed PQ vault".into()
                } else {
                    "Bitwarden pure-Rust native RAM-streamed PQ vault".into()
                },
                engine: EngineKind::Vault,
                keys,
                storages,
                paths: Vec::new(),
                excludes: Vec::new(),
                compression_level: Some(3),
                retention_keep_last: Some(keep_last),
                source: Some(src),
            };
            let hint = if via_bw {
                format!("Run `bw login` once, then `zkeep backup {id}`")
            } else {
                format!(
                    "Pure-Rust Bitwarden sync enabled! Store your Personal API Key in secrets.age:\n    zkeep secret set {id}/client_id\n    zkeep secret set {id}/client_secret\n  Then run `zkeep backup {id}`."
                )
            };
            insert_profile(config_path, profile, json, Some(&hint))
        }
        AddCommands::Keepass {
            kdbx,
            id,
            keyfile,
            include_attachments,
            keys,
            storages,
            keep_last,
        } => {
            let cfg = Config::load_from(config_path)?;
            let keys = resolve_explicit_keys(&cfg, keys)?;
            let storages = resolve_explicit_storages(&cfg, storages)?;
            let mut src = SourceConfig::new(SourceKind::Keepass);
            src.kdbx_path = Some(kdbx);
            src.keyfile_path = keyfile;
            src.include_attachments = include_attachments;
            src.secret_prefix = Some(id.clone());
            let profile = ProfileConfig {
                id: id.clone(),
                description: "KeePass pure-Rust KDBX RAM-streamed PQ vault".into(),
                engine: EngineKind::Vault,
                keys,
                storages,
                paths: Vec::new(),
                excludes: Vec::new(),
                compression_level: Some(3),
                retention_keep_last: Some(keep_last),
                source: Some(src),
            };
            let hint = format!(
                "Run `zkeep backup {id}` (prompts for KDBX password, or store it via `zkeep secret set {id}/password`)."
            );
            insert_profile(config_path, profile, json, Some(&hint))
        }
        AddCommands::Pass {
            id,
            store_dir,
            raw,
            keys,
            storages,
            keep_last,
        } => {
            let cfg = Config::load_from(config_path)?;
            let keys = resolve_explicit_keys(&cfg, keys)?;
            let storages = resolve_explicit_storages(&cfg, storages)?;
            let mut src = SourceConfig::new(SourceKind::Pass);
            src.store_dir = store_dir;
            src.decrypt_entries = !raw;
            let profile = ProfileConfig {
                id: id.clone(),
                description: "Unix pass RAM-streamed PQ vault".into(),
                engine: EngineKind::Vault,
                keys,
                storages,
                paths: Vec::new(),
                excludes: Vec::new(),
                compression_level: Some(3),
                retention_keep_last: Some(keep_last),
                source: Some(src),
            };
            insert_profile(
                config_path,
                profile,
                json,
                Some(&format!("Run `zkeep backup {id}`")),
            )
        }
        AddCommands::Gopass {
            id,
            raw,
            keys,
            storages,
            keep_last,
        } => {
            let cfg = Config::load_from(config_path)?;
            let keys = resolve_explicit_keys(&cfg, keys)?;
            let storages = resolve_explicit_storages(&cfg, storages)?;
            let mut src = SourceConfig::new(SourceKind::Gopass);
            src.decrypt_entries = !raw;
            let profile = ProfileConfig {
                id: id.clone(),
                description: "gopass RAM-streamed PQ vault".into(),
                engine: EngineKind::Vault,
                keys,
                storages,
                paths: Vec::new(),
                excludes: Vec::new(),
                compression_level: Some(3),
                retention_keep_last: Some(keep_last),
                source: Some(src),
            };
            insert_profile(
                config_path,
                profile,
                json,
                Some(&format!("Run `zkeep backup {id}`")),
            )
        }
        AddCommands::OnePassword {
            id,
            account,
            vault,
            keys,
            storages,
            keep_last,
        } => {
            let cfg = Config::load_from(config_path)?;
            let keys = resolve_explicit_keys(&cfg, keys)?;
            let storages = resolve_explicit_storages(&cfg, storages)?;
            let mut src = SourceConfig::new(SourceKind::OnePassword);
            src.account = account;
            src.vault = vault;
            let profile = ProfileConfig {
                id: id.clone(),
                description: "1Password RAM-streamed PQ vault".into(),
                engine: EngineKind::Vault,
                keys,
                storages,
                paths: Vec::new(),
                excludes: Vec::new(),
                compression_level: Some(3),
                retention_keep_last: Some(keep_last),
                source: Some(src),
            };
            insert_profile(
                config_path,
                profile,
                json,
                Some(&format!(
                    "Sign in with `eval $(op signin)`, then run `zkeep backup {id}`"
                )),
            )
        }
        AddCommands::Cmd {
            id,
            output_name,
            keys,
            storages,
            keep_last,
            command,
        } => {
            let cfg = Config::load_from(config_path)?;
            let keys = resolve_explicit_keys(&cfg, keys)?;
            let storages = resolve_explicit_storages(&cfg, storages)?;
            let mut src = SourceConfig::new(SourceKind::Command);
            src.sync = false;
            src.command = command;
            src.output_name = Some(output_name);
            let profile = ProfileConfig {
                id: id.clone(),
                description: "Command-streamed PQ vault".into(),
                engine: EngineKind::Vault,
                keys,
                storages,
                paths: Vec::new(),
                excludes: Vec::new(),
                compression_level: Some(3),
                retention_keep_last: Some(keep_last),
                source: Some(src),
            };
            insert_profile(
                config_path,
                profile,
                json,
                Some(&format!("Run `zkeep backup {id}`")),
            )
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn enroll_hw_key(
    config_path: &Path,
    id: String,
    kind: KeyKind,
    label: Option<String>,
    post_quantum: bool,
    usb_match: Option<String>,
    serial: Option<u32>,
    json: bool,
) -> Result<()> {
    let mut cfg = Config::load_from(config_path)?;
    if cfg.keys.iter().any(|k| k.id == id) {
        return Err(ZkeepError::Config(format!("key '{id}' already exists")));
    }
    let enrolled = keys::enroll_hardware_key(
        kind,
        &id,
        label.as_deref().unwrap_or(&id),
        post_quantum,
        usb_match,
        serial,
    )?;
    cfg.keys.push(enrolled.clone());
    cfg.save_to(config_path)?;
    if json {
        return print_json(&enrolled);
    }
    println!(
        "{} Enrolled hardware key {} ({})",
        style("✓").green().bold(),
        style(&id).cyan().bold(),
        enrolled.label
    );
    Ok(())
}

pub fn cmd_ls(config_path: &Path, target: ListTarget, json: bool) -> Result<()> {
    let cfg = Config::load_from(config_path)?;
    match target {
        ListTarget::All => cmd_status_colored(config_path, json),
        ListTarget::Keys => {
            let connected = hardware::detect_connected_tokens();
            let list = keys::evaluate_keys(&cfg, &connected);
            if json {
                return print_json(&list);
            }
            if list.is_empty() {
                println!("No keys configured. Run `zkeep add yubikey` or `zkeep add recovery`.");
                return Ok(());
            }
            for k in &list {
                let badge = if k.hardware_present {
                    style("PRESENT").green().bold()
                } else {
                    style("offline").dim()
                };
                let pq = if k.post_quantum {
                    format!(" {}", style("[PQ]").cyan())
                } else {
                    String::new()
                };
                println!(
                    "  {:<14} {:<10} {:<10}{}  {}  {}",
                    style(&k.id).bold(),
                    format!("{:?}", k.kind).to_lowercase(),
                    badge,
                    pq,
                    style(&k.recipient_preview).dim(),
                    k.label
                );
            }
            Ok(())
        }
        ListTarget::Storages => {
            let list = storage::evaluate_storages(&cfg);
            if json {
                return print_json(&list);
            }
            if list.is_empty() {
                println!(
                    "No storages configured. Run `zkeep add r2`, `zkeep add gdrive`, or `zkeep add usb`."
                );
                return Ok(());
            }
            for s in &list {
                let badge = if s.available {
                    style("READY").green().bold()
                } else if s.optional_when_unplugged {
                    style("UNPLUGGED").yellow()
                } else {
                    style("UNAVAILABLE").red().bold()
                };
                println!(
                    "  {:<14} {:<7} {:<12} {}  ({})",
                    style(&s.id).bold(),
                    format!("{:?}", s.kind).to_lowercase(),
                    badge,
                    s.endpoint,
                    style(&s.detail).dim()
                );
            }
            Ok(())
        }
        ListTarget::Profiles => {
            if json {
                return print_json(&cfg.profiles);
            }
            if cfg.profiles.is_empty() {
                println!("No profiles configured. Run `zkeep add files` or `zkeep add bitwarden`.");
                return Ok(());
            }
            for p in &cfg.profiles {
                let src = p
                    .source
                    .as_ref()
                    .map(|s| format!("source:{:?}", s.kind).to_lowercase())
                    .unwrap_or_else(|| format!("{} path(s)", p.paths.len()));
                println!(
                    "  {:<14} {:<7} {:<18} keys=[{}]  storages=[{}]",
                    style(&p.id).bold(),
                    format!("{:?}", p.engine).to_lowercase(),
                    src,
                    p.keys.join(","),
                    p.storages.join(",")
                );
            }
            Ok(())
        }
        ListTarget::Secrets => {
            let list = secrets::list_secrets(&cfg);
            if json {
                return print_json(&list);
            }
            if list.is_empty() {
                println!("No secrets configured. Run `zkeep secret set r2/access_key`.");
                return Ok(());
            }
            for s in &list {
                let extra = s
                    .command_preview
                    .as_deref()
                    .map(|c| format!("  -> {}", style(c).dim()))
                    .unwrap_or_default();
                println!(
                    "  {:<26} {}{}",
                    style(&s.name).bold(),
                    style(&s.backend).cyan(),
                    extra
                );
            }
            Ok(())
        }
    }
}

pub fn cmd_rm(config_path: &Path, id: &str, json: bool) -> Result<()> {
    let mut cfg = Config::load_from(config_path)?;
    let mut matches = Vec::new();
    if cfg.profiles.iter().any(|p| p.id == id) {
        matches.push("profile");
    }
    if cfg.storages.iter().any(|s| s.id == id) {
        matches.push("storage");
    }
    if cfg.keys.iter().any(|k| k.id == id) {
        matches.push("key");
    }

    if matches.is_empty() {
        return Err(ZkeepError::Config(format!(
            "no key, storage, or profile named '{id}' found"
        )));
    }
    if matches.len() > 1 {
        return Err(ZkeepError::Config(format!(
            "ambiguous ID '{id}' matches multiple resource types ({}); use `zkeep profile|storage|key remove {id}`",
            matches.join(", ")
        )));
    }

    let kind = matches[0];
    match kind {
        "profile" => {
            cfg.profiles.retain(|p| p.id != id);
        }
        "storage" => {
            for p in &cfg.profiles {
                if p.storages.len() == 1 && p.storages[0] == id {
                    return Err(ZkeepError::Config(format!(
                        "cannot remove storage '{id}': it is the sole storage of profile '{}'",
                        p.id
                    )));
                }
            }
            cfg.storages.retain(|s| s.id != id);
            for p in &mut cfg.profiles {
                p.storages.retain(|s| s != id);
            }
        }
        "key" => {
            for p in &cfg.profiles {
                if p.keys.len() == 1 && p.keys[0] == id {
                    return Err(ZkeepError::Config(format!(
                        "cannot remove key '{id}': it is the sole key of profile '{}'",
                        p.id
                    )));
                }
            }
            cfg.keys.retain(|k| k.id != id);
            for p in &mut cfg.profiles {
                p.keys.retain(|k| k != id);
            }
        }
        _ => unreachable!(),
    }

    cfg.save_to(config_path)?;
    if json {
        return print_json(&serde_json::json!({ "removed": id, "kind": kind }));
    }
    println!(
        "{} Removed {kind} {}",
        style("✓").green().bold(),
        style(id).cyan().bold()
    );
    Ok(())
}

pub fn cmd_secret(config_path: &Path, command: SecretCommands, json: bool) -> Result<()> {
    match command {
        SecretCommands::Set {
            name,
            stdin,
            identity,
            cmd,
        } => {
            let mut cfg = Config::load_from(config_path)?;
            if !cmd.is_empty() {
                secrets::set_command_secret(&mut cfg, &name, cmd.clone())?;
                cfg.save_to(config_path)?;
                if json {
                    return print_json(&serde_json::json!({
                        "name": name,
                        "backend": "cmd",
                        "command": cmd,
                    }));
                }
                println!(
                    "{} Registered command secret {} -> {}",
                    style("✓").green().bold(),
                    style(&name).cyan().bold(),
                    style(cmd.join(" ")).dim()
                );
                return Ok(());
            }

            let secret_val = if stdin {
                let mut buf = String::new();
                io::stdin().read_to_string(&mut buf)?;
                Zeroizing::new(buf.trim_end_matches(&['\r', '\n'][..]).to_string())
            } else {
                let prompt = format!("Enter secret value for '{name}' (hidden): ");
                secrets::prompt_secret_tty(&prompt)?
            };

            let path = secrets::set_age_secret(&mut cfg, &name, secret_val, identity.as_deref())?;
            cfg.save_to(config_path)?;
            if json {
                return print_json(&serde_json::json!({
                    "name": name,
                    "backend": "secrets.age",
                    "path": path.display().to_string(),
                    "recipients": cfg.keys.len(),
                }));
            }
            println!(
                "{} Encrypted secret {} into {} ({} Post-Quantum recipient(s))",
                style("✓").green().bold(),
                style(&name).cyan().bold(),
                style(path.display()).dim(),
                cfg.keys.len()
            );
            Ok(())
        }
        SecretCommands::Ls => cmd_ls(config_path, ListTarget::Secrets, json),
        SecretCommands::Rm { name, identity } => {
            let mut cfg = Config::load_from(config_path)?;
            let removed = secrets::remove_secret(&mut cfg, &name, identity.as_deref())?;
            if !removed {
                return Err(ZkeepError::Config(format!("secret '{name}' not found")));
            }
            cfg.save_to(config_path)?;
            if json {
                return print_json(&serde_json::json!({ "removed": name }));
            }
            println!(
                "{} Removed secret {}",
                style("✓").green().bold(),
                style(&name).cyan().bold()
            );
            Ok(())
        }
    }
}

#[derive(Debug, Serialize)]
struct QuotaRow {
    storage: String,
    kind: StorageKind,
    used_bytes: Option<u64>,
    limit_bytes: Option<u64>,
    percent_used: Option<f64>,
    note: String,
}

pub fn cmd_quota(
    config_path: &Path,
    storage_id: Option<String>,
    limit: Option<String>,
    json: bool,
) -> Result<()> {
    let mut cfg = Config::load_from(config_path)?;

    if let (Some(id), Some(raw_limit)) = (storage_id.as_deref(), limit.as_deref()) {
        let sc = cfg
            .storages
            .iter_mut()
            .find(|s| s.id == id)
            .ok_or_else(|| ZkeepError::Config(format!("storage '{id}' not found")))?;
        let new_cap = match raw_limit.trim().to_ascii_lowercase().as_str() {
            "off" | "none" | "unlimited" => None,
            "free" | "r2" | "b2" => Some(9_500_000_000),
            "oci" => Some(19_000_000_000),
            other => Some(parse_byte_size(other)?),
        };
        sc.max_storage_bytes = new_cap;
        cfg.save_to(config_path)?;
        if json {
            return print_json(&serde_json::json!({
                "storage": id,
                "max_storage_bytes": new_cap,
            }));
        }
        match new_cap {
            Some(bytes) => println!(
                "{} Set hard client-side storage cap on {} to {}",
                style("✓").green().bold(),
                style(id).cyan().bold(),
                style(format_decimal_bytes(bytes)).yellow().bold()
            ),
            None => println!(
                "{} Removed storage cap on {} (unlimited)",
                style("✓").green().bold(),
                style(id).cyan().bold()
            ),
        }
        return Ok(());
    }

    // Display quota & usage dashboard
    let targets: Vec<&StorageConfig> = if let Some(id) = storage_id.as_deref() {
        vec![cfg.find_storage(id)?]
    } else {
        cfg.storages.iter().collect()
    };

    let mut rows = Vec::new();
    for sc in targets {
        let (used, note) = match storage::build_backend(sc) {
            Ok(backend) if backend.is_available() => match backend.list("") {
                Ok(objs) => {
                    let sum = objs
                        .iter()
                        .map(|o| o.size_bytes)
                        .fold(0u64, u64::saturating_add);
                    (Some(sum), format!("{} objects", objs.len()))
                }
                Err(e) => (None, format!("unreachable: {e}")),
            },
            Ok(_) if sc.optional_when_unplugged => (None, "unplugged (optional)".into()),
            Ok(_) => (None, "credentials unavailable".into()),
            Err(e) => (None, format!("config error: {e}")),
        };
        let pct = match (used, sc.max_storage_bytes) {
            (Some(u), Some(lim)) if lim > 0 => Some((u as f64 / lim as f64) * 100.0),
            _ => None,
        };
        rows.push(QuotaRow {
            storage: sc.id.clone(),
            kind: sc.kind,
            used_bytes: used,
            limit_bytes: sc.max_storage_bytes,
            percent_used: pct,
            note,
        });
    }

    if json {
        return print_json(&rows);
    }

    if rows.is_empty() {
        println!("No storages configured.");
        return Ok(());
    }

    println!("{}", style("Storage Quotas & Usage").bold().cyan());
    println!();
    for r in &rows {
        let used_s = r
            .used_bytes
            .map(format_decimal_bytes)
            .unwrap_or_else(|| "?".into());
        let cap_s = r
            .limit_bytes
            .map(format_decimal_bytes)
            .unwrap_or_else(|| "unlimited".into());
        let bar = if let Some(p) = r.percent_used {
            let filled = ((p / 100.0) * 16.0).round().clamp(0.0, 16.0) as usize;
            let bar_str = format!(
                "[{}{}] {:5.1}%",
                "█".repeat(filled),
                "░".repeat(16 - filled),
                p
            );
            if p >= 90.0 {
                style(bar_str).red().bold().to_string()
            } else if p >= 70.0 {
                style(bar_str).yellow().to_string()
            } else {
                style(bar_str).green().to_string()
            }
        } else {
            style("[     no cap     ]       ").dim().to_string()
        };
        println!(
            "  {:<12} {}  {:>10} / {:<10}  {}",
            style(&r.storage).bold(),
            bar,
            used_s,
            cap_s,
            style(&r.note).dim()
        );
    }
    println!();
    println!(
        "  {}",
        style("Note: client-side caps guard storage volume before upload; monitor provider API/egress separately.").dim()
    );
    Ok(())
}

pub fn cmd_doctor(config_path: &Path, json: bool) -> Result<()> {
    let cfg = Config::load_from(config_path)?;
    let report = doctor::run_doctor(&cfg, config_path);
    if json {
        return print_json(&report);
    }

    println!(
        "{}",
        style("zkeep doctor — security & readiness audit")
            .bold()
            .cyan()
    );
    println!();
    for chk in &report.checks {
        let badge = match chk.severity {
            CheckSeverity::Ok => style("  OK  ").green().bold(),
            CheckSeverity::Warn => style(" WARN ").yellow().bold(),
            CheckSeverity::Fail => style(" FAIL ").red().bold(),
        };
        println!(
            "{} {:<12} {:<22} {}",
            badge,
            style(&chk.category).dim(),
            style(&chk.name).bold(),
            chk.message
        );
        if let Some(hint) = &chk.fix_hint {
            println!("       {} {}", style("↳ fix:").yellow(), hint);
        }
    }
    println!();
    println!(
        "Summary: {} ok, {} warning(s), {} failure(s)",
        style(report.ok_count).green().bold(),
        style(report.warn_count).yellow().bold(),
        style(report.fail_count).red().bold(),
    );
    Ok(())
}

pub fn cmd_completions(shell: Option<ShellKind>, install: bool, json: bool) -> Result<()> {
    if install {
        let report = completions::install_completions(shell)?;
        if json {
            return print_json(&report);
        }
        if report.already_present {
            println!(
                "{} Dynamic {} completions already installed in {}",
                style("✓").green().bold(),
                report.shell.as_str(),
                style(&report.target_file).cyan()
            );
        } else {
            println!(
                "{} Installed dynamic {} completions into {}",
                style("✓").green().bold(),
                report.shell.as_str(),
                style(&report.target_file).cyan()
            );
            println!(
                "  Activate now: {}",
                style(&report.activation_hint).yellow()
            );
        }
        return Ok(());
    }

    let resolved = shell
        .or_else(ShellKind::detect_from_env)
        .unwrap_or(ShellKind::Zsh);
    if json {
        return print_json(&serde_json::json!({
            "shell": resolved,
            "snippet": resolved.hook_snippet(),
        }));
    }
    println!("{}", resolved.hook_snippet());
    Ok(())
}

pub fn cmd_setup(config_path: &Path, json: bool) -> Result<()> {
    if json || !io::stdin().is_terminal() {
        return Err(ZkeepError::Config(
            "`zkeep setup` is interactive; in scripts use `zkeep init`, `zkeep add ...`, and `zkeep completions --install`".into(),
        ));
    }

    println!(
        "\n{} {}\n",
        style("Welcome to zkeep setup").bold().cyan(),
        style("— Post-Quantum Zero-Knowledge Backup Orchestrator").dim()
    );

    let mut cfg = Config::load_from(config_path)?;
    let tokens = hardware::detect_connected_tokens();
    println!(
        "{} Hardware tokens detected: {}",
        style("1.").bold().green(),
        if tokens.is_empty() {
            style("none connected right now").yellow().to_string()
        } else {
            tokens
                .iter()
                .map(|t| format!("{} ({})", t.kind, t.product_name))
                .collect::<Vec<_>>()
                .join(", ")
        }
    );

    // Check existing ~/.config/age import
    let age_dir = dirs::config_dir()
        .unwrap_or_else(|| dirs::home_dir().unwrap_or_default().join(".config"))
        .join("age");
    if cfg.keys.is_empty()
        && age_dir.join("recipients.txt").is_file()
        && prompt_yes_no(&format!(
            "Found existing {} — import your Post-Quantum keys now?",
            age_dir.display()
        ))?
    {
        let imported = keys::import_age_dir(&mut cfg, &age_dir)?;
        cfg.save_to(config_path)?;
        println!(
            "   {} Imported {} key(s): {}",
            style("✓").green(),
            imported.len(),
            imported.join(", ")
        );
    }

    if cfg.keys.is_empty() {
        println!(
            "   {}",
            style("No keys enrolled yet. Next commands to enroll your keys:").dim()
        );
        println!("     zkeep add yubikey bio       # Enroll FIDO2 YubiKey (PQ)");
        println!("     zkeep add recovery          # Generate offline PQ paper recovery key");
    } else {
        println!(
            "   {} {} key(s) already configured.",
            style("✓").green(),
            cfg.keys.len()
        );
    }

    println!(
        "\n{} Storage backends configured: {}",
        style("2.").bold().green(),
        cfg.storages.len()
    );
    if cfg.storages.is_empty() {
        println!("   Recommended zero-cost / high-redundancy commands:");
        println!("     zkeep add r2 --bucket zkeep-vault --account-id <CF_ID> --eu");
        println!("     zkeep add b2 --bucket zkeep-vault --region eu-central-003");
        println!("     zkeep add gdrive gdrive:ZeroKnowledge/zkeep");
        println!("     zkeep add usb /run/media/$USER/COLD-USB/zkeep");
    }

    println!(
        "\n{} Backup & Password Manager profiles: {}",
        style("3.").bold().green(),
        cfg.profiles.len()
    );
    if cfg.profiles.is_empty() {
        println!("   Examples:");
        println!("     zkeep add bitwarden --server eu");
        println!("     zkeep add keepass ~/vault.kdbx");
        println!("     zkeep add files dotfiles ~/.ssh ~/.gnupg");
    }

    // Offer automatic dynamic Tab completion install
    if let Some((shell, path, installed)) = completions::is_completions_installed_for_env() {
        println!(
            "\n{} Shell Tab autocompletion ({}):",
            style("4.").bold().green(),
            shell.as_str()
        );
        if installed {
            println!(
                "   {} Already installed in {}",
                style("✓").green(),
                path.display()
            );
        } else if prompt_yes_no(&format!(
            "Install dynamic Tab completion into {}?",
            path.display()
        ))? {
            let rep = completions::install_completions(Some(shell))?;
            println!(
                "   {} Installed! Run `{}` to activate.",
                style("✓").green(),
                rep.activation_hint
            );
        }
    }

    if !config_path.exists() {
        cfg.save_to(config_path)?;
    }

    println!(
        "\n{} Try `{}` anytime to watch a live ~1s sandbox walkthrough, or `{}` to audit your setup.\n",
        style("Tip:").cyan().bold(),
        style("zkeep demo").bold(),
        style("zkeep doctor").bold()
    );
    Ok(())
}

fn prompt_yes_no(question: &str) -> Result<bool> {
    print!("   {question} [Y/n] ");
    io::stdout().flush()?;
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    let t = line.trim().to_ascii_lowercase();
    Ok(t.is_empty() || t == "y" || t == "yes" || t == "o" || t == "oui")
}

/// Polished, colorized `zkeep status` (automatically plain when piped or `--json`).
pub fn cmd_status_colored(config_path: &Path, json: bool) -> Result<()> {
    let cfg = Config::load_from(config_path)?;
    let mut status = crate::collect_global_status(&cfg);
    status.config_path = config_path.display().to_string();

    if json {
        return print_json(&status);
    }

    println!(
        "{} {}  {}",
        style("zkeep").bold().cyan(),
        style(&status.version).bold(),
        style(format!("({})", status.config_path)).dim()
    );
    println!();

    println!(
        "{} ({})",
        style("Connected Hardware Tokens").bold(),
        status.connected_tokens.len()
    );
    if status.connected_tokens.is_empty() {
        println!("  {}", style("(none detected)").dim());
    } else {
        for t in &status.connected_tokens {
            let serial = t.serial.map(|s| format!(" serial={s}")).unwrap_or_default();
            let dev = t
                .device_path
                .as_deref()
                .map(|d| format!(" [{d}]"))
                .unwrap_or_default();
            println!(
                "  {} {:<10} {} ({}:{}){}{}",
                style("•").green(),
                style(&t.kind).cyan(),
                t.product_name,
                t.vendor_id,
                t.product_id,
                serial,
                style(dev).dim()
            );
        }
    }
    println!();

    println!("{} ({})", style("Enrolled Keys").bold(), status.keys.len());
    if status.keys.is_empty() {
        println!(
            "  {}",
            style("(none — run `zkeep setup`, `zkeep add yubikey`, or `zkeep demo`)").dim()
        );
    } else {
        for k in &status.keys {
            let presence = if k.hardware_present {
                style("[PRESENT]").green().bold()
            } else {
                style("[offline]").dim()
            };
            let pq = if k.post_quantum {
                format!(" {}", style("[PQ]").cyan().bold())
            } else {
                String::new()
            };
            let id_state = match &k.identity_file {
                Some(_) if k.identity_exists => style("id:ok").green(),
                Some(_) => style("id:missing").red(),
                None => style("public-only").dim(),
            };
            println!(
                "  {} {:<12} {:<10} {:<10}{}  {}  {}  {}",
                style("•").cyan(),
                style(&k.id).bold(),
                format_key_kind_short(k.kind),
                presence,
                pq,
                style(&k.recipient_preview).dim(),
                id_state,
                style(format!("({})", k.label)).dim()
            );
        }
    }
    println!();

    println!(
        "{} ({})",
        style("Storage Backends").bold(),
        status.storages.len()
    );
    if status.storages.is_empty() {
        println!(
            "  {}",
            style("(none — run `zkeep add r2`, `zkeep add b2`, `zkeep add gdrive`, or `zkeep add usb`)").dim()
        );
    } else {
        for s in &status.storages {
            let state = if s.available {
                style("[READY]").green().bold()
            } else if s.optional_when_unplugged {
                style("[UNPLUGGED]").yellow()
            } else {
                style("[UNAVAILABLE]").red().bold()
            };
            let cap = cfg
                .storages
                .iter()
                .find(|sc| sc.id == s.id)
                .and_then(|sc| sc.max_storage_bytes)
                .map(|b| {
                    format!(
                        " {}",
                        style(format!("[cap {}]", format_decimal_bytes(b))).yellow()
                    )
                })
                .unwrap_or_default();
            let pending = if s.pending_uploads > 0 {
                format!(
                    " {}",
                    style(format!("pending={}", s.pending_uploads))
                        .yellow()
                        .bold()
                )
            } else {
                String::new()
            };
            println!(
                "  {} {:<12} {:<7} {:<14} {}{}{}",
                style("•").cyan(),
                style(&s.id).bold(),
                format!("{:?}", s.kind).to_lowercase(),
                state,
                s.endpoint,
                cap,
                pending
            );
        }
    }
    println!();

    println!(
        "{} ({})",
        style("Backup Profiles").bold(),
        status.profiles.len()
    );
    if status.profiles.is_empty() {
        println!(
            "  {}",
            style("(none — run `zkeep add files`, `zkeep add bitwarden`, or `zkeep add keepass`)")
                .dim()
        );
    } else {
        for p in &status.profiles {
            let eng = match p.engine {
                EngineKind::Vault => style("vault").cyan(),
                EngineKind::Restic => style("restic").magenta(),
            };
            let src_tag = cfg
                .profiles
                .iter()
                .find(|pc| pc.id == p.id)
                .and_then(|pc| pc.source.as_ref())
                .map(|s| format!("src:{:?}", s.kind).to_lowercase())
                .unwrap_or_else(|| format!("paths={}/{}", p.existing_paths, p.total_paths));
            println!(
                "  {} {:<12} {:<7} {:<15} keys=[{}]  storages=[{}]",
                style("•").cyan(),
                style(&p.id).bold(),
                eng,
                src_tag,
                p.keys.join(","),
                p.storages.join(",")
            );
        }
    }

    let secret_count = secrets::list_secrets(&cfg).len();
    if secret_count > 0 {
        println!();
        println!(
            "{} {} configured (`zkeep secret ls`)",
            style("Encrypted Local Secrets:").bold(),
            style(secret_count).cyan().bold()
        );
    }

    if status.pending_sync_count > 0 {
        println!();
        println!(
            "{} {} queued upload(s) waiting — run `{}` when backup drive is connected.",
            style("!").yellow().bold(),
            status.pending_sync_count,
            style("zkeep sync").bold()
        );
    }

    Ok(())
}

fn format_key_kind_short(kind: KeyKind) -> &'static str {
    match kind {
        KeyKind::Fido2Hmac => "fido2",
        KeyKind::YubikeyPiv => "piv",
        KeyKind::Tpm2 => "tpm2",
        KeyKind::Tkey => "tkey",
        KeyKind::AgePqOffline => "age-pq",
        KeyKind::AgeClassicOffline => "age",
        KeyKind::Ssh => "ssh",
    }
}
