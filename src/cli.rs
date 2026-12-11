use crate::cli_ux::{AddCommands, ListTarget, SecretCommands};
use crate::completions::{self, ShellKind};
use crate::config::{Config, KeyConfig, ProfileConfig, SourceConfig, StorageConfig};
use crate::error::{Result, ZkeepError};
use crate::types::{
    BackupReport, EngineKind, HardwareTokenInfo, KeyKind, KeyStatus, PendingSyncItem,
    ProfileSummary, RestoreReport, SnapshotRecord, SourceKind, StorageKind, StorageStatus,
};
use crate::{cli_ux, demo, engines, hardware, keys, storage, systemd};
use clap::{Args, Parser, Subcommand, ValueEnum};
use clap_complete::engine::ArgValueCompleter;
use serde::Serialize;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

#[derive(Debug, Parser)]
#[command(
    name = "zkeep",
    version,
    about = "Zero-knowledge backup & post-quantum hardware-key vault orchestrator",
    long_about = "Zero-knowledge backup & post-quantum hardware-key vault orchestrator.\n\nRun bare `zkeep` for live status, `zkeep demo` for a 1-second sandbox walkthrough,\n`zkeep setup` for guided onboarding, or `zkeep completions --install` for Tab completion.",
    propagate_version = true
)]
pub struct Cli {
    /// Path to config.toml (overrides ZKEEP_CONFIG)
    #[arg(long, global = true, env = "ZKEEP_CONFIG", value_name = "PATH")]
    pub config: Option<PathBuf>,

    /// Emit machine-readable JSON to stdout on every command
    #[arg(long, global = true)]
    pub json: bool,

    #[command(subcommand)]
    pub command: Option<Commands>,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Show connected hardware tokens, keys, storages, quotas, and profiles (default)
    Status,

    /// Guided interactive onboarding wizard (tokens, keys, storages, Tab completions)
    Setup,

    /// Add a key, cloud/USB storage, or files/password-manager backup profile
    Add {
        #[command(subcommand)]
        command: AddCommands,
    },

    /// List configured keys, storages, profiles, or encrypted secrets
    #[command(alias = "list")]
    Ls {
        /// What to list (defaults to full status dashboard)
        #[arg(value_enum, default_value_t = ListTarget::All)]
        target: ListTarget,
    },

    /// Remove a key, storage, or profile by ID
    Rm {
        /// Resource ID to remove (supports Tab completion)
        #[arg(add = ArgValueCompleter::new(completions::complete_any_id))]
        id: String,
    },

    /// Run an encrypted backup for a profile (or all configured profiles)
    #[command(alias = "b")]
    Backup {
        /// Profile ID to back up (auto-selects when only one profile exists)
        #[arg(value_name = "PROFILE_ID", add = ArgValueCompleter::new(completions::complete_profiles))]
        profile_id: Option<String>,

        /// Back up all configured profiles
        #[arg(long, conflicts_with = "profile_id")]
        all: bool,
    },

    /// Restore a snapshot to a destination directory and verify integrity
    #[command(alias = "r")]
    Restore {
        /// Profile ID to restore
        #[arg(add = ArgValueCompleter::new(completions::complete_profiles))]
        profile_id: String,

        /// Destination directory to restore into
        #[arg(long, value_name = "DEST_DIR")]
        to: PathBuf,

        /// Specific snapshot ID (defaults to latest)
        #[arg(long, value_name = "ID")]
        snapshot: Option<String>,

        /// Override age identity / offline recovery key file
        #[arg(long, value_name = "FILE")]
        identity: Option<PathBuf>,
    },

    /// List available snapshots for a profile
    #[command(alias = "snapshots")]
    Snaps {
        /// Profile ID to inspect
        #[arg(add = ArgValueCompleter::new(completions::complete_profiles))]
        profile_id: String,

        /// Override age identity file (needed for restic repo password decryption if offline)
        #[arg(long, value_name = "FILE")]
        identity: Option<PathBuf>,
    },

    /// Decrypt a vault into `/dev/shm` RAM, open $EDITOR, and re-encrypt atomically
    Edit {
        /// Vault profile ID to edit
        #[arg(add = ArgValueCompleter::new(completions::complete_vault_profiles))]
        profile_id: String,

        /// Override age identity / offline recovery key file
        #[arg(long, value_name = "FILE")]
        identity: Option<PathBuf>,
    },

    /// Prune older snapshots for a profile according to retention count
    Prune {
        /// Profile ID to prune
        #[arg(add = ArgValueCompleter::new(completions::complete_profiles))]
        profile_id: String,

        /// Number of most recent snapshots to keep
        #[arg(long, value_name = "N")]
        keep_last: usize,
    },

    /// Flush queued offline uploads to storages that are now available
    Sync,

    /// Manage Post-Quantum encrypted local secrets (`secrets.age` + command providers)
    Secret {
        #[command(subcommand)]
        command: SecretCommands,
    },

    /// Show storage usage vs free-tier hard caps, or set a cap (`zkeep quota r2 9.5GB|free|off`)
    Quota {
        /// Storage ID to inspect or update
        #[arg(add = ArgValueCompleter::new(completions::complete_storages))]
        storage_id: Option<String>,

        /// New cap (`9.5GB`, `free`, `r2`, `b2`, `oci`, or `off`)
        limit: Option<String>,
    },

    /// Manage systemd user backup timers
    Schedule {
        #[command(subcommand)]
        command: ScheduleCommands,
    },

    /// Audit hardware tokens, file permissions, plugins, resilience, and completions
    Doctor,

    /// Run a self-contained ~1s live zero-knowledge demo in an isolated /tmp sandbox
    Demo {
        /// Keep the temporary sandbox directory after completion for manual inspection
        #[arg(long)]
        keep: bool,
    },

    /// Print or auto-install dynamic Tab completions for zsh, bash, or fish
    Completions {
        /// Target shell (auto-detected from $SHELL when omitted)
        #[arg(value_enum)]
        shell: Option<ShellKind>,

        /// Automatically append idempotent dynamic completion hook to your shell rc
        #[arg(long)]
        install: bool,
    },

    /// Initialize zkeep configuration (optionally importing an existing ~/.config/age directory)
    #[command(hide = true)]
    Init {
        /// Import recipients and non-secret plugin identities from an existing age directory
        #[arg(long, value_name = "DIR")]
        import_age_dir: Option<PathBuf>,
    },

    /// Legacy low-level key management (prefer `zkeep add yubikey|recovery`, `zkeep ls keys`, `zkeep rm`)
    #[command(hide = true)]
    Key {
        #[command(subcommand)]
        command: KeyCommands,
    },

    /// Legacy low-level storage management (prefer `zkeep add r2|b2|gdrive|usb`, `zkeep quota`)
    #[command(hide = true)]
    Storage {
        #[command(subcommand)]
        command: StorageCommands,
    },

    /// Legacy low-level profile management (prefer `zkeep add files|bitwarden|keepass|pass`)
    #[command(hide = true)]
    Profile {
        #[command(subcommand)]
        command: ProfileCommands,
    },

    /// Legacy vault command group (prefer `zkeep edit <PROFILE>`)
    #[command(hide = true)]
    Vault {
        #[command(subcommand)]
        command: VaultCommands,
    },

    /// Internal helper used as `restic --password-command`
    #[command(hide = true)]
    InternalUnlockRepo {
        #[arg(long)]
        profile: String,

        #[arg(long)]
        identity: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
pub enum KeyCommands {
    /// List configured keys and live hardware presence
    List,

    /// Detect currently connected USB/TPM hardware tokens
    Detect,

    /// Enroll a hardware token (FIDO2, YubiKey PIV, TPM2, or Tillitis TKey)
    Enroll {
        #[arg(long)]
        id: String,

        #[arg(long, value_enum)]
        kind: EnrollKeyKind,

        #[arg(long, value_name = "TEXT")]
        label: Option<String>,

        /// Use classic X25519/plugin recipient instead of post-quantum hybrid where applicable
        #[arg(long)]
        classic: bool,

        /// Optional USB VID:PID filter (e.g. 1050:0402)
        #[arg(long, value_name = "VID:PID")]
        usb_match: Option<String>,

        /// Optional hardware serial number
        #[arg(long, value_name = "NUM")]
        serial: Option<u32>,
    },

    /// Generate an offline post-quantum (or classic) paper/steel recovery key
    GenRecovery {
        #[arg(long)]
        id: String,

        #[arg(long, value_name = "TEXT")]
        label: Option<String>,

        /// Generate classic X25519 age key instead of post-quantum ML-KEM-768 + X25519
        #[arg(long)]
        classic: bool,

        /// Write the generated secret key (0600) to a RAM path (e.g. /dev/shm/recovery.key)
        #[arg(long, value_name = "PATH")]
        write_ram: Option<PathBuf>,
    },

    /// Import recipients and non-secret identities from an age config directory
    ImportAge {
        /// Directory containing recipients.txt / *.identity (defaults to ~/.config/age)
        #[arg(long, value_name = "PATH")]
        dir: Option<PathBuf>,
    },

    /// Remove a key from configuration (refuses if any profile solely depends on it)
    Remove { id: String },
}

#[derive(Debug, Subcommand)]
pub enum StorageCommands {
    /// List configured storages and current readiness
    List,

    /// Add a local directory or removable USB drive storage backend
    AddLocal {
        #[arg(long)]
        id: String,

        #[arg(long, value_name = "PATH")]
        path: String,

        /// Queue encrypted archives locally when the drive is unplugged
        #[arg(long)]
        optional_when_unplugged: bool,

        /// Optional hard upload ceiling (e.g. 8GB, 500MB)
        #[arg(long, value_name = "SIZE", conflicts_with = "free_tier")]
        max_size: Option<String>,

        /// Optional cloud free-tier hard cap preset
        #[arg(long, value_enum, conflicts_with = "max_size")]
        free_tier: Option<FreeTierPreset>,
    },

    /// Add an rclone remote storage backend (e.g. gdrive:ZeroKnowledge/zkeep)
    AddRclone {
        #[arg(long)]
        id: String,

        #[arg(long, value_name = "REMOTE")]
        remote: String,

        /// Optional hard upload ceiling (e.g. 8GB, 500MB)
        #[arg(long, value_name = "SIZE", conflicts_with = "free_tier")]
        max_size: Option<String>,

        /// Optional cloud free-tier hard cap preset
        #[arg(long, value_enum, conflicts_with = "max_size")]
        free_tier: Option<FreeTierPreset>,
    },

    /// Add an S3-compatible storage backend (Cloudflare R2, Backblaze B2, MinIO, Garage, AWS)
    AddS3(AddS3Args),

    /// Add an SFTP storage backend
    AddSftp(AddSftpArgs),

    /// Configure or remove the optional hard free-tier upload quota on an existing storage
    SetQuota {
        /// Storage ID to update
        id: String,

        /// Hard size ceiling (e.g. 8GB, 9.5GB, 500MB)
        #[arg(long, value_name = "SIZE", conflicts_with_all = ["free_tier", "unlimited"])]
        max_size: Option<String>,

        /// Cloud free-tier hard cap preset (r2=9.5GB, b2=9.5GB, oci=19GB)
        #[arg(long, value_enum, conflicts_with_all = ["max_size", "unlimited"])]
        free_tier: Option<FreeTierPreset>,

        /// Remove the storage quota (unlimited)
        #[arg(long, conflicts_with_all = ["max_size", "free_tier"])]
        unlimited: bool,
    },

    /// Run healthcheck on one or all configured storages
    Check {
        /// Optional storage ID (checks all storages if omitted)
        id: Option<String>,
    },

    /// Remove a storage backend from configuration
    Remove { id: String },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum FreeTierPreset {
    /// Cloudflare R2 Always Free (10 GB tier -> 9.5 GB safety cap)
    R2,
    /// Backblaze B2 Always Free (10 GB tier -> 9.5 GB safety cap)
    B2,
    /// Oracle Cloud OCI Object Storage Always Free (20 GB tier -> 19 GB safety cap)
    Oci,
}

impl FreeTierPreset {
    fn cap_bytes(self) -> u64 {
        match self {
            Self::R2 => 9_500_000_000,
            Self::B2 => 9_500_000_000,
            Self::Oci => 19_000_000_000,
        }
    }
}

#[derive(Debug, Args)]
pub struct AddS3Args {
    #[arg(long)]
    pub id: String,

    #[arg(long)]
    pub bucket: String,

    #[arg(long, value_name = "URL")]
    pub endpoint: Option<String>,

    #[arg(long)]
    pub region: Option<String>,

    #[arg(long)]
    pub prefix: Option<String>,

    #[arg(long, value_name = "VAR")]
    pub access_key_env: Option<String>,

    #[arg(long, value_name = "VAR")]
    pub secret_key_env: Option<String>,

    /// Optional hard upload ceiling (e.g. 8GB, 9.5GB)
    #[arg(long, value_name = "SIZE", conflicts_with = "free_tier")]
    pub max_size: Option<String>,

    /// Optional cloud free-tier hard cap preset (r2=9.5GB, b2=9.5GB, oci=19GB)
    #[arg(long, value_enum, conflicts_with = "max_size")]
    pub free_tier: Option<FreeTierPreset>,
}

#[derive(Debug, Args)]
pub struct AddSftpArgs {
    #[arg(long)]
    pub id: String,

    #[arg(long)]
    pub host: String,

    #[arg(long)]
    pub user: String,

    #[arg(long, value_name = "REMOTE_PATH")]
    pub path: String,

    #[arg(long)]
    pub port: Option<u16>,

    #[arg(long, value_name = "PATH")]
    pub key_path: Option<String>,

    #[arg(long, value_name = "VAR")]
    pub password_env: Option<String>,

    /// Optional hard upload ceiling (e.g. 8GB, 500MB)
    #[arg(long, value_name = "SIZE", conflicts_with = "free_tier")]
    pub max_size: Option<String>,

    /// Optional cloud free-tier hard cap preset
    #[arg(long, value_enum, conflicts_with = "max_size")]
    pub free_tier: Option<FreeTierPreset>,
}

#[derive(Debug, Subcommand)]
pub enum ProfileCommands {
    /// List configured backup profiles
    List,

    /// Add a new backup or vault profile for filesystem paths
    Add(AddProfileArgs),

    /// Add a RAM-streamed secret source vault profile (e.g. Bitwarden CLI or custom command)
    AddSource(AddSourceProfileArgs),

    /// Remove a backup profile from configuration
    Remove { id: String },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum SourceKindArg {
    /// Official Bitwarden CLI (`bw export --format json --raw` streamed strictly in RAM /dev/shm)
    Bitwarden,
    /// Arbitrary CLI command streaming plaintext stdout into RAM /dev/shm
    Command,
}

#[derive(Debug, Args)]
pub struct AddSourceProfileArgs {
    #[arg(long)]
    pub id: String,

    #[arg(long, value_enum)]
    pub source: SourceKindArg,

    /// Comma-separated key IDs
    #[arg(long, required = true, value_delimiter = ',', value_name = "k1,k2,...")]
    pub keys: Vec<String>,

    /// Comma-separated storage IDs
    #[arg(long, required = true, value_delimiter = ',', value_name = "s1,s2,...")]
    pub storages: Vec<String>,

    /// Bitwarden: skip `bw sync` before exporting
    #[arg(long)]
    pub no_sync: bool,

    /// Bitwarden: also export item attachments into RAM /dev/shm
    #[arg(long)]
    pub include_attachments: bool,

    /// Bitwarden: optional organization ID to export
    #[arg(long, value_name = "ORG_ID")]
    pub organization_id: Option<String>,

    /// Command source: executable and arguments (repeat `--cmd-arg` or pass command tokens)
    #[arg(long, value_name = "PROGRAM")]
    pub cmd: Option<String>,

    /// Command source: additional arguments passed to `--cmd`
    #[arg(long = "cmd-arg", value_name = "ARG", allow_hyphen_values = true)]
    pub cmd_args: Vec<String>,

    /// Command source: filename inside the encrypted vault archive (default: export.dat)
    #[arg(long, value_name = "FILENAME")]
    pub output_name: Option<String>,

    /// Optional human-readable description
    #[arg(long, default_value = "")]
    pub description: String,

    /// Keep only the N most recent snapshots after each backup
    #[arg(long, value_name = "N")]
    pub keep_last: Option<usize>,
}

#[derive(Debug, Args)]
pub struct AddProfileArgs {
    #[arg(long)]
    pub id: String,

    #[arg(long, value_enum)]
    pub engine: EngineArg,

    /// Comma-separated key IDs
    #[arg(long, required = true, value_delimiter = ',', value_name = "k1,k2,...")]
    pub keys: Vec<String>,

    /// Comma-separated storage IDs
    #[arg(long, required = true, value_delimiter = ',', value_name = "s1,s2,...")]
    pub storages: Vec<String>,

    /// Comma-separated paths to include
    #[arg(long, required = true, value_delimiter = ',', value_name = "p1,p2,...")]
    pub paths: Vec<String>,

    /// Comma-separated exclude patterns
    #[arg(long, value_delimiter = ',', value_name = "e1,e2,...")]
    pub excludes: Vec<String>,

    #[arg(long, value_name = "TEXT", default_value = "")]
    pub description: String,

    #[arg(long, value_name = "N")]
    pub keep_last: Option<usize>,
}

#[derive(Debug, Subcommand)]
pub enum VaultCommands {
    /// Decrypt a vault profile in /dev/shm (0700), open $EDITOR, and re-encrypt on change
    Edit {
        profile_id: String,

        #[arg(long, value_name = "FILE")]
        identity: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
pub enum ScheduleCommands {
    /// Install and enable a systemd user timer for periodic backups
    Enable {
        profile_id: String,

        /// Systemd OnCalendar expression
        #[arg(
            long,
            value_name = "SYSTEMD_CALENDAR",
            default_value = "*-*-* 00/6:00:00"
        )]
        every: String,
    },

    /// Disable and remove the systemd user timer for a profile
    Disable { profile_id: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum EnrollKeyKind {
    #[value(name = "fido2-hmac")]
    Fido2Hmac,
    #[value(name = "yubikey-piv")]
    YubikeyPiv,
    #[value(name = "tpm2")]
    Tpm2,
    #[value(name = "tkey")]
    Tkey,
}

impl From<EnrollKeyKind> for KeyKind {
    fn from(value: EnrollKeyKind) -> Self {
        match value {
            EnrollKeyKind::Fido2Hmac => KeyKind::Fido2Hmac,
            EnrollKeyKind::YubikeyPiv => KeyKind::YubikeyPiv,
            EnrollKeyKind::Tpm2 => KeyKind::Tpm2,
            EnrollKeyKind::Tkey => KeyKind::Tkey,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum EngineArg {
    Vault,
    Restic,
}

impl From<EngineArg> for EngineKind {
    fn from(value: EngineArg) -> Self {
        match value {
            EngineArg::Vault => EngineKind::Vault,
            EngineArg::Restic => EngineKind::Restic,
        }
    }
}

#[derive(Debug, Serialize)]
struct InitReport {
    config_path: String,
    created: bool,
    imported_keys: Vec<String>,
}

#[derive(Debug, Serialize)]
struct RecoveryGenReport {
    id: String,
    label: String,
    kind: KeyKind,
    recipient: String,
    post_quantum: bool,
    written_to: Option<String>,
}

#[derive(Debug, Serialize)]
struct ImportAgeReport {
    directory: String,
    imported_keys: Vec<String>,
}

#[derive(Debug, Serialize)]
struct RemoveReport {
    removed: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    updated_profiles: Vec<String>,
}

#[derive(Debug, Serialize)]
struct StorageCheckResult {
    id: String,
    kind: StorageKind,
    endpoint: String,
    ok: bool,
    message: String,
}

#[derive(Debug, Serialize)]
struct PruneReport {
    profile: String,
    keep_last: usize,
    pruned_count: usize,
}

#[derive(Debug, Serialize)]
struct VaultEditReport {
    profile: String,
    modified: bool,
    report: Option<BackupReport>,
}

#[derive(Debug, Serialize)]
struct SyncReport {
    synced_count: usize,
    items: Vec<PendingSyncItem>,
}

#[derive(Debug, Serialize)]
struct ScheduleDisableReport {
    profile: String,
    disabled: bool,
}

pub fn run_from_env() -> Result<()> {
    let cli = Cli::parse();
    execute(cli)
}

pub fn execute(cli: Cli) -> Result<()> {
    let config_path = cli
        .config
        .clone()
        .unwrap_or_else(Config::default_config_path);
    let json = cli.json;

    match cli.command.unwrap_or(Commands::Status) {
        Commands::Status => cli_ux::cmd_status_colored(&config_path, json),
        Commands::Setup => cli_ux::cmd_setup(&config_path, json),
        Commands::Add { command } => cli_ux::cmd_add(&config_path, command, json),
        Commands::Ls { target } => cli_ux::cmd_ls(&config_path, target, json),
        Commands::Rm { id } => cli_ux::cmd_rm(&config_path, &id, json),
        Commands::Init { import_age_dir } => cmd_init(&config_path, import_age_dir, json),
        Commands::Key { command } => cmd_key(&config_path, command, json),
        Commands::Storage { command } => cmd_storage(&config_path, command, json),
        Commands::Profile { command } => cmd_profile(&config_path, command, json),
        Commands::Backup { profile_id, all } => cmd_backup(&config_path, profile_id, all, json),
        Commands::Restore {
            profile_id,
            to,
            snapshot,
            identity,
        } => cmd_restore(
            &config_path,
            &profile_id,
            &to,
            snapshot.as_deref(),
            identity.as_deref(),
            json,
        ),
        Commands::Snaps {
            profile_id,
            identity,
        } => cmd_snapshots(&config_path, &profile_id, identity.as_deref(), json),
        Commands::Edit {
            profile_id,
            identity,
        } => cmd_vault_edit(&config_path, &profile_id, identity.as_deref(), json),
        Commands::Prune {
            profile_id,
            keep_last,
        } => cmd_prune(&config_path, &profile_id, keep_last, json),
        Commands::Vault { command } => match command {
            VaultCommands::Edit {
                profile_id,
                identity,
            } => cmd_vault_edit(&config_path, &profile_id, identity.as_deref(), json),
        },
        Commands::Sync => cmd_sync(&config_path, json),
        Commands::Secret { command } => cli_ux::cmd_secret(&config_path, command, json),
        Commands::Quota { storage_id, limit } => {
            cli_ux::cmd_quota(&config_path, storage_id, limit, json)
        }
        Commands::Schedule { command } => cmd_schedule(&config_path, command, json),
        Commands::Doctor => cli_ux::cmd_doctor(&config_path, json),
        Commands::Demo { keep } => {
            let report = demo::run_demo(keep, json)?;
            if json {
                print_json(&report)?;
            }
            Ok(())
        }
        Commands::Completions { shell, install } => cli_ux::cmd_completions(shell, install, json),
        Commands::InternalUnlockRepo { profile, identity } => {
            let cfg = Config::load_from(&config_path)?;
            let pw = engines::unlock_restic_password(&cfg, &profile, identity.as_deref())?;
            println!("{}", pw.trim_end_matches(&['\r', '\n'][..]));
            Ok(())
        }
    }
}

fn print_json<T: Serialize>(value: &T) -> Result<()> {
    println!("{}", serde_json::to_string_pretty(value)?);
    Ok(())
}

fn cmd_init(config_path: &Path, import_age_dir: Option<PathBuf>, json: bool) -> Result<()> {
    let existed = config_path.exists();
    let mut cfg = Config::load_from(config_path)?;
    let imported_keys = if let Some(dir) = import_age_dir {
        keys::import_age_dir(&mut cfg, &dir)?
    } else {
        Vec::new()
    };

    if !existed || !imported_keys.is_empty() {
        cfg.save_to(config_path)?;
    }

    let report = InitReport {
        config_path: config_path.display().to_string(),
        created: !existed,
        imported_keys,
    };

    if json {
        return print_json(&report);
    }

    if report.created {
        println!("Initialized config at {}", report.config_path);
    } else {
        println!("Config already exists at {}", report.config_path);
    }
    if !report.imported_keys.is_empty() {
        println!("Imported age keys: {}", report.imported_keys.join(", "));
    }
    Ok(())
}

fn cmd_key(config_path: &Path, command: KeyCommands, json: bool) -> Result<()> {
    match command {
        KeyCommands::List => {
            let cfg = Config::load_from(config_path)?;
            let connected = hardware::detect_connected_tokens();
            let list: Vec<KeyStatus> = keys::evaluate_keys(&cfg, &connected);
            if json {
                return print_json(&list);
            }
            if list.is_empty() {
                println!("No keys configured.");
            } else {
                for k in &list {
                    let presence = if k.hardware_present {
                        "[PRESENT]"
                    } else {
                        "[offline]"
                    };
                    let pq = if k.post_quantum { " [PQ]" } else { "" };
                    println!(
                        "{:<14} {:<10} {:<10}{}  {}  {}",
                        k.id,
                        format_key_kind(k.kind),
                        presence,
                        pq,
                        k.recipient_preview,
                        k.label
                    );
                }
            }
            Ok(())
        }
        KeyCommands::Detect => {
            let tokens: Vec<HardwareTokenInfo> = hardware::detect_connected_tokens();
            if json {
                return print_json(&tokens);
            }
            if tokens.is_empty() {
                println!("No hardware tokens detected.");
            } else {
                for t in &tokens {
                    let serial = t.serial.map(|s| format!(" serial={s}")).unwrap_or_default();
                    let dev = t
                        .device_path
                        .as_deref()
                        .map(|d| format!(" path={d}"))
                        .unwrap_or_default();
                    println!(
                        "{:<12} {} ({}:{}){}{}",
                        t.kind, t.product_name, t.vendor_id, t.product_id, serial, dev
                    );
                }
            }
            Ok(())
        }
        KeyCommands::Enroll {
            id,
            kind,
            label,
            classic,
            usb_match,
            serial,
        } => {
            let mut cfg = Config::load_from(config_path)?;
            if cfg.keys.iter().any(|k| k.id == id) {
                return Err(ZkeepError::Config(format!(
                    "key '{id}' already exists in configuration"
                )));
            }
            let effective_label = label.unwrap_or_else(|| id.clone());
            let enrolled = keys::enroll_hardware_key(
                kind.into(),
                &id,
                &effective_label,
                !classic,
                usb_match,
                serial,
            )?;
            cfg.keys.push(enrolled.clone());
            cfg.save_to(config_path)?;

            if json {
                return print_json(&enrolled);
            }
            println!(
                "Enrolled hardware key '{}' ({}) -> {}",
                enrolled.id,
                format_key_kind(enrolled.kind),
                enrolled.recipient
            );
            Ok(())
        }
        KeyCommands::GenRecovery {
            id,
            label,
            classic,
            write_ram,
        } => {
            if json && write_ram.is_none() {
                return Err(ZkeepError::Config(
                    "refusing to output offline recovery secret in --json mode without --write-ram <PATH>"
                        .into(),
                ));
            }
            let mut cfg = Config::load_from(config_path)?;
            if cfg.keys.iter().any(|k| k.id == id) {
                return Err(ZkeepError::Config(format!(
                    "key '{id}' already exists in configuration"
                )));
            }

            let generated = keys::generate_offline_key(!classic)?;
            let kind = if classic {
                KeyKind::AgeClassicOffline
            } else {
                KeyKind::AgePqOffline
            };
            let effective_label = label.unwrap_or_else(|| id.clone());
            let key_cfg = KeyConfig {
                id: id.clone(),
                label: effective_label.clone(),
                kind,
                recipient: generated.public_recipient.clone(),
                identity_file: None,
                usb_match: None,
                serial: None,
            };

            if let Some(ram_path) = &write_ram {
                write_secret_0600(ram_path, generated.secret_key.as_str())?;
            }

            cfg.keys.push(key_cfg);
            cfg.save_to(config_path)?;

            let report = RecoveryGenReport {
                id,
                label: effective_label,
                kind,
                recipient: generated.public_recipient.clone(),
                post_quantum: generated.post_quantum,
                written_to: write_ram.as_ref().map(|p| p.display().to_string()),
            };

            if json {
                return print_json(&report);
            }

            println!("Generated offline recovery key '{}':", report.id);
            println!("  Public recipient: {}", report.recipient);
            if let Some(path) = &report.written_to {
                println!("  Secret key written (0600) to: {path}");
            } else {
                println!();
                println!("  Secret key (KEEP OFFLINE):");
                println!("  {}", generated.secret_key.as_str());
            }
            println!();
            println!(
                "WARNING: Write this secret key on paper or steel and store it offline.\n\
                 NEVER commit it to git or save it in config.toml. Only the public recipient was saved."
            );
            Ok(())
        }
        KeyCommands::ImportAge { dir } => {
            let target_dir = dir.unwrap_or_else(default_age_dir);
            let mut cfg = Config::load_from(config_path)?;
            let imported = keys::import_age_dir(&mut cfg, &target_dir)?;
            cfg.save_to(config_path)?;

            let report = ImportAgeReport {
                directory: target_dir.display().to_string(),
                imported_keys: imported,
            };
            if json {
                return print_json(&report);
            }
            if report.imported_keys.is_empty() {
                println!("No new age keys found in {}", report.directory);
            } else {
                println!(
                    "Imported keys from {}: {}",
                    report.directory,
                    report.imported_keys.join(", ")
                );
            }
            Ok(())
        }
        KeyCommands::Remove { id } => {
            let mut cfg = Config::load_from(config_path)?;
            cfg.find_key(&id)?;

            let sole_dependents: Vec<String> = cfg
                .profiles
                .iter()
                .filter(|p| {
                    p.keys.iter().any(|k| k == &id)
                        && p.keys.iter().filter(|k| *k != &id).count() == 0
                })
                .map(|p| p.id.clone())
                .collect();
            if !sole_dependents.is_empty() {
                return Err(ZkeepError::Config(format!(
                    "cannot remove key '{id}': profile(s) [{}] solely depend on it",
                    sole_dependents.join(", ")
                )));
            }

            cfg.keys.retain(|k| k.id != id);
            let mut updated_profiles = Vec::new();
            for p in &mut cfg.profiles {
                let before = p.keys.len();
                p.keys.retain(|k| k != &id);
                if p.keys.len() != before {
                    updated_profiles.push(p.id.clone());
                }
            }
            cfg.save_to(config_path)?;

            let report = RemoveReport {
                removed: id.clone(),
                updated_profiles,
            };
            if json {
                return print_json(&report);
            }
            println!("Removed key '{id}'.");
            if !report.updated_profiles.is_empty() {
                println!("Updated profiles: {}", report.updated_profiles.join(", "));
            }
            Ok(())
        }
    }
}

fn cmd_storage(config_path: &Path, command: StorageCommands, json: bool) -> Result<()> {
    match command {
        StorageCommands::List => {
            let cfg = Config::load_from(config_path)?;
            let list: Vec<StorageStatus> = storage::evaluate_storages(&cfg);
            if json {
                return print_json(&list);
            }
            if list.is_empty() {
                println!("No storages configured.");
            } else {
                for s in &list {
                    let state = if s.available {
                        "[READY]"
                    } else if s.optional_when_unplugged {
                        "[UNPLUGGED - optional]"
                    } else {
                        "[UNAVAILABLE]"
                    };
                    println!(
                        "{:<14} {:<7} {:<22} {}  ({})",
                        s.id,
                        format_storage_kind(s.kind),
                        state,
                        s.endpoint,
                        s.detail
                    );
                }
            }
            Ok(())
        }
        StorageCommands::AddLocal {
            id,
            path,
            optional_when_unplugged,
            max_size,
            free_tier,
        } => {
            let max_storage_bytes = resolve_quota_args(max_size.as_deref(), free_tier)?;
            let mut sc = StorageConfig::new(id, StorageKind::Local);
            sc.optional_when_unplugged = optional_when_unplugged;
            sc.path = Some(path);
            sc.max_storage_bytes = max_storage_bytes;
            save_new_storage(config_path, sc, json)
        }
        StorageCommands::AddRclone {
            id,
            remote,
            max_size,
            free_tier,
        } => {
            let max_storage_bytes = resolve_quota_args(max_size.as_deref(), free_tier)?;
            let mut sc = StorageConfig::new(id, StorageKind::Rclone);
            sc.remote = Some(remote);
            sc.max_storage_bytes = max_storage_bytes;
            save_new_storage(config_path, sc, json)
        }
        StorageCommands::AddS3(args) => {
            let max_storage_bytes = resolve_quota_args(args.max_size.as_deref(), args.free_tier)?;
            let mut sc = StorageConfig::new(args.id, StorageKind::S3);
            sc.s3_endpoint = args.endpoint;
            sc.s3_region = args.region;
            sc.s3_bucket = Some(args.bucket);
            sc.s3_prefix = args.prefix;
            sc.s3_access_key_env = args.access_key_env;
            sc.s3_secret_key_env = args.secret_key_env;
            sc.max_storage_bytes = max_storage_bytes;
            save_new_storage(config_path, sc, json)
        }
        StorageCommands::AddSftp(args) => {
            let max_storage_bytes = resolve_quota_args(args.max_size.as_deref(), args.free_tier)?;
            let mut sc = StorageConfig::new(args.id, StorageKind::Sftp);
            sc.sftp_host = Some(args.host);
            sc.sftp_port = args.port;
            sc.sftp_user = Some(args.user);
            sc.sftp_path = Some(args.path);
            sc.sftp_key_path = args.key_path;
            sc.sftp_password_env = args.password_env;
            sc.max_storage_bytes = max_storage_bytes;
            save_new_storage(config_path, sc, json)
        }
        StorageCommands::SetQuota {
            id,
            max_size,
            free_tier,
            unlimited,
        } => {
            let new_limit = if unlimited {
                None
            } else {
                let parsed = resolve_quota_args(max_size.as_deref(), free_tier)?;
                if parsed.is_none() {
                    return Err(ZkeepError::Config(
                        "pass --max-size <SIZE>, --free-tier <r2|b2|oci>, or --unlimited".into(),
                    ));
                }
                parsed
            };
            let mut cfg = Config::load_from(config_path)?;
            let target = cfg
                .storages
                .iter_mut()
                .find(|s| s.id == id)
                .ok_or_else(|| ZkeepError::Config(format!("storage '{id}' not found")))?;
            target.max_storage_bytes = new_limit;
            cfg.save_to(config_path)?;

            #[derive(Serialize)]
            struct QuotaOutput {
                id: String,
                max_storage_bytes: Option<u64>,
            }
            if json {
                print_json(&QuotaOutput {
                    id,
                    max_storage_bytes: new_limit,
                })
            } else {
                match new_limit {
                    Some(b) => println!(
                        "Set hard free-tier quota on storage '{id}' to {} ({b} B).",
                        crate::config::format_decimal_bytes(b)
                    ),
                    None => println!("Removed storage quota on '{id}' (now unlimited)."),
                }
                Ok(())
            }
        }
        StorageCommands::Check { id } => {
            let cfg = Config::load_from(config_path)?;
            let targets: Vec<&StorageConfig> = match &id {
                Some(target_id) => vec![cfg.find_storage(target_id)?],
                None => cfg.storages.iter().collect(),
            };

            let mut results = Vec::with_capacity(targets.len());
            for sc in targets {
                match storage::build_backend(sc) {
                    Ok(backend) => {
                        let endpoint = backend.endpoint_display();
                        match backend.healthcheck() {
                            Ok(msg) => results.push(StorageCheckResult {
                                id: sc.id.clone(),
                                kind: sc.kind,
                                endpoint,
                                ok: true,
                                message: msg,
                            }),
                            Err(err) => results.push(StorageCheckResult {
                                id: sc.id.clone(),
                                kind: sc.kind,
                                endpoint,
                                ok: false,
                                message: err.to_string(),
                            }),
                        }
                    }
                    Err(err) => results.push(StorageCheckResult {
                        id: sc.id.clone(),
                        kind: sc.kind,
                        endpoint: String::new(),
                        ok: false,
                        message: err.to_string(),
                    }),
                }
            }

            if json {
                return print_json(&results);
            }

            if results.is_empty() {
                println!("No storages configured.");
                return Ok(());
            }

            let mut failed = 0usize;
            for r in &results {
                let tag = if r.ok { "[OK]" } else { "[FAIL]" };
                println!(
                    "{:<7} {:<14} {:<7} {} — {}",
                    tag,
                    r.id,
                    format_storage_kind(r.kind),
                    r.endpoint,
                    r.message
                );
                if !r.ok {
                    failed += 1;
                }
            }
            if failed > 0 {
                return Err(ZkeepError::Storage {
                    backend: id.unwrap_or_else(|| "all".into()),
                    message: format!("{failed} storage healthcheck(s) failed"),
                });
            }
            Ok(())
        }
        StorageCommands::Remove { id } => {
            let mut cfg = Config::load_from(config_path)?;
            cfg.find_storage(&id)?;

            let sole_dependents: Vec<String> = cfg
                .profiles
                .iter()
                .filter(|p| {
                    p.storages.iter().any(|s| s == &id)
                        && p.storages.iter().filter(|s| *s != &id).count() == 0
                })
                .map(|p| p.id.clone())
                .collect();
            if !sole_dependents.is_empty() {
                return Err(ZkeepError::Config(format!(
                    "cannot remove storage '{id}': profile(s) [{}] solely depend on it",
                    sole_dependents.join(", ")
                )));
            }

            cfg.storages.retain(|s| s.id != id);
            let mut updated_profiles = Vec::new();
            for p in &mut cfg.profiles {
                let before = p.storages.len();
                p.storages.retain(|s| s != &id);
                if p.storages.len() != before {
                    updated_profiles.push(p.id.clone());
                }
            }
            cfg.save_to(config_path)?;

            let report = RemoveReport {
                removed: id.clone(),
                updated_profiles,
            };
            if json {
                return print_json(&report);
            }
            println!("Removed storage '{id}'.");
            if !report.updated_profiles.is_empty() {
                println!("Updated profiles: {}", report.updated_profiles.join(", "));
            }
            Ok(())
        }
    }
}

fn resolve_quota_args(
    max_size: Option<&str>,
    free_tier: Option<FreeTierPreset>,
) -> Result<Option<u64>> {
    if let Some(preset) = free_tier {
        return Ok(Some(preset.cap_bytes()));
    }
    if let Some(raw) = max_size {
        return Ok(Some(crate::config::parse_byte_size(raw)?));
    }
    Ok(None)
}

fn save_new_storage(config_path: &Path, sc: StorageConfig, json: bool) -> Result<()> {
    let mut cfg = Config::load_from(config_path)?;
    if cfg.storages.iter().any(|s| s.id == sc.id) {
        return Err(ZkeepError::Config(format!(
            "storage '{}' already exists in configuration",
            sc.id
        )));
    }
    cfg.storages.push(sc.clone());
    cfg.save_to(config_path)?;

    if json {
        return print_json(&sc);
    }
    println!(
        "Added {} storage '{}'.",
        format_storage_kind(sc.kind),
        sc.id
    );
    Ok(())
}

fn cmd_profile(config_path: &Path, command: ProfileCommands, json: bool) -> Result<()> {
    match command {
        ProfileCommands::List => {
            let cfg = Config::load_from(config_path)?;
            let summaries: Vec<ProfileSummary> = crate::collect_global_status(&cfg).profiles;
            if json {
                return print_json(&summaries);
            }
            if summaries.is_empty() {
                println!("No profiles configured.");
            } else {
                for p in &summaries {
                    println!(
                        "{:<14} {:<7} paths={}/{}  est={}  keys=[{}]  storages=[{}]",
                        p.id,
                        format_engine_kind(p.engine),
                        p.existing_paths,
                        p.total_paths,
                        human_bytes(p.estimated_bytes),
                        p.keys.join(","),
                        p.storages.join(",")
                    );
                }
            }
            Ok(())
        }
        ProfileCommands::Add(args) => {
            let mut cfg = Config::load_from(config_path)?;
            if cfg.profiles.iter().any(|p| p.id == args.id) {
                return Err(ZkeepError::Config(format!(
                    "profile '{}' already exists in configuration",
                    args.id
                )));
            }
            let keys = normalize_list(args.keys);
            let storages = normalize_list(args.storages);
            let paths = normalize_list(args.paths);
            let excludes = normalize_list(args.excludes);

            if keys.is_empty() {
                return Err(ZkeepError::Config(
                    "profile must reference at least one key".into(),
                ));
            }
            if storages.is_empty() {
                return Err(ZkeepError::Config(
                    "profile must reference at least one storage".into(),
                ));
            }
            if paths.is_empty() {
                return Err(ZkeepError::Config(
                    "profile must include at least one path".into(),
                ));
            }

            for k in &keys {
                cfg.find_key(k)?;
            }
            for s in &storages {
                cfg.find_storage(s)?;
            }

            let profile = ProfileConfig {
                id: args.id,
                description: args.description,
                engine: args.engine.into(),
                keys,
                storages,
                paths,
                excludes,
                compression_level: None,
                retention_keep_last: args.keep_last,
                source: None,
            };
            cfg.profiles.push(profile.clone());
            cfg.save_to(config_path)?;

            if json {
                return print_json(&profile);
            }
            println!(
                "Added {} profile '{}' ({} path(s), {} key(s), {} storage(s)).",
                format_engine_kind(profile.engine),
                profile.id,
                profile.paths.len(),
                profile.keys.len(),
                profile.storages.len()
            );
            Ok(())
        }
        ProfileCommands::AddSource(args) => {
            let mut cfg = Config::load_from(config_path)?;
            if cfg.profiles.iter().any(|p| p.id == args.id) {
                return Err(ZkeepError::Config(format!(
                    "profile '{}' already exists",
                    args.id
                )));
            }
            let keys: Vec<String> = args
                .keys
                .into_iter()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            let storages: Vec<String> = args
                .storages
                .into_iter()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            for k in &keys {
                cfg.find_key(k)?;
            }
            for s in &storages {
                cfg.find_storage(s)?;
            }

            let source_cfg = match args.source {
                SourceKindArg::Bitwarden => {
                    let mut sc = SourceConfig::new(SourceKind::Bitwarden);
                    sc.sync = !args.no_sync;
                    sc.include_attachments = args.include_attachments;
                    sc.organization_id = args.organization_id;
                    sc
                }
                SourceKindArg::Command => {
                    let program = args
                        .cmd
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| {
                            ZkeepError::Config(
                                "`--source command` requires `--cmd <PROGRAM>`".into(),
                            )
                        })?;
                    let mut command = vec![program];
                    command.extend(args.cmd_args);
                    let mut sc = SourceConfig::new(SourceKind::Command);
                    sc.sync = false;
                    sc.command = command;
                    sc.output_name = args.output_name;
                    sc
                }
            };

            let desc = if args.description.is_empty() {
                match source_cfg.kind {
                    SourceKind::Bitwarden => "Bitwarden RAM-streamed Post-Quantum vault".into(),
                    SourceKind::Keepass => {
                        "KeePass pure-Rust RAM-streamed Post-Quantum vault".into()
                    }
                    SourceKind::Pass => "Unix pass RAM-streamed Post-Quantum vault".into(),
                    SourceKind::Gopass => "gopass RAM-streamed Post-Quantum vault".into(),
                    SourceKind::OnePassword => "1Password RAM-streamed Post-Quantum vault".into(),
                    SourceKind::Command => "Command-streamed Post-Quantum vault".into(),
                }
            } else {
                args.description
            };

            let profile = ProfileConfig {
                id: args.id,
                description: desc,
                engine: EngineKind::Vault,
                keys,
                storages,
                paths: Vec::new(),
                excludes: Vec::new(),
                compression_level: None,
                retention_keep_last: args.keep_last,
                source: Some(source_cfg),
            };
            cfg.profiles.push(profile.clone());
            cfg.save_to(config_path)?;

            if json {
                return print_json(&profile);
            }
            println!(
                "Added RAM-source vault profile '{}' (source={:?}, {} key(s), {} storage(s)).",
                profile.id,
                args.source,
                profile.keys.len(),
                profile.storages.len()
            );
            Ok(())
        }
        ProfileCommands::Remove { id } => {
            let mut cfg = Config::load_from(config_path)?;
            cfg.find_profile(&id)?;
            cfg.profiles.retain(|p| p.id != id);
            cfg.save_to(config_path)?;

            let report = RemoveReport {
                removed: id.clone(),
                updated_profiles: Vec::new(),
            };
            if json {
                return print_json(&report);
            }
            println!("Removed profile '{id}'.");
            Ok(())
        }
    }
}

fn cmd_backup(config_path: &Path, profile_id: Option<String>, all: bool, json: bool) -> Result<()> {
    let cfg = Config::load_from(config_path)?;
    if all {
        if cfg.profiles.is_empty() {
            return Err(ZkeepError::Config("no backup profiles configured".into()));
        }
        let mut reports = Vec::with_capacity(cfg.profiles.len());
        for p in &cfg.profiles {
            reports.push(engines::run_backup(&cfg, &p.id)?);
        }
        if json {
            return print_json(&reports);
        }
        for r in &reports {
            print_backup_report(r);
        }
        return Ok(());
    }

    let id = match profile_id {
        Some(id) => id,
        None if cfg.profiles.len() == 1 => cfg.profiles[0].id.clone(),
        None if cfg.profiles.is_empty() => {
            return Err(ZkeepError::Config(
                "no backup profiles configured yet — run `zkeep add files` or `zkeep add bitwarden`"
                    .into(),
            ));
        }
        None => {
            let names: Vec<&str> = cfg.profiles.iter().map(|p| p.id.as_str()).collect();
            return Err(ZkeepError::Config(format!(
                "specify <PROFILE_ID> ({}) or pass `--all`",
                names.join(", ")
            )));
        }
    };
    let report = engines::run_backup(&cfg, &id)?;
    if json {
        return print_json(&report);
    }
    print_backup_report(&report);
    Ok(())
}

fn print_backup_report(r: &BackupReport) {
    println!(
        "Backup '{}' [{}] snapshot={}: {} -> {} (BLAKE3 {}) in {} ms",
        r.profile,
        format_engine_kind(r.engine),
        r.snapshot_id,
        human_bytes(r.source_bytes),
        human_bytes(r.encrypted_bytes),
        r.blake3,
        r.duration_ms
    );
    if !r.uploaded_to.is_empty() {
        println!("  Uploaded to: {}", r.uploaded_to.join(", "));
    }
    if !r.queued_offline.is_empty() {
        println!("  Queued offline: {}", r.queued_offline.join(", "));
    }
    if !r.recovery_kit_pushed.is_empty() {
        println!(
            "  Recovery kit pushed: {}",
            r.recovery_kit_pushed.join(", ")
        );
    }
}

fn cmd_restore(
    config_path: &Path,
    profile_id: &str,
    to: &Path,
    snapshot: Option<&str>,
    identity: Option<&Path>,
    json: bool,
) -> Result<()> {
    let cfg = Config::load_from(config_path)?;
    let report: RestoreReport = engines::run_restore(&cfg, profile_id, snapshot, to, identity)?;
    if json {
        return print_json(&report);
    }
    println!(
        "Restored '{}' snapshot {} to {} using key '{}' ({}, verified={})",
        report.profile,
        report.snapshot_id,
        report.destination,
        report.used_key_id,
        human_bytes(report.restored_bytes),
        report.verified_blake3
    );
    Ok(())
}

fn cmd_snapshots(
    config_path: &Path,
    profile_id: &str,
    identity: Option<&Path>,
    json: bool,
) -> Result<()> {
    let cfg = Config::load_from(config_path)?;
    let snapshots: Vec<SnapshotRecord> =
        engines::list_profile_snapshots(&cfg, profile_id, identity)?;
    if json {
        return print_json(&snapshots);
    }
    if snapshots.is_empty() {
        println!("No snapshots found for profile '{profile_id}'.");
    } else {
        for s in &snapshots {
            let b3 = s.blake3.as_deref().unwrap_or("-");
            println!(
                "{:<16} {:<24} {:<7} {:<12} {:>9}  {}",
                s.id,
                s.created_at,
                format_engine_kind(s.engine),
                s.storage_id,
                human_bytes(s.size_bytes),
                b3
            );
        }
    }
    Ok(())
}

fn cmd_prune(config_path: &Path, profile_id: &str, keep_last: usize, json: bool) -> Result<()> {
    let cfg = Config::load_from(config_path)?;
    let pruned_count = engines::prune_profile(&cfg, profile_id, keep_last)?;
    let report = PruneReport {
        profile: profile_id.to_string(),
        keep_last,
        pruned_count,
    };
    if json {
        return print_json(&report);
    }
    println!(
        "Pruned {pruned_count} snapshot(s) from profile '{profile_id}' (keep_last={keep_last})."
    );
    Ok(())
}

fn cmd_vault_edit(
    config_path: &Path,
    profile_id: &str,
    identity: Option<&Path>,
    json: bool,
) -> Result<()> {
    let cfg = Config::load_from(config_path)?;
    let report = engines::vault_edit_in_ram(&cfg, profile_id, identity)?;
    let out = VaultEditReport {
        profile: profile_id.to_string(),
        modified: report.is_some(),
        report,
    };
    if json {
        return print_json(&out);
    }
    if let Some(r) = &out.report {
        println!("Vault '{profile_id}' updated and re-encrypted.");
        print_backup_report(r);
    } else {
        println!("Vault '{profile_id}' had no changes; nothing uploaded.");
    }
    Ok(())
}

fn cmd_sync(config_path: &Path, json: bool) -> Result<()> {
    let cfg = Config::load_from(config_path)?;
    let items = storage::sync_pending(&cfg)?;
    let report = SyncReport {
        synced_count: items.len(),
        items,
    };
    if json {
        return print_json(&report);
    }
    if report.synced_count == 0 {
        println!("No pending offline uploads synced.");
    } else {
        println!("Synced {} queued upload(s):", report.synced_count);
        for item in &report.items {
            println!(
                "  - {} -> {}:{} ({})",
                item.profile,
                item.storage_id,
                item.remote_key,
                human_bytes(item.size_bytes)
            );
        }
    }
    Ok(())
}

fn cmd_schedule(config_path: &Path, command: ScheduleCommands, json: bool) -> Result<()> {
    match command {
        ScheduleCommands::Enable { profile_id, every } => {
            let cfg = Config::load_from(config_path)?;
            cfg.find_profile(&profile_id)?;
            let info: systemd::ScheduleInfo = systemd::install_user_timer(&profile_id, &every)?;
            if json {
                return print_json(&info);
            }
            println!(
                "Installed schedule for '{}' (OnCalendar={}):",
                info.profile, info.interval
            );
            println!("  Service: {}", info.service_path);
            println!("  Timer:   {}", info.timer_path);
            if let Some(w) = &info.warning {
                println!("  Warning: {w}");
            }
            Ok(())
        }
        ScheduleCommands::Disable { profile_id } => {
            systemd::remove_user_timer(&profile_id)?;
            let report = ScheduleDisableReport {
                profile: profile_id.clone(),
                disabled: true,
            };
            if json {
                return print_json(&report);
            }
            println!("Disabled and removed schedule for '{profile_id}'.");
            Ok(())
        }
    }
}

fn default_age_dir() -> PathBuf {
    dirs::config_dir()
        .or_else(|| dirs::home_dir().map(|h| h.join(".config")))
        .unwrap_or_else(|| PathBuf::from(".config"))
        .join("age")
}

fn write_secret_0600(path: &Path, secret: &str) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    #[cfg(unix)]
    let mut file = {
        use std::os::unix::fs::OpenOptionsExt;
        OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?
    };
    #[cfg(not(unix))]
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(path)?;

    writeln!(file, "{secret}")?;
    file.sync_all()?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

fn normalize_list(items: Vec<String>) -> Vec<String> {
    items
        .into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

fn format_key_kind(kind: KeyKind) -> &'static str {
    match kind {
        KeyKind::Fido2Hmac => "fido2-hmac",
        KeyKind::YubikeyPiv => "yubikey-piv",
        KeyKind::Tpm2 => "tpm2",
        KeyKind::Tkey => "tkey",
        KeyKind::AgePqOffline => "age-pq",
        KeyKind::AgeClassicOffline => "age-classic",
        KeyKind::Ssh => "ssh",
    }
}

fn format_storage_kind(kind: StorageKind) -> &'static str {
    match kind {
        StorageKind::Local => "local",
        StorageKind::Rclone => "rclone",
        StorageKind::S3 => "s3",
        StorageKind::Sftp => "sftp",
    }
}

fn format_engine_kind(kind: EngineKind) -> &'static str {
    match kind {
        EngineKind::Vault => "vault",
        EngineKind::Restic => "restic",
    }
}

fn human_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let mut val = bytes as f64;
    let mut idx = 0usize;
    while val >= 1024.0 && idx < UNITS.len() - 1 {
        val /= 1024.0;
        idx += 1;
    }
    format!("{val:.1} {}", UNITS[idx])
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn sample_config(dir: &TempDir) -> PathBuf {
        let cfg_path = dir.path().join("config.toml");
        let cfg = Config {
            keys: vec![
                KeyConfig {
                    id: "yk-bio".into(),
                    label: "YubiKey Bio".into(),
                    kind: KeyKind::Fido2Hmac,
                    recipient: "age1fido2-hmac1example".into(),
                    identity_file: Some("~/.config/age/bio.identity".into()),
                    usb_match: Some("1050:0402".into()),
                    serial: None,
                },
                KeyConfig {
                    id: "paper-pq".into(),
                    label: "Offline PQ".into(),
                    kind: KeyKind::AgePqOffline,
                    recipient: "age1pq1example".into(),
                    identity_file: None,
                    usb_match: None,
                    serial: None,
                },
            ],
            storages: vec![{
                let mut s = StorageConfig::new("local-usb", StorageKind::Local);
                s.optional_when_unplugged = true;
                s.path = Some(dir.path().join("usb").display().to_string());
                s
            }],
            profiles: vec![],
            ..Config::default()
        };
        cfg.save_to(&cfg_path).unwrap();
        cfg_path
    }

    #[test]
    fn parses_all_subcommands_and_global_flags() {
        let cli = Cli::try_parse_from(["zkeep", "--config", "/tmp/zkeep.toml", "--json", "status"])
            .unwrap();
        assert!(cli.json);
        assert_eq!(cli.config.unwrap(), PathBuf::from("/tmp/zkeep.toml"));
        assert!(matches!(cli.command, Some(Commands::Status)));

        let bare = Cli::try_parse_from(["zkeep"]).unwrap();
        assert!(bare.command.is_none());

        let enroll = Cli::try_parse_from([
            "zkeep",
            "key",
            "enroll",
            "--id",
            "yk-bio",
            "--kind",
            "fido2-hmac",
            "--label",
            "Bio",
            "--usb-match",
            "1050:0402",
            "--serial",
            "12345",
        ])
        .unwrap();
        assert!(matches!(
            enroll.command,
            Some(Commands::Key {
                command: KeyCommands::Enroll { .. }
            })
        ));

        let prof = Cli::try_parse_from([
            "zkeep",
            "profile",
            "add",
            "--id",
            "secrets",
            "--engine",
            "vault",
            "--keys",
            "yk-bio,paper-pq",
            "--storages",
            "local-usb,gdrive",
            "--paths",
            "~/.ssh,~/.gnupg",
            "--excludes",
            "*.log,cache",
            "--keep-last",
            "10",
        ])
        .unwrap();
        match prof.command {
            Some(Commands::Profile {
                command: ProfileCommands::Add(args),
            }) => {
                assert_eq!(args.engine, EngineArg::Vault);
                assert_eq!(args.keys, vec!["yk-bio", "paper-pq"]);
                assert_eq!(args.storages, vec!["local-usb", "gdrive"]);
                assert_eq!(args.paths, vec!["~/.ssh", "~/.gnupg"]);
                assert_eq!(args.excludes, vec!["*.log", "cache"]);
                assert_eq!(args.keep_last, Some(10));
            }
            _ => panic!("unexpected parsed command"),
        }

        let unlock = Cli::try_parse_from([
            "zkeep",
            "internal-unlock-repo",
            "--profile",
            "home",
            "--identity",
            "/dev/shm/rec.key",
        ])
        .unwrap();
        assert!(matches!(
            unlock.command,
            Some(Commands::InternalUnlockRepo { .. })
        ));
    }

    #[test]
    fn ergonomic_cli_commands_work_end_to_end() {
        let temp = TempDir::new().unwrap();
        let cfg_path = temp.path().join("zkeep/config.toml");
        let cfg_str = cfg_path.to_str().unwrap();

        // Add an offline PQ key via `add age`
        let generated = keys::generate_offline_key(true).unwrap();
        execute(
            Cli::try_parse_from([
                "zkeep",
                "--config",
                cfg_str,
                "add",
                "age",
                "paper",
                &generated.public_recipient,
            ])
            .unwrap(),
        )
        .unwrap();

        // Add Cloudflare R2, Backblaze B2, Google Drive, and USB with smart presets
        execute(
            Cli::try_parse_from([
                "zkeep",
                "--config",
                cfg_str,
                "add",
                "r2",
                "--bucket",
                "zkeep-vault",
                "--account-id",
                "deadbeef1234",
                "--eu",
            ])
            .unwrap(),
        )
        .unwrap();
        execute(
            Cli::try_parse_from([
                "zkeep",
                "--config",
                cfg_str,
                "add",
                "b2",
                "--bucket",
                "zkeep-vault",
                "--region",
                "eu-central-003",
            ])
            .unwrap(),
        )
        .unwrap();
        execute(
            Cli::try_parse_from([
                "zkeep",
                "--config",
                cfg_str,
                "add",
                "usb",
                "/mnt/cold-usb/zkeep",
            ])
            .unwrap(),
        )
        .unwrap();

        // Add native Bitwarden, KeePass, pass, and files profiles (auto-picking all keys & storages!)
        execute(
            Cli::try_parse_from([
                "zkeep",
                "--config",
                cfg_str,
                "add",
                "bitwarden",
                "--server",
                "eu",
            ])
            .unwrap(),
        )
        .unwrap();
        execute(
            Cli::try_parse_from([
                "zkeep",
                "--config",
                cfg_str,
                "add",
                "keepass",
                "/tmp/vault.kdbx",
            ])
            .unwrap(),
        )
        .unwrap();
        execute(
            Cli::try_parse_from([
                "zkeep", "--config", cfg_str, "add", "files", "dotfiles", "~/.ssh", "~/.gnupg",
            ])
            .unwrap(),
        )
        .unwrap();

        // Register a command secret and adjust quota
        execute(
            Cli::try_parse_from([
                "zkeep",
                "--config",
                cfg_str,
                "secret",
                "set",
                "r2/access_key",
                "--cmd",
                "printf",
                "demo-key",
            ])
            .unwrap(),
        )
        .unwrap();
        execute(Cli::try_parse_from(["zkeep", "--config", cfg_str, "quota", "r2", "8GB"]).unwrap())
            .unwrap();

        let cfg = Config::load_from(&cfg_path).unwrap();
        assert_eq!(cfg.keys.len(), 1);
        assert_eq!(cfg.storages.len(), 3);
        assert_eq!(cfg.profiles.len(), 3);
        assert_eq!(
            cfg.find_storage("r2").unwrap().max_storage_bytes,
            Some(8_000_000_000)
        );
        assert_eq!(
            cfg.find_storage("b2").unwrap().max_storage_bytes,
            Some(9_500_000_000)
        );
        assert!(cfg.find_storage("usb").unwrap().optional_when_unplugged);
        assert_eq!(cfg.find_profile("bitwarden").unwrap().keys, vec!["paper"]);
        assert_eq!(
            cfg.find_profile("bitwarden").unwrap().storages,
            vec!["r2", "b2", "usb"]
        );
        assert!(cfg.secret_cmds.contains_key("r2/access_key"));

        // Doctor, ls, completions, rm work cleanly
        execute(Cli::try_parse_from(["zkeep", "--config", cfg_str, "--json", "doctor"]).unwrap())
            .unwrap();
        execute(
            Cli::try_parse_from(["zkeep", "--config", cfg_str, "--json", "ls", "secrets"]).unwrap(),
        )
        .unwrap();
        execute(Cli::try_parse_from(["zkeep", "--config", cfg_str, "completions", "zsh"]).unwrap())
            .unwrap();
        execute(Cli::try_parse_from(["zkeep", "--config", cfg_str, "rm", "keepass"]).unwrap())
            .unwrap();
        assert_eq!(Config::load_from(&cfg_path).unwrap().profiles.len(), 2);
    }

    #[test]
    fn init_and_storage_and_profile_crud_roundtrip() {
        let temp = TempDir::new().unwrap();
        let cfg_path = temp.path().join("zkeep/config.toml");

        // init creates config
        execute(
            Cli::try_parse_from([
                "zkeep",
                "--config",
                cfg_path.to_str().unwrap(),
                "--json",
                "init",
            ])
            .unwrap(),
        )
        .unwrap();
        assert!(cfg_path.exists());

        // add storages
        execute(
            Cli::try_parse_from([
                "zkeep",
                "--config",
                cfg_path.to_str().unwrap(),
                "storage",
                "add-local",
                "--id",
                "usb",
                "--path",
                "/mnt/usb/zkeep",
                "--optional-when-unplugged",
            ])
            .unwrap(),
        )
        .unwrap();

        execute(
            Cli::try_parse_from([
                "zkeep",
                "--config",
                cfg_path.to_str().unwrap(),
                "storage",
                "add-rclone",
                "--id",
                "gdrive",
                "--remote",
                "gdrive:ZeroKnowledge/zkeep",
            ])
            .unwrap(),
        )
        .unwrap();

        execute(
            Cli::try_parse_from([
                "zkeep",
                "--config",
                cfg_path.to_str().unwrap(),
                "storage",
                "add-s3",
                "--id",
                "r2",
                "--bucket",
                "zkeep-vault",
                "--endpoint",
                "https://example.r2.cloudflarestorage.com",
                "--region",
                "auto",
                "--prefix",
                "host1",
            ])
            .unwrap(),
        )
        .unwrap();

        execute(
            Cli::try_parse_from([
                "zkeep",
                "--config",
                cfg_path.to_str().unwrap(),
                "storage",
                "add-sftp",
                "--id",
                "nas",
                "--host",
                "nas.local",
                "--user",
                "backup",
                "--path",
                "/volume1/zkeep",
                "--port",
                "2222",
            ])
            .unwrap(),
        )
        .unwrap();

        let loaded = Config::load_from(&cfg_path).unwrap();
        assert_eq!(loaded.storages.len(), 4);
    }

    #[test]
    fn key_and_storage_removal_enforces_sole_dependency() {
        let temp = TempDir::new().unwrap();
        let cfg_path = sample_config(&temp);

        execute(
            Cli::try_parse_from([
                "zkeep",
                "--config",
                cfg_path.to_str().unwrap(),
                "profile",
                "add",
                "--id",
                "vault",
                "--engine",
                "vault",
                "--keys",
                "yk-bio",
                "--storages",
                "local-usb",
                "--paths",
                temp.path().to_str().unwrap(),
            ])
            .unwrap(),
        )
        .unwrap();

        // Removing sole key fails
        let err = execute(
            Cli::try_parse_from([
                "zkeep",
                "--config",
                cfg_path.to_str().unwrap(),
                "key",
                "remove",
                "yk-bio",
            ])
            .unwrap(),
        )
        .unwrap_err();
        assert!(err.to_string().contains("solely depend"));

        // Removing unused key succeeds
        execute(
            Cli::try_parse_from([
                "zkeep",
                "--config",
                cfg_path.to_str().unwrap(),
                "key",
                "remove",
                "paper-pq",
            ])
            .unwrap(),
        )
        .unwrap();

        // Removing sole storage fails
        let err = execute(
            Cli::try_parse_from([
                "zkeep",
                "--config",
                cfg_path.to_str().unwrap(),
                "storage",
                "remove",
                "local-usb",
            ])
            .unwrap(),
        )
        .unwrap_err();
        assert!(err.to_string().contains("solely depend"));
    }

    #[test]
    fn gen_recovery_refuses_json_without_write_ram() {
        let temp = TempDir::new().unwrap();
        let cfg_path = temp.path().join("config.toml");

        let err = execute(
            Cli::try_parse_from([
                "zkeep",
                "--config",
                cfg_path.to_str().unwrap(),
                "--json",
                "key",
                "gen-recovery",
                "--id",
                "paper",
            ])
            .unwrap(),
        )
        .unwrap_err();
        assert!(err.to_string().contains("--write-ram"));
    }

    #[test]
    fn parses_remaining_commands_and_executes_read_commands() {
        let temp = TempDir::new().unwrap();
        let cfg_path = sample_config(&temp);
        let cfg_str = cfg_path.to_str().unwrap();

        for args in [
            vec!["zkeep", "--config", cfg_str, "--json", "status"],
            vec!["zkeep", "--config", cfg_str, "--json", "key", "list"],
            vec!["zkeep", "--config", cfg_str, "--json", "key", "detect"],
            vec!["zkeep", "--config", cfg_str, "--json", "storage", "list"],
            vec!["zkeep", "--config", cfg_str, "--json", "profile", "list"],
            vec!["zkeep", "--config", cfg_str, "--json", "sync"],
        ] {
            execute(Cli::try_parse_from(args).unwrap()).unwrap();
        }

        for parse_args in [
            vec!["zkeep", "backup", "--all"],
            vec!["zkeep", "backup", "vault"],
            vec![
                "zkeep",
                "restore",
                "vault",
                "--to",
                "/tmp/out",
                "--snapshot",
                "snap1",
                "--identity",
                "/dev/shm/rec.key",
            ],
            vec![
                "zkeep",
                "snapshots",
                "vault",
                "--identity",
                "/dev/shm/rec.key",
            ],
            vec!["zkeep", "prune", "vault", "--keep-last", "7"],
            vec![
                "zkeep",
                "vault",
                "edit",
                "vault",
                "--identity",
                "/dev/shm/rec.key",
            ],
            vec!["zkeep", "storage", "check"],
            vec!["zkeep", "storage", "check", "local-usb"],
            vec!["zkeep", "schedule", "enable", "vault", "--every", "daily"],
            vec!["zkeep", "schedule", "disable", "vault"],
        ] {
            Cli::try_parse_from(parse_args).unwrap();
        }
    }
}
