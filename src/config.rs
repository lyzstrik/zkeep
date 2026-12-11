use crate::error::{Result, ZkeepError};
use crate::types::{EngineKind, KeyKind, SourceKind, StorageKind};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Config {
    #[serde(default)]
    pub keys: Vec<KeyConfig>,
    #[serde(default)]
    pub storages: Vec<StorageConfig>,
    #[serde(default)]
    pub profiles: Vec<ProfileConfig>,
    /// Non-secret index of secret names stored inside encrypted `secrets.age`
    /// (enables instant offline `zkeep secret ls` and dynamic Tab completion without touching hardware keys).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub secret_names: Vec<String>,
    /// Optional external command providers for secrets (argv executed directly without a shell,
    /// e.g. `["systemd-creds", "decrypt", "--name=r2", "/path/to.cred"]` or `["secret-tool", "lookup", "service", "zkeep"]`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub secret_cmds: BTreeMap<String, Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyConfig {
    pub id: String,
    #[serde(default)]
    pub label: String,
    pub kind: KeyKind,
    pub recipient: String,
    #[serde(default)]
    pub identity_file: Option<String>,
    /// Optional USB VID:PID match (e.g. "1050:0402" for YubiKey Bio)
    #[serde(default)]
    pub usb_match: Option<String>,
    /// Optional smartcard/YubiKey serial number (e.g. 12345678)
    #[serde(default)]
    pub serial: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StorageConfig {
    pub id: String,
    pub kind: StorageKind,
    #[serde(default)]
    pub optional_when_unplugged: bool,
    /// Used by `local` backend
    #[serde(default)]
    pub path: Option<String>,
    /// Used by `rclone` backend (e.g. "gdrive:ZeroKnowledge/zkeep")
    #[serde(default)]
    pub remote: Option<String>,
    /// Used by `s3` backend
    #[serde(default)]
    pub s3_endpoint: Option<String>,
    #[serde(default)]
    pub s3_region: Option<String>,
    #[serde(default)]
    pub s3_bucket: Option<String>,
    #[serde(default)]
    pub s3_prefix: Option<String>,
    #[serde(default)]
    pub s3_access_key_env: Option<String>,
    #[serde(default)]
    pub s3_secret_key_env: Option<String>,
    /// Optional secret name inside `secrets.age` / `[secret_cmds]` (defaults to `<id>/access_key`)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub s3_access_key_secret: Option<String>,
    /// Optional secret name inside `secrets.age` / `[secret_cmds]` (defaults to `<id>/secret_key`)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub s3_secret_key_secret: Option<String>,
    /// Used by `sftp` backend
    #[serde(default)]
    pub sftp_host: Option<String>,
    #[serde(default)]
    pub sftp_port: Option<u16>,
    #[serde(default)]
    pub sftp_user: Option<String>,
    #[serde(default)]
    pub sftp_path: Option<String>,
    #[serde(default)]
    pub sftp_key_path: Option<String>,
    #[serde(default)]
    pub sftp_password_env: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sftp_password_secret: Option<String>,
    /// Optional hard client-side free-tier cap in bytes (e.g. 9_500_000_000 for Cloudflare R2 10 GB free tier).
    /// When set, zkeep checks current remote usage before uploading and aborts if an upload would exceed this limit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_storage_bytes: Option<u64>,
}

fn default_true() -> bool {
    true
}

/// Optional dynamic source exporter (Bitwarden native/CLI, KeePass `.kdbx`, pass/gopass,
/// 1Password, or custom command) whose output is exported strictly into `/dev/shm` RAM
/// and immediately encrypted by `VaultEngine`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SourceConfig {
    pub kind: SourceKind,
    #[serde(default = "default_true")]
    pub sync: bool,
    #[serde(default)]
    pub include_attachments: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub organization_id: Option<String>,
    /// Bitwarden / Vaultwarden server URL (e.g. `https://vault.bitwarden.eu`, `https://vault.bitwarden.com`, or self-hosted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_url: Option<String>,
    /// Bitwarden account email (used for pure-Rust KDF salt; non-secret).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    /// For Bitwarden: when true, delegate to external `bw` CLI instead of pure-Rust native sync & decryption.
    #[serde(default)]
    pub via_cli: bool,
    /// Path to a KeePass `.kdbx` database file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kdbx_path: Option<String>,
    /// Optional KeePass keyfile path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keyfile_path: Option<String>,
    /// Password store directory for `pass` / `gopass` (defaults to `~/.password-store`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub store_dir: Option<String>,
    /// For `pass` / `gopass`: decrypt `.gpg` entries into RAM JSON so the backup is re-encrypted solely under `zkeep` PQ keys.
    #[serde(default = "default_true")]
    pub decrypt_entries: bool,
    /// Optional 1Password account shorthand/UUID (`op --account`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
    /// Optional 1Password vault name/UUID (`op --vault`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault: Option<String>,
    /// Optional prefix inside `secrets.age` (e.g. `"bitwarden"` -> `bitwarden/client_id`, `bitwarden/client_secret`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_prefix: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub command: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_name: Option<String>,
}

impl SourceConfig {
    pub fn new(kind: SourceKind) -> Self {
        Self {
            kind,
            sync: true,
            include_attachments: false,
            organization_id: None,
            server_url: None,
            email: None,
            via_cli: false,
            kdbx_path: None,
            keyfile_path: None,
            store_dir: None,
            decrypt_entries: true,
            account: None,
            vault: None,
            secret_prefix: None,
            command: Vec::new(),
            output_name: None,
        }
    }
}

impl StorageConfig {
    pub fn new(id: impl Into<String>, kind: StorageKind) -> Self {
        Self {
            id: id.into(),
            kind,
            optional_when_unplugged: false,
            path: None,
            remote: None,
            s3_endpoint: None,
            s3_region: None,
            s3_bucket: None,
            s3_prefix: None,
            s3_access_key_env: None,
            s3_secret_key_env: None,
            s3_access_key_secret: None,
            s3_secret_key_secret: None,
            sftp_host: None,
            sftp_port: None,
            sftp_user: None,
            sftp_path: None,
            sftp_key_path: None,
            sftp_password_env: None,
            sftp_password_secret: None,
            max_storage_bytes: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProfileConfig {
    pub id: String,
    #[serde(default)]
    pub description: String,
    pub engine: EngineKind,
    pub keys: Vec<String>,
    pub storages: Vec<String>,
    #[serde(default)]
    pub paths: Vec<String>,
    #[serde(default)]
    pub excludes: Vec<String>,
    #[serde(default)]
    pub compression_level: Option<i32>,
    #[serde(default)]
    pub retention_keep_last: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<SourceConfig>,
}

impl Config {
    pub fn config_dir() -> PathBuf {
        if let Ok(dir) = std::env::var("ZKEEP_CONFIG_DIR") {
            return PathBuf::from(dir);
        }
        dirs::config_dir()
            .unwrap_or_else(|| dirs::home_dir().unwrap_or_default().join(".config"))
            .join("zkeep")
    }

    pub fn state_dir() -> PathBuf {
        if let Ok(dir) = std::env::var("ZKEEP_STATE_DIR") {
            return PathBuf::from(dir);
        }
        if let Ok(cfg_path) = std::env::var("ZKEEP_CONFIG")
            && let Some(parent) = Path::new(&cfg_path).parent()
        {
            return parent.join("state");
        }
        dirs::state_dir()
            .or_else(dirs::data_local_dir)
            .unwrap_or_else(|| dirs::home_dir().unwrap_or_default().join(".local/state"))
            .join("zkeep")
    }

    pub fn default_config_path() -> PathBuf {
        if let Ok(path) = std::env::var("ZKEEP_CONFIG") {
            return PathBuf::from(path);
        }
        Self::config_dir().join("config.toml")
    }

    pub fn load_from(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = fs::read_to_string(path)?;
        let cfg: Self = toml::from_str(&raw)?;
        Ok(cfg)
    }

    pub fn load() -> Result<Self> {
        Self::load_from(&Self::default_config_path())
    }

    pub fn save_to(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
            }
        }
        let encoded = toml::to_string_pretty(self)?;
        let tmp = path.with_extension("toml.tmp");
        fs::write(&tmp, encoded)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
        }
        fs::rename(&tmp, path)?;
        Ok(())
    }

    pub fn save(&self) -> Result<()> {
        self.save_to(&Self::default_config_path())
    }

    pub fn find_key(&self, id: &str) -> Result<&KeyConfig> {
        self.keys
            .iter()
            .find(|k| k.id == id)
            .ok_or_else(|| ZkeepError::KeyNotFound(id.to_string()))
    }

    pub fn find_storage(&self, id: &str) -> Result<&StorageConfig> {
        self.storages
            .iter()
            .find(|s| s.id == id)
            .ok_or_else(|| ZkeepError::Config(format!("storage '{id}' not found")))
    }

    pub fn find_profile(&self, id: &str) -> Result<&ProfileConfig> {
        self.profiles
            .iter()
            .find(|p| p.id == id)
            .ok_or_else(|| ZkeepError::Config(format!("profile '{id}' not found")))
    }
}

/// Expands leading `~/` and resolves relative paths against `base_dir` if provided.
pub fn expand_path(raw: &str, base_dir: Option<&Path>) -> PathBuf {
    if let Some(rest) = raw.strip_prefix("~/")
        && let Some(home) = dirs::home_dir()
    {
        return home.join(rest);
    }
    let p = PathBuf::from(raw);
    if p.is_relative()
        && let Some(base) = base_dir
    {
        return base.join(p);
    }
    p
}

/// Parses human-readable byte sizes such as `8GB`, `9.5GB`, `500MB`, `10GiB`, `1024KB`, or raw bytes.
pub fn parse_byte_size(raw: &str) -> Result<u64> {
    let s = raw.trim();
    if s.is_empty() {
        return Err(ZkeepError::Config("byte size cannot be empty".into()));
    }
    let split = s
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(s.len());
    let num_str = s[..split].trim();
    let unit = s[split..].trim().to_ascii_lowercase();
    let val: f64 = num_str
        .parse()
        .map_err(|_| ZkeepError::Config(format!("invalid byte size '{raw}'")))?;
    if !val.is_finite() || val <= 0.0 {
        return Err(ZkeepError::Config(format!(
            "byte size '{raw}' must be a positive number"
        )));
    }
    let mult: f64 = match unit.as_str() {
        "" | "b" => 1.0,
        "k" | "kb" => 1_000.0,
        "m" | "mb" => 1_000_000.0,
        "g" | "gb" => 1_000_000_000.0,
        "t" | "tb" => 1_000_000_000_000.0,
        "ki" | "kib" => 1024.0,
        "mi" | "mib" => 1024.0 * 1024.0,
        "gi" | "gib" => 1024.0 * 1024.0 * 1024.0,
        "ti" | "tib" => 1024.0 * 1024.0 * 1024.0 * 1024.0,
        _ => {
            return Err(ZkeepError::Config(format!(
                "unknown size unit '{unit}' in '{raw}' (use B, KB, MB, GB, TB, KiB, MiB, GiB, TiB)"
            )));
        }
    };
    let total = val * mult;
    if !total.is_finite() || total > u64::MAX as f64 {
        return Err(ZkeepError::Config(format!(
            "byte size '{raw}' overflows u64"
        )));
    }
    Ok(total.round() as u64)
}

/// Formats a byte count using decimal units matching cloud provider billing (GB = 10^9 B).
pub fn format_decimal_bytes(bytes: u64) -> String {
    const KB: f64 = 1_000.0;
    const MB: f64 = 1_000_000.0;
    const GB: f64 = 1_000_000_000.0;
    const TB: f64 = 1_000_000_000_000.0;
    let b = bytes as f64;
    if b >= TB {
        format!("{:.2} TB", b / TB)
    } else if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.2} MB", b / MB)
    } else if b >= KB {
        format!("{:.1} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}
