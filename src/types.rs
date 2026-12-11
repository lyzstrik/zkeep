use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum KeyKind {
    Fido2Hmac,
    YubikeyPiv,
    Tpm2,
    Tkey,
    AgePqOffline,
    AgeClassicOffline,
    Ssh,
}

impl KeyKind {
    pub fn is_hardware(self) -> bool {
        matches!(
            self,
            Self::Fido2Hmac | Self::YubikeyPiv | Self::Tpm2 | Self::Tkey
        )
    }

    pub fn plugin_binary(self) -> Option<&'static str> {
        match self {
            Self::Fido2Hmac => Some("age-plugin-fido2-hmac"),
            Self::YubikeyPiv => Some("age-plugin-yubikey"),
            Self::Tpm2 => Some("age-plugin-tpm"),
            Self::Tkey => Some("age-plugin-tkey"),
            Self::AgePqOffline | Self::AgeClassicOffline | Self::Ssh => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum StorageKind {
    Local,
    Rclone,
    S3,
    Sftp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EngineKind {
    Vault,
    Restic,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SourceKind {
    Bitwarden,
    Keepass,
    Pass,
    Gopass,
    OnePassword,
    Command,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HardwareTokenInfo {
    pub kind: String,
    pub vendor_id: String,
    pub product_id: String,
    pub product_name: String,
    pub serial: Option<u32>,
    pub device_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyStatus {
    pub id: String,
    pub label: String,
    pub kind: KeyKind,
    pub recipient_preview: String,
    pub identity_file: Option<String>,
    pub identity_exists: bool,
    pub hardware_present: bool,
    pub post_quantum: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteObject {
    pub key: String,
    pub size_bytes: u64,
    pub modified_at: Option<String>,
    pub blake3: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StorageStatus {
    pub id: String,
    pub kind: StorageKind,
    pub endpoint: String,
    pub available: bool,
    pub optional_when_unplugged: bool,
    pub pending_uploads: usize,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotRecord {
    pub id: String,
    pub profile: String,
    pub engine: EngineKind,
    pub created_at: String,
    pub size_bytes: u64,
    pub blake3: Option<String>,
    pub storage_id: String,
    pub paths: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupReport {
    pub profile: String,
    pub engine: EngineKind,
    pub snapshot_id: String,
    pub archive_name: Option<String>,
    pub source_bytes: u64,
    pub encrypted_bytes: u64,
    pub blake3: String,
    pub uploaded_to: Vec<String>,
    pub queued_offline: Vec<String>,
    pub recovery_kit_pushed: Vec<String>,
    pub duration_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RestoreReport {
    pub profile: String,
    pub engine: EngineKind,
    pub snapshot_id: String,
    pub destination: String,
    pub used_key_id: String,
    pub verified_blake3: bool,
    pub restored_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingSyncItem {
    pub profile: String,
    pub storage_id: String,
    pub staged_path: String,
    pub remote_key: String,
    pub blake3: String,
    pub size_bytes: u64,
    pub queued_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProfileSummary {
    pub id: String,
    pub description: String,
    pub engine: EngineKind,
    pub keys: Vec<String>,
    pub storages: Vec<String>,
    pub existing_paths: usize,
    pub total_paths: usize,
    pub estimated_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GlobalStatus {
    pub version: String,
    pub config_path: String,
    pub connected_tokens: Vec<HardwareTokenInfo>,
    pub keys: Vec<KeyStatus>,
    pub storages: Vec<StorageStatus>,
    pub profiles: Vec<ProfileSummary>,
    pub pending_sync_count: usize,
}
