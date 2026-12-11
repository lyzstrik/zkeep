use thiserror::Error;

#[derive(Debug, Error)]
pub enum ZkeepError {
    #[error("configuration error: {0}")]
    Config(String),

    #[error("cryptography error: {0}")]
    Crypto(String),

    #[error("key '{0}' not found in configuration")]
    KeyNotFound(String),

    #[error("no configured hardware or identity key is currently available: {0}")]
    NoKeyAvailable(String),

    #[error("storage backend '{backend}' error: {message}")]
    Storage { backend: String, message: String },

    #[error("backup engine error: {0}")]
    Engine(String),

    #[error("integrity verification failed for '{item}': expected {expected}, got {actual}")]
    IntegrityMismatch {
        item: String,
        expected: String,
        actual: String,
    },

    #[error("required external tool '{tool}' is not installed or failed: {hint}")]
    ExternalTool { tool: String, hint: String },

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("TOML serialization error: {0}")]
    TomlDe(#[from] toml::de::Error),

    #[error("TOML encoding error: {0}")]
    TomlSer(#[from] toml::ser::Error),

    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
}

pub type Result<T> = std::result::Result<T, ZkeepError>;
