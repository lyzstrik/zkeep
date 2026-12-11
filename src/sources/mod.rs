pub mod bitwarden;
pub mod command;
pub mod keepass;
pub mod onepassword;
pub mod pass;

use crate::config::SourceConfig;
use crate::error::Result;
use crate::types::SourceKind;
use std::path::Path;

#[derive(Debug, Clone)]
pub struct SourceExportSummary {
    pub files_exported: usize,
    pub total_bytes: u64,
    pub detail: String,
}

/// Pluggable secret/data source that exports plaintext strictly into a `/dev/shm` RAM directory
/// (never touching persistent disk), immediately encrypted by `VaultEngine` and zero-scrubbed.
pub trait SourceProvider: Send + Sync {
    fn kind(&self) -> SourceKind;
    fn export_to_ram(&self, ram_dir: &Path) -> Result<SourceExportSummary>;
}

pub fn build_source(cfg: &SourceConfig) -> Result<Box<dyn SourceProvider>> {
    match cfg.kind {
        SourceKind::Bitwarden => Ok(Box::new(bitwarden::BitwardenSource::new(cfg)?)),
        SourceKind::Keepass => Ok(Box::new(keepass::KeepassSource::new(cfg)?)),
        SourceKind::Pass | SourceKind::Gopass => Ok(Box::new(pass::PassSource::new(cfg)?)),
        SourceKind::OnePassword => Ok(Box::new(onepassword::OnePasswordSource::new(cfg)?)),
        SourceKind::Command => Ok(Box::new(command::CommandSource::new(cfg)?)),
    }
}

pub(crate) fn sanitize_filename(raw: &str) -> String {
    let base = Path::new(raw)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("export.bin");
    let mut out = String::with_capacity(base.len());
    for ch in base.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_') {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() || out == "." || out == ".." {
        "export.bin".into()
    } else {
        out
    }
}

pub(crate) fn write_ram_file(path: &Path, data: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
        }
    }
    std::fs::write(path, data)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}
