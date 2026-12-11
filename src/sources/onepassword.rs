use crate::config::SourceConfig;
use crate::error::{Result, ZkeepError};
use crate::sources::{SourceExportSummary, SourceProvider, write_ram_file};
use crate::types::SourceKind;
use serde::Deserialize;
use std::path::Path;
use std::process::Command;
use zeroize::Zeroizing;

/// Exports 1Password vault items strictly into `/dev/shm` RAM via the official `op` CLI
/// (1Password uses a proprietary protocol requiring the official `op` client).
pub struct OnePasswordSource {
    account: Option<String>,
    vault: Option<String>,
}

impl OnePasswordSource {
    pub fn new(cfg: &SourceConfig) -> Result<Self> {
        Ok(Self {
            account: cfg.account.clone(),
            vault: cfg.vault.clone(),
        })
    }

    fn base_args(&self) -> Vec<String> {
        let mut args = Vec::new();
        if let Some(acc) = &self.account {
            args.push("--account".into());
            args.push(acc.clone());
        }
        if let Some(vault) = &self.vault {
            args.push("--vault".into());
            args.push(vault.clone());
        }
        args
    }
}

#[derive(Debug, Deserialize)]
struct OpItemStub {
    id: String,
}

impl SourceProvider for OnePasswordSource {
    fn kind(&self) -> SourceKind {
        SourceKind::OnePassword
    }

    fn export_to_ram(&self, ram_dir: &Path) -> Result<SourceExportSummary> {
        let mut list_cmd = Command::new("op");
        list_cmd
            .args(["item", "list", "--format=json"])
            .args(self.base_args());
        let list_out = list_cmd.output().map_err(map_op_err)?;
        if !list_out.status.success() {
            let stderr = String::from_utf8_lossy(&list_out.stderr).trim().to_string();
            return Err(ZkeepError::Engine(format!(
                "`op item list` failed (run `op signin` first): {stderr}"
            )));
        }

        let stubs: Vec<OpItemStub> = serde_json::from_slice(&list_out.stdout)
            .map_err(|e| ZkeepError::Engine(format!("failed to parse `op item list` JSON: {e}")))?;

        let mut items = Vec::with_capacity(stubs.len());
        for stub in &stubs {
            let mut get_cmd = Command::new("op");
            get_cmd
                .args(["item", "get", &stub.id, "--format=json"])
                .args(self.base_args());
            let get_out = get_cmd.output().map_err(map_op_err)?;
            if !get_out.status.success() {
                let stderr = String::from_utf8_lossy(&get_out.stderr).trim().to_string();
                return Err(ZkeepError::Engine(format!(
                    "`op item get {}` failed: {stderr}",
                    stub.id
                )));
            }
            let item: serde_json::Value = serde_json::from_slice(&get_out.stdout).map_err(|e| {
                ZkeepError::Engine(format!(
                    "failed to parse `op item get {}` JSON: {e}",
                    stub.id
                ))
            })?;
            items.push(item);
        }

        let doc = serde_json::json!({
            "format": "zkeep-1password-export-v1",
            "encrypted": false,
            "account": self.account,
            "vault": self.vault,
            "items": items,
        });
        let raw_json = Zeroizing::new(serde_json::to_vec_pretty(&doc)?);
        write_ram_file(&ram_dir.join("1password-export.json"), &raw_json)?;

        Ok(SourceExportSummary {
            files_exported: 1,
            total_bytes: raw_json.len() as u64,
            detail: format!("1Password RAM export ({} items)", stubs.len()),
        })
    }
}

fn map_op_err(e: std::io::Error) -> ZkeepError {
    if e.kind() == std::io::ErrorKind::NotFound {
        ZkeepError::ExternalTool {
            tool: "op".into(),
            hint: "install 1Password CLI (`op`) and run `eval $(op signin)`".into(),
        }
    } else {
        ZkeepError::Io(e)
    }
}
