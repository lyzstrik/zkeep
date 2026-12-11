use crate::config::Config;
use crate::error::{Result, ZkeepError};
use crate::types::EngineKind;
use clap::ValueEnum;
use clap_complete::engine::CompletionCandidate;
use serde::Serialize;
use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};

const BLOCK_START: &str = "# >>> zkeep dynamic completions >>>";
const BLOCK_END: &str = "# <<< zkeep dynamic completions <<<";

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ShellKind {
    Zsh,
    Bash,
    Fish,
}

impl ShellKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Zsh => "zsh",
            Self::Bash => "bash",
            Self::Fish => "fish",
        }
    }

    pub fn detect_from_env() -> Option<Self> {
        let shell = std::env::var("SHELL").ok()?;
        let base = Path::new(&shell).file_name()?.to_str()?;
        match base {
            "zsh" => Some(Self::Zsh),
            "bash" => Some(Self::Bash),
            "fish" => Some(Self::Fish),
            _ => None,
        }
    }

    pub fn hook_snippet(self) -> &'static str {
        match self {
            Self::Zsh => {
                "if command -v zkeep >/dev/null 2>&1; then source <(COMPLETE=zsh zkeep); fi"
            }
            Self::Bash => {
                "if command -v zkeep >/dev/null 2>&1; then source <(COMPLETE=bash zkeep); fi"
            }
            Self::Fish => "if type -q zkeep\n    COMPLETE=fish zkeep | source\nend",
        }
    }

    pub fn default_rc_path(self) -> Result<PathBuf> {
        let home = dirs::home_dir().ok_or_else(|| {
            ZkeepError::Config("cannot locate home directory for shell completion install".into())
        })?;
        Ok(match self {
            Self::Zsh => {
                if let Ok(zdot) = std::env::var("ZDOTDIR")
                    && !zdot.is_empty()
                {
                    PathBuf::from(zdot).join(".zshrc")
                } else {
                    home.join(".zshrc")
                }
            }
            Self::Bash => home.join(".bashrc"),
            Self::Fish => dirs::config_dir()
                .unwrap_or_else(|| home.join(".config"))
                .join("fish/completions/zkeep.fish"),
        })
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct CompletionInstallReport {
    pub shell: ShellKind,
    pub target_file: String,
    pub installed: bool,
    pub already_present: bool,
    pub activation_hint: String,
}

/// Idempotently installs the dynamic `CompleteEnv` completion hook for `shell` (auto-detected from `$SHELL`).
pub fn install_completions(shell: Option<ShellKind>) -> Result<CompletionInstallReport> {
    let shell = shell
        .or_else(ShellKind::detect_from_env)
        .ok_or_else(|| {
            ZkeepError::Config(
                "could not detect shell from $SHELL — specify `zkeep completions zsh|bash|fish --install`"
                    .into(),
            )
        })?;
    let target = shell.default_rc_path()?;
    install_completions_to(shell, &target)
}

pub fn install_completions_to(shell: ShellKind, target: &Path) -> Result<CompletionInstallReport> {
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent)?;
    }

    let managed_block = format!("{BLOCK_START}\n{}\n{BLOCK_END}\n", shell.hook_snippet());
    let existing = if target.exists() {
        fs::read_to_string(target)?
    } else {
        String::new()
    };

    let (updated, already_present) = if let (Some(start), Some(end_rel)) =
        (existing.find(BLOCK_START), existing.find(BLOCK_END))
    {
        let end = end_rel + BLOCK_END.len();
        let end_with_nl = if existing[end..].starts_with('\n') {
            end + 1
        } else {
            end
        };
        let old_block = &existing[start..end_with_nl];
        if old_block == managed_block {
            (existing, true)
        } else {
            let mut next = String::with_capacity(existing.len() + managed_block.len());
            next.push_str(&existing[..start]);
            next.push_str(&managed_block);
            next.push_str(&existing[end_with_nl..]);
            (next, false)
        }
    } else {
        let mut next = existing;
        if !next.is_empty() && !next.ends_with('\n') {
            next.push('\n');
        }
        if !next.is_empty() {
            next.push('\n');
        }
        next.push_str(&managed_block);
        (next, false)
    };

    if !already_present {
        fs::write(target, updated)?;
    }

    let activation_hint = match shell {
        ShellKind::Zsh => format!("source {}", target.display()),
        ShellKind::Bash => format!("source {}", target.display()),
        ShellKind::Fish => "open a new fish shell (loaded automatically from completions/)".into(),
    };

    Ok(CompletionInstallReport {
        shell,
        target_file: target.display().to_string(),
        installed: true,
        already_present,
        activation_hint,
    })
}

/// Checks whether dynamic completions are already installed for the detected shell.
pub fn is_completions_installed_for_env() -> Option<(ShellKind, PathBuf, bool)> {
    let shell = ShellKind::detect_from_env()?;
    let target = shell.default_rc_path().ok()?;
    let installed = fs::read_to_string(&target)
        .map(|s| s.contains(BLOCK_START) || s.contains("COMPLETE="))
        .unwrap_or(false);
    Some((shell, target, installed))
}

// ============================================================================
// Fast, Config-Only Dynamic Completers (<50ms, ZERO hardware/network/secrets)
// ============================================================================

fn load_config_fast() -> Config {
    Config::load().unwrap_or_default()
}

pub fn complete_profiles(current: &OsStr) -> Vec<CompletionCandidate> {
    let prefix = current.to_str().unwrap_or("");
    let cfg = load_config_fast();
    cfg.profiles
        .into_iter()
        .filter(|p| p.id.starts_with(prefix))
        .map(|p| {
            let eng = match p.engine {
                EngineKind::Vault => "vault",
                EngineKind::Restic => "restic",
            };
            let help = if p.description.is_empty() {
                format!("{eng} profile")
            } else {
                format!("{eng}: {}", p.description)
            };
            CompletionCandidate::new(p.id).help(Some(help.into()))
        })
        .collect()
}

pub fn complete_vault_profiles(current: &OsStr) -> Vec<CompletionCandidate> {
    let prefix = current.to_str().unwrap_or("");
    let cfg = load_config_fast();
    cfg.profiles
        .into_iter()
        .filter(|p| p.engine == EngineKind::Vault && p.id.starts_with(prefix))
        .map(|p| {
            let help = if p.description.is_empty() {
                "vault profile".to_string()
            } else {
                p.description
            };
            CompletionCandidate::new(p.id).help(Some(help.into()))
        })
        .collect()
}

pub fn complete_storages(current: &OsStr) -> Vec<CompletionCandidate> {
    let prefix = current.to_str().unwrap_or("");
    let cfg = load_config_fast();
    cfg.storages
        .into_iter()
        .filter(|s| s.id.starts_with(prefix))
        .map(|s| {
            let detail = s
                .s3_bucket
                .as_deref()
                .map(|b| format!("s3://{b}"))
                .or(s.remote)
                .or(s.path)
                .or(s.sftp_host)
                .unwrap_or_else(|| format!("{:?}", s.kind));
            CompletionCandidate::new(s.id).help(Some(detail.into()))
        })
        .collect()
}

pub fn complete_keys(current: &OsStr) -> Vec<CompletionCandidate> {
    let prefix = current.to_str().unwrap_or("");
    let cfg = load_config_fast();
    cfg.keys
        .into_iter()
        .filter(|k| k.id.starts_with(prefix))
        .map(|k| {
            let help = if k.label.is_empty() {
                format!("{:?}", k.kind)
            } else {
                k.label
            };
            CompletionCandidate::new(k.id).help(Some(help.into()))
        })
        .collect()
}

pub fn complete_secrets(current: &OsStr) -> Vec<CompletionCandidate> {
    let prefix = current.to_str().unwrap_or("");
    let cfg = load_config_fast();
    crate::secrets::list_secrets(&cfg)
        .into_iter()
        .filter(|s| s.name.starts_with(prefix))
        .map(|s| CompletionCandidate::new(s.name).help(Some(s.backend.into())))
        .collect()
}

pub fn complete_any_id(current: &OsStr) -> Vec<CompletionCandidate> {
    let prefix = current.to_str().unwrap_or("");
    let cfg = load_config_fast();
    let mut out = Vec::new();
    for p in cfg.profiles {
        if p.id.starts_with(prefix) {
            out.push(CompletionCandidate::new(p.id).help(Some("profile".into())));
        }
    }
    for s in cfg.storages {
        if s.id.starts_with(prefix) {
            out.push(CompletionCandidate::new(s.id).help(Some("storage".into())));
        }
    }
    for k in cfg.keys {
        if k.id.starts_with(prefix) {
            out.push(CompletionCandidate::new(k.id).help(Some("key".into())));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn install_completions_is_idempotent_for_zsh_bash_fish() {
        let dir = TempDir::new().unwrap();
        for (shell, file) in [
            (ShellKind::Zsh, ".zshrc"),
            (ShellKind::Bash, ".bashrc"),
            (ShellKind::Fish, "zkeep.fish"),
        ] {
            let path = dir.path().join(file);
            fs::write(&path, "# existing user rc\n").unwrap();

            let first = install_completions_to(shell, &path).unwrap();
            assert!(first.installed);
            assert!(!first.already_present);
            let content = fs::read_to_string(&path).unwrap();
            assert!(content.contains("# existing user rc"));
            assert!(content.contains(BLOCK_START));
            assert!(content.contains(shell.hook_snippet()));

            let second = install_completions_to(shell, &path).unwrap();
            assert!(second.already_present);
            assert_eq!(fs::read_to_string(&path).unwrap(), content);
        }
    }
}
