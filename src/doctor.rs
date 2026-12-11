use crate::config::{Config, format_decimal_bytes};
use crate::types::{EngineKind, KeyKind, StorageKind};
use serde::Serialize;
use std::path::Path;
use std::process::Command;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum CheckSeverity {
    Ok,
    Warn,
    Fail,
}

#[derive(Debug, Clone, Serialize)]
pub struct DoctorCheck {
    pub category: String,
    pub name: String,
    pub severity: CheckSeverity,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fix_hint: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DoctorReport {
    pub ok_count: usize,
    pub warn_count: usize,
    pub fail_count: usize,
    pub checks: Vec<DoctorCheck>,
}

impl DoctorReport {
    fn from_checks(checks: Vec<DoctorCheck>) -> Self {
        let ok_count = checks
            .iter()
            .filter(|c| c.severity == CheckSeverity::Ok)
            .count();
        let warn_count = checks
            .iter()
            .filter(|c| c.severity == CheckSeverity::Warn)
            .count();
        let fail_count = checks
            .iter()
            .filter(|c| c.severity == CheckSeverity::Fail)
            .count();
        Self {
            ok_count,
            warn_count,
            fail_count,
            checks,
        }
    }
}

/// Runs a comprehensive, non-destructive security, hardware, dependency, and resilience audit.
pub fn run_doctor(cfg: &Config, config_path: &Path) -> DoctorReport {
    let mut checks = Vec::new();

    // 1. Config & permissions
    if config_path.exists() {
        let perm_ok = check_private_mode(config_path);
        checks.push(DoctorCheck {
            category: "config".into(),
            name: "config.toml".into(),
            severity: if perm_ok {
                CheckSeverity::Ok
            } else {
                CheckSeverity::Warn
            },
            message: if perm_ok {
                format!(
                    "present with private permissions ({})",
                    config_path.display()
                )
            } else {
                format!("permissions too open on {}", config_path.display())
            },
            fix_hint: if perm_ok {
                None
            } else {
                Some(format!("chmod 600 {}", config_path.display()))
            },
        });
    } else {
        checks.push(DoctorCheck {
            category: "config".into(),
            name: "config.toml".into(),
            severity: CheckSeverity::Warn,
            message: format!("not initialized yet ({})", config_path.display()),
            fix_hint: Some("run `zkeep setup` or `zkeep init`".into()),
        });
    }

    let secrets_path = crate::secrets::secrets_file_path();
    if secrets_path.exists() {
        let perm_ok = check_private_mode(&secrets_path);
        checks.push(DoctorCheck {
            category: "config".into(),
            name: "secrets.age".into(),
            severity: if perm_ok {
                CheckSeverity::Ok
            } else {
                CheckSeverity::Warn
            },
            message: format!(
                "Post-Quantum encrypted local secret store ({} indexed secrets)",
                cfg.secret_names.len()
            ),
            fix_hint: if perm_ok {
                None
            } else {
                Some(format!("chmod 600 {}", secrets_path.display()))
            },
        });
    }

    // 2. Hardware & smartcard daemon
    let connected = crate::hardware::detect_connected_tokens();
    let has_pcscd_socket = Path::new("/run/pcscd/pcscd.comm").exists();
    let needs_hw = cfg.keys.iter().any(|k| k.kind.is_hardware());
    checks.push(DoctorCheck {
        category: "hardware".into(),
        name: "pcscd".into(),
        severity: if has_pcscd_socket {
            CheckSeverity::Ok
        } else if needs_hw {
            CheckSeverity::Warn
        } else {
            CheckSeverity::Ok
        },
        message: if has_pcscd_socket {
            "pcscd smartcard socket active (/run/pcscd/pcscd.comm)".into()
        } else {
            "pcscd socket not detected (needed for PIV/OpenPGP/smartcards)".into()
        },
        fix_hint: if has_pcscd_socket {
            None
        } else {
            Some("sudo systemctl enable --now pcscd.socket".into())
        },
    });

    checks.push(DoctorCheck {
        category: "hardware".into(),
        name: "tokens".into(),
        severity: CheckSeverity::Ok,
        message: if connected.is_empty() {
            "no USB/TPM hardware token currently connected".into()
        } else {
            let names: Vec<String> = connected
                .iter()
                .map(|t| format!("{} ({})", t.kind, t.product_name))
                .collect();
            format!("{} connected: {}", connected.len(), names.join(", "))
        },
        fix_hint: None,
    });

    // 3. External tools & plugins
    let needs_rclone = cfg.storages.iter().any(|s| s.kind == StorageKind::Rclone);
    let needs_restic = cfg.profiles.iter().any(|p| p.engine == EngineKind::Restic);
    let mut required_plugins: Vec<&'static str> = cfg
        .keys
        .iter()
        .filter_map(|k| k.kind.plugin_binary())
        .collect();
    required_plugins.sort_unstable();
    required_plugins.dedup();

    for bin in required_plugins {
        let present = binary_in_path(bin);
        checks.push(DoctorCheck {
            category: "tools".into(),
            name: bin.into(),
            severity: if present {
                CheckSeverity::Ok
            } else {
                CheckSeverity::Fail
            },
            message: if present {
                "installed in PATH".into()
            } else {
                "missing required age hardware plugin".into()
            },
            fix_hint: if present {
                None
            } else {
                Some(format!("install `{bin}` (e.g. via pacman/AUR or cargo)"))
            },
        });
    }

    for (bin, required, install_hint) in [
        (
            "age",
            false,
            "sudo pacman -S age (for standalone recovery without zkeep)",
        ),
        ("rclone", needs_rclone, "sudo pacman -S rclone"),
        ("restic", needs_restic, "sudo pacman -S restic"),
    ] {
        let present = binary_in_path(bin);
        if present || required {
            checks.push(DoctorCheck {
                category: "tools".into(),
                name: bin.into(),
                severity: if present {
                    CheckSeverity::Ok
                } else {
                    CheckSeverity::Fail
                },
                message: if present {
                    "installed in PATH".into()
                } else {
                    "required by current configuration but missing".into()
                },
                fix_hint: if present {
                    None
                } else {
                    Some(install_hint.into())
                },
            });
        }
    }

    // 4. Key & backup resilience
    let has_offline_recovery = cfg
        .keys
        .iter()
        .any(|k| matches!(k.kind, KeyKind::AgePqOffline | KeyKind::AgeClassicOffline));
    let all_pq = !cfg.keys.is_empty()
        && cfg
            .keys
            .iter()
            .all(|k| k.recipient.starts_with("age1pq1") || k.kind == KeyKind::AgePqOffline);

    if cfg.keys.is_empty() {
        checks.push(DoctorCheck {
            category: "resilience".into(),
            name: "keys".into(),
            severity: CheckSeverity::Warn,
            message: "no encryption keys enrolled yet".into(),
            fix_hint: Some(
                "run `zkeep setup` or `zkeep add yubikey` / `zkeep add recovery`".into(),
            ),
        });
    } else {
        checks.push(DoctorCheck {
            category: "resilience".into(),
            name: "key-redundancy".into(),
            severity: if cfg.keys.len() >= 2 && has_offline_recovery {
                CheckSeverity::Ok
            } else {
                CheckSeverity::Warn
            },
            message: format!(
                "{} key(s) enrolled ({}, offline recovery: {})",
                cfg.keys.len(),
                if all_pq { "100% Post-Quantum ML-KEM-768" } else { "classic/mixed" },
                if has_offline_recovery { "yes" } else { "MISSING" }
            ),
            fix_hint: if !has_offline_recovery {
                Some("run `zkeep add recovery` to generate a sealed offline Post-Quantum recovery key".into())
            } else if cfg.keys.len() < 2 {
                Some("enroll a second backup hardware key (`zkeep add yubikey`)".into())
            } else {
                None
            },
        });
    }

    for prof in &cfg.profiles {
        if prof.storages.len() < 2 {
            checks.push(DoctorCheck {
                category: "resilience".into(),
                name: format!("profile:{}", prof.id),
                severity: CheckSeverity::Warn,
                message: format!(
                    "only {} storage destination configured (single point of failure)",
                    prof.storages.len()
                ),
                fix_hint: Some("add a second destination (e.g. `zkeep add r2`, `zkeep add b2`, or `zkeep add usb`)".into()),
            });
        }
    }

    // 5. Storage readiness & quotas
    for st in crate::storage::evaluate_storages(cfg) {
        let cap_note = cfg
            .storages
            .iter()
            .find(|s| s.id == st.id)
            .and_then(|s| s.max_storage_bytes)
            .map(|b| format!(" [cap: {}]", format_decimal_bytes(b)))
            .unwrap_or_default();
        checks.push(DoctorCheck {
            category: "storage".into(),
            name: st.id.clone(),
            severity: if st.available || st.optional_when_unplugged {
                CheckSeverity::Ok
            } else {
                CheckSeverity::Warn
            },
            message: format!(
                "{} — {}{}",
                st.endpoint,
                if st.available {
                    "ready".to_string()
                } else if st.optional_when_unplugged {
                    "unplugged (optional, offline queue enabled)".to_string()
                } else {
                    st.detail
                },
                cap_note
            ),
            fix_hint: if !st.available && !st.optional_when_unplugged {
                Some(format!(
                    "store credentials with `zkeep secret set {}/access_key` & `zkeep secret set {}/secret_key` or verify connectivity",
                    st.id, st.id
                ))
            } else {
                None
            },
        });
    }

    // 6. Pending offline queue
    let pending = crate::storage::load_pending_queue()
        .map(|q| q.len())
        .unwrap_or(0);
    if pending > 0 {
        checks.push(DoctorCheck {
            category: "sync".into(),
            name: "offline-queue".into(),
            severity: CheckSeverity::Warn,
            message: format!("{pending} encrypted archive(s) waiting for unplugged storage"),
            fix_hint: Some("plug in your backup drive and run `zkeep sync`".into()),
        });
    }

    // 7. Dynamic Tab completions
    if let Some((shell, path, installed)) = crate::completions::is_completions_installed_for_env() {
        checks.push(DoctorCheck {
            category: "shell".into(),
            name: format!("completions:{}", shell.as_str()),
            severity: if installed {
                CheckSeverity::Ok
            } else {
                CheckSeverity::Warn
            },
            message: if installed {
                format!("dynamic Tab completion enabled in {}", path.display())
            } else {
                format!("dynamic Tab completion not installed in {}", path.display())
            },
            fix_hint: if installed {
                None
            } else {
                Some("run `zkeep completions --install`".into())
            },
        });
    }

    DoctorReport::from_checks(checks)
}

fn binary_in_path(name: &str) -> bool {
    Command::new("which")
        .arg(name)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn check_private_mode(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = std::fs::metadata(path) {
            return (meta.permissions().mode() & 0o077) == 0;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn doctor_reports_warnings_on_uninitialized_config() {
        let dir = TempDir::new().unwrap();
        let report = run_doctor(&Config::default(), &dir.path().join("missing.toml"));
        assert!(report.warn_count >= 1);
        assert!(report.checks.iter().any(|c| c.name == "config.toml"));
    }
}
