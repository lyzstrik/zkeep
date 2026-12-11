use crate::error::{Result, ZkeepError};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScheduleInfo {
    pub profile: String,
    pub service_path: String,
    pub timer_path: String,
    pub interval: String,
    pub installed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
}

/// Sanitizes a profile name into a safe systemd unit suffix.
pub fn sanitize_profile_name(profile: &str) -> Result<String> {
    let trimmed = profile.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control()) {
        return Err(ZkeepError::Config(
            "profile name cannot be empty or contain control characters".into(),
        ));
    }
    let sanitized: String = trimmed
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '-'
            }
        })
        .collect();
    let sanitized = sanitized.trim_start_matches('.').to_string();
    if sanitized.is_empty() || sanitized == "." || sanitized == ".." {
        return Err(ZkeepError::Config(format!(
            "profile name '{profile}' cannot be converted into a valid systemd unit name"
        )));
    }
    Ok(sanitized)
}

fn validate_calendar(on_calendar: &str) -> Result<()> {
    let trimmed = on_calendar.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control()) {
        return Err(ZkeepError::Config(
            "systemd OnCalendar specification cannot be empty or contain control characters".into(),
        ));
    }
    Ok(())
}

/// Resolves `~/.config/systemd/user` (honoring `XDG_CONFIG_HOME` when set).
pub fn systemd_user_dir() -> Result<PathBuf> {
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME")
        && !xdg.is_empty()
    {
        return Ok(PathBuf::from(xdg).join("systemd").join("user"));
    }
    let base = dirs::config_dir()
        .or_else(|| dirs::home_dir().map(|h| h.join(".config")))
        .ok_or_else(|| {
            ZkeepError::Config("cannot determine config directory for systemd user units".into())
        })?;
    Ok(base.join("systemd").join("user"))
}

fn quote_systemd_arg(arg: &str) -> String {
    if arg.is_empty()
        || arg
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, '"' | '\\' | '\''))
    {
        let escaped = arg.replace('\\', "\\\\").replace('"', "\\\"");
        format!("\"{escaped}\"")
    } else {
        arg.to_string()
    }
}

fn render_service_unit(profile: &str, exe_path: &Path) -> String {
    let exe_arg = quote_systemd_arg(&exe_path.display().to_string());
    let profile_arg = quote_systemd_arg(profile);
    format!(
        "[Unit]\n\
         Description=zkeep encrypted backup for profile {profile}\n\
         After=network-online.target\n\
         \n\
         [Service]\n\
         Type=oneshot\n\
         ExecStart={exe_arg} backup {profile_arg}\n"
    )
}

fn render_timer_unit(profile: &str, on_calendar: &str) -> String {
    format!(
        "[Unit]\n\
         Description=zkeep scheduled backup timer for profile {profile}\n\
         \n\
         [Timer]\n\
         OnCalendar={on_calendar}\n\
         Persistent=true\n\
         RandomizedDelaySec=5m\n\
         \n\
         [Install]\n\
         WantedBy=timers.target\n"
    )
}

fn try_systemctl(args: &[&str]) -> std::result::Result<(), String> {
    let output = Command::new("systemctl")
        .arg("--user")
        .args(args)
        .output()
        .map_err(|e| format!("failed to invoke systemctl: {e}"))?;

    if output.status.success() {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
        let detail = if !stderr.is_empty() { stderr } else { stdout };
        Err(if detail.is_empty() {
            format!(
                "systemctl --user {} exited with {}",
                args.join(" "),
                output.status
            )
        } else {
            detail
        })
    }
}

/// Writes `zkeep-<profile>.service` and `zkeep-<profile>.timer` into the user's systemd
/// directory and attempts to reload and enable the timer via `systemctl --user`.
pub fn install_user_timer(profile: &str, on_calendar: &str) -> Result<ScheduleInfo> {
    let sanitized = sanitize_profile_name(profile)?;
    validate_calendar(on_calendar)?;

    let user_dir = systemd_user_dir()?;
    fs::create_dir_all(&user_dir)?;

    let unit_base = format!("zkeep-{sanitized}");
    let service_path = user_dir.join(format!("{unit_base}.service"));
    let timer_path = user_dir.join(format!("{unit_base}.timer"));

    let exe_path = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("zkeep"));
    let service_content = render_service_unit(profile, &exe_path);
    let timer_content = render_timer_unit(profile, on_calendar.trim());

    fs::write(&service_path, service_content)?;
    fs::write(&timer_path, timer_content)?;

    let timer_unit = format!("{unit_base}.timer");
    let (enabled, warning) = match try_systemctl(&["daemon-reload"]) {
        Ok(()) => match try_systemctl(&["enable", "--now", &timer_unit]) {
            Ok(()) => (Some(true), None),
            Err(err) => (
                Some(false),
                Some(format!(
                    "unit files written, but `systemctl --user enable --now {timer_unit}` failed: {err}"
                )),
            ),
        },
        Err(err) => (
            Some(false),
            Some(format!(
                "unit files written, but `systemctl --user daemon-reload` failed: {err}"
            )),
        ),
    };

    Ok(ScheduleInfo {
        profile: profile.to_string(),
        service_path: service_path.display().to_string(),
        timer_path: timer_path.display().to_string(),
        interval: on_calendar.trim().to_string(),
        installed: true,
        enabled,
        warning,
    })
}

/// Disables the systemd user timer if `systemctl --user` is reachable and removes both unit files.
pub fn remove_user_timer(profile: &str) -> Result<()> {
    let sanitized = sanitize_profile_name(profile)?;
    let user_dir = systemd_user_dir()?;
    let unit_base = format!("zkeep-{sanitized}");
    let service_path = user_dir.join(format!("{unit_base}.service"));
    let timer_path = user_dir.join(format!("{unit_base}.timer"));
    let timer_unit = format!("{unit_base}.timer");

    if try_systemctl(&["disable", "--now", &timer_unit]).is_ok() {
        let _ = try_systemctl(&["daemon-reload"]);
    }

    if timer_path.exists() {
        fs::remove_file(&timer_path)?;
    }
    if service_path.exists() {
        fs::remove_file(&service_path)?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use tempfile::TempDir;

    static XDG_ENV_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn sanitize_profile_handles_special_chars() {
        assert_eq!(sanitize_profile_name("vault").unwrap(), "vault");
        assert_eq!(
            sanitize_profile_name("work/secrets@home").unwrap(),
            "work-secrets-home"
        );
        assert_eq!(sanitize_profile_name("...hidden").unwrap(), "hidden");
        assert!(sanitize_profile_name("   ").is_err());
        assert!(sanitize_profile_name("bad\nname").is_err());
    }

    #[test]
    fn install_and_remove_user_timer_in_xdg_config_home() {
        let _guard = XDG_ENV_LOCK.lock().unwrap();
        let prev = std::env::var_os("XDG_CONFIG_HOME");
        let temp = TempDir::new().unwrap();

        // SAFETY: serialized via XDG_ENV_LOCK in unit tests only.
        unsafe {
            std::env::set_var("XDG_CONFIG_HOME", temp.path());
        }

        let info = install_user_timer("home-docs", "*-*-* 00/6:00:00").unwrap();
        assert!(info.installed);
        assert_eq!(info.profile, "home-docs");
        assert_eq!(info.interval, "*-*-* 00/6:00:00");

        let service_path = temp.path().join("systemd/user/zkeep-home-docs.service");
        let timer_path = temp.path().join("systemd/user/zkeep-home-docs.timer");
        assert_eq!(info.service_path, service_path.display().to_string());
        assert_eq!(info.timer_path, timer_path.display().to_string());
        assert!(service_path.exists());
        assert!(timer_path.exists());

        let service_txt = fs::read_to_string(&service_path).unwrap();
        assert!(service_txt.contains("Type=oneshot"));
        assert!(service_txt.contains("ExecStart="));
        assert!(service_txt.contains("backup home-docs"));

        let timer_txt = fs::read_to_string(&timer_path).unwrap();
        assert!(timer_txt.contains("OnCalendar=*-*-* 00/6:00:00"));
        assert!(timer_txt.contains("Persistent=true"));
        assert!(timer_txt.contains("RandomizedDelaySec=5m"));
        assert!(timer_txt.contains("WantedBy=timers.target"));

        remove_user_timer("home-docs").unwrap();
        assert!(!service_path.exists());
        assert!(!timer_path.exists());

        // Restore previous XDG_CONFIG_HOME
        unsafe {
            match prev {
                Some(v) => std::env::set_var("XDG_CONFIG_HOME", v),
                None => std::env::remove_var("XDG_CONFIG_HOME"),
            }
        }
    }
}
