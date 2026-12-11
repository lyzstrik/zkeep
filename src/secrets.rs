use crate::config::Config;
use crate::error::{Result, ZkeepError};
use crate::types::KeyKind;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Mutex, OnceLock};
use zeroize::Zeroizing;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SecretStorePayload {
    version: u32,
    secrets: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretEntryInfo {
    pub name: String,
    pub backend: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub command_preview: Option<String>,
}

struct CachedSecrets {
    path: PathBuf,
    entries: BTreeMap<String, Zeroizing<String>>,
}

static SECRET_CACHE: OnceLock<Mutex<Option<CachedSecrets>>> = OnceLock::new();

fn cache_lock() -> &'static Mutex<Option<CachedSecrets>> {
    SECRET_CACHE.get_or_init(|| Mutex::new(None))
}

/// Clears the in-process RAM cache of decrypted secrets.
pub fn clear_cache() {
    if let Ok(mut guard) = cache_lock().lock() {
        *guard = None;
    }
}

/// Path to the Post-Quantum encrypted local secret vault (`secrets.age`) beside `config.toml`.
pub fn secrets_file_path() -> PathBuf {
    Config::default_config_path().with_file_name("secrets.age")
}

/// Validates a secret identifier such as `r2/access_key`, `b2/secret_key`, or `bitwarden/client_id`.
pub fn validate_secret_name(name: &str) -> Result<()> {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed != name {
        return Err(ZkeepError::Config(
            "secret name cannot be empty or contain leading/trailing whitespace".into(),
        ));
    }
    if name.starts_with('/') || name.ends_with('/') || name.contains("..") {
        return Err(ZkeepError::Config(format!(
            "invalid secret name '{name}': must not start/end with '/' or contain '..'"
        )));
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '-' | '_' | '.'))
    {
        return Err(ZkeepError::Config(format!(
            "invalid secret name '{name}': use ASCII letters, digits, '/', '-', '_', '.'"
        )));
    }
    Ok(())
}

/// Selects key order for decrypting `secrets.age`: prefers enrolled & present TPM2 (for zero-touch
/// unattended credential unlock on a trusted workstation) before FIDO2/YubiKey hardware tokens.
fn preferred_unlock_key_ids(cfg: &Config) -> Vec<String> {
    let mut tpm_ids = Vec::new();
    let mut other_ids = Vec::new();
    for key in &cfg.keys {
        if key.kind == KeyKind::Tpm2 {
            tpm_ids.push(key.id.clone());
        } else {
            other_ids.push(key.id.clone());
        }
    }
    tpm_ids.extend(other_ids);
    tpm_ids
}

fn load_encrypted_map(
    cfg: &Config,
    override_identity: Option<&Path>,
) -> Result<BTreeMap<String, Zeroizing<String>>> {
    let path = secrets_file_path();
    if !path.exists() {
        return Ok(BTreeMap::new());
    }

    if override_identity.is_none()
        && let Ok(guard) = cache_lock().lock()
        && let Some(cached) = guard.as_ref()
        && cached.path == path
    {
        return Ok(cached.entries.clone());
    }

    let ciphertext = fs::read(&path)?;
    if ciphertext.is_empty() {
        return Ok(BTreeMap::new());
    }

    let key_ids = preferred_unlock_key_ids(cfg);
    let (_used_key, plain_bytes) =
        crate::keys::decrypt_bytes(cfg, &key_ids, override_identity, &ciphertext)?;
    let plain_bytes = Zeroizing::new(plain_bytes);

    let payload: SecretStorePayload = serde_json::from_slice(&plain_bytes).map_err(|e| {
        ZkeepError::Crypto(format!("failed to parse decrypted {}: {e}", path.display()))
    })?;

    let map: BTreeMap<String, Zeroizing<String>> = payload
        .secrets
        .into_iter()
        .map(|(k, v)| (k, Zeroizing::new(v)))
        .collect();

    if let Ok(mut guard) = cache_lock().lock() {
        *guard = Some(CachedSecrets {
            path,
            entries: map.clone(),
        });
    }

    Ok(map)
}

fn save_encrypted_map(
    cfg: &Config,
    entries: &BTreeMap<String, Zeroizing<String>>,
) -> Result<PathBuf> {
    if cfg.keys.is_empty() {
        return Err(ZkeepError::Config(
            "cannot encrypt secrets.age: no keys enrolled yet (run `zkeep setup` or `zkeep add yubikey`)"
                .into(),
        ));
    }

    let path = secrets_file_path();
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
    }

    let payload = SecretStorePayload {
        version: 1,
        secrets: entries
            .iter()
            .map(|(k, v)| (k.clone(), v.as_str().to_string()))
            .collect(),
    };
    let plaintext = Zeroizing::new(serde_json::to_vec(&payload)?);
    let ciphertext = crate::keys::encrypt_bytes(&cfg.keys, &plaintext)?;

    let tmp = path.with_extension("age.tmp");
    fs::write(&tmp, &ciphertext)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))?;
    }
    fs::rename(&tmp, &path)?;

    if let Ok(mut guard) = cache_lock().lock() {
        *guard = Some(CachedSecrets {
            path: path.clone(),
            entries: entries.clone(),
        });
    }

    Ok(path)
}

/// Encrypts and stores a secret in `secrets.age` (all enrolled PQ keys) and records its non-secret
/// name in `cfg.secret_names` for instant offline listing and Tab completion.
pub fn set_age_secret(
    cfg: &mut Config,
    name: &str,
    value: Zeroizing<String>,
    override_identity: Option<&Path>,
) -> Result<PathBuf> {
    validate_secret_name(name)?;
    if value.is_empty() {
        return Err(ZkeepError::Config(format!(
            "secret '{name}' value cannot be empty"
        )));
    }
    let mut map = load_encrypted_map(cfg, override_identity)?;
    map.insert(name.to_string(), value);
    let path = save_encrypted_map(cfg, &map)?;

    // Keep config index strictly sorted and deduplicated (names only, never values).
    let mut names: Vec<String> = map.keys().cloned().collect();
    names.sort();
    names.dedup();
    cfg.secret_names = names;
    Ok(path)
}

/// Registers an external command provider (argv executed directly without a shell) for `name`.
pub fn set_command_secret(cfg: &mut Config, name: &str, argv: Vec<String>) -> Result<()> {
    validate_secret_name(name)?;
    if argv.is_empty() || argv[0].trim().is_empty() {
        return Err(ZkeepError::Config(
            "secret command argv cannot be empty".into(),
        ));
    }
    cfg.secret_cmds.insert(name.to_string(), argv);
    Ok(())
}

/// Removes a secret from `secrets.age` and/or `[secret_cmds]`. Returns true if anything was removed.
pub fn remove_secret(
    cfg: &mut Config,
    name: &str,
    override_identity: Option<&Path>,
) -> Result<bool> {
    validate_secret_name(name)?;
    let mut removed = cfg.secret_cmds.remove(name).is_some();

    let path = secrets_file_path();
    if path.exists() && cfg.secret_names.iter().any(|n| n == name) {
        let mut map = load_encrypted_map(cfg, override_identity)?;
        if map.remove(name).is_some() {
            removed = true;
            if map.is_empty() {
                let _ = fs::remove_file(&path);
                clear_cache();
                cfg.secret_names.clear();
            } else {
                save_encrypted_map(cfg, &map)?;
                cfg.secret_names = map.keys().cloned().collect();
            }
        }
    } else if cfg.secret_names.iter().any(|n| n == name) {
        cfg.secret_names.retain(|n| n != name);
        removed = true;
    }

    Ok(removed)
}

/// Lists configured secret names and their backing store (`secrets.age` / `cmd`) without unlocking
/// any hardware token or exposing any secret values.
pub fn list_secrets(cfg: &Config) -> Vec<SecretEntryInfo> {
    let mut names: Vec<String> = cfg.secret_names.clone();
    for cmd_name in cfg.secret_cmds.keys() {
        if !names.iter().any(|n| n == cmd_name) {
            names.push(cmd_name.clone());
        }
    }
    names.sort();
    names.dedup();

    names
        .into_iter()
        .map(|name| {
            let in_age = cfg.secret_names.iter().any(|n| n == &name);
            let cmd = cfg.secret_cmds.get(&name);
            let backend = match (in_age, cmd.is_some()) {
                (true, true) => "cmd+age",
                (false, true) => "cmd",
                (true, false) => "secrets.age",
                (false, false) => "unknown",
            };
            SecretEntryInfo {
                name,
                backend: backend.into(),
                command_preview: cmd.map(|argv| argv.join(" ")),
            }
        })
        .collect()
}

/// Executes a configured `[secret_cmds]` entry directly without invoking a shell.
fn run_secret_command(name: &str, argv: &[String]) -> Result<Zeroizing<String>> {
    let (program, args) = argv
        .split_first()
        .ok_or_else(|| ZkeepError::Config(format!("secret command for '{name}' is empty")))?;
    let out = Command::new(program)
        .args(args)
        .output()
        .map_err(|e| ZkeepError::ExternalTool {
            tool: program.clone(),
            hint: format!("failed to run secret command for '{name}': {e}"),
        })?;
    if !out.status.success() {
        return Err(ZkeepError::Config(format!(
            "secret command '{}' for '{name}' exited with {}",
            program, out.status
        )));
    }
    let raw = Zeroizing::new(String::from_utf8(out.stdout).map_err(|_| {
        ZkeepError::Config(format!(
            "secret command '{}' for '{name}' returned non-UTF-8 output",
            program
        ))
    })?);
    let trimmed = Zeroizing::new(raw.trim_end_matches(&['\r', '\n'][..]).to_string());
    if trimmed.is_empty() {
        return Err(ZkeepError::Config(format!(
            "secret command '{}' for '{name}' returned empty output",
            program
        )));
    }
    Ok(trimmed)
}

/// Resolves a secret strictly into `Zeroizing<String>` following this precedence:
/// 1. Explicit environment variable `legacy_env` (if set and non-empty — CI/systemd override).
/// 2. `[secret_cmds]` entry for `secret_name` (direct argv exec, no shell).
/// 3. Encrypted `secrets.age` entry for `secret_name` (process-cached in RAM).
pub fn resolve_secret(
    cfg: &Config,
    secret_name: &str,
    legacy_env: Option<&str>,
) -> Result<Option<Zeroizing<String>>> {
    if let Some(env_name) = legacy_env
        && let Ok(val) = std::env::var(env_name)
        && !val.is_empty()
    {
        return Ok(Some(Zeroizing::new(val)));
    }

    if let Some(argv) = cfg.secret_cmds.get(secret_name) {
        return Ok(Some(run_secret_command(secret_name, argv)?));
    }

    // Only attempt to unlock `secrets.age` if the file exists AND either the name is indexed
    // or the index is empty (e.g. externally provisioned `secrets.age`).
    let path = secrets_file_path();
    if path.exists()
        && (cfg.secret_names.is_empty() || cfg.secret_names.iter().any(|n| n == secret_name))
    {
        let map = load_encrypted_map(cfg, None)?;
        if let Some(val) = map.get(secret_name) {
            return Ok(Some(val.clone()));
        }
    }

    Ok(None)
}

/// Convenience resolver for backends that only hold their own `StorageConfig` and not `&Config`.
/// Checks `legacy_env` first without touching disk, then falls back to `Config::load()` + `secrets.age`.
pub fn resolve_secret_with_default_config(
    secret_name: &str,
    legacy_env: Option<&str>,
) -> Result<Option<Zeroizing<String>>> {
    if let Some(env_name) = legacy_env
        && let Ok(val) = std::env::var(env_name)
        && !val.is_empty()
    {
        return Ok(Some(Zeroizing::new(val)));
    }
    let cfg = Config::load()?;
    resolve_secret(&cfg, secret_name, None)
}

/// Fast, non-interactive check (never prompts hardware tokens or runs external commands)
/// used by `zkeep status` / `is_available()` to see whether credentials are configured.
pub fn has_secret_configured_with_default_config(
    secret_name: &str,
    legacy_env: Option<&str>,
) -> bool {
    if let Some(env_name) = legacy_env
        && std::env::var(env_name).is_ok_and(|v| !v.is_empty())
    {
        return true;
    }
    let Ok(cfg) = Config::load() else {
        return false;
    };
    if cfg.secret_cmds.contains_key(secret_name) {
        return true;
    }
    secrets_file_path().exists() && cfg.secret_names.iter().any(|n| n == secret_name)
}

/// Prompts for a secret on `/dev/tty` with masked input (never echoed, never in argv/history).
pub fn prompt_secret_tty(prompt: &str) -> Result<Zeroizing<String>> {
    let val = rpassword::prompt_password(prompt)
        .map_err(|e| ZkeepError::Config(format!("failed to read secret from terminal: {e}")))?;
    Ok(Zeroizing::new(val))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::KeyConfig;
    use tempfile::TempDir;

    #[test]
    fn secrets_age_roundtrip_is_pq_encrypted_with_zero_plaintext_on_disk() {
        let _guard = crate::TEST_ENV_LOCK.lock().unwrap();
        clear_cache();

        let dir = TempDir::new().unwrap();
        let cfg_path = dir.path().join("config.toml");
        let id_path = dir.path().join("recovery.key");
        unsafe {
            std::env::set_var("ZKEEP_CONFIG", &cfg_path);
        }

        let generated = crate::keys::generate_offline_key(true).unwrap();
        fs::write(&id_path, generated.secret_key.as_str()).unwrap();

        let mut cfg = Config {
            keys: vec![KeyConfig {
                id: "pq-test".into(),
                label: "PQ Test Key".into(),
                kind: KeyKind::AgePqOffline,
                recipient: generated.public_recipient,
                identity_file: Some(id_path.display().to_string()),
                usb_match: None,
                serial: None,
            }],
            ..Config::default()
        };

        let secret_val = "s3-super-secret-value-987654321";
        let path = set_age_secret(
            &mut cfg,
            "r2/secret_key",
            Zeroizing::new(secret_val.to_string()),
            Some(&id_path),
        )
        .unwrap();

        // Ciphertext on disk must NEVER contain plaintext secret or name.
        let disk_bytes = fs::read(&path).unwrap();
        assert!(
            !disk_bytes
                .windows(secret_val.len())
                .any(|w| w == secret_val.as_bytes()),
            "plaintext secret leaked to secrets.age!"
        );
        assert_eq!(cfg.secret_names, vec!["r2/secret_key".to_string()]);

        // Clear cache and decrypt from disk via identity override.
        clear_cache();
        let map = load_encrypted_map(&cfg, Some(&id_path)).unwrap();
        assert_eq!(map.get("r2/secret_key").unwrap().as_str(), secret_val);

        // Removing the last secret removes secrets.age cleanly.
        assert!(remove_secret(&mut cfg, "r2/secret_key", Some(&id_path)).unwrap());
        assert!(!path.exists());
        assert!(cfg.secret_names.is_empty());

        clear_cache();
        unsafe {
            std::env::remove_var("ZKEEP_CONFIG");
        }
    }

    #[test]
    fn secret_cmds_and_env_override_precedence_work() {
        let _guard = crate::TEST_ENV_LOCK.lock().unwrap();
        clear_cache();

        let mut cfg = Config::default();
        set_command_secret(
            &mut cfg,
            "demo/token",
            vec!["printf".into(), "from-cmd-provider\n".into()],
        )
        .unwrap();

        let resolved = resolve_secret(&cfg, "demo/token", Some("ZKEEP_TEST_NONEXISTENT_ENV"))
            .unwrap()
            .unwrap();
        assert_eq!(resolved.as_str(), "from-cmd-provider");

        // Explicit env var wins over secret_cmds.
        unsafe {
            std::env::set_var("ZKEEP_TEST_OVERRIDE_ENV", "from-env-override");
        }
        let overridden = resolve_secret(&cfg, "demo/token", Some("ZKEEP_TEST_OVERRIDE_ENV"))
            .unwrap()
            .unwrap();
        assert_eq!(overridden.as_str(), "from-env-override");
        unsafe {
            std::env::remove_var("ZKEEP_TEST_OVERRIDE_ENV");
        }
    }

    #[test]
    fn rejects_invalid_secret_names() {
        assert!(validate_secret_name("").is_err());
        assert!(validate_secret_name("../escape").is_err());
        assert!(validate_secret_name("/leading").is_err());
        assert!(validate_secret_name("has space").is_err());
        assert!(validate_secret_name("r2/access_key").is_ok());
        assert!(validate_secret_name("bitwarden/client_secret").is_ok());
    }
}
