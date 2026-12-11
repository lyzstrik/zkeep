use crate::config::{Config, KeyConfig, expand_path};
use crate::error::{Result, ZkeepError};
use crate::types::{HardwareTokenInfo, KeyKind, KeyStatus};
use age::cli_common::StdinGuard;
use age::secrecy::{ExposeSecret, SecretString};
use std::fs;
use std::io::{self, BufRead, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use zeroize::Zeroizing;

/// Pluggable key provider interface for enrolling and inspecting hardware or software keys.
pub trait KeyProvider: Send + Sync {
    fn kind(&self) -> KeyKind;
    fn is_plugin_installed(&self) -> bool;
}

///Generated offline PQ or classic key material held strictly in zeroized memory.
pub struct GeneratedOfflineKey {
    pub public_recipient: String,
    pub secret_key: zeroize::Zeroizing<String>,
    pub post_quantum: bool,
}

/// Evaluates the status of all configured keys against currently connected hardware tokens.
pub fn evaluate_keys(cfg: &Config, connected: &[HardwareTokenInfo]) -> Vec<KeyStatus> {
    let base = Config::config_dir();
    cfg.keys
        .iter()
        .map(|k| {
            let identity_exists = k
                .identity_file
                .as_deref()
                .map(|p| crate::config::expand_path(p, Some(&base)).exists())
                .unwrap_or(false);
            let preview = if k.recipient.len() > 28 && k.recipient.is_ascii() {
                format!(
                    "{}…{}",
                    &k.recipient[..18],
                    &k.recipient[k.recipient.len() - 8..]
                )
            } else {
                k.recipient.clone()
            };
            KeyStatus {
                id: k.id.clone(),
                label: k.label.clone(),
                kind: k.kind,
                recipient_preview: preview,
                identity_file: k.identity_file.clone(),
                identity_exists,
                hardware_present: crate::hardware::is_key_hardware_present(k, connected),
                post_quantum: k.recipient.starts_with("age1pq1") || k.kind == KeyKind::AgePqOffline,
            }
        })
        .collect()
}

/// Selects the best currently connected/available key from `key_ids` for single-prompt decryption.
pub fn select_best_unlock_key<'a>(
    cfg: &'a Config,
    key_ids: &[String],
    connected: &[HardwareTokenInfo],
    override_identity: Option<&Path>,
) -> Result<Option<&'a KeyConfig>> {
    if override_identity.is_some() {
        return Ok(None);
    }
    for id in key_ids {
        let key = cfg.find_key(id)?;
        if crate::hardware::is_key_hardware_present(key, connected) && identity_path(key).is_some()
        {
            return Ok(Some(key));
        }
    }
    Err(no_key_available())
}

/// Encrypts `reader` to `writer` for all recipients corresponding to `keys` using `age 0.13`.
pub fn encrypt_stream<R: Read, W: Write>(
    keys: &[KeyConfig],
    mut reader: R,
    writer: W,
) -> Result<u64> {
    if keys.is_empty() {
        return Err(ZkeepError::Config("no recipient keys to encrypt to".into()));
    }
    // age's own parser: native pq/x25519, ssh, and plugin recipients (grouped per plugin, UiCallbacks).
    let recipients = age::cli_common::read_recipients(
        keys.iter()
            .map(|k| k.recipient.trim().to_string())
            .collect(),
        vec![],
        vec![],
        None,
        &mut StdinGuard::new(false),
    )
    .map_err(crypto)?;
    let encryptor = age::Encryptor::with_recipients(
        recipients.iter().map(|r| r.as_ref() as &dyn age::Recipient),
    )
    .map_err(crypto)?;
    let mut out = encryptor.wrap_output(writer)?;
    let copied = io::copy(&mut reader, &mut out)?;
    out.finish()?;
    Ok(copied)
}

/// In-memory convenience wrapper around [`encrypt_stream`].
pub fn encrypt_bytes(keys: &[KeyConfig], plaintext: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    encrypt_stream(keys, plaintext, &mut out)?;
    Ok(out)
}

/// Decrypts `reader` to `writer` using either `override_identity` or the auto-detected `KeyConfig`.
pub fn decrypt_stream<R: Read, W: Write>(
    cfg: &Config,
    key_ids: &[String],
    override_identity: Option<&Path>,
    reader: R,
    writer: W,
) -> Result<(String, u64)> {
    if let Some(path) = override_identity {
        return Ok((
            "override-identity".into(),
            decrypt_with(path, reader, writer)?,
        ));
    }
    let connected = crate::hardware::detect_connected_tokens();
    // Exactly one key is tried so only the plugged-in token ever prompts for PIN/touch.
    let key =
        select_best_unlock_key(cfg, key_ids, &connected, None)?.ok_or_else(no_key_available)?;
    let path = identity_path(key).ok_or_else(no_key_available)?;
    Ok((key.id.clone(), decrypt_with(&path, reader, writer)?))
}

/// In-memory convenience wrapper around [`decrypt_stream`].
pub fn decrypt_bytes(
    cfg: &Config,
    key_ids: &[String],
    override_identity: Option<&Path>,
    ciphertext: &[u8],
) -> Result<(String, Vec<u8>)> {
    let mut out = Vec::new();
    let (id, _) = decrypt_stream(cfg, key_ids, override_identity, ciphertext, &mut out)?;
    Ok((id, out))
}

/// Generates a new offline recovery key in RAM (`post_quantum = true` uses `age::pq::Identity`).
pub fn generate_offline_key(post_quantum: bool) -> Result<GeneratedOfflineKey> {
    let (public_recipient, secret) = if post_quantum {
        let id = age::pq::Identity::generate();
        (id.to_public().to_string(), id.to_string())
    } else {
        #[allow(deprecated)] // classic keys are explicitly requested by the caller
        let id = age::x25519::Identity::generate();
        (id.to_public().to_string(), id.to_string())
    };
    Ok(GeneratedOfflineKey {
        public_recipient,
        secret_key: Zeroizing::new(secret.expose_secret().to_string()),
        post_quantum,
    })
}

/// Imports an existing `~/.config/age` directory (`recipients.txt`, `bio.identity`, `5nfc.identity`)
/// into `Config` without exposing any secret material.
pub fn import_age_dir(cfg: &mut Config, age_dir: &Path) -> Result<Vec<String>> {
    import_age_dir_into(cfg, age_dir, &Config::config_dir())
}

/// Interactive enrollment of a hardware token (`Fido2Hmac`, `YubikeyPiv`, `Tpm2`, `Tkey`).
pub fn enroll_hardware_key(
    kind: KeyKind,
    id: &str,
    label: &str,
    post_quantum: bool,
    usb_match: Option<String>,
    serial: Option<u32>,
) -> Result<KeyConfig> {
    let bin = kind
        .plugin_binary()
        .ok_or_else(|| ZkeepError::Config(format!("{kind:?} is not a hardware key kind")))?;
    validate_id(id)?;
    let config_dir = Config::config_dir();
    let file_name = format!("{id}.identity");
    // Check before generating so we never burn a token slot and then refuse to save it.
    if config_dir.join("keys").join(&file_name).exists() {
        return Err(ZkeepError::Config(format!(
            "key '{id}' is already enrolled"
        )));
    }
    let args: &[&str] = match kind {
        KeyKind::Fido2Hmac if post_quantum => &["-pq", "-g", "-a", "eddsa"],
        KeyKind::Fido2Hmac => &["-g", "-a", "eddsa"],
        _ => &["--generate"],
    };
    let tool_err = |hint: String| ZkeepError::ExternalTool {
        tool: bin.into(),
        hint,
    };
    // stdin/stderr stay on the terminal for PIN and touch prompts; only stdout is captured.
    let out = Command::new(bin)
        .args(args)
        .stdin(Stdio::inherit())
        .stderr(Stdio::inherit())
        .output()
        .map_err(|e| tool_err(e.to_string()))?;
    if !out.status.success() {
        return Err(tool_err(format!("exited with {}", out.status)));
    }
    let stdout = Zeroizing::new(String::from_utf8_lossy(&out.stdout).into_owned());
    let recipient = parse_plugin_output(&stdout).map_err(tool_err)?;
    let identity_file = write_stub(&config_dir, &file_name, &stdout)?;
    Ok(KeyConfig {
        id: id.into(),
        label: label.into(),
        kind,
        recipient,
        identity_file: Some(identity_file),
        usb_match,
        serial,
    })
}

fn crypto(e: impl std::fmt::Display) -> ZkeepError {
    ZkeepError::Crypto(e.to_string())
}

fn no_key_available() -> ZkeepError {
    ZkeepError::NoKeyAvailable(
        "plug in an enrolled hardware token or pass --identity <recovery.key>".into(),
    )
}

/// Resolved identity file for `key`, only if it exists on disk.
fn identity_path(key: &KeyConfig) -> Option<PathBuf> {
    key.identity_file
        .as_deref()
        .map(|p| expand_path(p, Some(&Config::config_dir())))
        .filter(|p| p.exists())
}

#[derive(Clone, Default)]
struct TerminalCallbacks {
    prompt_active: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

struct PromptGuard<'a>(&'a std::sync::atomic::AtomicBool);

impl Drop for PromptGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, std::sync::atomic::Ordering::SeqCst);
    }
}

impl age::Callbacks for TerminalCallbacks {
    fn display_message(&self, message: &str) {
        let trimmed = message.trim();
        // Suppress noisy 1s timer banner ("Waiting for age-plugin-...") and any message
        // fired from a background thread while the user is actively typing at a prompt.
        if trimmed.is_empty()
            || trimmed.starts_with("Waiting for age-plugin-")
            || self.prompt_active.load(std::sync::atomic::Ordering::SeqCst)
        {
            return;
        }
        eprintln!("-> {trimmed}");
    }

    fn confirm(&self, message: &str, yes_string: &str, no_string: Option<&str>) -> Option<bool> {
        self.prompt_active
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let _guard = PromptGuard(&self.prompt_active);
        let clean = message.trim().trim_end_matches(':');
        let prompt = match no_string {
            Some(no) => format!("-> {clean} [{yes_string}/{no}]: "),
            None => format!("-> {clean} (y/n): "),
        };
        let mut tty = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/tty")
            .ok()?;
        loop {
            tty.write_all(prompt.as_bytes()).ok()?;
            tty.flush().ok()?;
            let mut line = String::new();
            io::BufReader::new(&mut tty).read_line(&mut line).ok()?;
            let ans = line.trim().to_ascii_lowercase();
            if ans == "y" || ans == "yes" || ans == yes_string.to_ascii_lowercase() {
                return Some(true);
            }
            if ans == "n"
                || ans == "no"
                || no_string.is_some_and(|no| ans == no.to_ascii_lowercase())
            {
                return Some(false);
            }
        }
    }

    fn request_public_string(&self, description: &str) -> Option<String> {
        self.prompt_active
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let _guard = PromptGuard(&self.prompt_active);
        let clean = description.trim().trim_end_matches(':');
        let mut tty = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/tty")
            .ok()?;
        write!(tty, "-> {clean}: ").ok()?;
        tty.flush().ok()?;
        let mut line = String::new();
        io::BufReader::new(&mut tty).read_line(&mut line).ok()?;
        Some(line.trim_end_matches(['\r', '\n']).to_string())
    }

    fn request_passphrase(&self, description: &str) -> Option<SecretString> {
        self.prompt_active
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let _guard = PromptGuard(&self.prompt_active);
        let clean = description.trim().trim_end_matches(':');
        rpassword::prompt_password(format!("-> {clean}: "))
            .ok()
            .map(SecretString::from)
    }
}

fn decrypt_with<R: Read, W: Write>(identity: &Path, reader: R, mut writer: W) -> Result<u64> {
    let filename = identity.display().to_string();
    let identities: Vec<Box<dyn age::Identity>> =
        if let Ok(id_file) = age::IdentityFile::from_file(filename.clone()) {
            id_file
                .with_callbacks(TerminalCallbacks::default())
                .into_identities()
                .map_err(crypto)?
                .into_iter()
                .map(|i| i as Box<dyn age::Identity>)
                .collect()
        } else {
            age::cli_common::read_identities(vec![filename], None, &mut StdinGuard::new(false))
                .map_err(crypto)?
        };
    let mut plaintext = age::Decryptor::new(reader)
        .map_err(crypto)?
        .decrypt(identities.iter().map(|i| i.as_ref() as &dyn age::Identity))
        .map_err(crypto)?;
    Ok(io::copy(&mut plaintext, &mut writer)?)
}

fn validate_id(id: &str) -> Result<()> {
    let ok = !id.is_empty()
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
    if ok {
        Ok(())
    } else {
        Err(ZkeepError::Config(format!(
            "invalid key id '{id}': use [A-Za-z0-9_-]"
        )))
    }
}

/// A plugin identity stub holds only comments and `AGE-PLUGIN-` lines; anything else may be a secret.
fn is_plugin_stub(content: &str) -> bool {
    !content.to_ascii_uppercase().contains("AGE-SECRET-KEY-")
        && content
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .all(|l| l.starts_with("AGE-PLUGIN-"))
        && content.lines().any(|l| l.trim().starts_with("AGE-PLUGIN-"))
}

/// Validates plugin `--generate` output and extracts its `age1…` recipient.
fn parse_plugin_output(stdout: &str) -> std::result::Result<String, String> {
    if !is_plugin_stub(stdout) {
        return Err("output is not a plugin identity stub (missing AGE-PLUGIN- line or contains secret material)".into());
    }
    stdout
        .split_whitespace()
        .find(|w| w.starts_with("age1"))
        .map(Into::into)
        .ok_or_else(|| "no age1… recipient found in plugin output".into())
}

/// Writes a public-safe identity stub to `<config_dir>/keys/<file_name>` (0600), never overwriting
/// different content. Returns the config-relative path.
fn write_stub(config_dir: &Path, file_name: &str, content: &str) -> Result<String> {
    let dir = config_dir.join("keys");
    fs::create_dir_all(&dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
    }
    let path = dir.join(file_name);
    match fs::read_to_string(&path) {
        Ok(existing) if existing == content => {}
        Ok(_) => {
            return Err(ZkeepError::Config(format!(
                "{} already exists with different content; refusing to overwrite",
                path.display()
            )));
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let mut opts = fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
            opts.open(&path)?.write_all(content.as_bytes())?;
        }
        Err(e) => return Err(e.into()),
    }
    Ok(format!("keys/{file_name}"))
}

/// Reads `path` only if it is a regular file holding a plugin stub; secret-bearing files are ignored.
fn read_stub(path: &Path) -> Option<Zeroizing<String>> {
    if !fs::symlink_metadata(path).ok()?.is_file() {
        return None;
    }
    let content = Zeroizing::new(fs::read_to_string(path).ok()?);
    is_plugin_stub(&content).then_some(content)
}

fn kind_from_recipient(recipient: &str) -> Option<KeyKind> {
    if recipient.starts_with("ssh-") {
        return Some(KeyKind::Ssh);
    }
    // Bech32 data never contains '1', so the HRP is everything before the last '1'.
    match recipient.rsplit_once('1')?.0 {
        "age" => Some(KeyKind::AgeClassicOffline),
        "age1pq" => Some(KeyKind::AgePqOffline),
        "age1fido2-hmac" => Some(KeyKind::Fido2Hmac),
        "age1yubikey" => Some(KeyKind::YubikeyPiv),
        "age1tpm" => Some(KeyKind::Tpm2),
        "age1tkey" => Some(KeyKind::Tkey),
        _ => None,
    }
}

/// First `(digits)` group in `text`, e.g. the serial in "YubiKey 5 NFC (12345678)".
fn parenthesized_serial(text: &str) -> Option<u32> {
    text.split('(')
        .skip(1)
        .find_map(|s| s.split_once(')')?.0.trim().parse().ok())
}

fn import_age_dir_into(cfg: &mut Config, age_dir: &Path, config_dir: &Path) -> Result<Vec<String>> {
    let text = fs::read_to_string(age_dir.join("recipients.txt"))?;
    let mut stub_names: Vec<String> = fs::read_dir(age_dir)?
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| n.ends_with(".identity"))
        .collect();
    stub_names.sort();

    let mut imported = Vec::new();
    let mut note = String::new();
    for (line_no, line) in text.lines().map(str::trim).enumerate() {
        if line.is_empty() {
            note.clear();
            continue;
        }
        if let Some(comment) = line.strip_prefix('#') {
            if !note.is_empty() {
                note.push(' ');
            }
            note.push_str(comment.trim());
            continue;
        }
        let recipient = line.to_string();
        let label = std::mem::take(&mut note);
        let lc = label.to_lowercase();

        let (hint_id, usb_match, serial) = if lc.contains("bio") {
            (Some("bio"), Some("1050:0402".to_string()), None)
        } else if lc.contains("5nfc") || lc.contains("5 nfc") {
            (
                Some("5nfc"),
                Some("1050:0407".to_string()),
                parenthesized_serial(&label),
            )
        } else {
            (None, None, None)
        };
        let offline = hint_id.is_none() && (lc.contains("offline") || lc.contains("recovery"));

        let prefix_kind = kind_from_recipient(&recipient);
        let kind = match (hint_id, prefix_kind) {
            (Some(_), Some(k)) if k.is_hardware() => k,
            // e.g. fido2-hmac tokens can expose a native age1/age1pq1 recipient.
            (Some(_), _) => KeyKind::Fido2Hmac,
            (None, _) if offline => {
                if prefix_kind == Some(KeyKind::AgeClassicOffline) {
                    KeyKind::AgeClassicOffline
                } else {
                    KeyKind::AgePqOffline
                }
            }
            (None, Some(k)) => k,
            (None, None) => {
                return Err(ZkeepError::Config(format!(
                    "recipients.txt line {}: unrecognized recipient type",
                    line_no + 1
                )));
            }
        };

        // Stub: the hinted file first, else any *.identity mentioning this recipient.
        let stub = if kind.is_hardware() {
            let hinted = hint_id.map(|h| format!("{h}.identity"));
            hinted.iter().chain(&stub_names).find_map(|name| {
                let content = read_stub(&age_dir.join(name))?;
                (hinted.as_deref() == Some(name.as_str()) || content.contains(&recipient))
                    .then(|| (name.trim_end_matches(".identity").to_string(), content))
            })
        } else {
            None
        };

        let id = match cfg.keys.iter().find(|k| k.recipient == recipient) {
            Some(existing) => existing.id.clone(),
            None => {
                let base = hint_id
                    .map(String::from)
                    .or_else(|| stub.as_ref().map(|s| s.0.clone()))
                    .filter(|b| validate_id(b).is_ok())
                    .unwrap_or_else(|| if offline { "recovery" } else { "key" }.into());
                let mut id = base.clone();
                let mut n = 2;
                while cfg.keys.iter().any(|k| k.id == id) {
                    id = format!("{base}-{n}");
                    n += 1;
                }
                id
            }
        };
        let identity_file = match &stub {
            Some((_, content)) => Some(write_stub(config_dir, &format!("{id}.identity"), content)?),
            None => None,
        };
        let key = KeyConfig {
            label: if label.is_empty() { id.clone() } else { label },
            id: id.clone(),
            kind,
            recipient,
            identity_file,
            usb_match,
            serial,
        };
        match cfg.keys.iter_mut().find(|k| k.id == id) {
            Some(existing) => *existing = key,
            None => cfg.keys.push(key),
        }
        if !imported.contains(&id) {
            imported.push(id);
        }
    }
    Ok(imported)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn offline_key(id: &str, recipient: String, identity: &Path) -> KeyConfig {
        KeyConfig {
            id: id.into(),
            label: id.into(),
            kind: KeyKind::AgePqOffline,
            recipient,
            identity_file: Some(identity.display().to_string()),
            usb_match: None,
            serial: None,
        }
    }

    fn write_identity(dir: &Path, name: &str, key: &GeneratedOfflineKey) -> PathBuf {
        let path = dir.join(name);
        fs::write(&path, format!("{}\n", key.secret_key.as_str())).unwrap();
        path
    }

    #[test]
    fn pq_multi_recipient_any_key_decrypts_independently() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config::default();
        for i in 0..3 {
            let k = generate_offline_key(true).unwrap();
            assert!(k.public_recipient.starts_with("age1pq1"));
            assert!(k.secret_key.starts_with("AGE-SECRET-KEY-PQ-"));
            let path = write_identity(dir.path(), &format!("k{i}.key"), &k);
            cfg.keys
                .push(offline_key(&format!("k{i}"), k.public_recipient, &path));
        }
        let plaintext = b"zero-knowledge backup payload".repeat(5000);
        let ciphertext = encrypt_bytes(&cfg.keys, &plaintext).unwrap();
        assert_ne!(ciphertext, plaintext);

        for i in 0..3 {
            let identity = dir.path().join(format!("k{i}.key"));
            let (id, out) = decrypt_bytes(&cfg, &[], Some(&identity), &ciphertext).unwrap();
            assert_eq!(
                (id.as_str(), out.as_slice()),
                ("override-identity", plaintext.as_slice())
            );

            // Auto-selection path: offline keys are "present" when their identity file exists.
            let (id, out) = decrypt_bytes(&cfg, &[format!("k{i}")], None, &ciphertext).unwrap();
            assert_eq!(id, format!("k{i}"));
            assert_eq!(out, plaintext);
        }

        let stranger = write_identity(dir.path(), "x.key", &generate_offline_key(true).unwrap());
        assert!(decrypt_bytes(&cfg, &[], Some(&stranger), &ciphertext).is_err());
    }

    #[test]
    fn classic_x25519_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let k = generate_offline_key(false).unwrap();
        assert!(
            k.public_recipient.starts_with("age1") && !k.public_recipient.starts_with("age1pq1")
        );
        assert!(k.secret_key.starts_with("AGE-SECRET-KEY-1"));
        let path = write_identity(dir.path(), "classic.key", &k);
        let keys = [offline_key("c", k.public_recipient.clone(), &path)];

        let mut ct = Vec::new();
        assert_eq!(encrypt_stream(&keys, &b"hello"[..], &mut ct).unwrap(), 5);
        let mut pt = Vec::new();
        let (id, n) =
            decrypt_stream(&Config::default(), &[], Some(&path), ct.as_slice(), &mut pt).unwrap();
        assert_eq!(
            (id.as_str(), n, pt.as_slice()),
            ("override-identity", 5, &b"hello"[..])
        );
    }

    #[test]
    fn encrypt_rejects_empty_and_invalid_recipients() {
        assert!(matches!(
            encrypt_bytes(&[], b"x"),
            Err(ZkeepError::Config(_))
        ));
        let dir = tempfile::tempdir().unwrap();
        let bad = offline_key("bad", "age1notvalid".into(), dir.path());
        assert!(matches!(
            encrypt_bytes(&[bad], b"x"),
            Err(ZkeepError::Crypto(_))
        ));
    }

    #[test]
    fn selects_only_the_plugged_in_yubikey() {
        let dir = tempfile::tempdir().unwrap();
        let hw = |id: &str, usb: &str, serial: Option<u32>| {
            let path = dir.path().join(format!("{id}.identity"));
            fs::write(&path, "AGE-PLUGIN-FIDO2-HMAC-1XYZ\n").unwrap();
            KeyConfig {
                id: id.into(),
                label: id.into(),
                kind: KeyKind::Fido2Hmac,
                recipient: format!("age1fido2-hmac1{id}"),
                identity_file: Some(path.display().to_string()),
                usb_match: Some(usb.into()),
                serial,
            }
        };
        let cfg = Config {
            keys: vec![
                hw("bio", "1050:0402", None),
                hw("5nfc", "1050:0407", Some(12345678)),
            ],
            ..Default::default()
        };
        let ids = ["bio".to_string(), "5nfc".to_string()];
        let token = |pid: &str, serial| HardwareTokenInfo {
            kind: "yubikey".into(),
            vendor_id: "1050".into(),
            product_id: pid.into(),
            product_name: String::new(),
            serial,
            device_path: None,
        };
        let pick = |connected: &[HardwareTokenInfo]| {
            select_best_unlock_key(&cfg, &ids, connected, None).map(|k| k.unwrap().id.clone())
        };

        assert_eq!(pick(&[token("0407", Some(12345678))]).unwrap(), "5nfc");
        assert_eq!(pick(&[token("0402", None)]).unwrap(), "bio");
        assert!(matches!(pick(&[]), Err(ZkeepError::NoKeyAvailable(_))));
        // A different 5 NFC (other serial) must not be mistaken for the enrolled one.
        assert!(pick(&[token("0407", Some(11111111))]).is_err());
        // Missing identity stub: key is skipped, not selected.
        let mut no_stub = cfg.clone();
        no_stub.keys[1].identity_file = Some(dir.path().join("gone").display().to_string());
        assert!(
            select_best_unlock_key(&no_stub, &ids, &[token("0407", Some(12345678))], None).is_err()
        );
        assert!(
            select_best_unlock_key(&cfg, &ids, &[], Some(Path::new("/x")))
                .unwrap()
                .is_none()
        );
        assert!(matches!(
            select_best_unlock_key(&cfg, &["nope".into()], &[], None),
            Err(ZkeepError::KeyNotFound(_))
        ));
    }

    #[test]
    fn import_age_dir_maps_tokens_and_never_copies_secrets() {
        let age_dir = tempfile::tempdir().unwrap();
        let config_dir = tempfile::tempdir().unwrap();
        let a = age_dir.path();
        let pq = generate_offline_key(true).unwrap();
        let classic = generate_offline_key(false).unwrap();
        fs::write(
            a.join("recipients.txt"),
            format!(
                "# YubiKey Bio (87654321)\nage1fido2-hmac1bioaaa\n\
                 # YubiKey 5 NFC (12345678)\nage1fido2-hmac1nfcbbb\n\
                 \n# Offline Recovery key\n{}\n\
                 # laptop\n{}\n",
                pq.public_recipient, classic.public_recipient
            ),
        )
        .unwrap();
        fs::write(
            a.join("bio.identity"),
            "# Recipient: age1fido2-hmac1bioaaa\nAGE-PLUGIN-FIDO2-HMAC-1BIO\n",
        )
        .unwrap();
        fs::write(a.join("5nfc.identity"), "AGE-PLUGIN-FIDO2-HMAC-1NFC\n").unwrap();
        // Secret files must be ignored even if they mention a recipient.
        fs::write(
            a.join("laptop.identity"),
            format!(
                "# {}\n{}\n",
                classic.public_recipient,
                classic.secret_key.as_str()
            ),
        )
        .unwrap();
        fs::write(
            a.join("sneaky.identity"),
            "AGE-PLUGIN-X-1\nage-secret-key-1abc\n",
        )
        .unwrap();

        let mut cfg = Config::default();
        let ids = import_age_dir_into(&mut cfg, a, config_dir.path()).unwrap();
        assert_eq!(ids, ["bio", "5nfc", "recovery", "key"]);

        let bio = cfg.find_key("bio").unwrap();
        assert_eq!(
            (bio.kind, bio.usb_match.as_deref(), bio.serial),
            (KeyKind::Fido2Hmac, Some("1050:0402"), None)
        );
        assert_eq!(bio.identity_file.as_deref(), Some("keys/bio.identity"));
        assert_eq!(bio.label, "YubiKey Bio (87654321)");

        let nfc = cfg.find_key("5nfc").unwrap();
        assert_eq!(
            (nfc.usb_match.as_deref(), nfc.serial),
            (Some("1050:0407"), Some(12345678))
        );
        assert_eq!(nfc.identity_file.as_deref(), Some("keys/5nfc.identity"));

        let rec = cfg.find_key("recovery").unwrap();
        assert_eq!(
            (rec.kind, rec.identity_file.as_ref()),
            (KeyKind::AgePqOffline, None)
        );
        let laptop = cfg.find_key("key").unwrap();
        assert_eq!(
            (laptop.kind, laptop.identity_file.as_ref()),
            (KeyKind::AgeClassicOffline, None)
        );

        let keys_dir = config_dir.path().join("keys");
        let mut copied: Vec<_> = fs::read_dir(&keys_dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        copied.sort();
        assert_eq!(copied, ["5nfc.identity", "bio.identity"]);
        for f in &copied {
            let content = fs::read_to_string(keys_dir.join(f)).unwrap();
            assert!(!content.to_uppercase().contains("AGE-SECRET-KEY-"));
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                assert_eq!(
                    fs::metadata(keys_dir.join(f)).unwrap().permissions().mode() & 0o777,
                    0o600
                );
            }
        }

        // Re-import is idempotent.
        let again = import_age_dir_into(&mut cfg, a, config_dir.path()).unwrap();
        assert_eq!(again, ids);
        assert_eq!(cfg.keys.len(), 4);

        // A changed stub never silently overwrites the enrolled copy.
        fs::write(a.join("bio.identity"), "AGE-PLUGIN-FIDO2-HMAC-1OTHER\n").unwrap();
        assert!(import_age_dir_into(&mut cfg, a, config_dir.path()).is_err());
    }

    #[test]
    fn plugin_output_parsing() {
        let out = "#       Serial: 12345678, Slot: 1\n#    Recipient: age1yubikey1qabc\nAGE-PLUGIN-YUBIKEY-1XYZ\n";
        assert_eq!(parse_plugin_output(out).unwrap(), "age1yubikey1qabc");
        assert!(parse_plugin_output("# age1x\nAGE-SECRET-KEY-1ABC\n").is_err());
        assert!(parse_plugin_output("# only a comment age1x\n").is_err());
        assert!(parse_plugin_output("AGE-PLUGIN-X-1\n").is_err());
        assert!(validate_id("../evil").is_err() && validate_id("bio_2-a").is_ok());
    }
}
