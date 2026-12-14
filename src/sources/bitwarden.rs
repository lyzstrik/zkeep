use crate::config::SourceConfig;
use crate::error::{Result, ZkeepError};
use crate::sources::{SourceExportSummary, SourceProvider, sanitize_filename, write_ram_file};
use crate::types::SourceKind;
use serde::Deserialize;
use std::io;
use std::path::Path;
use std::process::{Command, Stdio};
use zeroize::Zeroizing;

/// Exports an unencrypted Bitwarden / Vaultwarden vault strictly into `/dev/shm` RAM so
/// `VaultEngine` immediately re-encrypts it with Post-Quantum `age` multi-key recipients
/// (never touching SSD).
///
/// - **Default (`via_cli = false`, `bitwarden-native` feature)**: 100% pure-Rust client! Syncs via
///   Bitwarden API Key (`client_credentials`, compatible with YubiKey/FIDO2 2FA & zero CAPTCHA)
///   and decrypts PBKDF2-SHA256 / Argon2id + HKDF-SHA256 + AES-256-CBC/HMAC-SHA256 (`EncString`
///   Type 2 & per-cipher keys) directly in RAM — no Node.js `bw` binary required.
/// - **Optional fallback (`via_cli = true`)**: delegates to official `bw` CLI.
#[cfg_attr(not(feature = "bitwarden-native"), allow(dead_code))]
pub struct BitwardenSource {
    sync: bool,
    include_attachments: bool,
    organization_id: Option<String>,
    server_url: String,
    email: Option<String>,
    via_cli: bool,
    secret_prefix: String,
}

impl BitwardenSource {
    pub fn new(cfg: &SourceConfig) -> Result<Self> {
        Ok(Self {
            sync: cfg.sync,
            include_attachments: cfg.include_attachments,
            organization_id: cfg.organization_id.clone(),
            server_url: cfg
                .server_url
                .clone()
                .unwrap_or_else(|| "https://vault.bitwarden.com".into()),
            email: cfg.email.clone(),
            via_cli: cfg.via_cli,
            secret_prefix: cfg
                .secret_prefix
                .clone()
                .unwrap_or_else(|| "bitwarden".into()),
        })
    }
}

impl SourceProvider for BitwardenSource {
    fn kind(&self) -> SourceKind {
        SourceKind::Bitwarden
    }

    fn export_to_ram(&self, ram_dir: &Path) -> Result<SourceExportSummary> {
        if self.via_cli {
            return self.export_via_bw_cli(ram_dir);
        }
        #[cfg(feature = "bitwarden-native")]
        {
            self.export_native_rust(ram_dir)
        }
        #[cfg(not(feature = "bitwarden-native"))]
        {
            self.export_via_bw_cli(ram_dir)
        }
    }
}

// ============================================================================
// Pure-Rust Native Bitwarden / Vaultwarden Client + Cryptographic Decryptor
// ============================================================================

#[cfg(feature = "bitwarden-native")]
mod native {
    use super::*;
    use aes::Aes256;
    use aes::cipher::{BlockModeDecrypt, KeyIvInit, block_padding::Pkcs7};
    use base64::Engine as _;
    use hkdf::Hkdf;
    use hmac::{Hmac, KeyInit, Mac};
    use serde_json::{Map, Value};
    use sha2::{Digest, Sha256};
    use subtle::ConstantTimeEq;

    type Aes256CbcDec = cbc::Decryptor<Aes256>;
    type HmacSha256 = Hmac<Sha256>;

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct BitwardenEndpoints {
        pub identity: String,
        pub api: String,
    }

    pub fn resolve_endpoints(raw: &str) -> Result<BitwardenEndpoints> {
        let trimmed = raw.trim().trim_end_matches('/');
        if trimmed.is_empty()
            || trimmed.eq_ignore_ascii_case("us")
            || trimmed.eq_ignore_ascii_case("com")
        {
            return Ok(BitwardenEndpoints {
                identity: "https://identity.bitwarden.com".into(),
                api: "https://api.bitwarden.com".into(),
            });
        }
        if trimmed.eq_ignore_ascii_case("eu") {
            return Ok(BitwardenEndpoints {
                identity: "https://identity.bitwarden.eu".into(),
                api: "https://api.bitwarden.eu".into(),
            });
        }
        let lower = trimmed.to_ascii_lowercase();
        if lower == "https://vault.bitwarden.com" || lower == "https://bitwarden.com" {
            return Ok(BitwardenEndpoints {
                identity: "https://identity.bitwarden.com".into(),
                api: "https://api.bitwarden.com".into(),
            });
        }
        if lower == "https://vault.bitwarden.eu" || lower == "https://bitwarden.eu" {
            return Ok(BitwardenEndpoints {
                identity: "https://identity.bitwarden.eu".into(),
                api: "https://api.bitwarden.eu".into(),
            });
        }
        if !lower.starts_with("https://") && !lower.starts_with("http://") {
            return Err(ZkeepError::Config(format!(
                "invalid Bitwarden server URL '{raw}': expected `eu`, `us`, or `https://...`"
            )));
        }
        Ok(BitwardenEndpoints {
            identity: format!("{trimmed}/identity"),
            api: format!("{trimmed}/api"),
        })
    }

    const BW_CLIENT_NAME: &str = "cli";
    const BW_CLIENT_VERSION: &str = "2026.1.0";
    const BW_DEVICE_TYPE: &str = "23";

    #[derive(Debug, Deserialize)]
    struct TokenResponse {
        access_token: String,
        #[serde(default, rename = "Kdf", alias = "kdf")]
        kdf: Option<u32>,
        #[serde(default, rename = "KdfIterations", alias = "kdfIterations")]
        kdf_iterations: Option<u32>,
        #[serde(default, rename = "KdfMemory", alias = "kdfMemory")]
        kdf_memory: Option<u32>,
        #[serde(default, rename = "KdfParallelism", alias = "kdfParallelism")]
        kdf_parallelism: Option<u32>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct PreloginResponse {
        #[serde(default, alias = "Kdf")]
        kdf: Option<u32>,
        #[serde(default, alias = "KdfIterations")]
        kdf_iterations: Option<u32>,
        #[serde(default, alias = "KdfMemory")]
        kdf_memory: Option<u32>,
        #[serde(default, alias = "KdfParallelism")]
        kdf_parallelism: Option<u32>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub struct SyncPayload {
        pub profile: SyncProfile,
        #[serde(default)]
        pub folders: Vec<Value>,
        #[serde(default)]
        pub ciphers: Vec<Value>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub struct SyncProfile {
        pub email: String,
        pub key: String,
        #[serde(default)]
        pub kdf: u32,
        #[serde(default = "default_kdf_iterations")]
        pub kdf_iterations: u32,
        #[serde(default)]
        pub kdf_memory: Option<u32>,
        #[serde(default)]
        pub kdf_parallelism: Option<u32>,
    }

    fn default_kdf_iterations() -> u32 {
        600_000
    }

    /// 64-byte Bitwarden symmetric key split into `(enc_key[..32], mac_key[32..64])`, zeroized on drop.
    pub struct SymKey(pub Zeroizing<[u8; 64]>);

    impl SymKey {
        pub fn from_slice(bytes: &[u8]) -> Result<Self> {
            if bytes.len() != 64 {
                return Err(ZkeepError::Crypto(format!(
                    "expected 64-byte Bitwarden symmetric key, got {} bytes",
                    bytes.len()
                )));
            }
            let mut arr = Zeroizing::new([0u8; 64]);
            arr.copy_from_slice(bytes);
            Ok(Self(arr))
        }

        pub fn enc(&self) -> &[u8] {
            &self.0[..32]
        }

        pub fn mac(&self) -> &[u8] {
            &self.0[32..64]
        }
    }

    /// Derives the 32-byte Bitwarden Master Key using PBKDF2-SHA256 (`kdf = 0`) or Argon2id (`kdf = 1`).
    pub fn derive_master_key(
        password: &str,
        email: &str,
        kdf: u32,
        iterations: u32,
        memory_mib: Option<u32>,
        parallelism: Option<u32>,
    ) -> Result<Zeroizing<[u8; 32]>> {
        let norm_email = email.trim().to_ascii_lowercase();
        if norm_email.is_empty() {
            return Err(ZkeepError::Crypto(
                "Bitwarden email is empty; cannot derive KDF salt".into(),
            ));
        }
        let mut master = Zeroizing::new([0u8; 32]);
        match kdf {
            0 => {
                if iterations == 0 {
                    return Err(ZkeepError::Crypto(
                        "invalid PBKDF2 iteration count 0".into(),
                    ));
                }
                pbkdf2::pbkdf2_hmac::<Sha256>(
                    password.as_bytes(),
                    norm_email.as_bytes(),
                    iterations,
                    &mut *master,
                );
            }
            1 => {
                let mem_mib = memory_mib.unwrap_or(64);
                let par = parallelism.unwrap_or(4);
                let mem_kib = mem_mib.checked_mul(1024).ok_or_else(|| {
                    ZkeepError::Crypto("Argon2id memory parameter overflow".into())
                })?;
                let params =
                    argon2::Params::new(mem_kib, iterations, par, Some(32)).map_err(|e| {
                        ZkeepError::Crypto(format!("invalid Argon2id KDF parameters: {e}"))
                    })?;
                let salt = Sha256::digest(norm_email.as_bytes());
                let a2 = argon2::Argon2::new(
                    argon2::Algorithm::Argon2id,
                    argon2::Version::V0x13,
                    params,
                );
                a2.hash_password_into(password.as_bytes(), &salt, &mut *master)
                    .map_err(|e| ZkeepError::Crypto(format!("Argon2id derivation failed: {e}")))?;
            }
            other => {
                return Err(ZkeepError::Crypto(format!(
                    "unsupported Bitwarden KDF type {other}"
                )));
            }
        }
        Ok(master)
    }

    /// Stretches a 32-byte Master Key via HKDF-Expand-SHA256 (`info = "enc"`, `info = "mac"`).
    pub fn stretch_master_key(master_key: &[u8; 32]) -> Result<SymKey> {
        let hk = Hkdf::<Sha256>::from_prk(master_key)
            .map_err(|_| ZkeepError::Crypto("invalid HKDF PRK length".into()))?;
        let mut stretched = Zeroizing::new([0u8; 64]);
        hk.expand(b"enc", &mut stretched[..32])
            .map_err(|_| ZkeepError::Crypto("HKDF expand(enc) failed".into()))?;
        hk.expand(b"mac", &mut stretched[32..64])
            .map_err(|_| ZkeepError::Crypto("HKDF expand(mac) failed".into()))?;
        Ok(SymKey(stretched))
    }

    /// Returns true if `s` looks like a Bitwarden `EncString` (`2.iv|ct|mac` or `0.iv|ct`).
    pub fn is_enc_string(s: &str) -> bool {
        if let Some(rest) = s.strip_prefix("2.") {
            let mut parts = rest.split('|');
            let (Some(a), Some(b), Some(c), None) =
                (parts.next(), parts.next(), parts.next(), parts.next())
            else {
                return false;
            };
            !a.is_empty() && !b.is_empty() && !c.is_empty()
        } else if let Some(rest) = s.strip_prefix("0.") {
            let mut parts = rest.split('|');
            let (Some(a), Some(b), None) = (parts.next(), parts.next(), parts.next()) else {
                return false;
            };
            !a.is_empty() && !b.is_empty()
        } else {
            false
        }
    }

    /// Decrypts a Bitwarden `EncString` Type 2 (`AesCbc256_HmacSha256_B64`) or Type 0 (`AesCbc256_B64`).
    /// Enforces constant-time HMAC-SHA256 verification before decryption for Type 2!
    pub fn decrypt_enc_bytes(enc_str: &str, key: &SymKey) -> Result<Zeroizing<Vec<u8>>> {
        let b64 = base64::engine::general_purpose::STANDARD;
        if let Some(rest) = enc_str.strip_prefix("2.") {
            let parts: Vec<&str> = rest.split('|').collect();
            if parts.len() != 3 {
                return Err(ZkeepError::Crypto(
                    "malformed Bitwarden EncString type 2".into(),
                ));
            }
            let iv = b64
                .decode(parts[0])
                .map_err(|e| ZkeepError::Crypto(format!("invalid EncString IV base64: {e}")))?;
            let ct = b64
                .decode(parts[1])
                .map_err(|e| ZkeepError::Crypto(format!("invalid EncString CT base64: {e}")))?;
            let mac = b64
                .decode(parts[2])
                .map_err(|e| ZkeepError::Crypto(format!("invalid EncString MAC base64: {e}")))?;
            if iv.len() != 16 || mac.len() != 32 {
                return Err(ZkeepError::Crypto(
                    "invalid Bitwarden EncString IV or MAC length".into(),
                ));
            }

            let mut verifier = <HmacSha256 as KeyInit>::new_from_slice(key.mac())
                .map_err(|_| ZkeepError::Crypto("invalid HMAC key".into()))?;
            verifier.update(&iv);
            verifier.update(&ct);
            let computed = verifier.finalize().into_bytes();
            if !bool::from(computed.as_slice().ct_eq(mac.as_slice())) {
                return Err(ZkeepError::Crypto(
                    "Bitwarden MAC verification failed (wrong master password or tampered ciphertext)".into(),
                ));
            }

            let mut buf = ct;
            let dec = Aes256CbcDec::new_from_slices(key.enc(), &iv)
                .map_err(|_| ZkeepError::Crypto("invalid AES-256-CBC key/IV".into()))?;
            let plain_slice = dec
                .decrypt_padded::<Pkcs7>(&mut buf)
                .map_err(|_| ZkeepError::Crypto("AES-256-CBC PKCS7 unpadding failed".into()))?;
            return Ok(Zeroizing::new(plain_slice.to_vec()));
        }

        if let Some(rest) = enc_str.strip_prefix("0.") {
            let parts: Vec<&str> = rest.split('|').collect();
            if parts.len() != 2 {
                return Err(ZkeepError::Crypto(
                    "malformed Bitwarden EncString type 0".into(),
                ));
            }
            let iv = b64
                .decode(parts[0])
                .map_err(|e| ZkeepError::Crypto(format!("invalid EncString IV base64: {e}")))?;
            let mut buf = b64
                .decode(parts[1])
                .map_err(|e| ZkeepError::Crypto(format!("invalid EncString CT base64: {e}")))?;
            if iv.len() != 16 {
                return Err(ZkeepError::Crypto("invalid Bitwarden IV length".into()));
            }
            let dec = Aes256CbcDec::new_from_slices(key.enc(), &iv)
                .map_err(|_| ZkeepError::Crypto("invalid AES-256-CBC key/IV".into()))?;
            let plain_slice = dec
                .decrypt_padded::<Pkcs7>(&mut buf)
                .map_err(|_| ZkeepError::Crypto("AES-256-CBC PKCS7 unpadding failed".into()))?;
            return Ok(Zeroizing::new(plain_slice.to_vec()));
        }

        Err(ZkeepError::Crypto(
            "unsupported Bitwarden EncString type (expected type 2 or 0)".into(),
        ))
    }

    pub fn decrypt_enc_string(enc_str: &str, key: &SymKey) -> Result<Zeroizing<String>> {
        let bytes = decrypt_enc_bytes(enc_str, key)?;
        let s = String::from_utf8(bytes.to_vec()).map_err(|e| {
            ZkeepError::Crypto(format!("decrypted Bitwarden field is not UTF-8: {e}"))
        })?;
        Ok(Zeroizing::new(s))
    }

    fn decrypt_json_value(val: &Value, key: &SymKey) -> Result<Value> {
        match val {
            Value::String(s) if is_enc_string(s) => {
                let dec = decrypt_enc_string(s, key)?;
                Ok(Value::String(dec.as_str().to_string()))
            }
            Value::Array(arr) => {
                let mut out = Vec::with_capacity(arr.len());
                for item in arr {
                    out.push(decrypt_json_value(item, key)?);
                }
                Ok(Value::Array(out))
            }
            Value::Object(obj) => {
                let mut out = Map::with_capacity(obj.len());
                for (k, v) in obj {
                    if k == "key" {
                        continue;
                    }
                    out.insert(k.clone(), decrypt_json_value(v, key)?);
                }
                Ok(Value::Object(out))
            }
            other => Ok(other.clone()),
        }
    }

    /// Decrypts a Bitwarden `/sync` payload into a standard unencrypted Bitwarden export JSON
    /// (`{ "encrypted": false, "folders": [...], "items": [...] }`).
    pub fn decrypt_sync_payload(
        payload: &SyncPayload,
        master_password: &str,
        override_email: Option<&str>,
        organization_filter: Option<&str>,
    ) -> Result<(Value, usize, usize)> {
        let email = override_email
            .filter(|e| !e.trim().is_empty())
            .unwrap_or(&payload.profile.email);
        let master_key = derive_master_key(
            master_password,
            email,
            payload.profile.kdf,
            payload.profile.kdf_iterations,
            payload.profile.kdf_memory,
            payload.profile.kdf_parallelism,
        )?;
        let stretched = stretch_master_key(&master_key)?;
        let raw_sym = decrypt_enc_bytes(&payload.profile.key, &stretched)?;
        let user_sym = SymKey::from_slice(&raw_sym)?;

        let mut dec_folders = Vec::with_capacity(payload.folders.len());
        for folder in &payload.folders {
            dec_folders.push(decrypt_json_value(folder, &user_sym)?);
        }

        let mut dec_items = Vec::new();
        let mut skipped_org_items = 0usize;
        for cipher in &payload.ciphers {
            let cipher_org = cipher.get("organizationId").and_then(Value::as_str);
            if let Some(wanted_org) = organization_filter {
                if cipher_org != Some(wanted_org) {
                    continue;
                }
            } else if cipher_org.is_some() {
                // Organization ciphers are encrypted with RSA-wrapped org keys; skip personal-only
                // decryption errors cleanly unless using `--via bw` for org vaults.
                skipped_org_items += 1;
                continue;
            }

            // Support modern Bitwarden per-cipher individual keys (`cipher.key`).
            let item_key_owned;
            let active_key: &SymKey = if let Some(cipher_key_str) = cipher
                .get("key")
                .and_then(Value::as_str)
                .filter(|s| is_enc_string(s))
            {
                let raw_item_key = decrypt_enc_bytes(cipher_key_str, &user_sym)?;
                item_key_owned = SymKey::from_slice(&raw_item_key)?;
                &item_key_owned
            } else {
                &user_sym
            };

            dec_items.push(decrypt_json_value(cipher, active_key)?);
        }

        let item_count = dec_items.len();
        let export = serde_json::json!({
            "encrypted": false,
            "folders": dec_folders,
            "items": dec_items,
        });
        Ok((export, item_count, skipped_org_items))
    }

    pub fn fetch_sync_payload(
        endpoints: &BitwardenEndpoints,
        client_id: &str,
        client_secret: &str,
    ) -> Result<SyncPayload> {
        let token_url = format!("{}/connect/token", endpoints.identity);
        // Stable non-secret pseudo-device identifier derived via BLAKE3 from client_id.
        let dev_hash = blake3::hash(format!("zkeep-bw-device:{client_id}").as_bytes());
        let b = dev_hash.as_bytes();
        let device_id = format!(
            "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-4{:01x}{:02x}-8{:01x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            b[0],
            b[1],
            b[2],
            b[3],
            b[4],
            b[5],
            b[6] & 0x0f,
            b[7],
            b[8] & 0x0f,
            b[9],
            b[10],
            b[11],
            b[12],
            b[13],
            b[14],
            b[15]
        );

        let form_body = encode_form_urlencoded(&[
            ("grant_type", "client_credentials"),
            ("scope", "api"),
            ("client_id", client_id),
            ("client_secret", client_secret),
            ("device_type", BW_DEVICE_TYPE),
            ("device_identifier", device_id.as_str()),
            ("device_name", "zkeep"),
        ]);

        let resp = attohttpc::post(&token_url)
            .header("User-Agent", concat!("zkeep/", env!("CARGO_PKG_VERSION")))
            .header("Bitwarden-Client-Name", BW_CLIENT_NAME)
            .header("Bitwarden-Client-Version", BW_CLIENT_VERSION)
            .header("Device-Type", BW_DEVICE_TYPE)
            .header("Accept", "application/json")
            .header("Content-Type", "application/x-www-form-urlencoded")
            .text(form_body.as_str())
            .send()
            .map_err(|e| {
                ZkeepError::Engine(format!(
                    "failed to reach Bitwarden identity server ({token_url}): {e}"
                ))
            })?;

        if !resp.is_success() {
            let status = resp.status();
            let body = resp.text().unwrap_or_default();
            return Err(ZkeepError::Engine(format!(
                "Bitwarden API key authentication failed (HTTP {status}): {}",
                body.chars().take(240).collect::<String>()
            )));
        }

        let token_body: TokenResponse = resp.json().map_err(|e| {
            ZkeepError::Engine(format!("failed to parse Bitwarden token response: {e}"))
        })?;
        let access_token = Zeroizing::new(token_body.access_token);

        let sync_url = format!("{}/sync?excludeDomains=true", endpoints.api);
        let sync_resp = attohttpc::get(&sync_url)
            .header("Authorization", format!("Bearer {}", access_token.as_str()))
            .header("User-Agent", concat!("zkeep/", env!("CARGO_PKG_VERSION")))
            .header("Bitwarden-Client-Name", BW_CLIENT_NAME)
            .header("Bitwarden-Client-Version", BW_CLIENT_VERSION)
            .header("Device-Type", BW_DEVICE_TYPE)
            .header("Accept", "application/json")
            .send()
            .map_err(|e| {
                ZkeepError::Engine(format!(
                    "failed to reach Bitwarden sync API ({sync_url}): {e}"
                ))
            })?;

        if !sync_resp.is_success() {
            let status = sync_resp.status();
            return Err(ZkeepError::Engine(format!(
                "Bitwarden `/sync` failed with HTTP {status}"
            )));
        }

        let mut payload: SyncPayload = sync_resp.json().map_err(|e| {
            ZkeepError::Engine(format!("failed to parse Bitwarden `/sync` JSON: {e}"))
        })?;

        // Populate authoritative KDF settings (PBKDF2 vs Argon2id) from token response or `/accounts/prelogin`,
        // because Bitwarden's `/sync` profile payload often omits KDF parameters.
        if let Some(kdf) = token_body.kdf {
            payload.profile.kdf = kdf;
            if let Some(iters) = token_body.kdf_iterations {
                payload.profile.kdf_iterations = iters;
            }
            if token_body.kdf_memory.is_some() {
                payload.profile.kdf_memory = token_body.kdf_memory;
            }
            if token_body.kdf_parallelism.is_some() {
                payload.profile.kdf_parallelism = token_body.kdf_parallelism;
            }
        } else {
            let prelogin_url = format!("{}/accounts/prelogin", endpoints.identity);
            let pre_body = serde_json::json!({ "email": payload.profile.email });
            if let Ok(pre_resp) = attohttpc::post(&prelogin_url)
                .header("User-Agent", concat!("zkeep/", env!("CARGO_PKG_VERSION")))
                .header("Bitwarden-Client-Name", BW_CLIENT_NAME)
                .header("Bitwarden-Client-Version", BW_CLIENT_VERSION)
                .header("Accept", "application/json")
                .json(&pre_body)
                .and_then(|req| req.send())
                && pre_resp.is_success()
                && let Ok(pre) = pre_resp.json::<PreloginResponse>()
            {
                if let Some(kdf) = pre.kdf {
                    payload.profile.kdf = kdf;
                }
                if let Some(iters) = pre.kdf_iterations {
                    payload.profile.kdf_iterations = iters;
                }
                if pre.kdf_memory.is_some() {
                    payload.profile.kdf_memory = pre.kdf_memory;
                }
                if pre.kdf_parallelism.is_some() {
                    payload.profile.kdf_parallelism = pre.kdf_parallelism;
                }
            }
        }

        Ok(payload)
    }

    fn encode_form_urlencoded(pairs: &[(&str, &str)]) -> Zeroizing<String> {
        let mut out = String::new();
        for (idx, (k, v)) in pairs.iter().enumerate() {
            if idx > 0 {
                out.push('&');
            }
            percent_encode_component(k, &mut out);
            out.push('=');
            percent_encode_component(v, &mut out);
        }
        Zeroizing::new(out)
    }

    fn percent_encode_component(input: &str, out: &mut String) {
        for b in input.bytes() {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
                out.push(b as char);
            } else {
                use std::fmt::Write as _;
                let _ = write!(out, "%{b:02X}");
            }
        }
    }

    #[cfg(test)]
    pub fn encrypt_enc_type2_for_test(plaintext: &[u8], iv: [u8; 16], key: &SymKey) -> String {
        use aes::cipher::BlockModeEncrypt;
        type Aes256CbcEnc = cbc::Encryptor<Aes256>;
        let b64 = base64::engine::general_purpose::STANDARD;
        let mut buf = vec![0u8; plaintext.len() + 16];
        buf[..plaintext.len()].copy_from_slice(plaintext);
        let enc = Aes256CbcEnc::new_from_slices(key.enc(), &iv).unwrap();
        let ct = enc
            .encrypt_padded::<Pkcs7>(&mut buf, plaintext.len())
            .unwrap();
        let mut mac = <HmacSha256 as KeyInit>::new_from_slice(key.mac()).unwrap();
        mac.update(&iv);
        mac.update(ct);
        let tag = mac.finalize().into_bytes();
        format!(
            "2.{}|{}|{}",
            b64.encode(iv),
            b64.encode(ct),
            b64.encode(tag)
        )
    }
}

#[cfg(feature = "bitwarden-native")]
impl BitwardenSource {
    fn export_native_rust(&self, ram_dir: &Path) -> Result<SourceExportSummary> {
        let endpoints = native::resolve_endpoints(&self.server_url)?;

        let cid_secret = format!("{}/client_id", self.secret_prefix);
        let csec_secret = format!("{}/client_secret", self.secret_prefix);
        let pw_secret = format!("{}/master_password", self.secret_prefix);

        let client_id = match crate::secrets::resolve_secret_with_default_config(
            &cid_secret,
            Some("BW_CLIENTID"),
        )? {
            Some(v) => v,
            None => {
                return Err(ZkeepError::Config(format!(
                    "Bitwarden native sync requires Personal API Key (`client_id` & `client_secret`). Store them securely with:\n  zkeep secret set {cid_secret}\n  zkeep secret set {csec_secret}\n(from Bitwarden Web Vault -> Settings -> Security -> Keys -> View API Key), or use `--via bw` for CLI mode."
                )));
            }
        };
        let client_secret = match crate::secrets::resolve_secret_with_default_config(
            &csec_secret,
            Some("BW_CLIENTSECRET"),
        )? {
            Some(v) => v,
            None => {
                return Err(ZkeepError::Config(format!(
                    "Bitwarden native sync missing `{csec_secret}` (run `zkeep secret set {csec_secret}` or export BW_CLIENTSECRET)"
                )));
            }
        };

        let master_password = match crate::secrets::resolve_secret_with_default_config(
            &pw_secret,
            Some("BW_PASSWORD"),
        )? {
            Some(v) => v,
            None => crate::secrets::prompt_secret_tty(
                "Bitwarden Master Password (local decrypt only): ",
            )?,
        };

        let payload =
            native::fetch_sync_payload(&endpoints, client_id.as_str(), client_secret.as_str())?;
        let (export_doc, item_count, skipped_org) = native::decrypt_sync_payload(
            &payload,
            master_password.as_str(),
            self.email.as_deref(),
            self.organization_id.as_deref(),
        )?;

        let raw_json = Zeroizing::new(serde_json::to_vec_pretty(&export_doc)?);
        let _ = validate_bitwarden_export(&raw_json)?;
        write_ram_file(&ram_dir.join("bitwarden-vault.json"), &raw_json)?;

        let extra_note = if skipped_org > 0 {
            format!(", {skipped_org} org items skipped in native mode")
        } else {
            String::new()
        };

        Ok(SourceExportSummary {
            files_exported: 1,
            total_bytes: raw_json.len() as u64,
            detail: format!(
                "Bitwarden pure-Rust native RAM export ({item_count} items{extra_note})"
            ),
        })
    }
}

// ============================================================================
// Optional Fallback: Official `bw` CLI Exporter (`--via bw`)
// ============================================================================

struct BwAutoLockGuard {
    should_lock: bool,
}

impl Drop for BwAutoLockGuard {
    fn drop(&mut self) {
        if self.should_lock {
            let _ = Command::new("bw")
                .arg("lock")
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }
}

#[derive(Debug, Deserialize)]
struct BwStatusJson {
    status: String,
}

#[derive(Debug, Deserialize)]
struct BwExportSummaryJson {
    #[serde(default)]
    items: Vec<BwItemSummaryJson>,
}

#[derive(Debug, Deserialize)]
struct BwItemSummaryJson {
    #[serde(default)]
    id: String,
    #[serde(default)]
    attachments: Vec<BwAttachmentJson>,
}

#[derive(Debug, Deserialize)]
struct BwAttachmentJson {
    id: String,
    #[serde(rename = "fileName", default)]
    file_name: String,
}

impl BitwardenSource {
    fn export_via_bw_cli(&self, ram_dir: &Path) -> Result<SourceExportSummary> {
        let status = read_bw_status()?;
        let (session, auto_lock) = match status.as_str() {
            "unauthenticated" => {
                return Err(ZkeepError::ExternalTool {
                    tool: "bw".into(),
                    hint: "Bitwarden CLI is not logged in — run `bw login` first".into(),
                });
            }
            "unlocked" => {
                let env_session = std::env::var("BW_SESSION").map_err(|_| ZkeepError::Engine(
                    "Bitwarden reports unlocked, but BW_SESSION is not exported in this shell (run `export BW_SESSION=$(bw unlock --raw)` or lock with `bw lock` so zkeep can prompt cleanly)".into(),
                ))?;
                (
                    Zeroizing::new(env_session),
                    BwAutoLockGuard { should_lock: false },
                )
            }
            "locked" => {
                eprintln!("-> Unlocking Bitwarden vault (`bw unlock --raw`)...");
                let unlocked = run_bw_unlock_interactive()?;
                (unlocked, BwAutoLockGuard { should_lock: true })
            }
            other => {
                return Err(ZkeepError::Engine(format!(
                    "unexpected `bw status`: '{other}'"
                )));
            }
        };

        let _lock_guard = auto_lock;

        if self.sync {
            let out = Command::new("bw")
                .arg("sync")
                .env("BW_SESSION", session.as_str())
                .output()
                .map_err(map_bw_io_err)?;
            if !out.status.success() {
                let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
                return Err(ZkeepError::Engine(format!("`bw sync` failed: {stderr}")));
            }
        }

        let mut export_args = vec!["export", "--format", "json", "--raw"];
        if let Some(org_id) = self.organization_id.as_deref() {
            export_args.push("--organizationid");
            export_args.push(org_id);
        }

        let export_out = Command::new("bw")
            .args(&export_args)
            .env("BW_SESSION", session.as_str())
            .output()
            .map_err(map_bw_io_err)?;
        if !export_out.status.success() {
            let stderr = String::from_utf8_lossy(&export_out.stderr)
                .trim()
                .to_string();
            return Err(ZkeepError::Engine(format!(
                "`bw export --format json --raw` failed: {stderr}"
            )));
        }

        let raw_json = Zeroizing::new(export_out.stdout);
        let parsed = validate_bitwarden_export(&raw_json)?;

        let vault_path = ram_dir.join("bitwarden-vault.json");
        write_ram_file(&vault_path, &raw_json)?;
        let mut files_exported = 1usize;
        let mut total_bytes = raw_json.len() as u64;
        let mut attachment_count = 0usize;

        if self.include_attachments {
            for item in &parsed.items {
                if item.id.is_empty() || item.attachments.is_empty() {
                    continue;
                }
                let item_dir = ram_dir
                    .join("attachments")
                    .join(sanitize_filename(&item.id));
                std::fs::create_dir_all(&item_dir)?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ =
                        std::fs::set_permissions(&item_dir, std::fs::Permissions::from_mode(0o700));
                }
                for att in &item.attachments {
                    let fname = sanitize_filename(if att.file_name.is_empty() {
                        &att.id
                    } else {
                        &att.file_name
                    });
                    let out_path = item_dir.join(format!("{}_{fname}", sanitize_filename(&att.id)));
                    let att_out = Command::new("bw")
                        .args([
                            "get",
                            "attachment",
                            &att.id,
                            "--itemid",
                            &item.id,
                            "--output",
                        ])
                        .arg(&out_path)
                        .env("BW_SESSION", session.as_str())
                        .output()
                        .map_err(map_bw_io_err)?;
                    if !att_out.status.success() {
                        let stderr = String::from_utf8_lossy(&att_out.stderr).trim().to_string();
                        return Err(ZkeepError::Engine(format!(
                            "failed to fetch Bitwarden attachment '{}': {stderr}",
                            att.id
                        )));
                    }
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        let _ = std::fs::set_permissions(
                            &out_path,
                            std::fs::Permissions::from_mode(0o600),
                        );
                    }
                    if let Ok(meta) = std::fs::metadata(&out_path) {
                        total_bytes = total_bytes.saturating_add(meta.len());
                    }
                    files_exported += 1;
                    attachment_count += 1;
                }
            }
        }

        Ok(SourceExportSummary {
            files_exported,
            total_bytes,
            detail: format!(
                "Bitwarden CLI RAM export ({} items, {} attachments)",
                parsed.items.len(),
                attachment_count
            ),
        })
    }
}

fn map_bw_io_err(e: io::Error) -> ZkeepError {
    if e.kind() == io::ErrorKind::NotFound {
        ZkeepError::ExternalTool {
            tool: "bw".into(),
            hint: "install official Bitwarden CLI (`sudo pacman -S bitwarden-cli`) or remove `--via bw` to use pure-Rust native Bitwarden sync"
                .into(),
        }
    } else {
        ZkeepError::Io(e)
    }
}

fn read_bw_status() -> Result<String> {
    let out = Command::new("bw")
        .arg("status")
        .output()
        .map_err(map_bw_io_err)?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(ZkeepError::Engine(format!("`bw status` failed: {stderr}")));
    }
    let parsed: BwStatusJson = serde_json::from_slice(&out.stdout)
        .map_err(|e| ZkeepError::Engine(format!("failed to parse `bw status` JSON output: {e}")))?;
    Ok(parsed.status)
}

fn run_bw_unlock_interactive() -> Result<Zeroizing<String>> {
    let out = Command::new("bw")
        .args(["unlock", "--raw"])
        .stdin(Stdio::inherit())
        .stderr(Stdio::inherit())
        .stdout(Stdio::piped())
        .output()
        .map_err(map_bw_io_err)?;
    if !out.status.success() {
        return Err(ZkeepError::Engine(format!(
            "`bw unlock --raw` exited with {}",
            out.status
        )));
    }
    let token = Zeroizing::new(String::from_utf8_lossy(&out.stdout).trim().to_string());
    if token.is_empty() {
        return Err(ZkeepError::Engine(
            "`bw unlock --raw` returned an empty session token".into(),
        ));
    }
    Ok(token)
}

fn validate_bitwarden_export(raw: &[u8]) -> Result<BwExportSummaryJson> {
    if raw.is_empty() {
        return Err(ZkeepError::Engine(
            "Bitwarden export returned empty output; refusing to archive".into(),
        ));
    }
    let val: serde_json::Value = serde_json::from_slice(raw).map_err(|e| {
        ZkeepError::Engine(format!(
            "Bitwarden export is not valid JSON (refusing to archive): {e}"
        ))
    })?;
    if !val.get("items").is_some_and(serde_json::Value::is_array) {
        return Err(ZkeepError::Engine(
            "Bitwarden export JSON is missing expected 'items' array; refusing to archive".into(),
        ));
    }
    let summary: BwExportSummaryJson = serde_json::from_value(val)?;
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_bitwarden_export_json_and_extracts_attachments() {
        let sample = br#"{
            "encrypted": false,
            "folders": [],
            "items": [
                {
                    "id": "item-1",
                    "name": "Example",
                    "attachments": [
                        { "id": "att-1", "fileName": "recovery.pdf" }
                    ]
                }
            ]
        }"#;
        let parsed = validate_bitwarden_export(sample).unwrap();
        assert_eq!(parsed.items.len(), 1);
        assert_eq!(parsed.items[0].attachments.len(), 1);
        assert_eq!(parsed.items[0].attachments[0].file_name, "recovery.pdf");
    }

    #[test]
    fn rejects_empty_or_malformed_bitwarden_export() {
        assert!(validate_bitwarden_export(b"").is_err());
        assert!(validate_bitwarden_export(b"not-json").is_err());
        assert!(validate_bitwarden_export(br#"{"encrypted":true}"#).is_err());
    }

    #[cfg(feature = "bitwarden-native")]
    #[test]
    fn native_endpoints_resolve_eu_us_and_selfhosted() {
        let eu = native::resolve_endpoints("eu").unwrap();
        assert_eq!(eu.identity, "https://identity.bitwarden.eu");
        assert_eq!(eu.api, "https://api.bitwarden.eu");

        let us = native::resolve_endpoints("https://vault.bitwarden.com/").unwrap();
        assert_eq!(us.identity, "https://identity.bitwarden.com");
        assert_eq!(us.api, "https://api.bitwarden.com");

        let vw = native::resolve_endpoints("https://bw.internal.example/").unwrap();
        assert_eq!(vw.identity, "https://bw.internal.example/identity");
        assert_eq!(vw.api, "https://bw.internal.example/api");
    }

    #[cfg(feature = "bitwarden-native")]
    #[test]
    fn native_pbkdf2_and_argon2id_sync_payload_decryption_with_per_cipher_key() {
        for (kdf, iters, mem, par) in [
            (0u32, 5_000u32, None, None),
            (1u32, 2u32, Some(8u32), Some(1u32)),
        ] {
            let email = "Alice@Example.com";
            let pw = "correct-horse-battery-staple";

            let master = native::derive_master_key(pw, email, kdf, iters, mem, par).unwrap();
            let stretched = native::stretch_master_key(&master).unwrap();

            let mut user_sym_bytes = [0u8; 64];
            for (i, b) in user_sym_bytes.iter_mut().enumerate() {
                *b = (i as u8).wrapping_mul(7).wrapping_add(13);
            }
            let user_sym = native::SymKey::from_slice(&user_sym_bytes).unwrap();
            let enc_profile_key =
                native::encrypt_enc_type2_for_test(&user_sym_bytes, [1u8; 16], &stretched);

            let mut item_key_bytes = [0u8; 64];
            for (i, b) in item_key_bytes.iter_mut().enumerate() {
                *b = (i as u8).wrapping_mul(11).wrapping_add(3);
            }
            let item_sym = native::SymKey::from_slice(&item_key_bytes).unwrap();
            let enc_item_key =
                native::encrypt_enc_type2_for_test(&item_key_bytes, [2u8; 16], &user_sym);

            let folder_name =
                native::encrypt_enc_type2_for_test(b"DevSecOps", [3u8; 16], &user_sym);
            let item_name =
                native::encrypt_enc_type2_for_test(b"GitHub Root", [4u8; 16], &item_sym);
            let item_user = native::encrypt_enc_type2_for_test(b"lyzstrik", [5u8; 16], &item_sym);
            let item_pass = native::encrypt_enc_type2_for_test(b"s3cr3t-pw!", [6u8; 16], &item_sym);

            let payload = native::SyncPayload {
                profile: native::SyncProfile {
                    email: email.into(),
                    key: enc_profile_key,
                    kdf,
                    kdf_iterations: iters,
                    kdf_memory: mem,
                    kdf_parallelism: par,
                },
                folders: vec![serde_json::json!({
                    "id": "f-1",
                    "name": folder_name,
                })],
                ciphers: vec![serde_json::json!({
                    "id": "c-1",
                    "type": 1,
                    "key": enc_item_key,
                    "name": item_name,
                    "login": {
                        "username": item_user,
                        "password": item_pass,
                    }
                })],
            };

            let (doc, count, skipped) =
                native::decrypt_sync_payload(&payload, pw, None, None).unwrap();
            assert_eq!(count, 1);
            assert_eq!(skipped, 0);
            assert_eq!(doc["encrypted"], false);
            assert_eq!(doc["folders"][0]["name"], "DevSecOps");
            assert_eq!(doc["items"][0]["name"], "GitHub Root");
            assert_eq!(doc["items"][0]["login"]["username"], "lyzstrik");
            assert_eq!(doc["items"][0]["login"]["password"], "s3cr3t-pw!");

            // Wrong password must fail MAC verification cleanly.
            assert!(native::decrypt_sync_payload(&payload, "wrong-password", None, None).is_err());
        }
    }
}
