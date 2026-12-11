use crate::config::{Config, KeyConfig, expand_path};
use crate::types::{HardwareTokenInfo, KeyKind};
use std::fs;
use std::path::Path;
use std::process::Command;

const YUBICO: &str = "1050";
const YUBIKEY_BIO: &str = "0402";
const YUBIKEY_5_CCID: &str = "0407";
const TKEY: (&str, &str) = ("1207", "8887");

/// Scans connected USB devices (`/sys/bus/usb/devices`), TPM (`/dev/tpmrm0`),
/// and optional `ykman list --serials` to discover present hardware tokens without
/// touching secrets or requiring PINs.
pub fn detect_connected_tokens() -> Vec<HardwareTokenInfo> {
    let mut tokens = scan_usb(Path::new("/sys/bus/usb/devices"));
    if tokens
        .iter()
        .any(|t| t.vendor_id == YUBICO && t.serial.is_none())
    {
        attach_ykman_serials(&mut tokens, &ykman_serials());
    }
    if let Some(dev) = ["/dev/tpmrm0", "/dev/tpm0"]
        .into_iter()
        .find(|p| Path::new(p).exists())
    {
        tokens.push(HardwareTokenInfo {
            kind: "tpm2".into(),
            vendor_id: "tpm2".into(),
            product_id: "0000".into(),
            product_name: "TPM 2.0".into(),
            serial: None,
            device_path: Some(dev.into()),
        });
    }
    tokens
}

/// Checks whether a configured `KeyConfig` matches any currently connected hardware token
/// (or non-hardware identity file).
pub fn is_key_hardware_present(key: &KeyConfig, connected: &[HardwareTokenInfo]) -> bool {
    let usb_is = |t: &HardwareTokenInfo, target: &str| {
        format!("{}:{}", t.vendor_id, t.product_id).eq_ignore_ascii_case(target)
    };
    match key.kind {
        KeyKind::Tpm2 => connected.iter().any(|t| t.kind == "tpm2"),
        KeyKind::Tkey => {
            let target = key
                .usb_match
                .clone()
                .unwrap_or_else(|| format!("{}:{}", TKEY.0, TKEY.1));
            connected.iter().any(|t| usb_is(t, &target))
        }
        KeyKind::Fido2Hmac | KeyKind::YubikeyPiv => {
            if let Some(serial) = key.serial {
                if connected.iter().any(|t| t.serial == Some(serial)) {
                    return true;
                }
                // Serials are visible but none match: a different token of the same model is plugged in.
                if connected.iter().any(|t| t.serial.is_some()) {
                    return false;
                }
            }
            match &key.usb_match {
                Some(target) => connected.iter().any(|t| usb_is(t, target)),
                None => connected
                    .iter()
                    .any(|t| t.kind != "tpm2" && t.kind != "tkey"),
            }
        }
        KeyKind::AgePqOffline | KeyKind::AgeClassicOffline | KeyKind::Ssh => key
            .identity_file
            .as_deref()
            .is_some_and(|p| expand_path(p, Some(&Config::config_dir())).exists()),
    }
}

/// Maps a USB VID:PID to `(kind, default product name)` for known security tokens.
fn classify_usb(vendor: &str, product: &str) -> Option<(&'static str, &'static str)> {
    match (vendor, product) {
        (YUBICO, YUBIKEY_BIO) => Some(("yubikey", "YubiKey Bio / Security Key FIDO")),
        (YUBICO, YUBIKEY_5_CCID) => Some(("yubikey", "YubiKey 5 OTP+FIDO+CCID")),
        (YUBICO, _) => Some(("yubikey", "YubiKey")),
        ("20a0", _) => Some(("nitrokey", "Nitrokey")),
        // 0483 (STMicro) and 1209 (pid.codes) are shared vendor IDs: match SoloKeys PIDs only.
        ("0483", "a2ca") | ("1209", "5070" | "beee") => Some(("solokey", "SoloKey")),
        v if v == TKEY => Some(("tkey", "Tillitis TKey")),
        _ => None,
    }
}

fn scan_usb(root: &Path) -> Vec<HardwareTokenInfo> {
    let Ok(entries) = fs::read_dir(root) else {
        return Vec::new();
    };
    let read = |dir: &Path, name: &str| {
        fs::read_to_string(dir.join(name))
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    };
    let mut tokens: Vec<HardwareTokenInfo> = entries
        .flatten()
        .filter_map(|entry| {
            let dir = entry.path();
            let vendor = read(&dir, "idVendor")?.to_ascii_lowercase();
            let product = read(&dir, "idProduct")?.to_ascii_lowercase();
            let (kind, default_name) = classify_usb(&vendor, &product)?;
            let product_name = if vendor == YUBICO {
                default_name.to_string()
            } else {
                read(&dir, "product")
                    .or_else(|| read(&dir, "manufacturer"))
                    .unwrap_or_else(|| default_name.to_string())
            };
            Some(HardwareTokenInfo {
                kind: kind.into(),
                serial: read(&dir, "serial").and_then(|s| s.parse().ok()),
                vendor_id: vendor,
                product_id: product,
                product_name,
                device_path: Some(dir.display().to_string()),
            })
        })
        .collect();
    tokens.sort_by(|a, b| a.device_path.cmp(&b.device_path));
    tokens
}

/// Non-fatal: returns no serials when `ykman` is missing or fails.
fn ykman_serials() -> Vec<u32> {
    Command::new("ykman")
        .args(["list", "--serials"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| {
            String::from_utf8_lossy(&o.stdout)
                .lines()
                .filter_map(|l| l.trim().parse().ok())
                .collect()
        })
        .unwrap_or_default()
}

/// Attaches a `ykman` serial only when the mapping is unambiguous
/// (exactly one serial-less CCID YubiKey and exactly one serial reported).
fn attach_ykman_serials(tokens: &mut [HardwareTokenInfo], serials: &[u32]) {
    let mut ccid = tokens
        .iter_mut()
        .filter(|t| t.vendor_id == YUBICO && t.product_id == YUBIKEY_5_CCID);
    if let (Some(token), None, [serial]) = (ccid.next(), ccid.next(), serials)
        && token.serial.is_none()
    {
        token.serial = Some(*serial);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn token(vendor: &str, product: &str, serial: Option<u32>) -> HardwareTokenInfo {
        HardwareTokenInfo {
            kind: classify_usb(vendor, product).map_or("tpm2", |c| c.0).into(),
            vendor_id: vendor.into(),
            product_id: product.into(),
            product_name: String::new(),
            serial,
            device_path: None,
        }
    }

    fn key(kind: KeyKind, usb: Option<&str>, serial: Option<u32>) -> KeyConfig {
        KeyConfig {
            id: "k".into(),
            label: String::new(),
            kind,
            recipient: String::new(),
            identity_file: None,
            usb_match: usb.map(Into::into),
            serial,
        }
    }

    fn fake_device(root: &Path, name: &str, files: &[(&str, &str)]) {
        let dir = root.join(name);
        fs::create_dir_all(&dir).unwrap();
        for (f, v) in files {
            fs::write(dir.join(f), format!("{v}\n")).unwrap();
        }
    }

    #[test]
    fn scan_usb_recognizes_tokens_and_skips_others() {
        let root = tempfile::tempdir().unwrap();
        let r = root.path();
        fake_device(r, "1-1", &[("idVendor", "1050"), ("idProduct", "0402")]);
        fake_device(
            r,
            "1-2",
            &[
                ("idVendor", "1050"),
                ("idProduct", "0407"),
                ("serial", "12345678"),
            ],
        );
        fake_device(
            r,
            "1-3",
            &[
                ("idVendor", "20A0"),
                ("idProduct", "42b2"),
                ("product", "Nitrokey 3"),
            ],
        );
        fake_device(r, "1-4", &[("idVendor", "1207"), ("idProduct", "8887")]);
        fake_device(r, "1-5", &[("idVendor", "0483"), ("idProduct", "3748")]); // ST-Link, not a token
        fake_device(r, "1-5:1.0", &[("bInterfaceClass", "03")]); // interface node
        let t = scan_usb(r);
        let ids: Vec<_> = t
            .iter()
            .map(|t| format!("{}:{}", t.vendor_id, t.product_id))
            .collect();
        assert_eq!(ids, ["1050:0402", "1050:0407", "20a0:42b2", "1207:8887"]);
        assert_eq!(t[0].product_name, "YubiKey Bio / Security Key FIDO");
        assert_eq!(t[1].product_name, "YubiKey 5 OTP+FIDO+CCID");
        assert_eq!(t[1].serial, Some(12345678));
        assert_eq!(t[2].product_name, "Nitrokey 3");
        assert_eq!(t[3].kind, "tkey");
        assert!(scan_usb(&r.join("missing")).is_empty());
    }

    #[test]
    fn ykman_serial_attached_only_when_unambiguous() {
        let mut t = vec![token("1050", "0402", None), token("1050", "0407", None)];
        attach_ykman_serials(&mut t, &[12345678, 87654321]);
        assert_eq!(t[1].serial, None);
        attach_ykman_serials(&mut t, &[12345678]);
        assert_eq!((t[0].serial, t[1].serial), (None, Some(12345678)));

        let mut two = vec![token("1050", "0407", None), token("1050", "0407", None)];
        attach_ykman_serials(&mut two, &[1]);
        assert!(two.iter().all(|t| t.serial.is_none()));
    }

    #[test]
    fn hardware_key_matching_rules() {
        let bio = token("1050", "0402", None);
        let nfc = token("1050", "0407", Some(12345678));
        let tpm = token("tpm2", "0000", None);

        // Serial match wins; a visible but different serial rejects even if VID:PID matches.
        let k5 = key(KeyKind::Fido2Hmac, Some("1050:0407"), Some(12345678));
        assert!(is_key_hardware_present(&k5, std::slice::from_ref(&nfc)));
        let other = key(KeyKind::Fido2Hmac, Some("1050:0407"), Some(1));
        assert!(!is_key_hardware_present(&other, std::slice::from_ref(&nfc)));
        // No serials reported at all: fall back to usb_match.
        assert!(is_key_hardware_present(
            &other,
            &[token("1050", "0407", None)]
        ));

        let kbio = key(KeyKind::Fido2Hmac, Some("1050:0402"), None);
        assert!(is_key_hardware_present(&kbio, std::slice::from_ref(&bio)));
        assert!(!is_key_hardware_present(&kbio, &[nfc.clone(), tpm.clone()]));

        let any = key(KeyKind::YubikeyPiv, None, None);
        assert!(is_key_hardware_present(&any, std::slice::from_ref(&bio)));
        assert!(!is_key_hardware_present(&any, std::slice::from_ref(&tpm)));

        assert!(is_key_hardware_present(
            &key(KeyKind::Tpm2, None, None),
            std::slice::from_ref(&tpm)
        ));
        assert!(!is_key_hardware_present(
            &key(KeyKind::Tpm2, None, None),
            &[bio]
        ));
        assert!(is_key_hardware_present(
            &key(KeyKind::Tkey, None, None),
            &[token("1207", "8887", None)]
        ));
        assert!(!is_key_hardware_present(
            &key(KeyKind::Tkey, None, None),
            &[nfc]
        ));
    }

    #[test]
    fn offline_key_present_only_when_identity_file_exists() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("recovery.key");
        let mut k = key(KeyKind::AgePqOffline, None, None);
        assert!(!is_key_hardware_present(&k, &[]));
        k.identity_file = Some(path.display().to_string());
        assert!(!is_key_hardware_present(&k, &[]));
        fs::write(&path, "x").unwrap();
        assert!(is_key_hardware_present(&k, &[]));
    }
}
