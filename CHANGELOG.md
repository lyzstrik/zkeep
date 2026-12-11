# Changelog

All notable changes to `zkeep` are documented in this file.

## [0.1.0] - 2026-12-11

### Added
- **Post-Quantum Multi-Key Encryption**: Native `age 0.13` (`ML-KEM-768 + X25519`) multi-recipient encryption across FIDO2/YubiKey, PIV, TPM 2.0, Tillitis TKey, SSH, and offline paper/steel recovery keys with automatic USB/serial single-prompt detection.
- **Modular Storage Backends & Free-Tier Hard Caps**: Local/USB (with automatic offline queue + `zkeep sync`), `rclone` (70+ clouds, Google Drive tuned), S3-compatible (Cloudflare R2, Backblaze B2, OCI, AWS, MinIO), and SFTP (strict `known_hosts` verification), all wrapped by `QuotaBackend` hard client-side storage ceilings (`zkeep quota`).
- **Dual Backup Engines**: Streaming `tar.zst.age` + BLAKE3 `VaultEngine` (with RAM-only `zkeep edit`) and deduplicated `ResticEngine` (with PQ-age-wrapped random 256-bit repo keys and init caching).
- **Encrypted Local Secret Vault (`secrets.age`)**: `zkeep secret set|ls|rm` stores S3/API credentials encrypted with your enrolled Post-Quantum keys (cached once per run in `Zeroizing` RAM, prefers TPM2 when present), alongside shell-less external command providers (`--cmd` for `systemd-creds`, `secret-tool`, `pass`).
- **Pure-Rust Password Manager Sources (`/dev/shm` RAM-only)**:
  - Native pure-Rust **Bitwarden / Vaultwarden** sync & client-side decryption (`PBKDF2-SHA256`, `Argon2id`, `HKDF-SHA256`, constant-time `HMAC-SHA256` + `AES-256-CBC`, per-cipher keys, EU/US/self-hosted) + optional `--via-bw` fallback.
  - Native pure-Rust **KeePass `.kdbx` v3/v4** reader (`keepass` crate, password + keyfile + attachments).
  - **`pass` / `gopass`**, **1Password (`op`)**, and arbitrary **`cmd`** stdout sources.
- **Ergonomic CLI, Live Demo & Dynamic Tab Completions**:
  - Preset-driven `zkeep setup`, `zkeep add <r2|b2|oci|s3|gdrive|usb|yubikey|recovery|files|bitwarden|keepass|pass|gopass|1password|cmd>`, `zkeep ls`, `zkeep rm`, `zkeep quota`, `zkeep doctor`, `zkeep demo`, and bare `zkeep` dashboard.
  - Dynamic `clap_complete` (`CompleteEnv`) Tab completion for `zsh`, `bash`, and `fish` with instant config-only ID completion (`zkeep completions --install`).
- **Bilingual Disaster Recovery Kit**: Automatic BLAKE3-cached `recovery-kit/<profile>/RECOVERY.md` enabling bare Arch Linux Live ISO recovery without `zkeep`.
