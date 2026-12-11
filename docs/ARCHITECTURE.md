# `zkeep` Architecture

`zkeep` is both a standalone CLI (`--json` on every command) and an embeddable Rust library (`zkeep::*`) built around **four orthogonal plugin traits** plus an encrypted local secret store.

```mermaid
flowchart LR
    subgraph Sources["4. RAM Sources (src/sources/)"]
        S1["Bitwarden Native Rust\n(PBKDF2/Argon2id + AES-CBC/HMAC)"]
        S2["KeePass Pure Rust\n(.kdbx v3/v4)"]
        S3["pass / gopass / 1Password / cmd"]
    end

    subgraph Engines["3. Backup Engines (src/engines/)"]
        E1["VaultEngine\n(tar -> zstd -> PQ age + BLAKE3)"]
        E2["ResticEngine\n(dedup + PQ-wrapped 256-bit key)"]
    end

    subgraph Keys["1. Key Providers (src/keys/ + src/hardware.rs)"]
        K1["YubiKey FIDO2 / PIV"]
        K2["TPM 2.0 / Tillitis TKey"]
        K3["Offline PQ Paper/Steel + SSH"]
    end

    subgraph Secrets["Encrypted Local Secrets (src/secrets.rs)"]
        SEC["secrets.age (PQ) +\n[secret_cmds] + env"]
    end

    subgraph Storage["2. Storage Backends (src/storage/)"]
        Q["QuotaBackend\n(Client-Side Free-Tier Hard Cap)"]
        B1["S3 (R2 / B2 / OCI / AWS)"]
        B2["Rclone (Google Drive / 70+ clouds)"]
        B3["SFTP (strict known_hosts)"]
        B4["Local / Cold USB + PendingQueue"]
    end

    Sources -->|"/dev/shm (0700, zero-scrubbed)"| E1
    Keys --> E1
    Keys --> E2
    Keys --> SEC
    SEC --> B1
    SEC --> B3
    SEC --> S1
    SEC --> S2
    E1 --> Q
    E2 --> Q
    Q --> B1
    Q --> B2
    Q --> B3
    Q --> B4
```

## Module Map

| Module | Responsibility |
|---|---|
| `src/config.rs` | Strongly typed TOML configuration (`Config`, `KeyConfig`, `StorageConfig`, `ProfileConfig`, `SourceConfig`), atomic `0600` writes, decimal byte parser. |
| `src/hardware.rs` | Live USB HID/smartcard enumeration (`/sys/bus/usb/devices`), `ykman` serial disambiguation, `/dev/tpmrm0` detection. |
| `src/keys/mod.rs` | `KeyProvider` trait, native `age 0.13` Post-Quantum (`ML-KEM-768 + X25519`) & classic streaming encrypt/decrypt, direct `/dev/tty` `TerminalCallbacks`, single-prompt auto-key selection. |
| `src/secrets.rs` | Post-Quantum encrypted `~/.config/zkeep/secrets.age` (process-cached in `Zeroizing` RAM, prefers TPM2 when present), shell-less `[secret_cmds]` runner, non-interactive `has_secret_configured` check for fast `status`. |
| `src/storage/` | `StorageBackend` trait (`local`, `rclone`, `s3`, `sftp`), `QuotaBackend` hard-cap decorator, BLAKE3 sidecar integrity, `PendingQueue` offline staging & `zkeep sync`. |
| `src/engines/` | `BackupEngine` trait: `VaultEngine` (streaming `tar -> zstd -> age` with `/dev/shm` `RamWorkDir` and zero-scrubbing) and `ResticEngine` (dedup with PQ-encrypted repo keys + init cache). |
| `src/sources/` | `SourceProvider` trait: pure-Rust Bitwarden/Vaultwarden client + decryptor (`bitwarden-native` feature, optional `--via-bw`), pure-Rust KeePass `.kdbx` (`keepass-native`), `pass`/`gopass`, `1password`, and arbitrary commands. |
| `src/recovery.rs` | Generates & BLAKE3-caches public-only `recovery-kit/<profile>/RECOVERY.md` (explicitly refuses any secret key material). |
| `src/completions.rs` | `clap_complete` dynamic `CompleteEnv` completers reading only `config.toml` (<5ms, zero hardware/network I/O) + idempotent `zsh`/`bash`/`fish` installer. |
| `src/doctor.rs` | Non-destructive audit of permissions, `pcscd`, plugins, key/storage redundancy, quotas, pending queue, and completions. |
| `src/demo.rs` | Isolated `/tmp` live sandbox exercising PQ encryption, quota guard, offline USB sync, and paper-key restore without touching real user config. |
| `src/systemd.rs` | Generates and manages `systemd --user` `.service` and `.timer` units (`OnCalendar`, `Persistent=true`). |
| `src/cli.rs` & `src/cli_ux.rs` | Ergonomic preset-driven CLI + legacy plumbing compatibility + `--json` output for TUI consumers (e.g. `archkeeper`). |

## Cargo Feature Flags

All heavy backends and native password-manager decoders are feature-gated so downstream crates or minimal builds only compile what they need:

```toml
default = ["local", "rclone", "s3", "sftp", "vault", "restic", "keepass-native", "bitwarden-native"]
```
