<div align="center">

<h1>zkeep</h1>

<p><strong>Zero-knowledge Post-Quantum backup &amp; hardware-key vault orchestrator in Rust.</strong></p>

<p>
  <a href="https://github.com/lyzstrik/zkeep/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/lyzstrik/zkeep/ci.yml?branch=main&amp;style=flat-square&amp;label=CI" alt="CI"></a>
  <img src="https://img.shields.io/badge/Rust-2024-orange?style=flat-square&amp;logo=rust" alt="Rust 2024">
  <img src="https://img.shields.io/badge/Crypto-ML--KEM--768%20%2B%20X25519-7aa2f7?style=flat-square" alt="Post-Quantum ML-KEM-768 + X25519">
  <img src="https://img.shields.io/badge/Storage-S3%20%7C%20R2%20%7C%20B2%20%7C%20Rclone%20%7C%20SFTP%20%7C%20USB-9ece6a?style=flat-square" alt="Storage Backends">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-bb9af7?style=flat-square" alt="MIT License"></a>
</p>

<br/>

<img src="assets/preview.svg" alt="zkeep CLI preview" width="760"/>

<p>
  <sub>Try the entire zero-knowledge pipeline locally in 1 second (no YubiKey or cloud account required):</sub><br/>
  <code>zkeep demo</code>
</p>

</div>

---

## Why `zkeep`?

Cloud providers, password managers, and single hardware tokens should never be single points of failure.

`zkeep` encrypts your secrets, password vaults, and files **strictly on the client** with **Post-Quantum hybrid `age` (`ML-KEM-768 + X25519`)** across **multiple independent hardware keys + an offline paper/steel recovery key**, replicates the ciphertext across multiple clouds and cold USB drives, guards free-tier buckets with hard client-side storage caps, and ships an automatic **standalone bilingual `RECOVERY.md` kit** so you can recover everything from a bare Linux Live ISO **without `zkeep` installed**.

- **Zero-knowledge & Post-Quantum native** — encrypts once to all enrolled keys (`YubiKey Bio`, `YubiKey 5 NFC`, `TPM 2.0`, `Tillitis TKey`, `PIV`, `SSH`, offline `age1pq1...` paper/steel). Any single key unlocks independently; cloud providers only ever see `tar.zst.age` + BLAKE3 hashes.
- **No plaintext secrets on disk** — local S3/API credentials live in `~/.config/zkeep/secrets.age` (Post-Quantum encrypted, cached once in RAM via `Zeroizing`) or external command providers (`systemd-creds`, `secret-tool`, `pass`). Password manager exports stream strictly through `/dev/shm` RAM and are zero-wiped on drop.
- **Pure-Rust Password Manager Integrations** — native **Bitwarden / Vaultwarden** sync & client-side decryption (PBKDF2-SHA256 / Argon2id + HKDF-SHA256 + AES-256-CBC/HMAC-SHA256 + per-cipher keys, EU/US/self-hosted, zero Node.js `bw` binary needed) and native **KeePass `.kdbx` v3/v4** reader, plus `pass`, `gopass`, `1password`, and arbitrary stdout commands.
- **Free-Tier Hard Quota Guard** — `--cap 9.5GB` (automatic on `add r2` and `add b2`, `19GB` on `add oci`) verifies total bucket usage *before* uploading a single byte so you never accidentally exceed free-tier storage limits.
- **Offline USB Queue (`sync`)** — unplug your cold drive, keep backing up; encrypted archives queue locally and flush automatically with BLAKE3 verification when you run `zkeep sync`.
- **Dynamic Tab Completion & Dual API** — live `<TAB>` completion for your configured profiles, storages, keys, and secret names (`zsh`, `bash`, `fish`), plus `--json` on every command and a clean Rust library (`lib.rs`) for TUI frontends like [`kairn`](https://github.com/lyzstrik/kairn).

---

## See It In Action (`zkeep demo`)

Run a self-contained **~1-second live sandbox** in `/tmp` (never touches `~/.config/zkeep` or real hardware keys):

```bash
zkeep demo          # runs 5 live zero-knowledge checks and auto-cleans
zkeep demo --keep   # keeps the sandbox directory so you can inspect .tar.zst.age & RECOVERY.md
```

It generates two real Post-Quantum `ML-KEM-768 + X25519` keys, encrypts a sample vault, verifies zero plaintext in the ciphertext, triggers a live free-tier quota block, queues to an unplugged USB drive, flushes via `sync`, and restores byte-for-byte with BLAKE3 verification using only the offline paper key.

---

## Installation

### Quick Install (Linux / Arch Linux)

```bash
git clone https://github.com/lyzstrik/zkeep.git
cd zkeep
./install.sh
```

`install.sh` builds a stripped release binary into `~/.local/bin/zkeep` and **automatically installs dynamic Tab completions** for your shell (`zsh`, `bash`, or `fish`).

### Arch Linux (AUR / `PKGBUILD`)

```bash
cd packaging/aur
makepkg -si
```

### Cargo (Custom Feature Matrix)

```bash
# Default (all backends + pure-Rust Bitwarden & KeePass)
cargo install --path .

# Minimal local + vault build (no S3 / SFTP / PM crates)
cargo install --path . --no-default-features --features local,vault
```

### Optional Companion Tools (only when used)

| Capability | Package (Arch Linux) | Required? |
|---|---|---|
| YubiKey / FIDO2 hardware keys | `age-plugin-fido2-hmac`, `pcsclite` | Only for FIDO2 keys |
| TPM 2.0 / PIV / TKey | `age-plugin-tpm`, `age-plugin-yubikey`, `age-plugin-tkey` | Only for those tokens |
| Google Drive / Proton / 70+ clouds | `rclone` | Only for `rclone` storages |
| Large deduplicated folders | `restic` | Only for `--dedup` profiles |
| Standalone Live-ISO recovery | `age` | Recommended |

---

## Quick Start

```bash
# 1. Guided onboarding wizard (detects tokens, imports ~/.config/age, installs Tab completion)
zkeep setup

# 2. Enroll hardware keys + offline Post-Quantum recovery key
zkeep add yubikey bio                   # Primary YubiKey (ML-KEM-768 + X25519)
zkeep add yubikey 5nfc                  # Backup YubiKey
zkeep add recovery                      # Offline PQ recovery key (print/engrave once)

# 3. Add zero-knowledge cloud & cold storage (auto free-tier hard caps!)
zkeep add r2 --bucket zkeep-vault --account-id <CF_ID> --eu   # 9.5 GB cap
zkeep add b2 --bucket zkeep-vault --region eu-central-003     # 9.5 GB cap
zkeep add gdrive gdrive:ZeroKnowledge/zkeep                   # Google Drive via rclone
zkeep add usb /run/media/$USER/COLD-USB/zkeep                 # Auto offline-queue

# 4. Store S3 / API credentials encrypted in secrets.age (zero plaintext in .zshrc!)
zkeep secret set r2/access_key
zkeep secret set r2/secret_key
zkeep secret set b2/access_key
zkeep secret set b2/secret_key

# 5. Add profiles (automatically targets all enrolled keys & storages)
zkeep add bitwarden --server eu                               # Pure-Rust native sync!
zkeep add keepass ~/Documents/vault.kdbx                      # Pure-Rust KDBX v3/v4!
zkeep add files dotfiles ~/.ssh ~/.gnupg                      # PQ Vault engine
zkeep add files photos ~/Pictures --dedup                     # Restic dedup engine

# 6. Run backups, inspect quotas, audit security
zkeep backup --all
zkeep quota
zkeep doctor
```

---

## Password Manager Integrations (RAM-Only `/dev/shm`)

All password managers export strictly into a `0700` `/dev/shm` tmpfs workspace, are immediately compressed and Post-Quantum encrypted by `VaultEngine`, and are **zero-scrubbed before unlinking**.

| Manager | Command | Engine | External CLI needed? |
|---|---|---|---|
| **Bitwarden / Vaultwarden** | `zkeep add bitwarden --server eu\|us\|https://...` | Pure-Rust (`PBKDF2`/`Argon2id` + `HKDF` + `AES-256-CBC/HMAC-SHA256` + per-cipher keys) | **No** (optional `--via-bw` fallback) |
| **KeePass (`.kdbx` v3/v4)** | `zkeep add keepass ~/vault.kdbx [--keyfile ...]` | Pure-Rust (`keepass` crate, Argon2d/id, AES/ChaCha20/Twofish) | **No** |
| **Unix `pass`** | `zkeep add pass [--store-dir ...]` | Decrypts entries in RAM (or `--raw`) | `gpg` |
| **`gopass`** | `zkeep add gopass` | Decrypts entries in RAM | `gopass` |
| **1Password** | `zkeep add 1password [--vault ...]` | Official `op` JSON export into RAM | `op` |
| **Custom command** | `zkeep add cmd mydb --output-name db.sql -- pg_dump ...` | Streams stdout strictly into RAM | Any command |

---

## Everyday CLI Reference

| Command | Shortcut | Description |
|---|---|---|
| `zkeep` | `zkeep status` | Live hardware tokens, keys, storages, profiles & pending syncs |
| `zkeep backup [PROFILE]` | `zkeep b --all` | Run encrypted backup (auto-selects sole profile if omitted) |
| `zkeep restore <PROFILE> --to <DIR>` | `zkeep r ...` | Decrypt & restore snapshot with BLAKE3 verification |
| `zkeep snaps <PROFILE>` | `zkeep snapshots` | List snapshots across storages |
| `zkeep edit <VAULT>` | — | Decrypt vault to `/dev/shm`, open `$EDITOR`, re-encrypt atomically |
| `zkeep secret set\|ls\|rm <NAME>` | — | Manage Post-Quantum `secrets.age` or `--cmd` providers |
| `zkeep quota [STORAGE] [SIZE\|free\|off]` | — | Inspect bucket usage bars or adjust client-side hard caps |
| `zkeep sync` | — | Flush queued encrypted uploads to newly plugged USB/offline drives |
| `zkeep prune <PROFILE> --keep-last <N>` | — | Enforce snapshot retention |
| `zkeep schedule install\|list\|remove` | — | Manage `systemd --user` timers |
| `zkeep ls [keys\|storages\|profiles\|secrets]` | `zkeep list` | Compact listing of any resource category |
| `zkeep rm <ID>` | — | Safely remove a key, storage, or profile (blocks sole-key removal) |
| `zkeep doctor` | — | Audit `pcscd`, permissions (`0600`), plugins, redundancy & completions |
| `zkeep completions [zsh\|bash\|fish] --install` | — | Auto-install live dynamic Tab completion |

Every command accepts `--json` for scripting and TUI integration, and `--config <PATH>` (or `ZKEEP_CONFIG`) for isolated configurations.

---

## Dynamic Tab Autocompletion

`zkeep` uses `clap_complete`'s dynamic `CompleteEnv` protocol to complete **subcommands, flags, AND your live configured profile IDs, storage IDs, key IDs, and secret names** in `<5ms` (reading only `config.toml`, never touching hardware tokens or the network):

```bash
zkeep completions --install          # auto-detects $SHELL (zsh / bash / fish)
```

Or add manually:

```zsh
# ~/.zshrc
source <(COMPLETE=zsh zkeep)

# ~/.bashrc
source <(COMPLETE=bash zkeep)

# ~/.config/fish/completions/zkeep.fish
COMPLETE=fish zkeep | source
```

---

## Disaster Recovery (Without `zkeep`)

Every backup automatically maintains a `recovery-kit/<profile>/` folder on each storage containing **only public keys, non-secret hardware stubs, and a bilingual `RECOVERY.md` runbook** (never any private key).

From any bare Arch Linux Live ISO:

```bash
pacman -Sy --needed age age-plugin-fido2-hmac tar zstd

# Verify BLAKE3 integrity, decrypt with your YubiKey or paper key, and extract:
b3sum -c 20261211T101500Z.tar.zst.age.blake3
age -d -i bio.identity 20261211T101500Z.tar.zst.age | zstd -d | tar -xvf -
```

---

## Documentation & Links

- [Architecture & Modular Trait Design](docs/ARCHITECTURE.md)
- [Annotated Example Config](examples/config.example.toml)
- [Security Policy & Threat Model](SECURITY.md)
- [Contributing Guide](CONTRIBUTING.md)
- [Changelog](CHANGELOG.md)
- [LLM-Friendly Summary (`llms.txt`)](llms.txt)
