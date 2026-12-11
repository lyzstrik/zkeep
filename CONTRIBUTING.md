# Contributing to `zkeep`

Contributions are welcome — especially new storage backends, hardware key plugins, password manager sources, and security audits!

## Architecture Rules

`zkeep` is structured around four clean trait boundaries (see [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)):

1. **`KeyProvider`** (`src/keys/`) — hardware/offline/SSH `age` key enrollment & single-prompt token selection.
2. **`StorageBackend`** (`src/storage/`) — ciphertext-only object stores (`Local`, `Rclone`, `S3`, `SFTP`) wrapped by `QuotaBackend`.
3. **`BackupEngine`** (`src/engines/`) — `VaultEngine` (`tar.zst.age` + BLAKE3) and `ResticEngine` (deduplicated repositories).
4. **`SourceProvider`** (`src/sources/`) — RAM-only (`/dev/shm`) secret/vault exporters.

## Security Standards for PRs

- **No plaintext secrets on disk**: use `RamWorkDir::create_in_dev_shm()` and `zeroize::Zeroizing` for sensitive buffers.
- **No shell injection**: execute external tools via `Command::new(prog).args(...)`, never via `sh -c` with user input.
- **No secrets in CLI flags, TOML, logs, or completions**: accept secrets only via masked `/dev/tty` prompts, `--stdin`, `secrets.age`, or `[secret_cmds]`.
- **Feature gating**: keep optional backend/source crates behind Cargo feature flags so minimal builds stay lean.

## Development Workflow

```bash
# Format, lint (zero warnings), and run all unit + E2E tests
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test

# Verify minimal feature matrix builds cleanly
cargo check --no-default-features --features local,vault

# Run live sandbox demo
cargo run -- demo
```
