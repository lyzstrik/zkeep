# Security Policy

## Threat Model & Guarantees

`zkeep` is designed around a **zero-knowledge, defense-in-depth** threat model:

1. **Untrusted Cloud Providers**: All data is compressed and encrypted locally with **Post-Quantum hybrid `age` (`ML-KEM-768 + X25519`)** or `restic` (with a random 256-bit repo password itself wrapped in Post-Quantum `age`) before leaving the host. Remote clouds only ever store ciphertext, BLAKE3 checksums, and non-secret public recovery kits.
2. **Zero Plaintext Secrets on Persistent Disk**:
   - Dynamic password-manager exports (Bitwarden, KeePass, pass, gopass, 1Password, custom commands) and `zkeep edit` sessions run strictly inside `0700` `/dev/shm` tmpfs directories and are overwritten with zeros (`scrub_directory_tree`) before unlinking.
   - Local storage/API credentials are stored in `~/.config/zkeep/secrets.age` (Post-Quantum encrypted, `0600`) or resolved via shell-less external command providers (`[secret_cmds]`). Secret values are wrapped in `zeroize::Zeroizing`, never accepted as CLI flags (avoiding `/proc/<pid>/cmdline` and shell history leaks), and never printed to logs, errors, or `--json`.
3. **Recovery Kit Sanitization**: `recovery-kit/` explicitly validates every copied file and refuses to copy any `AGE-SECRET-KEY-` or private key material.
4. **SFTP Host Key Verification**: SFTP connections strictly verify the remote host key against `~/.ssh/known_hosts` before transmitting any credentials.
5. **Tar Traversal Defense**: Vault restore rejects absolute paths, `..` traversal components, symlinks escaping the target directory, and verifies BLAKE3 hashes before extraction.
6. **Client-Side Free-Tier Quota Scope**: `max_storage_bytes` (`zkeep quota`) guards total stored volume prior to upload; it cannot prevent concurrent external writers from filling a bucket or meter provider-specific API request/egress charges. Combine with provider-side budget alerts.

## Release Verification (Hardware OpenPGP)

Official release `SHA256SUMS.txt` files can be verified against the maintainer's hardware-backed OpenPGP key (stored on YubiKey 5 NFC, master key offline):

- **Fingerprint**: `6D77 51DD 14C1 5D7B 6453 8027 6DA6 8270 81C2 F95D`
- **Keyserver**: `hkps://keys.openpgp.org` / `https://github.com/lyzstrik.gpg`

```bash
gpg --keyserver hkps://keys.openpgp.org --recv-keys 6D7751DD14C15D7B645380276DA6827081C2F95D
gpg --verify SHA256SUMS.txt.asc SHA256SUMS.txt
sha256sum -c SHA256SUMS.txt
```

## Reporting a Vulnerability

If you discover a cryptographic, memory-handling, path-traversal, or secret-leak vulnerability in `zkeep`, please **do not open a public GitHub issue**.

Instead, use **GitHub Private Vulnerability Reporting** (`Security -> Advisories -> Report a vulnerability`) on the repository so we can coordinate a fix and release responsibly.
