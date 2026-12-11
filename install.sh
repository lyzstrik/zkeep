#!/usr/bin/env bash
set -euo pipefail

BIN_DIR="${ZKEEP_INSTALL_DIR:-$HOME/.local/bin}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

echo "==> Building zkeep (release)..."
cargo build --release --manifest-path "$SCRIPT_DIR/Cargo.toml"

mkdir -p "$BIN_DIR"
install -m 755 "$SCRIPT_DIR/target/release/zkeep" "$BIN_DIR/zkeep"
echo "✓ Installed binary to $BIN_DIR/zkeep"

if [[ ":$PATH:" != *":$BIN_DIR:"* ]]; then
  echo "! Note: $BIN_DIR is not in your PATH. Add: export PATH=\"$BIN_DIR:\$PATH\""
fi

echo "==> Installing dynamic Tab completions..."
if "$BIN_DIR/zkeep" completions --install; then
  :
else
  echo "! Could not auto-detect shell; run: zkeep completions zsh|bash|fish --install"
fi

echo
echo "Done! Try: zkeep demo   (or: zkeep setup)"
