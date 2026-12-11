#!/usr/bin/env bash
set -euo pipefail

BIN_DIR="${ZKEEP_INSTALL_DIR:-$HOME/.local/bin}"

if [[ -f "$BIN_DIR/zkeep" ]]; then
  rm -f "$BIN_DIR/zkeep"
  echo "✓ Removed $BIN_DIR/zkeep"
else
  echo "zkeep binary not found in $BIN_DIR"
fi

echo "Note: your configuration (~/.config/zkeep) and encrypted backups were NOT deleted."
echo "If you installed shell completions, remove the '# >>> zkeep dynamic completions >>>' block from your shell rc."
