#!/usr/bin/env bash
# Verify what ships, not just the intermediate cargo output: each copy must
# be the signed input byte for byte, carry the release signature and no
# entitlements on both architectures, and launch. Run with the signed input
# itself before bundling (sign-macos-component.sh), with the bundled CLI
# after, and with the standalone ZIP when the release packs one.
set -euo pipefail

BUNDLED=${1:?expected a path to rowel-cli, staged or in Rowel.app/Contents/MacOS}
ARCHIVE=${2:-}
SCRIPT_DIR=$(dirname "$0")
STAGED="$SCRIPT_DIR/../src-tauri/binaries/rowel-cli"

fail() {
  echo "check-macos-cli: $*" >&2
  exit 1
}

check_cli() {
  local bin="$1" arch info usage
  echo "Checking $bin"
  [[ -x "$bin" ]] || fail "$bin is not executable"
  cmp "$STAGED" "$bin" || fail "$bin differs from the independently signed CLI"
  codesign --verify --strict --all-architectures --verbose=2 "$bin"
  bash "$SCRIPT_DIR/check-macos-cli-entitlements.sh" "$bin"

  for arch in arm64 x86_64; do
    info=$(codesign -dvv --arch "$arch" "$bin" 2>&1)
    grep -q '^Authority=Developer ID Application:' <<< "$info" || fail "$arch: not Developer ID"
    grep -qx 'TeamIdentifier=UFBL3F444A' <<< "$info" || fail "$arch: wrong signing team"
    grep -q 'flags=.*runtime' <<< "$info" || fail "$arch: missing hardened runtime"
    grep -q '^Timestamp=' <<< "$info" || fail "$arch: missing timestamp"
  done

  # --help exercises the real signed entry point without touching the vault.
  usage=$(env -i HOME="$HOME" PATH=/usr/bin:/bin "$bin" --help) || fail "$bin --help failed to launch or exited with an error"
  grep -q '^  mcp ' <<< "$usage" || fail "$bin did not print the expected CLI help"
}

check_cli "$BUNDLED"
if [[ -n "$ARCHIVE" ]]; then
  unpacked=$(mktemp -d)
  trap 'rm -rf "$unpacked"' EXIT
  ditto -x -k "$ARCHIVE" "$unpacked"
  check_cli "$unpacked/rowel"
fi
