#!/usr/bin/env bash
# Prove the CLI entitlement gate (check-macos-cli-entitlements.sh) with the
# lipo and codesign of the machine about to rely on it: a gate that passes
# everything, or one a toolchain update broke, is found here in seconds
# rather than after a release build. The fixtures carry real Mach-O
# signatures, ad hoc, so no release secret is needed. None is ever executed.
set -euo pipefail

cd "$(dirname "$0")/.."
gate=scripts/check-macos-cli-entitlements.sh
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# The gate must refuse $1, and say $2 about it.
refuses() {
  if bash "$gate" "$1" 2>"$work/err"; then
    echo "test-macos-cli-gate: the gate accepted $3" >&2
    exit 1
  fi
  if ! grep -qF "$2" "$work/err"; then
    echo "test-macos-cli-gate: the gate refused $3 for another reason:" >&2
    cat "$work/err" >&2
    exit 1
  fi
}

for arch in arm64 x86_64; do
  echo 'int main(void) { return 0; }' | clang -arch "$arch" -x c - -o "$work/$arch"
  codesign --force --sign - --options runtime "$work/$arch"
done
lipo -create "$work/arm64" "$work/x86_64" -output "$work/clean"
bash "$gate" "$work/clean"

refuses "$work/arm64" 'x86_64: expected a universal CLI' 'a CLI with no Intel slice'

# Only the Intel slice has the app's entitlements: the one a check of the
# native architecture alone would miss on an Apple silicon runner.
codesign --force --sign - --options runtime --entitlements src-tauri/Entitlements.plist "$work/x86_64"
lipo -create "$work/arm64" "$work/x86_64" -output "$work/mixed"
refuses "$work/mixed" 'x86_64: expected a CLI without entitlements' 'an Intel slice signed with the desktop entitlements'

echo "test-macos-cli-gate: the gate accepts a clean universal CLI and refuses the rest"
