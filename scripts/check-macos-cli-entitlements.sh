#!/usr/bin/env bash
# codesign -d otherwise inspects just the native architecture. A signature
# can verify and notarize with the desktop entitlements, but the CLI has
# no provisioning profile of its own and macOS can refuse to launch it.
set -euo pipefail

bin=${1:?expected a universal CLI executable}
for arch in arm64 x86_64; do
  # One architecture per call: newer lipo takes a second name for a file.
  if ! lipo "$bin" -verify_arch "$arch"; then
    echo "check-macos-cli: $arch: expected a universal CLI, and this slice is missing" >&2
    exit 1
  fi
  entitlements=$(codesign -d --arch "$arch" --entitlements - --xml "$bin")
  if [[ -n "$entitlements" ]]; then
    echo "check-macos-cli: $arch: expected a CLI without entitlements" >&2
    exit 1
  fi
done
