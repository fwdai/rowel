#!/usr/bin/env bash
# Stage one universal executable. The macOS release overlay signs it in
# beforeBundleCommand, once the Developer ID identity is available.
set -euo pipefail

cd "$(dirname "$0")/../src-tauri"
mkdir -p binaries
for arch in aarch64 x86_64; do
  cargo build --release --locked -p rowel-cli --target "$arch-apple-darwin"
done
lipo -create \
  target/aarch64-apple-darwin/release/rowel-cli \
  target/x86_64-apple-darwin/release/rowel-cli \
  -output binaries/rowel-cli
