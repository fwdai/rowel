#!/usr/bin/env bash
# Nested code in bundle.macOS.files is copied as-is before Tauri seals
# Rowel.app. Sign it inside out with an explicit policy for each target.
set -euo pipefail

cd "$(dirname "$0")/.."
case "${1:-}" in
  safari)
    OUT="src-tauri/gen/safari/build/Rowel Safari Extension.appex"
    POLICY=(--entitlements src-tauri/gen/safari/rowel_safari/rowel_safari.entitlements)
    ;;
  cli)
    # This binary also runs outside Rowel.app. It uses the login keychain,
    # not the app's access group, and has no provisioning profile.
    : "${APPLE_SIGNING_IDENTITY:?the release CLI requires a Developer ID signing identity}"
    OUT=src-tauri/binaries/rowel-cli
    POLICY=(--identifier rowel-cli)
    ;;
  *)
    echo "usage: $0 safari|cli" >&2
    exit 1
    ;;
esac

# Tauri does not import APPLE_CERTIFICATE until it signs the app, after
# beforeBundleCommand. Use the local identity or a temporary keychain.
IDENTITY="${APPLE_SIGNING_IDENTITY:-}"
KEYCHAIN_ARGS=()
if [[ -n "$IDENTITY" ]]; then
  if ! security find-identity -v -p codesigning | grep -qF "$IDENTITY"; then
    if [[ -z "${APPLE_CERTIFICATE:-}" ]]; then
      echo "error: signing identity \"$IDENTITY\" is not in any keychain, and APPLE_CERTIFICATE is not set" >&2
      exit 1
    fi
    SIGNING_DIR=$(mktemp -d)
    KEYCHAIN="$SIGNING_DIR/signing.keychain-db"
    KEYCHAIN_PASSWORD=$(uuidgen)
    ORIGINAL_KEYCHAINS=()
    while IFS= read -r line; do
      line="${line#"${line%%[![:space:]]*}"}"
      ORIGINAL_KEYCHAINS+=("${line//\"/}")
    done < <(security list-keychains -d user)
    cleanup() {
      security list-keychains -d user -s "${ORIGINAL_KEYCHAINS[@]}" || true
      security delete-keychain "$KEYCHAIN" 2>/dev/null || true
      rm -rf "$SIGNING_DIR"
    }
    trap cleanup EXIT
    security create-keychain -p "$KEYCHAIN_PASSWORD" "$KEYCHAIN"
    security set-keychain-settings -lut 3600 "$KEYCHAIN"
    security unlock-keychain -p "$KEYCHAIN_PASSWORD" "$KEYCHAIN"
    (umask 077 && printf '%s' "$APPLE_CERTIFICATE" | base64 --decode > "$SIGNING_DIR/signing.p12")
    security import "$SIGNING_DIR/signing.p12" -k "$KEYCHAIN" \
      -P "${APPLE_CERTIFICATE_PASSWORD:-}" -T /usr/bin/codesign >/dev/null
    rm -f "$SIGNING_DIR/signing.p12"
    security set-key-partition-list -S apple-tool:,apple:,codesign: -s \
      -k "$KEYCHAIN_PASSWORD" "$KEYCHAIN" >/dev/null
    # On the search list too, so the chain up to Apple's root resolves.
    security list-keychains -d user -s "$KEYCHAIN" "${ORIGINAL_KEYCHAINS[@]}"
    KEYCHAIN_ARGS=(--keychain "$KEYCHAIN")
  fi
  echo "Signing $OUT with $IDENTITY"
  codesign --force --sign "$IDENTITY" ${KEYCHAIN_ARGS[@]+"${KEYCHAIN_ARGS[@]}"} \
    --options runtime --timestamp "${POLICY[@]}" "$OUT"
else
  echo "APPLE_SIGNING_IDENTITY not set; signing $OUT ad hoc (development only)"
  codesign --force --sign - --options runtime "${POLICY[@]}" "$OUT"
fi

codesign --verify --strict --verbose=1 "$OUT"

# The last point where a CLI macOS would refuse costs nothing: past this hook
# Tauri seals it into the app, notarizes the app and the release uploads it.
if [[ "$1" == cli ]]; then
  bash scripts/check-macos-cli.sh "$OUT"
fi
