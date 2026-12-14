#!/usr/bin/env bash
#
# Fails unless both the app and its AutoFill extension inside the IPA are
# signed with the credential provider entitlement and the App Group.
#
#   scripts/check-ipa-entitlements.sh <path.ipa>
#
# `tauri ios build` with an App Store Connect key archives unsigned and signs
# the app with rowel_iOS.entitlements, and the extension through the app
# target's "Sign AutoFill Extension For Export" phase (project.yml). If either
# loses the entitlement, App Store Connect refuses it only after the upload
# (90729). Both the local release script and the workflow run this between the
# build and the upload.
set -euo pipefail

IPA="${1:?usage: check-ipa-entitlements.sh <path.ipa>}"

FILES=$(unzip -Z1 "$IPA")
APP_DIR=$(grep -E '^Payload/[^/]+\.app/Info\.plist$' <<< "$FILES" | head -1 | sed -E 's#/Info\.plist$##')
if [[ -z $APP_DIR ]]; then
  echo "error: no Payload/*.app inside $IPA" >&2
  exit 1
fi
APPEX_DIR="$APP_DIR/PlugIns/rowel_autofill.appex"
if ! grep -qxF "$APPEX_DIR/Info.plist" <<< "$FILES"; then
  echo "error: no rowel_autofill.appex inside $IPA" >&2
  exit 1
fi

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
unzip -q "$IPA" -d "$TMP"

# The group both entitlements files name; the vault is shared through it.
GROUP=group.app.rowel.mobile

# PlistBuddy, not plutil: plutil reads the dots in the key as a key path.
# Prints the value (an array one element per line), or nothing if absent.
entitlement() {
  /usr/libexec/PlistBuddy -c "Print :$1" "$TMP/ents.plist" 2>/dev/null || true
}

for bundle in "$APP_DIR" "$APPEX_DIR"; do
  name=$(basename "$bundle")
  codesign -d --entitlements - --xml "$TMP/$bundle" 2>/dev/null > "$TMP/ents.plist"
  if [[ $(entitlement com.apple.developer.authentication-services.autofill-credential-provider) != true ]]; then
    echo "error: $name in the IPA is not signed with autofill-credential-provider = true." >&2
    exit 1
  fi
  if ! entitlement com.apple.security.application-groups | grep -qxE "[[:space:]]*${GROUP//./\\.}"; then
    echo "error: $name in the IPA is not signed with the App Group $GROUP." >&2
    exit 1
  fi
done

# iCloud sync is the app's alone (rowel_iOS.entitlements). The app assumes a
# phone build carries it (sync::providers::icloud::supported), and CloudKit
# aborts the process on first use when it does not — so a build that lost the
# entitlement must not ship.
CONTAINER=iCloud.app.rowel
codesign -d --entitlements - --xml "$TMP/$APP_DIR" 2>/dev/null > "$TMP/ents.plist"
if ! entitlement com.apple.developer.icloud-services | grep -qxE "[[:space:]]*CloudKit"; then
  echo "error: $(basename "$APP_DIR") in the IPA is not signed with icloud-services = CloudKit." >&2
  exit 1
fi
if ! entitlement com.apple.developer.icloud-container-identifiers | grep -qxE "[[:space:]]*${CONTAINER//./\\.}"; then
  echo "error: $(basename "$APP_DIR") in the IPA is not signed with the iCloud container $CONTAINER." >&2
  exit 1
fi
# The export writes the environment, Production for App Store Connect. The
# macOS app is signed for the same one (src-tauri/Entitlements.plist); an IPA
# on Development would sync with no released build of either.
ENVIRONMENT=$(entitlement com.apple.developer.icloud-container-environment)
if [[ $ENVIRONMENT != Production ]]; then
  echo "error: $(basename "$APP_DIR") in the IPA is signed for the iCloud environment '${ENVIRONMENT:-none}', not Production." >&2
  exit 1
fi

echo "check-ipa-entitlements: app and AutoFill extension carry their entitlements"
