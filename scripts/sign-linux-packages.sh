#!/usr/bin/env bash
# Sign Linux release packages with the project's OpenPGP release key:
#   scripts/sign-linux-packages.sh [<package>...]
#
# Writes a detached, armored signature beside each package (`<package>.asc`),
# then checks it with nothing but the public key users are told to import,
# docs/rowel-release-key.asc. An .rpm also carries a signature inside, which
# the Tauri bundler puts there from the same key (TAURI_SIGNING_RPM_KEY); that
# one is checked here too, the way rpm, dnf and zypper will.
#
# With no package it only proves the key: that the private key and its
# passphrase can sign, and that it is the committed public key's other half.
# The release runs it that way before the build.
#
# LINUX_SIGNING_KEY             the armored private key
# LINUX_SIGNING_KEY_PASSPHRASE  its passphrase
#
# The private key is imported into a keyring that lives for this run only.
set -euo pipefail

PUBLIC_KEY="$(dirname "$0")/../docs/rowel-release-key.asc"

fail() {
  echo "::error::sign-linux-packages: $*" >&2
  exit 1
}

[[ -f "$PUBLIC_KEY" ]] || fail "no public key at docs/rowel-release-key.asc (docs/releasing.md, one-time setup)"
[[ -n "${LINUX_SIGNING_KEY:-}" ]] || fail "LINUX_SIGNING_KEY is not set (docs/releasing.md, one-time setup)"
[[ -n "${LINUX_SIGNING_KEY_PASSPHRASE:-}" ]] || fail "LINUX_SIGNING_KEY_PASSPHRASE is not set (docs/releasing.md, one-time setup)"

WORK=$(mktemp -d)
export GNUPGHOME="$WORK/gnupg"
mkdir -m 700 "$GNUPGHOME"
trap 'gpgconf --kill gpg-agent 2>/dev/null || true; rm -rf "$WORK"' EXIT

fingerprint() {
  awk -F: '$1 == "fpr" { print $10; exit }'
}

gpg --batch --quiet --import <<< "$LINUX_SIGNING_KEY"
SIGNER=$(gpg --batch --with-colons --list-secret-keys | fingerprint)
PUBLISHED=$(gpg --batch --with-colons --show-keys "$PUBLIC_KEY" | fingerprint)
[[ -n "$SIGNER" ]] || fail "LINUX_SIGNING_KEY holds no private key"
[[ "$SIGNER" == "$PUBLISHED" ]] \
  || fail "LINUX_SIGNING_KEY is key $SIGNER, but docs/rowel-release-key.asc is $PUBLISHED"
echo "Signing with $SIGNER"

# gpgv trusts exactly the keys in the keyring it is given.
gpg --batch --dearmor < "$PUBLIC_KEY" > "$WORK/release-key.gpg"

sign() {
  local file="$1" signature="$2"
  gpg --batch --yes --pinentry-mode loopback --passphrase-fd 3 --local-user "$SIGNER" \
    --armor --detach-sign --output "$signature" "$file" 3<<< "$LINUX_SIGNING_KEY_PASSPHRASE"
  gpgv --keyring "$WORK/release-key.gpg" "$signature" "$file"
}

if [[ $# -eq 0 ]]; then
  sign "$PUBLIC_KEY" "$WORK/proof.asc"
  echo "The key signs, and matches docs/rowel-release-key.asc."
  exit 0
fi

for file in "$@"; do
  [[ -f "$file" ]] || fail "no package at $file"
  echo "Signing $file"
  sign "$file" "$file.asc"
  if [[ "$file" == *.rpm ]]; then
    if [[ ! -d "$WORK/rpmdb" ]]; then
      rpm --dbpath "$WORK/rpmdb" --initdb
      rpmkeys --dbpath "$WORK/rpmdb" --import "$PUBLIC_KEY"
    fi
    # `digests signatures OK` when signed by an imported key; an unsigned
    # package says `digests OK` and still exits 0.
    CHECK=$(rpmkeys --dbpath "$WORK/rpmdb" --checksig "$file") || fail "rpm rejects the signature in $file: $CHECK"
    echo "$CHECK"
    grep -q 'signatures OK' <<< "$CHECK" || fail "$file carries no signature inside"
  fi
done
