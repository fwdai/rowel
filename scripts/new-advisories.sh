#!/usr/bin/env bash
# The advisories a pull request brings in: those the audits report in this
# checkout and not in the base's.
#
#   scripts/new-advisories.sh <path to a checkout of the base>
#
# Run from the root of the PR's checkout, after an audit has failed there
# (.github/workflows/audit.yml). Exits 0 when every advisory here is on the
# base as well, 1 when some are not, or when none can be read at all: an
# audit that failed without one is not a clean bill.
set -euo pipefail

base=${1:?usage: new-advisories.sh <base checkout>}

# One advisory id per line for the checkout at $1: what `bun audit` reports at
# high or critical in the production dependencies (GHSA ids), and what
# cargo-deny reports as an error (RUSTSEC ids; its diagnostics are JSON lines
# on stderr). Each tool exits non-zero when it has something to report.
ids() (
  cd "$1"
  { bun audit --audit-level=high --production --json 2>/dev/null || true; } |
    jq -r '.[][] | select(.severity == "high" or .severity == "critical") | .url | split("/") | last'
  { cargo deny --format json --manifest-path src-tauri/Cargo.toml check advisories 2>&1 >/dev/null || true; } |
    jq -r 'select(.type == "diagnostic" and .fields.severity == "error") | .fields.advisory.id // .fields.code'
)

here=$(ids . | sort -u)
there=$(ids "$base" | sort -u)

if [ -z "$here" ]; then
  echo '::error::The audit failed, but no advisory could be read from its output.'
  exit 1
fi

new=$(comm -23 <(echo "$here") <(echo "$there"))
if [ -n "$new" ]; then
  echo "::error::This PR brings in advisories its base does not have: $(echo "$new" | paste -sd ' ' -)"
  exit 1
fi

echo "::warning::Every advisory here is on the base as well ($(echo "$here" | paste -sd ' ' -)): main's to handle, and the daily audit tracks them."
