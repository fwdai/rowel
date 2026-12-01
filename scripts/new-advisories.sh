#!/usr/bin/env bash
# The advisories a pull request brings in: those the audits report in this
# checkout and not in the base's.
#
#   scripts/new-advisories.sh <path to a checkout of the base>
#
# Run from the root of the PR's checkout, after an audit has failed there
# (.github/workflows/audit.yml). Exits 0 only when both audits ran to the end
# in both checkouts and every advisory here is on the base as well. An audit
# that did not complete, or that failed over something other than an advisory,
# is an error whichever checkout it happened in: the same registry outage on
# both sides must not read as "nothing new".
set -euo pipefail

base=${1:?usage: new-advisories.sh <base checkout>}

# On stderr: stdout is the id list of whichever function is being captured.
fail() {
  echo "::error::$*" >&2
  exit 1
}

# The GHSA ids `bun audit` reports at high or critical in the production
# dependencies of the checkout at $1, one per line. Its JSON is an object of
# package -> advisories, `{}` when there are none; anything else is the audit
# not having run. Its exit status says nothing here: with --json it is
# non-zero for an advisory of any severity.
bun_ids() {
  local out
  out=$(cd "$1" && bun audit --audit-level=high --production --json 2>/dev/null) || true
  jq -e 'type == "object"' >/dev/null 2>&1 <<<"$out" ||
    fail "bun audit did not complete in '$1': no advisory list in its output."
  jq -r '.[][] | select(.severity == "high" or .severity == "critical") | .url | split("/") | last' <<<"$out"
}

# The RUSTSEC ids cargo-deny reports as errors for the checkout at $1, one per
# line. Its diagnostics are JSON lines on stderr, closed by a summary once the
# check has run. An error that carries no advisory (the index or the advisory
# database could not be loaded, say) is cargo-deny failing, not a finding.
# The config path is relative to the checkout, so each side is audited under
# its own policy.
deny_ids() {
  local out status=0 errors other ids
  out=$(cd "$1" && cargo deny --format json --manifest-path src-tauri/Cargo.toml --config src-tauri/deny.toml check advisories 2>&1 >/dev/null) || status=$?
  jq -es 'any(.[]; .type == "summary")' >/dev/null 2>&1 <<<"$out" ||
    fail "cargo-deny did not complete in '$1' (exit $status): no summary in its output."
  errors=$(jq -c 'select(.type == "diagnostic" and .fields.severity == "error")' <<<"$out")
  other=$(jq -r 'select((.fields.advisory.id // "") | startswith("RUSTSEC-") | not) | .fields.code // .fields.message' <<<"$errors")
  [ -z "$other" ] ||
    fail "cargo-deny failed in '$1' over something that is not an advisory: $(paste -sd ' ' - <<<"$other")"
  ids=$(jq -r '.fields.advisory.id' <<<"$errors")
  if [ "$status" -ne 0 ] && [ -z "$ids" ]; then
    fail "cargo-deny failed in '$1' (exit $status) without naming an advisory."
  fi
  echo "$ids"
}

# Every id for the checkout at $1, sorted. `fail` exits only the command
# substitution it runs in, so each level passes the failure on.
ids() {
  local js rs
  js=$(bun_ids "$1") || exit 1
  rs=$(deny_ids "$1") || exit 1
  printf '%s\n%s\n' "$js" "$rs" | sed '/^$/d' | sort -u
}

here=$(ids .) || exit 1
there=$(ids "$base") || exit 1

if [ -z "$here" ]; then
  fail 'The audit failed, but neither bun audit nor cargo-deny names an advisory.'
fi

new=$(comm -23 <(echo "$here") <(echo "$there"))
if [ -n "$new" ]; then
  fail "This PR brings in advisories its base does not have: $(paste -sd ' ' - <<<"$new")"
fi

echo "::warning::Every advisory here is on the base as well ($(paste -sd ' ' - <<<"$here")): main's to handle, and the daily audit tracks them."
