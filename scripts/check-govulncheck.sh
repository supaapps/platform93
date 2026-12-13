#!/usr/bin/env bash
set -euo pipefail

# JSON mode exits successfully even with vulnerabilities. Check the scanner
# process separately so a scanner failure can never become an empty pass.
report=$(mktemp)
trap 'rm -f "$report"' EXIT
go run golang.org/x/vuln/cmd/govulncheck@v1.6.0 -json ./... > "$report"
jq -L scripts -sre '
  include "govulncheck-policy";
  check_scan(now) |
  (.[] | (if .deferred then "::warning::Deferred until " + deadline else "::error::Blocked" end)
    + " " + .osv + " " + .module + "@" + (.version // "unknown")),
  all(.[]; .deferred)
' "$report"
