#!/usr/bin/env bash
# Reconstruct only the library packages needed by Platform93 from the verified release.
set -euo pipefail
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
metadata=$(go mod download -json github.com/ory/fosite@v0.49.0)
src=$(jq -er 'select(.Sum=="h1:KNqO7RVt/1X8F08/UI0Y+GRvcpscCWgjqvpLBQPRovo=") | .Dir' <<<"$metadata")
cp "$src"/{LICENSE,go.mod} "$tmp/"
for dir in . i18n internal storage token/{jwt,hmac} handler/{oauth2,openid,par,pkce,rfc7523,verifiable} compose; do
  mkdir -p "$tmp/$dir"
  for file in "$src/$dir"/*.go; do
    case "$file" in *_test.go|*/tools.go|*/go_mod_indirect_pins.go) continue ;; esac
    cp "$file" "$tmp/$dir/"
  done
done
chmod -R u+w "$tmp"
if [[ ${1:-} == --extract ]]; then
  mkdir third_party/fosite
  cp -R "$tmp/." third_party/fosite/
  exit
fi
patch -s -d "$tmp" -p1 < third_party/fosite.patch
diff -ru "$tmp" third_party/fosite
