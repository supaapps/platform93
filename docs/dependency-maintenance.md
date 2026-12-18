# Dependency maintenance

## Temporary OAuth dependency patch

The root module replaces only Fosite v0.49.0 with the library subset in
`third_party/fosite`. The unmodified base is Ory's Apache-2.0 release
653c812bc40cbda049857b432ad3346f1a53d42d. Review the small
`third_party/fosite.patch`, not the upstream snapshot, for local changes.
The patch uses go-jose v4.1.9 instead of v3, updates compact serialization,
and limits signed JWT parsing to RS256, the algorithm Platform93 supports.
It does not enable JWT bearer grants or client assertions.

Run `bash scripts/check-fosite-patch.sh` to reconstruct the subset from
the checksum-pinned release and verify the patch. The snapshot excludes
upstream tests, integrations and tool-only files. Keep the upstream license
and modification notices. Do not edit the module cache.

Use the release binaries, image, or build from a full checkout with
`go build ./cmd/platform93`. Go does not apply dependency replacements
from a downstream module, and version-suffixed go install does not support
this replacement. The standalone SDK must not depend on patched server code.

At each dependency review:

1. Check [Fosite #892](https://github.com/ory/fosite/pull/892) and released
   tags for a maintained v4-based version. Check advisories for both Ory
   and go-jose, including GO-2026-6810, GO-2026-6812 and GO-2026-6813.
2. On a candidate branch remove the replacement, update the Fosite requirement,
   run `go mod tidy`, and verify `go list -deps ./cmd/platform93` contains
   no go-jose v3. Retain the RS256 regression tests; enforce the policy at
   the application boundary if upstream supports additional algorithms.
3. Run unfiltered govulncheck, the PostgreSQL race suite, hosted browser
   and Postal login, SDK consumer tests and the image build. Only after
   verification remove the snapshot, patch, reconstruction script, CI
   comparison and Docker COPY together. Do not restore advisory exceptions.

## JavaScript

The two overrides scoped to @hey-api/shared 0.5.0 address exact pins on
cross-spawn and semver. When upgrading the generator, remove those overrides
if its dependency tree resolves patched releases. Prefer refreshing the lockfile
and upgrading parent packages to forcing a different transitive major.
Run frozen installation, full pnpm audit (including development tools),
SDK generation and drift checks, build, lint, and tests.
