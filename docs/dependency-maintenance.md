# Dependency maintenance

## Temporary OAuth dependency patch

The root module replaces only Ory Fosite v0.49.0 (Apache-2.0, base
`653c812bc40cbda049857b432ad3346f1a53d42d`) with a
[single backport commit](https://github.com/supaapps/fosite/commit/1452ead1bf9ec63b3219d8712afcc22c48377c9d).
The fork's default branch is not the patch. Use the reviewed commit, never HEAD.
The patch uses go-jose v4.1.9 instead of v3, updates compact serialization,
and limits signed JWT parsing to RS256, the algorithm Platform93 supports.
It does not enable JWT bearer grants or client assertions.

For a necessary backport, review the fork diff against the release base and
run `go test -count=1 ./...` in the fork. Resolve the full reviewed commit with
`go list -m -json github.com/supaapps/fosite@<commit>`, verify the origin hash,
pin the returned pseudo-version in the version-specific replacement, then run
`go mod tidy` and `go mod verify`. Commit both go.mod and go.sum. Check for
unrelated version changes, and repeat the server tests and scans below.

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
   verification remove the fork pin and its maintenance note. Retain the CI
   dependency check. Do not restore advisory exceptions.

## JavaScript

The two overrides scoped to @hey-api/shared 0.5.0 address exact pins on
cross-spawn and semver. When upgrading the generator, remove those overrides
if its dependency tree resolves patched releases. Prefer refreshing the lockfile
and upgrading parent packages to forcing a different transitive major.
Run frozen installation, full pnpm audit (including development tools),
SDK generation and drift checks, build, lint, and tests.
