# Published billing compatibility

Run `python3 -B scripts/billing-compat/run.py` from the repository root as a
non-root user with the Go toolchain from go.mod, Node 22, npm, Python 3.11+
with venv, PHP 8.2+, Composer 2 and PostgreSQL server tools on PATH.
Chromium needs its normal system libraries. The workflow runs on every pull
request, including indirect changes to authorization, migrations and events.

## Release boundary

[Release pins](../scripts/billing-compat/releases.json) record the latest
pre-change stable release (0.9.1), its previous patch (0.9.0) and the previous
minor (0.8.0). The latter two are regression baselines, not a new general
support policy. No additional version window is specified in this repository.

Each row pins the same version across these top-level public SDK artifacts.
The pins do not lock transitive dependencies, test tools or the runner image.
The three rows vary the consumers, not the server: v0.9.1 is the only released
server and contract baseline, and the candidate is built from the working tree.

| Key | Artifact | Integrity check |
| --- | --- | --- |
| sdk, server, events | npm @supaapps/platform93-{sdk,server,events} | npm tarball SHA-512 SRI |
| go, mod | github.com/supaapps/platform93 | Go checksum database h1 for module and go.mod |
| composer | Packagist supaapps/platform93 | Git commit for both source and dist, not a ZIP hash |
| wheel, identity_wheel_sha256 | PyPI supaapps-platform93-{webhooks,auth}, respectively | SHA-256 of each wheel |

Refresh pins explicitly from the public registries before moving the boundary.
Never substitute a workspace build or floating tag. A missing artifact, bad
checksum, unsupported method expected by the probe or skipped test fails CI.

## Scenarios

The runner uses a private Unix-socket PostgreSQL cluster and disposable
consumers. Go overlays attach tests to a copy of the verified v0.9.1 module
and to the candidate without changing either server. The released server
seeds at migration 14. Its test keeps the database alive while the candidate
migrates it through all pending migrations and serves with a restricted role.

- **Legacy:** Chromium runs the released browser SDK against both servers.
  The default allows checkout alongside a trialing subscription. Replay the
  same checkout, local request and manual grant keys across migration; compare
  IDs and timestamps with the temporary baseline. Check stale profile writes,
  other-subject requests, approval conflicts and persisted grant/event counts.
- **Fresh:** perform the writes for the first time on an upgraded seed, so
  cached successes cannot hide incompatible new handlers.
- **Single:** an independent account has a trialing subscription on a price
  with single_subscription enabled. Repeated legacy checkout attempts with
  reused and different keys must return 409 subscription_exists without any
  provider call, payment, checkout, event or grant. This is a price policy;
  there is no separate account strategy selector in this baseline.

Each seed includes a second application with a user, billing profile and manual
grant. The browser token cannot read or update the other application's profile
or check out for its user. In legacy and fresh runs, the TypeScript machine
token is rejected on the other application's billing and entitlement routes.
On its own routes the foreign user returns billing not found and no grants.
The database owner checks that the foreign user, profile and grant remain
unchanged after each run. The single scenario's zero-grant check excludes the seed.

TypeScript server, Go, PHP and Python clients obtain machine tokens and read billing
and grants. A read-only machine cannot cancel billing. The shared HTTP control
fixtures handle grant creation and approval, which are not user or machine
convenience methods. All four SDKs verify a signed envelope built from a stored grant event
and reject tampering. Provider I/O is intercepted and counted; this is not a
live payment or webhook delivery test.

The job logs and step summary report release, phase and scenario. The contract
gate follows legacy OpenAPI references, checks event schemas and preserves
the billing event registry. New optional object properties are accepted if
the required list stays unchanged. Existing parameter arrays must retain
length and order, even for optional parameters. Path-level parameters default
to an empty array. Only an operation with no prior parameters array can add
one, and then only with inline, optional parameters.
Use separate operations and distinct versioned event types for incompatible
semantics; do not extend legacy enums. Add a dedicated behavioral probe when
introducing a new strategy or event. Static comparison cannot prove which
event a future operation emits.

The candidate also runs HTTP integration tests named `Test*PublishedSDK*`
against the isolated 0.9.1 installation. This covers explicit policy denials
separately from unchanged legacy defaults. Skipped probes fail the job.
