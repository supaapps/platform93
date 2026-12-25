# ADR 0004: Enforced Row-Level Isolation Before 1.0

- Status: Accepted
- Date: 2026-08-07

## Decision

Application middleware and application-scoped SQL are necessary but not sufficient
for the stable release. Platform93 must run with a non-owner PostgreSQL role and
enforce application isolation through row-level security using request-scoped
database context before `v1.0.0`.

## Consequences

Migration 00015 enables RLS on tenant tables, including child rows reached through
their parents. Runtime uses a separate login; the owner remains privileged for
maintenance. See [upgrade instructions](../upgrades.md#tenant-isolation-migration-00015).

Use the scoped database pool. Each statement or explicit transaction binds
`platform93.scope` transaction-locally. Commit and rollback clear it before reuse.
Changing a Go context alone does **not** change an open transaction: after claiming
a job use `database.Bind` before tenant work. The raw River pool is unscoped.

- Application context sees its own records, parent policy and shared configuration.
  Workspace and role checks remain in Go. Organization context covers that
  organization and all its applications. Member directory queries use verified
  Platform-user membership. Installation context spans the installation.
- Server code selects the boundary. Never derive privileged scope from a header,
  request body or token claim alone. Global routing lookups resolve the tenant
  before processing. Queue selection and system maintenance are installation
  operations. Installation-wide infrastructure such as signing keys, control
  credentials, rate limits and River is not application-owned.
- RLS protects against omitted SQL predicates, not arbitrary SQL execution:
  the trusted server can set the scope. Keep parameterization, explicit tenant
  predicates, session checks and application authorization. Do not expose the
  runtime login to consumers. New tenant tables require policies in their migration.

For integration tests only, set `PLATFORM93_DATABASE_URL` to a disposable
cluster administrator URL (tests create roles and databases owned by those
roles) and `PLATFORM93_TEST_RUNTIME_URL` to the restricted login
for the same database. Run `go test -race -count=1 -p 1 ./...`. CI supplies both.
