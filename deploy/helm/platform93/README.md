# Platform93 Helm Chart

The chart deploys the API, worker, dispatcher, migration job, optional backup job,
Service, Ingress, PodDisruptionBudgets, and NetworkPolicy. PostgreSQL 16 or newer is
external to the chart. No Redis, message broker, object store, or private image pull
secret is required for the public release image.

Create the required secrets before installation. The master key is the base64 text
representation of exactly 32 random bytes; it must remain unchanged for the lifetime
of the installation. Keep your existing owner Secret when upgrading. Only the
migration and backup jobs receive its URL. The default automatic mode needs
PostgreSQL CREATEROLE on first installation. See [tenant isolation](../../../docs/upgrades.md#tenant-isolation-migration-00015).

```sh
kubectl create namespace platform93
kubectl -n platform93 create secret generic platform93-database \
  --from-literal=database-url='postgres://OWNER:OWNER_PASSWORD@HOST:5432/platform93?sslmode=require'
kubectl -n platform93 create secret generic platform93-master-key \
  --from-literal=master-key="$(openssl rand -base64 32)"
```

Install from GHCR with Traefik and a cert-manager issuer already present in the cluster:

```sh
helm install platform93 oci://ghcr.io/supaapps/charts/platform93 \
  --version TARGET_VERSION --wait \
  --namespace platform93 \
  --set publicUrl=https://platform93.example.com \
  --set ingress.enabled=true \
  --set ingress.className=traefik \
  --set ingress.host=platform93.example.com \
  --set ingress.tlsSecret=platform93-tls \
  --set-string 'ingress.annotations.cert-manager\.io/cluster-issuer=letsencrypt-prod'
```

Helm waits for the migration hook. Bootstrap only on first installation:

```sh
kubectl -n platform93 rollout status deployment/platform93-api
kubectl -n platform93 exec deployment/platform93-api -- /app/platform93 bootstrap
```

Resource names are release-scoped. Multiple installations can share a namespace when
they use distinct Helm release names, database secrets, master-key secrets, hosts, and
databases. `nameOverride` and `fullnameOverride` are supported.

Automatic provisioning requires connected Helm (including lookup access).
The chart creates a retained `<fullname>-runtime` Secret and a temporary migration
service account with only get/patch on that Secret. Permit HTTPS to the Kubernetes
API during migrations. Back up the Secret. Uninstall intentionally leaves it
and the database login intact; remove them only after retiring the database.

For managed PostgreSQL or offline GitOps rendering, provision a dedicated
unprivileged runtime login with CONNECT and a **different** Secret containing
its URL under `database-url`. The external mode uses no API token or setup RBAC:

```yaml
database:
  provisioning: external
  maintenanceSecret: platform93-database
  runtimeSecret: platform93-runtime-external
```

For upgrades, back up PostgreSQL and the master key, read the release notes, then run
`helm upgrade`. Never reuse a database between two active releases. See
[Backup and restore](../../../docs/backup-restore.md) and
[Upgrades](../../../docs/upgrades.md).
