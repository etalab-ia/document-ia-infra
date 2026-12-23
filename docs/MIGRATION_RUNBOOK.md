# Scalingo to Scaleway Migration & Cutover Runbook

This runbook defines the end-to-end operational procedure to migrate **Document IA** from **Scalingo** to **Scaleway (`fr-par`)** under the new **`documentia.numerique.gouv.fr`** domain, following a **progressive, low-risk cutover order starting with `sandbox`**.

**Architecture & Stack References**:
- [`docs/ARCHITECTURE.md`](ARCHITECTURE.md) (ADR-008 Break-Glass Bastion, ADR-013 DNS & Let's Encrypt TLS, ADR-014 Backups & DR, §4.5, §4.8, §5.1)
- [`docs/STACK_NETWORK.md`](STACK_NETWORK.md) · [`docs/STACK_DATA.md`](STACK_DATA.md) · [`docs/STACK_POSTGRES_MAIN.md`](STACK_POSTGRES_MAIN.md) · [`docs/STACK_CLUSTER.md`](STACK_CLUSTER.md) · [`docs/STACK_APPS.md`](STACK_APPS.md) · [`docs/STACK_EVALS.md`](STACK_EVALS.md) · [`docs/STACK_ANALYTICS.md`](STACK_ANALYTICS.md) · [`docs/STACK_DBT.md`](STACK_DBT.md) · [`docs/STACK_METABASE.md`](STACK_METABASE.md)
- [`docs/SECURITY_AND_SECRETS.md`](SECURITY_AND_SECRETS.md) · [`docs/CICD_DEPLOYMENT.md`](CICD_DEPLOYMENT.md)

---

## 1. Progressive Cutover Strategy

The migration executes in **4 sequential phases**, starting with **`sandbox`** to validate the full provisioning, PostgreSQL migration, DNS resolution, and automated Let's Encrypt issuance end-to-end before touching `staging`, shared BI/console services, or `prod`.

```mermaid
flowchart TD
    PRE["0. Global Prerequisites<br/>DNS records created (TTL 300s) · Registry tags verified · Secrets ready"]
    P1["Phase 1: sandbox<br/>api.sandbox.documentia.numerique.gouv.fr<br/>Full stack deploy + PG dump/restore + TLS + E2E smoke tests"]
    G1{"Go / No-Go<br/>sandbox green?"}
    P2["Phase 2: staging & console<br/>api.staging.documentia.numerique.gouv.fr<br/>console.documentia.numerique.gouv.fr (ProConnect)"]
    G2{"Go / No-Go<br/>staging + console green?"}
    P3["Phase 3: metabase (Layer 4D)<br/>metabase.documentia.numerique.gouv.fr<br/>Pre-provision network+cluster+cluster_addons (prod, zero client impact) · stacks/metabase (prod Kapsule, ProConnect OIDC + public dashboards) + CTO sign-off"]
    G3{"Go / No-Go<br/>CTO sign-off?"}
    P4["Phase 4: prod & dbt<br/>api.documentia.numerique.gouv.fr<br/>J-1 TTL 300s · Freeze window · PG dump/restore · Cutover · dbt"]
    G4{"Post-cutover<br/>smoke tests OK?"}
    SOAK["Soak Period (7 days)<br/>Monitor Cockpit · Keep Scalingo warm/stopped · Decommission"]
    RB["Instant Rollback<br/>Pause KEDA + Scale 0 · Revert DNS · Re-enable Scalingo"]

    PRE --> P1 --> G1
    G1 -- "Go" --> P2 --> G2
    G1 -- "No-Go" --> RB
    G2 -- "Go" --> P3 --> G3
    G2 -- "No-Go" --> RB
    G3 -- "Go" --> P4 --> G4
    G3 -- "No-Go" --> RB
    G4 -- "Go" --> SOAK
    G4 -- "No-Go" --> RB
```

---

## 2. Target DNS Matrix (`documentia.numerique.gouv.fr`)

All 3 Scaleway Load Balancer IPv4 addresses are **already statically reserved** in the Pulumi state (`stacks/network`), and all 5 target FQDNs use static `A` records pointing to those Load Balancers.

> [!NOTE]
> Since `stacks/evals` and `stacks/metabase` are deployed as singletons (`env=shared`), only **5 static DNS `A` records** are required (there are no `console.staging.*` or `console.sandbox.*` records).

| FQDN | Type | Scaleway Target | TTL (Migration) | Stack / Resource | TLS Automation |
|---|---|---|---|---|---|
| `api.sandbox.documentia.numerique.gouv.fr` | `A` | `51.159.8.24` | `300` | `stacks/network` (`sandbox` / `lb-ip-documentia-sandbox`) | `cert-manager` (HTTP-01) + Traefik |
| `api.staging.documentia.numerique.gouv.fr` | `A` | `51.159.11.168` | `300` | `stacks/network` (`staging` / `lb-ip-documentia-staging`) | `cert-manager` (HTTP-01) + Traefik |
| `api.documentia.numerique.gouv.fr` | `A` | `51.158.74.216` | `300` | `stacks/network` (`prod` / `lb-ip-documentia-prod`) | `cert-manager` (HTTP-01) + Traefik |
| `console.documentia.numerique.gouv.fr` | `A` | `51.159.11.168` | `300` | `stacks/evals` (`shared`, hosted on `staging` cluster) | `cert-manager` (HTTP-01) + Traefik |
| `metabase.documentia.numerique.gouv.fr` | `A` | `51.158.74.216` (`lb-ip-documentia-prod`) | `300` | `stacks/metabase` (`shared`, on `prod` cluster) | `cert-manager` (HTTP-01) + Traefik |

### DNS & CAA Pre-Flight Check

The parent domain `numerique.gouv.fr` already authorizes `CAA 0 issue "letsencrypt.org"`. Before running any Let's Encrypt issuance, verify propagation and CAA compliance:

```bash
# Verify CAA does not block letsencrypt.org
dig +short CAA documentia.numerique.gouv.fr
dig +short CAA numerique.gouv.fr

# Verify each DNS record resolves to the expected Scaleway target
for host in \
  api.sandbox.documentia.numerique.gouv.fr \
  api.staging.documentia.numerique.gouv.fr \
  api.documentia.numerique.gouv.fr \
  console.documentia.numerique.gouv.fr \
  metabase.documentia.numerique.gouv.fr; do
  echo "=== A $host ==="
  dig +short A "$host"
done
```

---

## 3. Global Prerequisites

Run all infrastructure commands from the repository root inside `nix develop` (which automatically sources `scripts/load_env.sh` with isolated credentials and tool paths).

1. **Verify container images in the private Shared Registry (`rg.fr-par.scw.cloud/registry-documentia-shared`)**:
   ```bash
   # Confirm target release tags (e.g. v1.1.1 or target SemVer) exist using the supported short aliases
   make registry-tags app=api
   make registry-tags app=worker
   make registry-tags app=remove-ppi
   make registry-tags app=replicate-analytics
   make registry-tags app=evals
   make registry-tags app=dbt

   # Metabase and oauth2-proxy are not listed by scripts/list_registry_images.sh; verify via scw CLI or pulumi preview
   scw registry image list region=fr-par name=metabase
   scw registry image list region=fr-par name=oauth2-proxy
   ```
   - **Mandatory `SEC-06` image prerequisite**: target `sandbox` and `prod` images for `api`, `worker`, `remove-ppi`, and `replicate-analytics` **must include `etalab-ia/document-ia#325`** (support for `POSTGRES_SSL_MODE=verify-ca` + `POSTGRES_SSL_ROOT_CERT` / `ANALYTICS_POSTGRES_SSL_ROOT_CERT`, enforced fail-closed by `SEC-06`).
   - **Mandatory `SEC-10` immutable digest pinning (`prod`)**: in **`prod`**, immutable `@sha256:` pinning via the 4 keys `apps:api_image_digest`, `apps:worker_image_digest`, `apps:remove_ppi_image_digest`, and `apps:replicate_analytics_image_digest` is **enforced fail-closed** (`apps:*_image` overrides are forbidden in `prod`; resolve digests read-only via `make resolve-app-digests version=<TARGET_RELEASE_TAG>`). In `sandbox`/`staging`, digests remain optional (and mutually exclusive with `apps:*_image` overrides).
   - `metabase` and `oauth2-proxy` are pinned by digest in `stacks/metabase/Pulumi.shared.yaml` (mirrored via `make mirror-metabase` and `make mirror-oauth2-proxy`).
   - `docia-dbt` is pinned by digest in `stacks/dbt/Pulumi.shared.yaml`.
2. **Verify local CLI tools**: `pulumi`, `scw`, `kubectl`, `skopeo`, `psql`, `pg_dump`, `pg_restore`, `dig`, `jq`, `curl`, and the `scalingo` CLI (authenticated to the Scalingo region hosting the source apps).
3. **Prepare encrypted secrets** (never commit plaintext secrets to Git and never pass secret values as CLI arguments where they would leak into shell history or `ps`):
   - Have ready for `sandbox` and `prod`: `OPENAI_API_KEY`, `API_KEY_PEPPER_HASH` (≥ 32 chars), `API_KEY_PEPPER_CHK` (≥ 32 chars), `WEBHOOK_SECRET_ENCRYPTION_KEY` (44-char Fernet key), `DOCUMENT_IA_API_KEY`, and `SCW_REGISTRY_SECRET_KEY`.
   - **Important**: To preserve existing client API keys and encrypted webhook secrets across the PostgreSQL migration from Scalingo, reuse the **exact same** `API_KEY_PEPPER_HASH`, `API_KEY_PEPPER_CHK`, and `WEBHOOK_SECRET_ENCRYPTION_KEY` values from the corresponding Scalingo environment.
4. **Verify shared foundation layers are up and healthy**:
   - `stacks/base` (`shared`), `stacks/analytics` (`shared`), `stacks/postgres_analytics` (`shared`), and `stacks/observability` (`shared`) must be deployed and green.
   - Ensure `stacks/analytics` (`shared`) and `stacks/postgres_analytics` (`shared`) are deployed up-to-date so they export `PostgresAnalyticsStackSecrets.pg_ca_certificate` (required fail-closed by `stacks/apps` to mount `docia-pg-analytics-ca-secret`, `SEC-06`) and enforce `protect=True` on `pg-analytics-acl-documentia-shared` (`SEC-11`; `pg-analytics` intentionally remains single-node `DB-DEV-M` / `is_ha_cluster=false`).
   - Ensure `stacks/observability` (`shared`) is deployed via `make up stack=observability env=shared` (never raw `pulumi`, so `scripts/with_observability_auth.sh` injects `GRAFANA_HTTP_HEADERS` at runtime — `SEC-08`; in CI, `scripts/ci_pulumi_deploy.sh` handles injection with `::add-mask::`). The stack now deploys both **Loki Ruler (LogQL)** rules (`alerts/*.yaml`) and **Prometheus/Mimir Metrics Ruler (PromQL)** rules (`metrics_alerts/k8s-pod-alerts.yaml`: `DocumentIAPodOOMKilled`, `DocumentIAPodCrashLoopBackOff`, `DocumentIAPodFrequentRestarts`, requiring `cockpit_metrics_url` exported fail-closed by `stacks/base`). Verify both rule groups are active and confirm zero `SCW_SECRET_KEY` / `httpHeaders` in `pulumi:providers:grafana` state (`docs/STACK_OBSERVABILITY.md` Stage Gates #4 and #5).

---

## 4. Phase 1 — `sandbox` Full Provisioning, DB Migration & Cutover

`sandbox` is the **first environment migrated end-to-end**. Its Load Balancer IP (`51.159.8.24`) is already reserved in Pulumi; deploying the full stack completes the remaining resources with zero IP change.

### Step 1.1 — Deploy Infrastructure Layers (`network` → `data` → `postgres_main` → `cluster` → `cluster_addons`)

```bash
# Layer 1A — Complete sandbox network (reuses lb-ip-documentia-sandbox = 51.159.8.24 with 0 diff; Bastion SSH disabled by default per SEC-03 / ADR-008)
make preview stack=network env=sandbox
make up stack=network env=sandbox

# Layer 2 — Provision isolated S3 bucket, private PG 16 Main (exports encrypted DataStackSecrets.pg_ca_certificate RDB CA PEM, SEC-06), and private Redis 8.6.6 TLS
# Note (SEC-11): security guardrails (`s3_bucket_acl`, `s3_bucket_sse`, `s3_bucket_policy`, `pg_acl`) enforce `protect=True` on all envs (including sandbox)
make preview stack=data env=sandbox
make up stack=data env=sandbox
```

> [!IMPORTANT]
> **Break-glass Bastion (`sandbox`)**: Per `SEC-03` / ADR-008, `network:bastion_enabled` is `false` by default in `sandbox` as well. Enable it **strictly for the duration of `postgres_main` + `pg_restore` (Step 1.1 → Step 1.3)**, restrict it to the operator's current `/32` IPv4 (never commit a personal IP to Git), and **disable it immediately at the end of Step 1.3**.

```bash
# Enable temporary break-glass Bastion on network/sandbox (force IPv4 with curl -4)
OPERATOR_IP="$(curl -4 -fsS https://ifconfig.me)/32"
pulumi -C stacks/network config set --stack sandbox network:bastion_enabled true
pulumi -C stacks/network config set --stack sandbox --path 'network:bastion_allowed_ips[0]' "${OPERATOR_IP}"
make up stack=network env=sandbox

# Layer 2B — Apply declarative PostgreSQL Main RBAC (automatic SSH tunnel via sandbox Bastion)
make preview stack=postgres_main env=sandbox
make up stack=postgres_main env=sandbox

# Layer 3A — Provision Kapsule cluster (minor branch `1.37`, `upgrade_pools=True`, `auto_upgrade` Sat 03:00 UTC — SEC-11), private node pools, and scaleway.kubernetes.Acl (`scaleway_ranges=True`, `protect=True`)
make preview stack=cluster env=sandbox
make up stack=cluster env=sandbox
# Confirm `auto_upgrade.enabled=true` (saturday 03:00 UTC) and 0 drift on re-preview (SEC-11)
scw k8s cluster get "$(pulumi -C stacks/cluster stack output --stack sandbox stack_data --json | jq -r '.kapsule_cluster_id | split("/") | last')" region=fr-par
make preview stack=cluster env=sandbox
```

> [!IMPORTANT]
> **Break-glass Kapsule API Server (`SEC-04`)**: `stacks/cluster` locks down the Kapsule API Server (`:6443`) via `scaleway.kubernetes.Acl` (`scaleway_ranges=True`, `protect=True`), blocking external operator IPs by default (`scripts/with_k8s_access.sh` enforces this preflight on every local K8s stack command). Temporarily allowlist your current `/32` IPv4 for Layer 3B (`cluster_addons`), Step 1.4 (`apps`), and local `kubectl` checks — never commit a personal IP to `stacks/cluster/Pulumi.sandbox.yaml` — and **close it immediately at the end of Step 1.4**.

```bash
# Open temporary break-glass Kapsule API Server access on cluster/sandbox (SEC-04)
OPERATOR_IP="$(curl -4 -fsS https://ifconfig.me)/32"
pulumi -C stacks/cluster config set --stack sandbox --path 'cluster:k8s_api_allowed_cidrs[0]' "${OPERATOR_IP}"
make up stack=cluster env=sandbox

# Layer 3B — Provision Traefik (bound to 51.159.8.24), cert-manager, KEDA, Alloy, ARC (`docia-arc-sandbox`),
# PSA restricted labels on docia-sandbox/arc-systems/arc-runners, and 5 system namespace NetPols/CNPs (SEC-09)
make preview stack=cluster_addons env=sandbox
make up stack=cluster_addons env=sandbox

# Verify ARC controller & listener pods, confirm netpol-arc-runners has NO egress rule to 172.16.0.0/24 (SEC-02)
# and NO broad 0.0.0.0/0:443 egress (private :5432 only — SEC-13),
# confirm CiliumNetworkPolicies cnp-arc-runners-k8s-apiserver (SEC-04) and cnp-arc-https-egress (toFQDNs :443, SEC-13) are enforced,
# and confirm PSA restricted labels + system namespace NetPols/CNPs (SEC-09)
scripts/kubeconfig.sh sandbox "${DOCIA_INFRA_RUNTIME_DIR}/kubeconfig"
export KUBECONFIG="${DOCIA_INFRA_RUNTIME_DIR}/kubeconfig"
kubectl -n arc-systems get pods
kubectl -n arc-runners get networkpolicy netpol-arc-runners -o yaml
kubectl -n arc-runners get cnp cnp-arc-runners-k8s-apiserver cnp-arc-https-egress -o yaml
kubectl get ns docia-sandbox arc-systems arc-runners --show-labels
for ns in traefik cert-manager keda monitoring arc-systems; do
  kubectl -n "$ns" get networkpolicy,ciliumnetworkpolicy
done
```

### Step 1.2 — Configure `stacks/apps` (`sandbox`) Domain & Secrets

> [!IMPORTANT]
> **PostgreSQL `verify-ca` prerequisite (`SEC-06`)**: `apps:pg_ssl_mode` is enforced fail-closed to `"verify-ca"` on `stacks/apps`. Before deploying `stacks/apps` (`sandbox`), `<TARGET_RELEASE_TAG>` (and ideally immutable `@sha256:...` digests) **must include `etalab-ia/document-ia#325`** (`POSTGRES_SSL_MODE=verify-ca` + `POSTGRES_SSL_ROOT_CERT` / `ANALYTICS_POSTGRES_SSL_ROOT_CERT`), otherwise workloads will fail to connect to PostgreSQL.

Update `stacks/apps/Pulumi.sandbox.yaml` to target the new domain and verified release image tag. Pass secrets interactively (omitting the value so Pulumi prompts with hidden stdin — never in CLI arguments):

```bash
pulumi -C stacks/apps config set --stack sandbox apps:base_domain "documentia.numerique.gouv.fr"
pulumi -C stacks/apps config set --stack sandbox apps:base_url "https://api.sandbox.documentia.numerique.gouv.fr"
pulumi -C stacks/apps config set --stack sandbox apps:app_image_version "<TARGET_RELEASE_TAG>"

# Encrypt all 6 application/registry secrets via interactive hidden prompt (reuse Scalingo peppers & Fernet key)
for key in \
  apps:openai_api_key \
  apps:api_key_pepper_hash \
  apps:api_key_pepper_chk \
  apps:webhook_secret_encryption_key \
  apps:document_ia_api_key \
  apps:registry_pull_password; do
  pulumi -C stacks/apps config set --stack sandbox --secret "$key"
done
```

### Step 1.3 — Migrate `sandbox` PostgreSQL Database from Scalingo

> [!IMPORTANT]
> - Perform the database migration **before** deploying `stacks/apps` (`sandbox`) (or with API/Worker scaled to 0) so the `document-ia-api` `initContainer: migrate` (`python -m document_ia_infra.data.migrate` under `pg_advisory_lock`, with `AUTO_MIGRATE=false` on Gunicorn) runs cleanly on the restored schema without concurrent write contention.
> - **Selective migration strategy**: We export the full `public` schema structure and all reference/client tables (`alembic_version`, `organization`, `api_key`, `webhook`, etc.) while **excluding `event_store` data** (`--schema=public --exclude-table-data='public.event_store*'`). If recent events on Scalingo must be captured in analytics, trigger a final analytics replication on Scalingo **before** starting the freeze window.

1. **Freeze writes on Scalingo `sandbox`** (after running a final Scalingo analytics replication if recent events are needed):
   ```bash
   # Scale down Scalingo sandbox API & workers (record previous counts for rollback)
   scalingo --app document-ia-api-sandbox ps
   scalingo --app document-ia-api-sandbox scale web:0 worker:0
   ```
2. **Export the Scalingo `sandbox` PostgreSQL database** (in an explicit `chmod 700` temporary directory with TLS enforced):
   ```bash
   umask 077
   DUMP_DIR="$(mktemp -d /tmp/docia-mig-sandbox.XXXXXX)"
   chmod 700 "${DUMP_DIR}"
   # Open a Scalingo DB tunnel in another terminal (`scalingo --app document-ia-api-sandbox db-tunnel SCALINGO_POSTGRESQL_URL`)
   # then dump the full public schema + reference/client tables, excluding event_store data:
   PGSSLMODE=require pg_dump "$SCALINGO_SANDBOX_PG_TUNNEL_URL" \
     --format=custom \
     --schema=public \
     --exclude-table-data='public.event_store*' \
     --no-owner \
     --no-acl \
     --file="${DUMP_DIR}/document_ia_sandbox.dump"
   ```
3. **Open the Scaleway Bastion SSH tunnel to `pg-main` (`sandbox`)** in Terminal A:
   ```bash
   # Exposes Scaleway pg-main on 127.0.0.1:15433 and copies the docia_sandbox_api password
   # to the OS clipboard (never printed to stdout; clear the clipboard once done)
   scripts/dbMainConnection.sh sandbox api
   ```
4. **Restore into Scaleway `pg-main` (`sandbox`)** in Terminal B (enter the `docia_sandbox_api` password from the clipboard when prompted, then clear the clipboard):
   ```bash
   # Note: --schema=public in pg_dump avoids non-superuser extension errors on Scaleway Managed RDB.
   # Omit --clean --if-exists on a freshly provisioned DB (only add them if re-restoring onto an already-populated DB).
   PGSSLMODE=require pg_restore \
     --host=127.0.0.1 \
     --port=15433 \
     --username=docia_sandbox_api \
     --dbname=document_ia \
     --no-owner \
     --no-acl \
     --exit-on-error \
     "${DUMP_DIR}/document_ia_sandbox.dump"
   ```
5. **Verify restored schema & row counts** (run `ANALYZE;` first so `pg_stat_user_tables.n_live_tup` is freshly populated instead of `0`; confirm `event_store` has `0` rows while reference/client tables match Scalingo), then securely remove the local dump:
   ```bash
   PGSSLMODE=require psql "postgresql://docia_sandbox_api@127.0.0.1:15433/document_ia" \
     -c "ANALYZE;" \
     -c "SELECT version_num FROM alembic_version;" \
     -c "SELECT relname, n_live_tup FROM pg_stat_user_tables ORDER BY relname;"
   rm -rf "${DUMP_DIR}"
   ```
6. **Close Terminal A (`Ctrl+C`)**, then **refresh and re-apply `stacks/postgres_main` (`sandbox`)** so Pulumi detects the newly restored tables/sequences and applies `postgresql.Grant` to `docia_sandbox_worker`:
   ```bash
   make refresh stack=postgres_main env=sandbox
   make up stack=postgres_main env=sandbox
   ```
7. **Immediately disable break-glass Bastion on `network/sandbox`** (`SEC-03` — restore zero-SSH surface and verify no temporary toggle or personal IP remains in Git):
   ```bash
   pulumi -C stacks/network config set --stack sandbox network:bastion_enabled false
   pulumi -C stacks/network config rm --stack sandbox network:bastion_allowed_ips
   make up stack=network env=sandbox
   git diff stacks/network/Pulumi.sandbox.yaml
   ```

### Step 1.4 — Deploy `stacks/apps` (`sandbox`) & Validate TLS / E2E

```bash
# Confirm DNS resolves to 51.159.8.24 before deploying Ingress
dig +short A api.sandbox.documentia.numerique.gouv.fr

# Deploy workloads, KEDA, CronJobs, and Ingress TLS
make preview stack=apps env=sandbox
make up stack=apps env=sandbox
```

Verify certificate issuance and end-to-end health:

```bash
# Extract isolated kubeconfig (chmod 600) and export KUBECONFIG in the current shell
scripts/kubeconfig.sh sandbox "${DOCIA_INFRA_RUNTIME_DIR}/kubeconfig"
export KUBECONFIG="${DOCIA_INFRA_RUNTIME_DIR}/kubeconfig"

# Check pods, Ingress, Let's Encrypt certificate status, and SEC-06 RDB CA secrets
kubectl -n docia-sandbox get pods,ingress,certificate
kubectl -n docia-sandbox get secret docia-pg-main-ca-secret docia-pg-analytics-ca-secret

# Verify HTTPS + valid Let's Encrypt certificate (expect HTTP 200 and TLS verify: 0)
curl -fsS -o /dev/null -w "HTTP %{http_code} | TLS verify: %{ssl_verify_result}\n" \
  https://api.sandbox.documentia.numerique.gouv.fr/api/v1/health
```

After completing the `kubectl` checks and `replicate-analytics` smoke test below, **immediately close the break-glass Kapsule API Server ACL (`SEC-04`)** and verify local access is refused by default:

```bash
# Close break-glass Kapsule API Server ACL on cluster/sandbox (SEC-04)
pulumi -C stacks/cluster config rm --stack sandbox cluster:k8s_api_allowed_cidrs
make up stack=cluster env=sandbox
git diff stacks/cluster/Pulumi.sandbox.yaml

# Negative test: confirm local kubectl is denied by default once the /32 rule is removed
kubectl get nodes
```

**`sandbox` Smoke-Test Gate**:
- [ ] `GET /api/v1/health` returns `200 OK` with a valid Let's Encrypt certificate.
- [ ] Authenticated API request using an existing migrated API key succeeds (validates PostgreSQL migration + `API_KEY_PEPPER_*` parity).
- [ ] Document submission triggers Worker processing via Redis Stream and writes execution events to `pg-main`; verify Worker CPU/threading tuning (`requests.cpu=1500m`, no `limits.cpu` on the dedicated `workers` pool, `limits.memory=3Gi`, `OMP_NUM_THREADS=2` / `OMP_THREAD_LIMIT=2` configurable via `apps:worker_cpu_request`, `apps:worker_omp_num_threads`, `apps:worker_omp_thread_limit`) and confirm zero `OOMKilled` / `CrashLoopBackOff` / `FrequentRestarts` alerts.
- [ ] Trigger `replicate-analytics` CronJob on demand (`kubectl -n docia-sandbox create job --from=cronjob/replicate-analytics replicate-analytics-smoke`) and confirm anonymized analytics appear in `pg-analytics` (`data_sandbox`).
- [ ] ARC controller and listener pods are `Running` in `arc-systems` (`kubectl -n arc-systems get pods`), `netpol-arc-runners` contains **no** egress rule toward `172.16.0.0/24` (`SEC-02`) and **no** broad `0.0.0.0/0:443` egress (private `:5432` only, `SEC-13`; `kubectl -n arc-runners get networkpolicy netpol-arc-runners -o yaml`), both `cnp-arc-runners-k8s-apiserver` (`SEC-04`) and `cnp-arc-https-egress` (`SEC-13`, `toFQDNs` `:443`) are enforced (`kubectl -n arc-runners get cnp cnp-arc-runners-k8s-apiserver cnp-arc-https-egress -o yaml`), and a CI/CD workflow run executes `cluster_addons`, `postgres_main`, and `apps` on `docia-arc-sandbox`. *(If an ARC job requires an additional CDN domain, append it via `cluster_addons:arc_extra_egress_fqdns`.)*
- [ ] Break-glass Bastion on `network/sandbox` is closed (`network:bastion_enabled=false`, `network:bastion_allowed_ips` removed, `SEC-03`), break-glass Kapsule API Server ACL on `cluster/sandbox` is closed (`cluster:k8s_api_allowed_cidrs` removed, zero personal IP in `stacks/cluster/Pulumi.sandbox.yaml`, local `kubectl get nodes` refused by default, `SEC-04`), and `docia_sandbox_worker` enforces least privilege (`SEC-05`: strictly `SELECT/INSERT/UPDATE/DELETE`, zero `TRUNCATE`, `CREATE TABLE` denied, access to `document_ia_evals` denied).
- [ ] PostgreSQL TLS `verify-ca` is enforced (`SEC-06`): `apps:pg_ssl_mode="verify-ca"`, `docia-pg-main-ca-secret` mounted read-only (`0444`) on all 4 workloads and `docia-pg-analytics-ca-secret` mounted read-only exclusively on `replicate-analytics` (both outside `envFrom`), zero TLS errors at startup, and `pg_stat_ssl` reports 100% `ssl = t` on `pg-main` and `pg-analytics`.
- [ ] PodSecurityAdmission (`restricted`) & system namespace NetworkPolicies are enforced (`SEC-09`): `pod-security.kubernetes.io/{enforce,audit,warn}=restricted` present on `docia-sandbox`, `arc-systems`, and `arc-runners` (`monitoring` intentionally excluded for `grafana/k8s-monitoring` / `alloy-operator`), zero `PodSecurity` admission warnings/rejections, and all 5 system namespaces (`traefik`, `cert-manager`, `keda`, `monitoring`, `arc-systems`) enforce 4 policies each (`default-deny-all`, `allow-coredns-egress`, workload `netpol-*`, `cnp-*`). *(Note: any ad-hoc diagnostic `kubectl run` pod in a PSA `restricted` namespace must include a PSA-compliant `--overrides` with `runAsNonRoot: true`, `seccompProfile: RuntimeDefault`, `allowPrivilegeEscalation: false`, and `capabilities.drop: ["ALL"]`; see [`docs/STACK_CLUSTER.md`](STACK_CLUSTER.md) §6.5.)*
- [ ] Strict FQDN HTTPS `:443` egress policies are enforced (`SEC-13`): `cnp-cron-remove-ppi-egress` and `cnp-cron-replicate-analytics-egress` are present in `docia-sandbox` (`kubectl -n docia-sandbox get cnp cnp-cron-remove-ppi-egress cnp-cron-replicate-analytics-egress -o yaml`, `toFQDNs` Loki `:443` with zero `0.0.0.0/0:443` egress), both `remove-ppi` and `replicate-analytics` CronJobs complete cleanly, and a Cilium negative test confirms arbitrary egress (e.g. `https://example.com`) is blocked.
- [ ] Logs and Kubernetes metrics appear in Scaleway Cockpit Grafana dashboards (`env=sandbox`).
- [ ] Zero `CrashLoopBackOff`, zero `ImagePullBackOff`, zero cert-manager challenge errors.

---

## 5. Phase 2 — `staging` & `console` (`stacks/evals`) Cutover

Once `sandbox` passes its Go/No-Go gate, switch `staging` and the shared evaluation console from their temporary `scw.*.document-ia.beta.gouv.fr` hostnames to `documentia.numerique.gouv.fr`.

### Step 2.1 — Update `staging` Cluster Add-ons (ARC `SEC-02`) & Switch API Hostname

> [!IMPORTANT]
> **Break-glass Kapsule API Server (`SEC-04`) vs CI**: In CI, `deploy-staging.yml` deploys `cluster_addons`, `apps`, and `evals` directly in-VPC via `docia-arc-staging` with no ACL change needed. If you run `cluster_addons` / `apps` / `evals` deployments or `kubectl` verification **locally** (preflight enforced by `scripts/with_k8s_access.sh`), temporarily open `cluster:k8s_api_allowed_cidrs[0]` on `cluster/staging` below and **close it immediately after Step 2.2**.

> [!NOTE]
> **Current `staging` baseline (`SEC-06`)**: `staging` (`stacks/apps`) already runs `staging-0142b77` pinned by `@sha256:...` digest with `apps:pg_ssl_mode="verify-ca"` and RDB CA secrets mounted read-only (`SEC-06`), while `stacks/evals` runs `staging-372ed6e@sha256:...` with `evals:pg_ssl_mode="require"`.

```bash
# If executing locally: open temporary break-glass Kapsule API Server access on cluster/staging (SEC-04)
OPERATOR_IP="$(curl -4 -fsS https://ifconfig.me)/32"
pulumi -C stacks/cluster config set --stack staging --path 'cluster:k8s_api_allowed_cidrs[0]' "${OPERATOR_IP}"
make up stack=cluster env=staging

# Apply staging Layer 3B cluster_addons update: remove legacy 172.16.0.0/24 analytics egress from docia-arc-staging (SEC-02)
# and enforce PSA restricted labels + 5 system namespace NetPols/CNPs (SEC-09)
make preview stack=cluster_addons env=staging
make up stack=cluster_addons env=staging

# Verify ARC pods are Running, confirm netpol-arc-runners has NO egress rule toward 172.16.0.0/24 (SEC-02)
# and NO broad 0.0.0.0/0:443 egress (private :5432 only — SEC-13),
# confirm CiliumNetworkPolicies cnp-arc-runners-k8s-apiserver (SEC-04) and cnp-arc-https-egress (toFQDNs :443, SEC-13) are enforced,
# and confirm PSA restricted labels + system namespace NetPols/CNPs (SEC-09)
scripts/kubeconfig.sh staging "${DOCIA_INFRA_RUNTIME_DIR}/kubeconfig"
export KUBECONFIG="${DOCIA_INFRA_RUNTIME_DIR}/kubeconfig"
kubectl -n arc-systems get pods
kubectl -n arc-runners get networkpolicy netpol-arc-runners -o yaml
kubectl -n arc-runners get cnp cnp-arc-runners-k8s-apiserver cnp-arc-https-egress -o yaml
kubectl get ns docia-staging arc-systems arc-runners --show-labels
for ns in traefik cert-manager keda monitoring arc-systems; do
  kubectl -n "$ns" get networkpolicy,ciliumnetworkpolicy
done

# Verify DNS resolves to 51.159.11.168
dig +short A api.staging.documentia.numerique.gouv.fr

# Update Pulumi config for staging
pulumi -C stacks/apps config set --stack staging apps:base_domain "documentia.numerique.gouv.fr"
# Remove any temporary hostname override so resolve_api_hostname automatically resolves api.staging.<base_domain>
pulumi -C stacks/apps config rm --stack staging apps:api_hostname
pulumi -C stacks/apps config set --stack staging apps:base_url "https://api.staging.documentia.numerique.gouv.fr"

# Deploy and verify TLS
make preview stack=apps env=staging
make up stack=apps env=staging

curl -fsS -o /dev/null -w "HTTP %{http_code} | TLS verify: %{ssl_verify_result}\n" \
  https://api.staging.documentia.numerique.gouv.fr/api/v1/health
```

### Step 2.2 — Switch Shared `console` (`stacks/evals`)

1. **Register both new ProConnect URIs** **before** updating `console_hostname` to prevent OIDC callback or logout errors:
   - **Redirect URI**: `https://console.documentia.numerique.gouv.fr/oauth2callback`
   - **Post-logout Redirect URI**: `https://console.documentia.numerique.gouv.fr/`
2. **Clean database initialization (no Scalingo data migration)**: `document_ia_evals` on `pg-main` (`staging`) starts fresh — **do not restore** any dump from Scalingo (`evals_users`, `evals_access_logs`, `experiments`, `observations`). Alembic initializes the schema automatically on pod startup (`start_evals.sh`).
3. **Update `stacks/evals/Pulumi.shared.yaml`** and deploy:
   ```bash
   # Verify DNS resolves to 51.159.11.168 (staging cluster LB IP)
   dig +short A console.documentia.numerique.gouv.fr

   pulumi -C stacks/evals config set --stack shared evals:console_hostname "console.documentia.numerique.gouv.fr"
   pulumi -C stacks/evals config set --stack shared evals:document_ia_base_url "https://api.staging.documentia.numerique.gouv.fr/"

   make preview stack=evals env=shared
   make up stack=evals env=shared

   # Confirm docia-evals pods are Running and enforce PSA restricted labels (SEC-09)
   kubectl get ns docia-evals --show-labels
   kubectl -n docia-evals get pods,ingress,certificate

   curl -fsS -o /dev/null -w "HTTP %{http_code} | TLS verify: %{ssl_verify_result}\n" \
     https://console.documentia.numerique.gouv.fr/_stcore/health
   ```
4. **If break-glass Kapsule API access (`SEC-04`) was opened locally on `cluster/staging`**, close it immediately and verify no personal IP remains in Git:
   ```bash
   pulumi -C stacks/cluster config rm --stack staging cluster:k8s_api_allowed_cidrs
   make up stack=cluster env=staging
   git diff stacks/cluster/Pulumi.staging.yaml
   ```
5. **Validate ProConnect login** interactively in a browser on `https://console.documentia.numerique.gouv.fr` and confirm API Playground calls succeed.
6. Once validated, the temporary OVH records `scw.staging.api.document-ia.beta.gouv.fr` and `scw.console.document-ia.beta.gouv.fr` can be retired.

---

## 6. Phase 3 — `metabase` (`stacks/metabase` Layer 4D) Cutover & CTO Sign-Off

`stacks/metabase` (`env=shared`, namespace `docia-metabase`) runs Metabase OSS and `oauth2-proxy` (ProConnect OIDC) on the `prod` Kapsule cluster behind Traefik v3 `ForwardAuth` (see [`docs/STACK_METABASE.md`](STACK_METABASE.md)).

1. **Prerequisites (`prod` network, cluster & cluster_addons + mirrored OCI images)**:
   - Provision `stacks/network` (`prod`), Layer 3A `stacks/cluster` (`prod`), and Layer 3B `stacks/cluster_addons` (`prod`) beforehand (**zero client impact** before the Phase 4 API cutover). `stacks/cluster_addons` (`prod`) is what provisions Traefik (bound to `51.158.74.216`), `cert-manager`, KEDA, Alloy, and `docia-arc-prod` (mandatory manual prerequisite before the first `deploy-prod.yml` release):
     ```bash
     # Layer 1A — prod network (reuses lb-ip-documentia-prod = 51.158.74.216 with 0 diff)
     make preview stack=network env=prod
     make up stack=network env=prod

     # Layer 3A — prod Kapsule cluster (minor branch `1.37`, `upgrade_pools=True`, `auto_upgrade` Sun 03:00 UTC — SEC-11, PRO2-XXS, protect=True) + scaleway.kubernetes.Acl (`scaleway_ranges=True`, `protect=True`)
     make preview stack=cluster env=prod
     make up stack=cluster env=prod
     # Confirm `auto_upgrade.enabled=true` (sunday 03:00 UTC) and 0 drift on re-preview (SEC-11)
     scw k8s cluster get "$(pulumi -C stacks/cluster stack output --stack prod stack_data --json | jq -r '.kapsule_cluster_id | split("/") | last')" region=fr-par
     make preview stack=cluster env=prod

     # Open temporary break-glass Kapsule API Server access on cluster/prod (SEC-04)
     # Keep open only for cluster_addons/prod, metabase/shared, and Step 7 kubectl checks below — close immediately afterwards
     OPERATOR_IP="$(curl -4 -fsS https://ifconfig.me)/32"
     pulumi -C stacks/cluster config set --stack prod --path 'cluster:k8s_api_allowed_cidrs[0]' "${OPERATOR_IP}"
     make up stack=cluster env=prod

     # Layer 3B — prod cluster add-ons: Traefik (LB-GP-M bound to 51.158.74.216), cert-manager, KEDA, Alloy, docia-arc-prod,
     # PSA restricted labels on docia-prod/arc-systems/arc-runners, and 5 system namespace NetPols/CNPs (SEC-09)
     # Note (SEC-02 / SEC-04): this provisions `docia-arc-prod`, a mandatory manual prerequisite before the first `deploy-prod.yml` release.
     make preview stack=cluster_addons env=prod
     make up stack=cluster_addons env=prod

     # Verify ARC pods are Running, confirm netpol-arc-runners allows 172.16.0.0/24:5432 (pg-analytics) in prod only (SEC-02)
     # and has NO broad 0.0.0.0/0:443 egress (private :5432 only — SEC-13),
     # confirm CiliumNetworkPolicies cnp-arc-runners-k8s-apiserver (SEC-04) and cnp-arc-https-egress (toFQDNs :443, SEC-13) are enforced,
     # and confirm PSA restricted labels + system namespace NetPols/CNPs (SEC-09)
     scripts/kubeconfig.sh prod "${DOCIA_INFRA_RUNTIME_DIR}/kubeconfig"
     export KUBECONFIG="${DOCIA_INFRA_RUNTIME_DIR}/kubeconfig"
     kubectl -n arc-systems get pods
     kubectl -n arc-runners get networkpolicy netpol-arc-runners -o yaml
     kubectl -n arc-runners get cnp cnp-arc-runners-k8s-apiserver cnp-arc-https-egress -o yaml
     kubectl get ns docia-prod arc-systems arc-runners --show-labels
     for ns in traefik cert-manager keda monitoring arc-systems; do
       kubectl -n "$ns" get networkpolicy,ciliumnetworkpolicy
     done
     ```
   - Ensure both `metabase` and `oauth2-proxy` OCI images are mirrored and pinned by immutable `@sha256:` digest in the private registry (`rg.fr-par.scw.cloud/registry-documentia-shared`):
     ```bash
     make mirror-metabase version=v0.65.7
     make mirror-oauth2-proxy version=v7.15.5
     ```
2. **Verify DNS `A` propagation**:
   ```bash
   dig +short A metabase.documentia.numerique.gouv.fr
   # Expected: 51.158.74.216
   ```
3. **Register the `prod` ProConnect URIs** on the ProConnect partner portal (`https://partenaires.proconnect.gouv.fr/apps`) **before** switching the hostname:
   - **Redirect URI**: `https://metabase.documentia.numerique.gouv.fr/oauth2/callback`
   - **Post-logout Redirect URI**: `https://metabase.documentia.numerique.gouv.fr/oauth2/sign_out`
4. **Configure `stacks/metabase/Pulumi.shared.yaml`** (all 4 secrets are already encrypted in `stacks/metabase/Pulumi.shared.yaml`; only re-run the `for key in ...` loop below when rotating secrets or switching to a new ProConnect application — always via interactive `--secret`, never as CLI arguments):
   ```bash
   pulumi -C stacks/metabase config set --stack shared metabase:metabase_hostname "metabase.documentia.numerique.gouv.fr"
   pulumi -C stacks/metabase config set --stack shared metabase:cluster_env "prod"
   pulumi -C stacks/metabase config set --stack shared metabase:network_env "prod"
   pulumi -C stacks/metabase config set --stack shared metabase:proconnect_issuer_url "https://auth.agentconnect.gouv.fr/api/v2"
   # Confirm allowed domains in stacks/metabase/Pulumi.shared.yaml (metabase:proconnect_email_domains)
   pulumi -C stacks/metabase config get --stack shared metabase:proconnect_email_domains

   # Optional: only needed when rotating secrets or creating a new ProConnect application
   # (all 4 secrets are already encrypted in stacks/metabase/Pulumi.shared.yaml)
   for key in \
     metabase:proconnect_client_id \
     metabase:proconnect_client_secret \
     metabase:oauth2_proxy_cookie_secret \
     metabase:registry_pull_password; do
     pulumi -C stacks/metabase config set --stack shared --secret "$key"
   done
   ```
5. **Deploy Layer 4D `stacks/metabase` (`shared`)**:
   ```bash
   make preview stack=metabase env=shared
   make up stack=metabase env=shared
   ```
6. **Complete clean-start Metabase initialization (no Scalingo metadata restore)**:
   - Metabase starts fresh on a clean `public` schema in `docia_analytics`, with `MB_ENCRYPTION_SECRET_KEY` and `MB_SESSION_SECRET_KEY` auto-generated by `random.RandomPassword` (`protect=True`).
   - Complete the initial admin setup wizard and configure the `pg-analytics` (`dbt_prod` read-only) data source directly via the Metabase Admin UI.
   - > [!NOTE]
     > If a legacy Metabase Serverless Container still exists in `stacks/postgres_analytics` state, clean it up per [`docs/STACK_METABASE.md`](STACK_METABASE.md) §5.4 once `stacks/metabase` is live and validated.
7. **Verify Pods, Certificate, ProConnect OIDC & Public Dashboards**, then **immediately close the `SEC-04` break-glass on `cluster/prod`**:
   ```bash
   # Extract isolated prod kubeconfig (chmod 600) and export KUBECONFIG
   scripts/kubeconfig.sh prod "${DOCIA_INFRA_RUNTIME_DIR}/kubeconfig"
   export KUBECONFIG="${DOCIA_INFRA_RUNTIME_DIR}/kubeconfig"

   # Confirm metabase (1/1), oauth2-proxy (1/1), Ingresses, certificate (Ready=True), PSA restricted labels (SEC-09),
   # and strict ProConnect FQDN HTTPS egress CNP cnp-oauth2-proxy-egress (toFQDNs ProConnect :443, SEC-13)
   kubectl get ns docia-metabase --show-labels
   kubectl -n docia-metabase get pods,ingress,certificate
   kubectl -n docia-metabase get cnp cnp-oauth2-proxy-egress -o yaml

   # Immediately close break-glass Kapsule API Server ACL on cluster/prod (SEC-04)
   pulumi -C stacks/cluster config rm --stack prod cluster:k8s_api_allowed_cidrs
   make up stack=cluster env=prod
   git diff stacks/cluster/Pulumi.prod.yaml

   # Verify HTTPS + valid Let's Encrypt cert + ForwardAuth redirect (HTTP 302 to ProConnect, TLS verify: 0)
   # Note: do NOT curl /api/health publicly — /api/health is protected by ForwardAuth and redirects to ProConnect.
   curl -sS -o /dev/null -w "HTTP %{http_code} | Redirect: %{redirect_url} | TLS verify: %{ssl_verify_result}\n" \
     https://metabase.documentia.numerique.gouv.fr/
   ```
   - **Browser E2E validation**:
     - Sign in via **ProConnect** (PKCE `S256`) on `https://metabase.documentia.numerique.gouv.fr/` with an authorized email domain and verify access to Metabase.
     - Test **SSO logout** via `https://metabase.documentia.numerique.gouv.fr/oauth2/sign_out` (redirects to ProConnect `/session/end`; note that `oauth2-proxy` does not inject `id_token_hint` dynamically so ProConnect may prompt to confirm sign-out) and confirm the `_oauth2_proxy` session cookie is cleared and re-authentication is required.
     - Open a **public dashboard** (`/public/dashboard/<uuid>`) in a private/incognito window and confirm it renders without ProConnect login.
8. **Obtain CTO validation**:
   - **Mandatory Gate**: Obtain formal **CTO validation of Metabase OSS** on `https://metabase.documentia.numerique.gouv.fr` before scheduling the `prod` cutover.
   - *(Note: `stacks/dbt` (`env=shared`) also targets `cluster_env=prod` / `network_env=prod` and is deployed/verified in Phase 4 alongside the `prod` API cutover.)*

---

## 7. Phase 4 — `prod` Cutover & `stacks/dbt` Activation

### Step 4.1 — T-24h (Pre-Cutover Preparation)

1. **Lower DNS TTL to `300s`** at least 24 hours in advance on any legacy `*.document-ia.beta.gouv.fr` records that will be switched or redirected.
2. **Confirm all previous phases (`sandbox`, `staging`, `console`, `metabase`) are green** and CTO Metabase OSS sign-off is recorded.
3. **Provision remaining `prod` infrastructure layers (zero customer impact yet)**:
   - `stacks/network` (`prod`), `stacks/cluster` (`prod`), and `stacks/cluster_addons` (`prod`) were already provisioned in Phase 3 for `stacks/metabase` (run `make preview` to confirm 0 drift; note that running `make preview stack=cluster_addons env=prod` locally requires temporarily opening the `SEC-04` break-glass on `cluster/prod`, enforced by `scripts/with_k8s_access.sh`, and closing it right after). Provision Layer 2 `stacks/data` (`prod`):
   ```bash
   # Layer 1A — Confirm prod network (lb-ip-documentia-prod = 51.158.74.216; Bastion SSH disabled by default per ADR-008)
   make preview stack=network env=prod

   # Layer 2 — Provision prod HA PG 16 Main (exports encrypted DataStackSecrets.pg_ca_certificate RDB CA PEM, SEC-06), HA Redis 8.6.6 TLS, S3 (stateful resources + SEC-11 guardrails `s3_bucket_acl`/`s3_bucket_sse`/`s3_bucket_policy`/`pg_acl` all `protect=True`)
   make preview stack=data env=prod
   make up stack=data env=prod

   # Layer 3A — Confirm prod Kapsule cluster (`1.37`, `upgrade_pools=True`, `auto_upgrade` Sun 03:00 UTC — SEC-11) & ACL (PRO2-XXS, protect=True, 0 diff)
   make preview stack=cluster env=prod

   # Layer 3B — Optional local drift check on prod cluster_addons (requires temporary SEC-04 break-glass via scripts/with_k8s_access.sh)
   # make preview stack=cluster_addons env=prod
   ```
4. **Configure `stacks/apps/Pulumi.prod.yaml`** domain, release tag (**`<TARGET_RELEASE_TAG>` must include `etalab-ia/document-ia#325`**, as `apps:pg_ssl_mode="verify-ca"` is enforced fail-closed per `SEC-06`), **mandatory `SEC-10` fail-closed `@sha256:` image digests** for all 4 workloads (`apps:*_image` overrides are forbidden in `prod`, and the 4 digests must be committed on `main` before any `deploy-prod.yml` GitHub Release), and all 6 encrypted secrets via interactive hidden prompts (reusing Scalingo `prod` `API_KEY_PEPPER_HASH`, `API_KEY_PEPPER_CHK`, and `WEBHOOK_SECRET_ENCRYPTION_KEY`):
   ```bash
   # Resolve the 4 linux/amd64 digests read-only from registry-documentia-shared
   # via skopeo inspect + ephemeral 0600 auth.json (SEC-10)
   make resolve-app-digests version="<TARGET_RELEASE_TAG>"

   pulumi -C stacks/apps config set --stack prod apps:base_domain "documentia.numerique.gouv.fr"
   pulumi -C stacks/apps config set --stack prod apps:base_url "https://api.documentia.numerique.gouv.fr"
   pulumi -C stacks/apps config set --stack prod apps:app_image_version "<TARGET_RELEASE_TAG>"
   # Mandatory in prod (fail-closed per SEC-10; apps:*_image overrides are forbidden in prod;
   # commit these 4 digests on main before triggering any deploy-prod.yml GitHub Release)
   pulumi -C stacks/apps config set --stack prod apps:api_image_digest "sha256:<API_DIGEST>"
   pulumi -C stacks/apps config set --stack prod apps:worker_image_digest "sha256:<WORKER_DIGEST>"
   pulumi -C stacks/apps config set --stack prod apps:remove_ppi_image_digest "sha256:<REMOVE_PPI_DIGEST>"
   pulumi -C stacks/apps config set --stack prod apps:replicate_analytics_image_digest "sha256:<REPLICATE_ANALYTICS_DIGEST>"

   for key in \
     apps:openai_api_key \
     apps:api_key_pepper_hash \
     apps:api_key_pepper_chk \
     apps:webhook_secret_encryption_key \
     apps:document_ia_api_key \
     apps:registry_pull_password; do
     pulumi -C stacks/apps config set --stack prod --secret "$key"
   done
   ```

### Step 4.2 — T-0 (Maintenance Window, DB Migration & Cutover)

> [!CAUTION]
> **Break-glass Bastion (`prod`)**: Per ADR-008, `network:bastion_enabled` is `false` by default in `prod`. Enable it **strictly for the duration of `postgres_main` + `pg_restore`**, restrict it to the operator's current `/32` IPv4 (never commit a personal IP to Git), and **disable it immediately afterwards**.

1. **Enable temporary break-glass Bastion on `network/prod`** (force IPv4 with `curl -4`):
   ```bash
   OPERATOR_IP="$(curl -4 -fsS https://ifconfig.me)/32"
   pulumi -C stacks/network config set --stack prod network:bastion_enabled true
   pulumi -C stacks/network config set --stack prod --path 'network:bastion_allowed_ips[0]' "${OPERATOR_IP}"
   make up stack=network env=prod
   ```
2. **Apply initial `postgres_main` (`prod`) RBAC**:
   ```bash
   make up stack=postgres_main env=prod
   ```
3. **Start the freeze window on Scalingo `prod`** (trigger a final Scalingo analytics replication before freezing if recent events must be captured in analytics; freezing prevents split-brain writes during dump/restore):
   ```bash
   scalingo --app document-ia-api-prod ps
   scalingo --app document-ia-api-prod scale web:0 worker:0
   ```
4. **Dump Scalingo `prod` PostgreSQL (selective migration) and restore into Scaleway `pg-main` (`prod`)**:
   - Follow the exact same selective sequence validated in Phase 1 (Step 1.3), inside a `chmod 700` temporary directory:
     `PGSSLMODE=require pg_dump --format=custom --schema=public --exclude-table-data='public.event_store*' --no-owner --no-acl` → `scripts/dbMainConnection.sh prod api` → `PGSSLMODE=require pg_restore --no-owner --no-acl --exit-on-error`.
   - Run `ANALYZE;`, verify `alembic_version` and reference/client table row counts match Scalingo (with `event_store` at `0` rows), clear the clipboard, and `rm -rf "${DUMP_DIR}"`.
5. **Refresh and re-apply `postgres_main` (`prod`)** so Pulumi detects restored tables/sequences and grants `docia_prod_worker` access to all of them:
   ```bash
   make refresh stack=postgres_main env=prod
   make up stack=postgres_main env=prod
   ```
6. **Immediately disable break-glass Bastion on `network/prod`** (restore zero-SSH surface and verify no temporary toggle or personal IP remains in Git):
   ```bash
   pulumi -C stacks/network config set --stack prod network:bastion_enabled false
   pulumi -C stacks/network config rm --stack prod network:bastion_allowed_ips
   make up stack=network env=prod
   git diff stacks/network/Pulumi.prod.yaml
   ```
7. **Open temporary break-glass Kapsule API access (`SEC-04`), deploy `stacks/apps` (`prod`) and `stacks/dbt` (`shared`), verify TLS / API health, and close break-glass immediately**:
   > [!IMPORTANT]
   > **API migration `initContainer` prerequisite**: the target `prod` image must include **`etalab-ia/document-ia#326`** (providing `python -m document_ia_infra.data.migrate`, `pg_advisory_lock`, and `AUTO_MIGRATE=false` on Gunicorn).

   ```bash
   dig +short A api.documentia.numerique.gouv.fr
   # Expected: 51.158.74.216

   # Open temporary break-glass Kapsule API Server access on cluster/prod (SEC-04)
   OPERATOR_IP="$(curl -4 -fsS https://ifconfig.me)/32"
   pulumi -C stacks/cluster config set --stack prod --path 'cluster:k8s_api_allowed_cidrs[0]' "${OPERATOR_IP}"
   make up stack=cluster env=prod

   # Confirm in preview that all 4 workloads resolve to <registry>/<image>:<tag>@sha256:<64hex> (SEC-10)
   make preview stack=apps env=prod
   make up stack=apps env=prod

   # Deploy Layer 4B dbt-transform CronJob on the prod Kapsule cluster
   make preview stack=dbt env=shared
   make up stack=dbt env=shared

   scripts/kubeconfig.sh prod "${DOCIA_INFRA_RUNTIME_DIR}/kubeconfig"
   export KUBECONFIG="${DOCIA_INFRA_RUNTIME_DIR}/kubeconfig"
   kubectl -n docia-prod get pods,ingress,certificate
   kubectl -n docia-prod get secret docia-pg-main-ca-secret docia-pg-analytics-ca-secret
   # Confirm initContainer: migrate succeeded under pg_advisory_lock and zero PostgreSQL TLS verify-ca errors
   # in API startup logs (SEC-06), with WEB_CONCURRENCY=2 Gunicorn workers running
   kubectl -n docia-prod logs deployment/document-ia-api -c migrate
   kubectl -n docia-prod logs deployment/document-ia-api --tail=50
   # Confirm PSA restricted labels on docia-prod and docia-dbt, CronJob registration (SEC-09),
   # and strict Loki FQDN HTTPS egress CNP cnp-cron-dbt-transform-egress (toFQDNs Loki :443, SEC-13)
   kubectl get ns docia-prod docia-dbt --show-labels
   kubectl -n docia-dbt get cronjobs
   kubectl -n docia-dbt get cnp cnp-cron-dbt-transform-egress -o yaml
   # Confirm immutable @sha256: digest pinning on 100% of application containers (SEC-10)
   kubectl get deploy,cronjob -n docia-prod -o jsonpath='{..image}' | tr ' ' '\n'

   # Immediately close break-glass Kapsule API Server ACL on cluster/prod (SEC-04)
   pulumi -C stacks/cluster config rm --stack prod cluster:k8s_api_allowed_cidrs
   make up stack=cluster env=prod
   git diff stacks/cluster/Pulumi.prod.yaml

   curl -fsS -o /dev/null -w "HTTP %{http_code} | TLS verify: %{ssl_verify_result}\n" \
     https://api.documentia.numerique.gouv.fr/api/v1/health
   ```
8. **Run production smoke tests, verify CI/CD ARC isolation (`SEC-02` & `SEC-04`) & monitor Cockpit Grafana**:
   - Validate authenticated API call, end-to-end document processing, KEDA worker scaling (`min=2`, `max=5`), and zero alert firing in Scaleway Cockpit AlertManager / Tchap.
   - Verify on the next `deploy-prod.yml` release run that `postgres_analytics`, `cluster_addons`, `postgres_main`, `apps`, `dbt`, and `metabase` execute exclusively on `docia-arc-prod` (confirm via `Runner name` in GitHub Actions job logs).

### Step 4.3 — Post-Cutover Soak Period (T+24h to T+7d)

- Keep Scalingo `prod` dynos stopped (`web:0 worker:0`) and database intact as a cold safety net for **7 days**.
- Verify scheduled CronJobs succeed over the first 24–48h: `replicate-analytics`, `remove-ppi` (GDPR 7-day retention), and `dbt-transform` (`stacks/dbt`).
- After 7 days of clean operation, raise DNS TTL from `300s` to `3600s` (optional) and decommission legacy Scalingo applications and add-ons.

---

## 8. Go / No-Go Gate Checklist

| Domain | Verification Criterion | Mandatory Before |
|---|---|---|
| **Registry** | `api`, `worker`, `remove-ppi`, `replicate-analytics` (must include `etalab-ia/document-ia#325` for `verify-ca` + `POSTGRES_SSL_ROOT_CERT`, `SEC-06`; in `prod`, all 4 `stacks/apps` workloads have their `@sha256:...` digests resolved via `make resolve-app-digests` and configured in `stacks/apps/Pulumi.prod.yaml`, `SEC-10`), `evals`, `dbt` (`@sha256:...`), `metabase` (`@sha256:...`), and `oauth2-proxy` (`@sha256:...`) images present in `rg.fr-par.scw.cloud/registry-documentia-shared` | Phase 1 (`sandbox`) / Phase 4 (`prod`) |
| **DNS & TLS** | `dig +short A` matches exact reserved Scaleway LB IPs; `CAA` allows `letsencrypt.org`; `curl` returns `TLS verify: 0` | Every Phase |
| **Database** | Selective `pg_restore` exits `0`; after `ANALYZE;`, `alembic_version` & reference table row counts match Scalingo and `event_store` is empty (`0` rows); `stacks/postgres_main` refreshed & re-applied (`worker` grants verified) | Phase 1 & Phase 4 |
| **Secrets Parity** | `API_KEY_PEPPER_HASH`, `API_KEY_PEPPER_CHK`, `WEBHOOK_SECRET_ENCRYPTION_KEY` match Scalingo; zero plaintext secrets in Git (`make gitleaks`) | Phase 1 & Phase 4 |
| **Security** | `sandbox` and `prod` break-glass Bastions disabled immediately after `pg_restore` (`network:bastion_enabled=false`, `bastion_allowed_ips` removed, `SEC-03`); Kapsule API Server ACL closed on `sandbox`/`staging`/`prod` (`cluster:k8s_api_allowed_cidrs` removed, zero personal IP in `stacks/cluster/Pulumi.<env>.yaml`, local `kubectl get nodes` blocked by default, `SEC-04`); PostgreSQL least-privilege verified (`SEC-05`: application roles `is_admin=False`, `docia_<env>_worker` restricted to strict DML `SELECT/INSERT/UPDATE/DELETE` with zero `TRUNCATE` and no cross-database access); PostgreSQL TLS `verify-ca` enforced (`SEC-06`: `apps:pg_ssl_mode="verify-ca"` fail-closed on `sandbox`/`staging`/`prod`, `docia-pg-main-ca-secret` mounted RO `0444` at `/etc/ssl/postgres/main/ca.crt` on all 4 workloads, `docia-pg-analytics-ca-secret` mounted RO exclusively on `replicate-analytics` at `/etc/ssl/postgres/analytics/ca.crt`, outside `envFrom`, and `pg_stat_ssl` 100% `ssl = t` on `pg-main` and `pg-analytics`); PodSecurityAdmission `restricted` (`pod-security.kubernetes.io/{enforce,audit,warn}=restricted` via `PSA_RESTRICTED_LABELS`) enforced on `docia-<env>` (`sandbox`/`staging`/`prod`), `arc-systems`, `arc-runners`, `docia-evals`, `docia-dbt`, and `docia-metabase` (`monitoring` intentionally excluded for `grafana/k8s-monitoring` / `alloy-operator`) with zero `PodSecurity` admission warnings/rejections, and all 5 system namespaces (`traefik`, `cert-manager`, `keda`, `monitoring`, `arc-systems`) enforce 4 Cilium/K8s policies each (`default-deny-all`, `allow-coredns-egress`, workload `netpol-*`, `cnp-*` with `kube-apiserver`/`host`/`remote-node` entities, anti-SSRF `:443`, `cert-manager` HTTP-01 pinned to `lb_public_ip/32:80`, `keda` Redis pinned to `private_subnet_cidr:6379`, `SEC-09`); immutable `@sha256:` digest pinning enforced fail-closed on all 4 `stacks/apps` workloads in `prod` (`apps:api_image_digest`, `apps:worker_image_digest`, `apps:remove_ppi_image_digest`, `apps:replicate_analytics_image_digest`), zero `apps:*_image` overrides in `stacks/apps/Pulumi.prod.yaml`, confirmed by `kubectl get deploy,cronjob -n docia-prod -o jsonpath='{..image}'` (`SEC-10`); universal Pulumi `protect=True` security guardrails enforced across all environments (`s3_bucket_acl`, `s3_bucket_sse`, `s3_bucket_policy`, and `pg_acl` in `stacks/data` on `sandbox`/`staging`/`prod`, plus `pg_acl` in `stacks/analytics` `shared`) and Kapsule `auto_upgrade` enabled drift-free (`cluster:kapsule_version="1.37"`, `upgrade_pools=True`, pool `ignore_changes=["version"]`, staggered `saturday` `03:00` UTC non-prod / `sunday` `03:00` UTC `prod` windows verified via `scw k8s cluster get` and 0-diff `make preview stack=cluster`, `SEC-11`); strict FQDN HTTPS `:443` `CiliumNetworkPolicy` (`toFQDNs`) enforced on `remove-ppi` (`cnp-cron-remove-ppi-egress`), `replicate-analytics` (`cnp-cron-replicate-analytics-egress`), `dbt-transform` (`cnp-cron-dbt-transform-egress`), `oauth2-proxy` (`cnp-oauth2-proxy-egress`), and `arc-runners` (`cnp-arc-https-egress`) with zero broad `0.0.0.0/0:443` egress and negative test confirmed (`https://example.com` blocked), strict `ssh-ed25519`-only Bastion host key pinning (`BastionHostKeyProvider`, `ssh-rsa` / `ecdsa-*` rejected), and `DenyInsecureTransport` (`aws:SecureTransport == "false"`) enforced on all S3 `BucketPolicy` resources (`stacks/data` and `stacks/base`, `SEC-13`); `document-ia-api` runs Main DB migrations in PSA-`restricted` `initContainer: migrate` (`python -m document_ia_infra.data.migrate` + `pg_advisory_lock`) with `AUTO_MIGRATE=false` on Gunicorn and `apps:web_concurrency=2` in `prod` (`1` in non-prod; `api_replicas=1` at launch with multi-replica technically unblocked) | Every Phase / Phase 4 (`prod`) |
| **CI/CD & ARC (`SEC-02`, `SEC-04` & `SEC-13`)** | `arc-systems` controller & listener pods `Running` on all 3 envs (`sandbox`, `staging`, `prod`); `netpol-arc-runners` has no `172.16.0.0/24` egress in `staging`/`sandbox`, includes `172.16.0.0/24:5432` in `prod`, and has zero broad `0.0.0.0/0:443` egress across all 3 envs; both `cnp-arc-runners-k8s-apiserver` (`SEC-04`) and `cnp-arc-https-egress` (`SEC-13`, `toFQDNs` `:443`) `CiliumNetworkPolicy` resources enforced in `arc-runners` on all 3 envs; `zizmor` CI gate passing and uniform 40-char SHA pinning enforced across all GitHub Actions workflows (`tests/test_ci_hygiene.py`); all K8s & PG jobs execute on `docia-arc-<env>` (`cluster_addons`, `postgres_main`, `apps` validated on `docia-arc-sandbox`; `deploy-prod.yml` executes `postgres_analytics`, `cluster_addons`, `postgres_main`, `apps`, `dbt`, and `metabase` exclusively on `docia-arc-prod`, verified via `Runner name`) | Every Phase / Phase 4 (`prod`) |
| **BI / Business** | **CTO formal sign-off on Metabase OSS** (`https://metabase.documentia.numerique.gouv.fr`, ProConnect SSO & public dashboards verified); `dbt-transform` verified on `prod` cluster post-cutover | Phase 4 (`prod`) |
| **Observability** | Logs (Loki) and Kubernetes metrics visible in Cockpit Grafana; **Loki Ruler (LogQL)** & **Prometheus/Mimir Metrics Ruler (PromQL)** rules (`document-ia-k8s-pod-alerts`: `OOMKilled`, `CrashLoopBackOff`, `FrequentRestarts`) active in Cockpit AlertManager with Tchap notifications healthy and zero critical alerts during cutover; `stacks/observability` (`shared`) deployed with runtime `GRAFANA_HTTP_HEADERS` (`scripts/with_observability_auth.sh` / `scripts/ci_pulumi_deploy.sh`) and zero `SCW_SECRET_KEY` / `httpHeaders` in `pulumi:providers:grafana` state (`SEC-08`) | Phase 1 & Phase 4 |

---

## 9. Instant Rollback Procedure

### Rollback Triggers

Trigger an immediate rollback if any of the following occurs during cutover and cannot be resolved within **15 minutes**:
- Let's Encrypt certificate fails to issue or Traefik serves invalid TLS.
- Persistent `5xx` error rate or API/Worker startup failure (`CrashLoopBackOff` / `Init:CrashLoopBackOff`).
- Data integrity mismatch or authentication failure for existing client API keys.
- Critical ProConnect login failure on `console.documentia.numerique.gouv.fr` or `metabase.documentia.numerique.gouv.fr`.

### Execution Steps (Target RTO: < 5 minutes)

0. **Open temporary break-glass Kapsule API access (`SEC-04`, ~5s)** so local `kubectl` can reach the cluster API Server:
   ```bash
   OPERATOR_IP="$(curl -4 -fsS https://ifconfig.me)/32"
   pulumi -C stacks/cluster config set --stack <env> --path 'cluster:k8s_api_allowed_cidrs[0]' "${OPERATOR_IP}"
   make up stack=cluster env=<env>
   ```
1. **Freeze writes on Scaleway** (pause KEDA first so it does not immediately scale workers back up, then scale API to 0 — prevents split-brain before resuming Scalingo):
   ```bash
   scripts/kubeconfig.sh <env> "${DOCIA_INFRA_RUNTIME_DIR}/kubeconfig"
   export KUBECONFIG="${DOCIA_INFRA_RUNTIME_DIR}/kubeconfig"

   # Pause KEDA worker autoscaler at 0 replicas (otherwise KEDA overrides manual kubectl scale)
   kubectl -n docia-<env> annotate scaledobject/document-ia-worker-scaler \
     autoscaling.keda.sh/paused-replicas="0" --overwrite

   # Scale API to 0 replicas and confirm zero active API/worker pods
   kubectl -n docia-<env> scale deployment/document-ia-api --replicas=0
   kubectl -n docia-<env> get pods

   # If rollback occurs near 03:00 UTC before post-rollback reconciliation, suspend remove-ppi
   kubectl -n docia-<env> patch cronjob/remove-ppi -p '{"spec":{"suspend":true}}'
   ```
2. **Revert DNS record(s) to Scalingo** (with TTL `300s`, propagation takes ≤ 5 minutes):
   - Restore the previous Scalingo `CNAME` (`*.osc-secnum-fr1.scalingo.io.`) on the affected hostname(s), or notify clients to keep using the legacy `*.document-ia.beta.gouv.fr` hostname if they have not yet switched.
3. **Re-enable Scalingo dynos**:
   ```bash
   scalingo --app document-ia-api-<env> scale web:<PREVIOUS_WEB> worker:<PREVIOUS_WORKER>
   ```
4. **Verify service restoration** on Scalingo (`/api/v1/health` HTTP 200) and communicate status in the incident channel.
5. **Post-rollback reconciliation**:
   - Because Scalingo was frozen at T-0, any transactions committed on Scaleway between T-0 and rollback must be audited/reconciled from Scaleway `pg-main` before re-attempting the cutover.
   - Before re-attempting Scaleway cutover later, unpause KEDA by removing the annotation (`kubectl -n docia-<env> annotate scaledobject/document-ia-worker-scaler autoscaling.keda.sh/paused-replicas-`) and unsuspend `cronjob/remove-ppi` if it was suspended (`kubectl -n docia-<env> patch cronjob/remove-ppi -p '{"spec":{"suspend":false}}'`).
   - Ensure `network:bastion_enabled=false` and `network:bastion_allowed_ips` is removed on `sandbox` and `prod` (`SEC-03`) if rollback occurred during cutover while the break-glass Bastion was open, and close the temporary Kapsule API Server ACL (`SEC-04`: `pulumi -C stacks/cluster config rm --stack <env> cluster:k8s_api_allowed_cidrs && make up stack=cluster env=<env>`, verifying `git diff stacks/cluster/Pulumi.<env>.yaml`).
