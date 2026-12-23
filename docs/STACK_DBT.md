# Layer 4B — `stacks/dbt` (`env=shared`) Technical Reference

This document specifies the architecture, security invariants, least-privilege Kubernetes Secrets, environment variable contract, Cilium/Kubernetes `NetworkPolicy` isolation, secret configuration (`pulumi config set --secret`), and operational runbooks for **`stacks/dbt`**, the **Layer 4B** singleton analytics transformation stack of **Document IA** on Scaleway Kapsule.

---

## 1. Scope, Singleton Design & Position in the Stack DAG

`stacks/dbt` is a **strictly singleton stack (`env="shared"` enforced fail-closed at plan-time)**, decoupled from the per-environment `stacks/apps` (`staging`, `sandbox`, `prod`) lifecycle.

### Why a Dedicated `shared` Stack (Instead of `stacks/apps`)?
1. **Cross-Environment Consolidation**: The `etalab-ia/document-ia-data` dbt project reads all three landing schemas (`data_staging`, `data_sandbox`, `data_prod`) in a single `dbt build` run and materializes consolidated BI models into `dbt_prod` (consumed read-only by Metabase). Running `dbt-transform` per environment would either duplicate work or risk concurrent write collisions across clusters.
2. **Strict `dbt_prod`-Only Enforcement on Scaleway**: `stacks/dbt` enforces `DBT_TARGET=prod` and `DBT_SCHEMA=dbt_prod` fail-closed at plan-time. The `dbt_dev` schema is strictly reserved for local developer execution over SSH tunnel (`scripts/dbAnalyticsConnection.sh`) and is **never** targeted by any scheduled workload on Scaleway.
3. **Minimal Blast Radius & Secret Isolation**: `stacks/dbt` has **zero dependency** on `stacks/data` (`PG_MAIN`, `Redis`, `S3`) and zero access to application secrets (`OPENAI_API_KEY`, `API_KEY_PEPPER_*`, `WEBHOOK_SECRET_ENCRYPTION_KEY`, `DOCUMENT_IA_API_KEY`, `PROCONNECT_*`). It deploys into its own isolated Kubernetes namespace (`docia-dbt`) on a host Kapsule cluster selected via `dbt:cluster_env` (default: `prod`), because Scaleway Serverless Jobs do not yet support Private Network attachments in `pulumiverse-scaleway`.
4. **Independent Image Release Lifecycle**: `docia-dbt` is built and published from `etalab-ia/document-ia-data` with its own version and immutable digest (`dbt:image_version` + `dbt:image_digest` in `stacks/dbt/Pulumi.shared.yaml`, or full OCI override via `dbt:image`), independent of `apps:app_image_version`.

### Upstream Stack Dependencies & Intra-Stack DAG

```mermaid
flowchart TB
    subgraph UP["Upstream Stacks (Read-Only StackReferences — Zero stacks/data)"]
        BASE["stacks/base (shared)<br/>registry_endpoint, cockpit_loki_url"]
        PG_ANA["stacks/postgres_analytics (shared)<br/>analytics_db_private_host/port/name,<br/>dbt_db_user, dbt_schemas['prod']<br/>secret: dbt_db_password"]
        NET["stacks/network (network_env)<br/>secret: cockpit_loki_token"]
        CLU["stacks/cluster (cluster_env)<br/>secret: kubeconfig"]
        CFG["stacks/dbt/Pulumi.shared.yaml<br/>cluster_env, image_version, image_digest, dbt_threads<br/>secret: registry_pull_password"]
    end

    KPROV["k8s.Provider<br/>(secret kubeconfig from host cluster)"]

    subgraph NS["Dedicated Namespace: docia-dbt"]
        SECS["2 Kubernetes Secrets<br/>docia-cron-dbt-secret (DBT_PASSWORD, LOKI_BEARER_TOKEN)<br/>docia-registry-pull-secret (.dockerconfigjson)"]
        NP["4 Cilium / K8s NetworkPolicies<br/>default-deny-all · allow-coredns-egress<br/>netpol-cron-dbt-transform (&lt;analytics_ip&gt;/32:5432)<br/>cnp-cron-dbt-transform-egress (toFQDNs Loki :443, SEC-13)"]
        CJ["CronJob: dbt-transform (30 5 * * * Etc/UTC)<br/>Forbid · deadline 1800s · UID 10001 · RO rootfs · /tmp emptyDir<br/>DBT_TARGET=prod · DBT_SCHEMA=dbt_prod"]
    end

    OUT[["Export stack_data: DbtStackOutput<br/>(env, cluster_boundary, namespace, cronjob_name, dbt_target, dbt_schema, image)"]]

    UP --> KPROV
    KPROV --> SECS & NP
    SECS & NP --> CJ
    CJ --> OUT
```

---

## 2. Least-Privilege Kubernetes Secrets Matrix (`stacks/dbt/secrets.py`)

`docia-cron-dbt-secret` is validated fail-closed at plan-time against `DBT_SECRET_ALLOWED_KEYS` and `DBT_SECRET_FORBIDDEN_KEYS`. Secret payloads are wrapped in `pulumi.Output.secret(...)`, mounted exclusively via `envFrom: secretRef`, and hashed into a non-sensitive SHA-256 annotation (`docia.beta.gouv.fr/secret-checksum`) on the `PodTemplateSpec` for deterministic rotation rollouts. Plaintext sensitive keys are rejected if ever passed in `container.env`.

| Kubernetes `core.v1.Secret` | Mounted Exclusively By | Allowed Keys (Least Privilege) | Explicitly Excluded (Enforced & Unit-Tested) |
|---|---|---|---|
| `docia-cron-dbt-secret` | `dbt-transform` CronJob | `DBT_PASSWORD` (`PostgresAnalyticsStackSecrets.dbt_db_password`), `LOKI_BEARER_TOKEN` (`NetworkStackSecrets.cockpit_loki_token`) | `POSTGRESQL_URL` (`PG_MAIN`), `ANALYTICS_POSTGRESQL_URL` (`docia_<env>_analytics`), `REDIS_URL`, `redis-ca.crt`, `S3_ACCESS_KEY_ID`, `S3_SECRET_ACCESS_KEY`, `OPENAI_API_KEY`, `API_KEY_PEPPER_HASH`, `API_KEY_PEPPER_CHK`, `WEBHOOK_SECRET_ENCRYPTION_KEY`, `DOCUMENT_IA_API_KEY`, `PROCONNECT_CLIENT_SECRET`, `PROCONNECT_COOKIE_SECRET`, `DBT_PG_PASSWORD` |
| `docia-registry-pull-secret` | `imagePullSecrets` on `dbt-transform` | `.dockerconfigjson` (`type: kubernetes.io/dockerconfigjson`) targeting `BaseStackOutput.registry_endpoint` | N/A |

### Secret Configuration (`stacks/dbt/Pulumi.shared.yaml`)

> [!CAUTION]
> **Never commit plaintext secrets to Git.** Only `dbt:registry_pull_password` is stored in `stacks/dbt/Pulumi.shared.yaml` (encrypted via `pulumi config set --secret`). Database and Loki credentials are consumed directly from upstream encrypted Pulumi `stack_secrets`.

```bash
# Run from document-ia-infra root inside `nix develop`
# Pass the Scaleway IAM Application secret key with read-only `ContainerRegistryReadOnly` permission:
pulumi -C stacks/dbt config set --stack shared --secret dbt:registry_pull_password "<SCW_REGISTRY_SECRET_KEY>"
```

| Pulumi Config Key | Encrypted (`--secret`) | Default (`Pulumi.shared.yaml`) | Validation Guardrail (`stacks/dbt/config.py`) |
|---|---|---|---|
| `dbt:cluster_env` | No | `"prod"` | Boundary slug (`!= "shared"`) selecting the host Kapsule cluster |
| `dbt:network_env` | No | `"prod"` (defaults to `cluster_env`) | Boundary slug (`!= "shared"`) supplying `cockpit_loki_token` |
| `dbt:base_env` | No | `"shared"` | Upstream `stacks/base` env slug |
| `dbt:postgres_analytics_env` | No | `"shared"` | Upstream `stacks/postgres_analytics` env slug |
| `dbt:namespace_name` | No | `"docia-dbt"` | Strict DNS-1123 label (`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`) |
| `dbt:image_version` | No | `"v1.0.1"` | Explicit OCI tag (`:latest` strictly forbidden) |
| `dbt:image_digest` | No | *(pinned in `Pulumi.shared.yaml`)* | Optional immutable SHA-256 digest (`^sha256:[0-9a-f]{64}$`); all-zeros placeholder rejected. Appended as `<registry>/docia-dbt:<image_version>@<image_digest>` |
| `dbt:image` | No | *(unset)* | Optional full OCI override (pinned tag `!= :latest` or `@sha256:<64 hex>`); takes precedence over `image_version` and `image_digest` |
| `dbt:registry_pull_username` | No | `"nologin"` | Non-empty, no whitespace, no `:` |
| `dbt:registry_pull_password` | **Yes** | *(required)* | Non-empty secret (never echoed in errors) |
| `dbt:dbt_ssl_mode` | No | `"require"` | Must be `"require"` (TLS mandatory; `disable`/`allow`/`prefer` forbidden; although `PostgresAnalyticsStackSecrets.pg_ca_certificate` is now exported, `verify-ca`/`verify-full` remain rejected fail-closed until the RDB CA is mounted in the `stacks/dbt` CronJob via `PGSSLROOTCERT`) |
| `dbt:dbt_threads` | No | `4` | Strict integer `1..16` |
| `dbt:freshness_check_enabled` | No | `true` | Strict boolean |
| `dbt:freshness_max_age_hours` | No | `24` | Strict integer `1..168` |

---

## 3. Non-Sensitive Environment Variables Contract (`etalab-ia/document-ia-data/profiles.yml`)

All non-sensitive connection and execution parameters strictly match `etalab-ia/document-ia-data/profiles.yml` while keeping the container filesystem strictly read-only (`readOnlyRootFilesystem: true`):

| Environment Variable | Value / Source | Purpose |
|---|---|---|
| `APP_ENV` | `"shared"` | Identifies the singleton shared dbt workload in structured logs |
| `DBT_TARGET` | `"prod"` *(hardcoded fail-closed)* | Selects the `prod` target in `profiles.yml` (`dev` is forbidden on Scaleway) |
| `DBT_SCHEMA` | `PostgresAnalyticsStackOutput.dbt_schemas["prod"]` (`"dbt_prod"`) | Target schema materialized by `dbt` and read by Metabase (verified `== "dbt_prod"`) |
| `DBT_HOST` | `PostgresAnalyticsStackOutput.analytics_db_private_host` | Private RFC 1918 IP of `pg-analytics-documentia-shared` |
| `DBT_PORT` | `str(PostgresAnalyticsStackOutput.analytics_db_port)` (`"5432"`) | Private PostgreSQL TCP port |
| `DBT_DBNAME` | `PostgresAnalyticsStackOutput.analytics_db_name` (`"docia_analytics"`) | Shared analytics database name |
| `DBT_USER` | `PostgresAnalyticsStackOutput.dbt_db_user` (`"dbt"`) | Least-privilege SQL role (`RW` on `dbt_prod`, `RO` on `data_*`, zero `public`) |
| `DBT_SSLMODE` | `dbt:dbt_ssl_mode` (default `"require"`) | `libpq`/`psycopg2` mandatory TLS encryption in-VPC (only `"require"` allowed until the Scaleway RDB CA is mounted via `PGSSLROOTCERT`) |
| `DBT_THREADS` | `str(dbt:dbt_threads)` (default `"4"`) | dbt model concurrency |
| `DBT_TARGET_PATH` | `"/tmp/dbt-target"` | Writable compiled artifacts path under `readOnlyRootFilesystem: true` |
| `DBT_LOG_PATH` | `"/tmp/dbt-logs"` | Writable dbt log directory under `readOnlyRootFilesystem: true` |
| `HOME` | `"/tmp"` | Writable home directory for `dbt-core` state under `readOnlyRootFilesystem: true` |
| `DBT_SEND_ANONYMOUS_USAGE_STATS` | `"false"` | Disables outbound dbt telemetry |
| `DBT_FRESHNESS_CHECK_ENABLED` | `"true"` (`dbt:freshness_check_enabled`) | Signals the `docia-dbt` entrypoint to run the startup completion/freshness guard |
| `DBT_FRESHNESS_MAX_AGE_HOURS` | `"24"` (`dbt:freshness_max_age_hours`) | Freshness threshold enforced by the `docia-dbt` entrypoint before `dbt build` |
| `LOKI_URL` | `BaseStackOutput.cockpit_loki_url` | Cockpit Loki HTTPS push endpoint |
| `LOKI_LOGGING_ENABLED` | `"true"` | Enables structured log forwarding to Cockpit Loki |
| `LOKI_SERVICE_NAME` | `"dbt-transform"` | Locks the Loki `service_name` label contract with `cronjobs-alerts.yaml` and `cronjobs-monitoring.json` |

---

## 4. Network Isolation (`NetworkPolicy`), Pod Hardening & Freshness Guard

### 4.1 Cilium / Kubernetes `NetworkPolicy` Matrix (`docia-dbt`)

```mermaid
flowchart LR
    DNS["kube-system / kube-dns (:53)"]
    PG_ANA[("PG Analytics<br/>&lt;analytics_db_private_host&gt;/32:5432")]
    LOKI["Cockpit Loki Host (:443)<br/>CiliumNetworkPolicy toFQDNs (SEC-13)"]
    BLOCKED["PG Main · Redis · S3 ·<br/>docia-* Namespaces · Other PNs"]

    subgraph NS["Namespace: docia-dbt (default-deny-all Ingress &amp; Egress)"]
        CJ["CronJob: dbt-transform<br/>(app.kubernetes.io/name: document-ia-dbt-transform)"]
    end

    CJ -->|"TCP :5432"| PG_ANA
    CJ -->|"TCP :443"| LOKI
    CJ -.->|"UDP/TCP :53"| DNS
    CJ -. "DENIED (Cilium + VPC ACL)" .-> BLOCKED
```

- **`default-deny-all`**: Drops all Ingress and Egress for every pod in `docia-dbt`.
- **`allow-coredns-egress`**: Allows UDP and TCP `:53` exclusively to `kube-system` pods matching `k8s-app: kube-dns`.
- **`netpol-cron-dbt-transform` + `cnp-cron-dbt-transform-egress` (`SEC-13`)**:
  - **Ingress**: `[]` (none).
  - **Private Egress (`NetworkPolicy`)**: `<analytics_db_private_host>/32:<analytics_db_port>` (TCP) exclusively.
  - **HTTPS Egress (`CiliumNetworkPolicy` `cnp-cron-dbt-transform-egress`)**: TCP `:443` restricted strictly via `toFQDNs` to the exact hostname extracted from `loki_url` (with Cilium DNS proxy interception on `kube-dns:53`, zero broad `0.0.0.0/0:443`).
  - `dbt-transform` explicitly `depends_on` `[namespace, docia-cron-dbt-secret, docia-registry-pull-secret, default-deny-all, allow-coredns-egress, netpol-cron-dbt-transform, cnp-cron-dbt-transform-egress]` so no pod can ever start unfiltered.

### 4.2 CronJob Hardening & Startup Freshness Guard

- **Schedule**: `30 5 * * *` (`Etc/UTC`, 30 minutes after `replicate-analytics` at `05:00 UTC`), `startingDeadlineSeconds: 3600`, `concurrencyPolicy: Forbid`, `activeDeadlineSeconds: 1800`, `terminationGracePeriodSeconds: 30`, `backoffLimit: 1`, `restartPolicy: Never`, `successfulJobsHistoryLimit: 3`, `failedJobsHistoryLimit: 3`.
- **Placement & Resources**: `nodeSelector: {"workload": "api-system"}`, `requests: {cpu: "250m", memory: "512Mi"}`, `limits: {cpu: "1000m", memory: "1Gi"}`.
- **Namespace PodSecurityAdmission (`SEC-09`)**: `docia-dbt` enforces `pod-security.kubernetes.io/{enforce,audit,warn}: restricted` via shared `PSA_RESTRICTED_LABELS` (`lib/infra_lib/k8s.py`).
- **SecurityContext**: `runAsNonRoot: true`, UID/GID/fsGroup `10001:10001`, `seccompProfile: RuntimeDefault`, `automountServiceAccountToken: false`, `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]`, bounded `emptyDir` on `/tmp` (`sizeLimit: 512Mi`).
- **Startup Completion / Freshness Guard**: Carried cleanly by the `docia-dbt` container image entrypoint (no fragile inline shell script in the Kubernetes manifest), driven by `DBT_FRESHNESS_CHECK_ENABLED` and `DBT_FRESHNESS_MAX_AGE_HOURS`. When source freshness or replication completion is not yet met, the entrypoint logs a structured warning and exits cleanly for automatic J+1 catch-up.

---

## 5. Typed Output Contract (`stacks/dbt/outputs.py`)

`stacks/dbt` exports **only** non-sensitive `stack_data` (zero `stack_secrets`):

```python
class DbtStackOutput(TypedDict):
    env: str                 # "shared"
    cluster_boundary: str    # e.g. "prod" (host Kapsule cluster)
    namespace: str           # "docia-dbt"
    cronjob_name: str        # "dbt-transform"
    dbt_target: str          # "prod"
    dbt_schema: str          # "dbt_prod"
    image: str               # e.g. "rg.fr-par.scw.cloud/registry-documentia-shared/docia-dbt:v1.0.1@sha256:6d3ce68345ce8f45f47fe78afbb43ec4beb4cae160904a510a89891f716799ee"
```

---

## 6. Operational Runbooks

### 6.1 Initial Deployment (`env=shared`)
1. Ensure upstream stacks are deployed: `stacks/base (shared)`, `stacks/analytics (shared)`, `stacks/postgres_analytics (shared)`, plus `stacks/network`, `stacks/cluster` (Layer 3A: Kapsule + ACL `SEC-04`), and `stacks/cluster_addons` (Layer 3B: platform operators + ARC) for the target `dbt:cluster_env` (default `prod`; can temporarily point to `staging` before `prod` is provisioned).
2. Publish the `docia-dbt` image from `etalab-ia/document-ia-data` to `rg.fr-par.scw.cloud/registry-documentia-shared/docia-dbt:<image_version>` and pin its immutable `@<image_digest>` from the GitHub Release table.
3. Encrypt the read-only registry pull secret:
   ```bash
   pulumi -C stacks/dbt config set --stack shared --secret dbt:registry_pull_password "<SCW_REGISTRY_SECRET_KEY>"
   ```
4. Validate and deploy:
   ```bash
   make check && make gitleaks
   make preview stack=dbt env=shared
   make up stack=dbt env=shared
   ```

### 6.2 Upgrading the `docia-dbt` Image

Update **both** `dbt:image_version` and `dbt:image_digest` together using the tag and SHA-256 digest published in the release notes table of [`etalab-ia/document-ia-data` GitHub Releases](https://github.com/etalab-ia/document-ia-data/releases):

```bash
# Recommended — joint version + immutable SHA-256 digest bump (from etalab-ia/document-ia-data GitHub Release table):
pulumi -C stacks/dbt config set --stack shared dbt:image_version "v1.0.2"
pulumi -C stacks/dbt config set --stack shared dbt:image_digest "sha256:<64-lowercase-hex-from-release>"
make preview stack=dbt env=shared
make up stack=dbt env=shared

# Alternative — full OCI reference override (takes precedence over image_version & image_digest):
pulumi -C stacks/dbt config set --stack shared dbt:image "rg.fr-par.scw.cloud/registry-documentia-shared/docia-dbt:v1.0.2@sha256:<64-hex>"
make up stack=dbt env=shared
```

Commit the updated `stacks/dbt/Pulumi.shared.yaml` to Git so the pinned digest stays tracked in source control.

### 6.3 Switching Host Kapsule Cluster (e.g. `staging` -> `prod`)
Because `stacks/dbt` is 100% stateless in Kubernetes, moving `dbt-transform` from `staging` to `prod` requires only updating `cluster_env` and `network_env`:
```bash
pulumi -C stacks/dbt config set --stack shared dbt:cluster_env "prod"
pulumi -C stacks/dbt config set --stack shared dbt:network_env "prod"
make up stack=dbt env=shared
```

### 6.4 Live E2E Smoke Test & Idempotence Gate
```bash
# 1. Extract host cluster kubeconfig (replace `prod` with `dbt:cluster_env` if different)
scripts/kubeconfig.sh prod

# 2. Verify namespace, NetworkPolicies, Secrets & CronJob
kubectl -n docia-dbt get namespace,secret,networkpolicy,cronjob

# 3. Trigger a manual dbt-transform run and wait for completion
kubectl -n docia-dbt create job --from=cronjob/dbt-transform smoke-dbt-transform
kubectl -n docia-dbt wait --for=condition=complete --timeout=600s job/smoke-dbt-transform
kubectl -n docia-dbt logs job/smoke-dbt-transform

# 4. Verify models materialized in `dbt_prod` are visible in Metabase, then check 0 diff
make preview stack=dbt env=shared
```
