# Layer 4 — `stacks/apps` (`staging`, `sandbox`, `prod`) Technical Reference

This document specifies the architecture, security invariants, least-privilege role-scoped Kubernetes Secrets, environment variable matrices, Cilium/Kubernetes `NetworkPolicy` isolation, KEDA autoscaling, secret generation & encryption procedures (`pulumi config set --secret`), and operational runbooks for **`stacks/apps`**, the **Layer 4** per-environment application workloads stack of **Document IA** on Scaleway Kapsule.

---

## 1. Scope, Topology Support & Position in the Stack DAG

`stacks/apps` is **always instantiated per environment** (`staging`, `sandbox`, `prod`) in both **Topology A** (3 symmetric clusters) and **Topology B** (shared `non-prod` + dedicated `prod`), strictly rejecting `env="shared"`.

It deploys the core Document IA application runtime into the environment's isolated Kubernetes namespace (`docia-<env>`), which enforces **PodSecurityAdmission `restricted`** (`SEC-09`, via shared `PSA_RESTRICTED_LABELS` in `lib/infra_lib/k8s.py`) and is provisioned by `stacks/cluster_addons` (on top of the Kapsule cluster provisioned by `stacks/cluster`):

1. **5 Role-Scoped Kubernetes Secrets + 3 Dedicated CA Secrets (Redis, PG Main, PG Analytics) + Private Registry Pull Secret** (`stacks/apps/secrets.py`): strictly compartmentalized per workload (`docia-api-secret`, `docia-worker-secret`, `docia-cron-ppi-secret`, `docia-cron-analytics-secret`, `docia-keda-redis-secret`), plus 3 dedicated CA Secrets (`docia-redis-ca-secret`, `docia-pg-main-ca-secret`, `docia-pg-analytics-ca-secret` — mounted **only** as read-only files at `/etc/ssl/redis/ca.crt`, `/etc/ssl/postgres/main/ca.crt`, and `/etc/ssl/postgres/analytics/ca.crt`, never injected into `os.environ` via `envFrom`) and `docia-registry-pull-secret` (`kubernetes.io/dockerconfigjson` targeting `BaseStackOutput.registry_endpoint`). Zero monolithic secret, zero plaintext credentials in Pod `env:` specs, and automatic SHA-256 rollout checksum annotations (`docia.beta.gouv.fr/secret-checksum`, `docia.beta.gouv.fr/redis-ca-checksum`, `docia.beta.gouv.fr/pg-main-ca-checksum`, and `docia.beta.gouv.fr/pg-analytics-ca-checksum`) on every applicable `PodTemplateSpec`.
2. **Cilium / Kubernetes `NetworkPolicy` Defense-in-Depth** (`stacks/apps/network_policies.py`): namespace-wide `default-deny-all` (Ingress + Egress), `allow-coredns-egress` (UDP/TCP `:53` to `kube-system/kube-dns`), `allow-cert-manager-http01-solver` (Ingress TCP `:8089` from Traefik pods to ephemeral `acme.cert-manager.io/http01-solver: "true"` pods when `ingress_enabled=true`), 4 dedicated per-role Kubernetes `NetworkPolicy` objects (`api`, `worker`, `cron-ppi`, `cron-analytics`) with `/32`-pinned private data store egress — where `api` and `worker` retain public `:443` egress with explicit private CIDR exclusions (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10`, `169.254.0.0/16`) while `cron-ppi` and `cron-analytics` have zero broad `:443` egress — plus **3 dedicated `CiliumNetworkPolicy` objects (`cilium.io/v2`)**: `cnp-document-ia-worker-2ddoc-crl` allowing TCP `:80` egress on `document-ia-worker` **exclusively** via `toFQDNs` to the 8 ANTS 2D-Doc CRL Distribution Point hosts (keeping arbitrary cleartext `:80` egress blocked at the CNI layer), and `cnp-cron-remove-ppi-egress` / `cnp-cron-replicate-analytics-egress` (`SEC-13`) confining CronJob HTTPS `:443` egress strictly via `toFQDNs` to the Scaleway Cockpit Loki hostname. All `Deployment`, `CronJob`, and `Ingress` resources explicitly `depends_on` their respective `NetworkPolicy` / `CiliumNetworkPolicy` objects so no pod starts unfiltered.
3. **Hardened Non-Root Workloads** (`stacks/apps/workloads.py`): UID/GID `10001:10001`, `runAsNonRoot: true`, `seccompProfile: RuntimeDefault`, `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]`, `automountServiceAccountToken: false`:
   - **`document-ia-api`**: FastAPI (`:8000`, `api-system` pool, hardened `initContainer` `migrate` running `python -m document_ia_infra.data.migrate` under a PostgreSQL session advisory lock before Gunicorn starts, `AUTO_MIGRATE=false` on the main Gunicorn container, `WEB_CONCURRENCY=1` in non-prod / `2` in `prod`, `RollingUpdate` (`maxSurge=0, maxUnavailable=1`) when `api_replicas == 1` — keeping default `RollingUpdate` if `api_replicas > 1` — `terminationGracePeriodSeconds: 75` aligned with `GUNICORN_CMD_ARGS="--graceful-timeout 65 --timeout 70"` and `SYNC_EXECUTION_MAX_WAIT_SECONDS=60`, generous `startupProbe` + `/api/v1/health` probes, zero access to `pg-analytics`).
   - **`document-ia-worker`**: AI/OCR/LLM Redis Streams consumer (`workers` pool with `workload=worker:NoSchedule` toleration, configurable `requests.cpu` via `apps:worker_cpu_request` defaulting to `1500m`, **no `limits.cpu`** to eliminate Linux CFS throttling on bursty PyTorch/QRDet/OpenCV/Tesseract workloads on dedicated worker nodes, `2Gi` RAM request / `3Gi` RAM limit, configurable CPU threading via `apps:worker_omp_num_threads` & `apps:worker_omp_thread_limit`, `replicas=cfg.keda_min_replicas` with `ignore_changes=["spec.replicas"]` so `prod` boots directly at `2` replicas before KEDA's first poll, `terminationGracePeriodSeconds: 180` aligned with `WORKER_DRAIN_TIMEOUT_S=150.0` / `WORKER_SHUTDOWN_TIMEOUT_S=170.0`).
   - *Note*: **`document-ia-evals`** is intentionally excluded from this initial Layer 4 rollout and tracked in [etalab-ia/document-ia-infra#40](https://github.com/etalab-ia/document-ia-infra/issues/40) (requires a dedicated `document_ia_evals` database/role for ProConnect RBAC & audit logging, dedicated egress, and `staging` validation before `prod`).
4. **KEDA Event-Driven Autoscaling** (`stacks/apps/keda.py`): `TriggerAuthentication` (`docia-keda-redis-auth` with TLS `ca`, `username`, `password`) and `ScaledObject` (`document-ia-worker-scaler` on `redis-streams`, `enableTLS: "true"`, `lagCount: "10"`, unified `EVENT_CONSUMER_GROUP`, HPA `scaleUp` `+1/120s` & `scaleDown` `300s` stabilization + `-1/300s`).
5. **2 Native Kubernetes `CronJob`s** (`stacks/apps/cronjobs.py`):
   - **`remove-ppi`** (`0 3 * * *` `Etc/UTC`, lightweight `document-ia-remove-ppi` image, GDPR 7-day PII purge on `pg-main` only).
   - **`replicate-analytics`** (`0 5 * * *` `Etc/UTC`, lightweight `document-ia-replicate-analytics` image, incremental anonymized replication from `pg-main` to `pg-analytics` schema `data_<env>`).
   - *Note*: **`dbt-transform`** (`docia-cron-dbt-secret`, `netpol-cron-dbt-transform`, `30 5 * * *` `CronJob`) is deployed in its own dedicated singleton **Layer 4B** stack **`stacks/dbt` (`env=shared`)** inside an isolated `docia-dbt` namespace (targeting `dbt_prod` exclusively across all three `data_*` schemas); see [`docs/STACK_DBT.md`](STACK_DBT.md).
6. **Automated HTTPS-Only Ingress with ANSSI TLS & Security Headers (Traefik v3 + `cert-manager`)** (`stacks/apps/ingress.py`): `networking.v1.Ingress` (`docia-ingress`, toggleable via `apps:ingress_enabled`) targeting Traefik (`ingressClassName: traefik`) and `cert-manager` (`letsencrypt-prod`) with:
   - Explicit annotations `traefik.ingress.kubernetes.io/router.entrypoints: "websecure"` and `traefik.ingress.kubernetes.io/router.tls: "true"` (ensuring HTTP `:80` traffic always hits Traefik's `priority: 1` permanent 301 redirect without exposing cleartext API routes, while ACME HTTP-01 solvers remain reachable on `web`).
   - Same-namespace `traefik.io/v1alpha1` **`TLSOption`** (`docia-tls-options`, compatible with `core.strictTLSOptions: true`): `minVersion: VersionTLS12`, `sniStrict: true`, restricted exclusively to ANSSI-compliant ECDHE AEAD cipher suites (no CBC suites; TLS 1.3 suites are automatically negotiated).
   - Same-namespace `traefik.io/v1alpha1` **`Middleware`** (`docia-security-headers`): `Strict-Transport-Security: max-age=31536000; includeSubDomains` (`forceSTSHeader: true`), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: strict-origin-when-cross-origin`.
   - Supports `api.<env>.<base_domain>` (prod: `api.<base_domain>`) plus explicit `api_hostname` overrides (e.g. `scw.staging.api.document-ia.beta.gouv.fr` in `staging`, or future `*.numerique.gouv.fr` domains).

### Upstream Stack Dependencies

```mermaid
flowchart TB
    subgraph UP["Upstream Stacks (Read-Only StackReferences)"]
        BASE["stacks/base (shared)<br/>registry_endpoint, cockpit_loki_url"]
        NET["stacks/network (network_env)<br/>secret: cockpit_loki_token"]
        PG_ANA["stacks/postgres_analytics (shared)<br/>secrets: env_db_passwords[env], pg_ca_certificate"]
        DATA["stacks/data (ctx.env)<br/>s3_*, pg_main_*, redis_*, analytics_db_*<br/>secrets: s3/pg/redis creds + redis_ca_cert + pg_ca_certificate"]
        CLU["stacks/cluster (cluster_env)<br/>secret: kubeconfig"]
        CLU_ADD["stacks/cluster_addons (cluster_env)<br/>namespaces[env], ingress_class_name, cert_manager_issuer_name"]
        CFG["stacks/apps/Pulumi.&lt;env&gt;.yaml<br/>Encrypted secrets (pulumi config set --secret)"]
    end

    KPROV["k8s.Provider<br/>(secret kubeconfig)"]

    subgraph NS["Namespace docia-&lt;env&gt; (PodSecurityAdmission: restricted — SEC-09)"]
        SECS["5 Role-Scoped Secrets + 3 CA Secrets (Redis, PG Main, PG Analytics) + pull secret<br/>(SHA-256 rollout checksum per workload)"]
        NP["Cilium / K8s NetworkPolicies<br/>default-deny-all · allow-coredns · 4 role policies<br/>3 CNPs: 2D-Doc CRL (:80) · cron-ppi & cron-analytics Loki (toFQDNs :443, SEC-13)"]
        API["Deployment + Service<br/>document-ia-api (:8000 · 75s grace · api-system)"]
        WRK["Deployment<br/>document-ia-worker (180s grace · workers)"]
        KEDA["KEDA TriggerAuth (TLS+CA)<br/>+ ScaledObject (lagCount=10)"]
        CRONS["CronJobs (Etc/UTC · Forbid)<br/>remove-ppi (03:00) · replicate-analytics (05:00)"]
        ING["Ingress 'docia-ingress'<br/>Traefik TLSOption (ANSSI) + Security Headers + cert-manager"]
    end

    OUT[["Export stack_data: AppsStackOutput<br/>(env, cluster_boundary, namespace, api_url)"]]

    UP --> KPROV
    KPROV --> SECS & NP
    SECS & NP --> API & WRK & CRONS
    WRK & SECS --> KEDA
    API --> ING
    ING & KEDA & CRONS --> OUT
```

---

## 2. Role-Scoped Kubernetes Secrets Matrix (`stacks/apps/secrets.py`)

Every secret is enforced declaratively at build time via `SECRET_ALLOWED_KEYS` and `SECRET_FORBIDDEN_KEYS` (fail-closed if any unexpected or forbidden key is ever injected). All secret payloads are wrapped in `pulumi.Output.secret(...)` and mounted exclusively via `envFrom: secretRef`. The Redis and PostgreSQL RDB CA certificates are isolated in dedicated Secrets (`docia-redis-ca-secret`, `docia-pg-main-ca-secret`, `docia-pg-analytics-ca-secret`) mounted **only** as read-only file volumes (`defaultMode: 0444`), ensuring multiline PEM certificates are never injected into `os.environ`. Plaintext credential keys are rejected at build time if passed in `container.env`.

| Kubernetes `core.v1.Secret` | Mounted Exclusively By | Allowed Keys (Least Privilege) | Explicitly Excluded (Enforced & Unit-Tested) |
|---|---|---|---|
| `docia-api-secret` | `document-ia-api` (main container + `initContainer: migrate`, `envFrom`) | `POSTGRESQL_URL` (`docia_<env>_api`), `REDIS_URL` (`rediss://...`), `S3_ACCESS_KEY_ID`, `S3_SECRET_ACCESS_KEY`, `API_KEY_PEPPER_HASH`, `API_KEY_PEPPER_CHK`, `WEBHOOK_SECRET_ENCRYPTION_KEY`, `DOCUMENT_IA_API_KEY`, `LOKI_BEARER_TOKEN` | `redis-ca.crt`, `pg-main-ca.crt`, `pg-analytics-ca.crt`, `ANALYTICS_POSTGRESQL_URL`, `OPENAI_API_KEY`, `DBT_PASSWORD`, `DBT_PG_PASSWORD` |
| `docia-worker-secret` | `document-ia-worker` (`envFrom`) | `POSTGRESQL_URL` (`docia_<env>_worker`), `REDIS_URL` (`rediss://...`), `S3_ACCESS_KEY_ID`, `S3_SECRET_ACCESS_KEY`, `OPENAI_API_KEY`, `WEBHOOK_SECRET_ENCRYPTION_KEY` *(see note below)*, `LOKI_BEARER_TOKEN` | `redis-ca.crt`, `pg-main-ca.crt`, `pg-analytics-ca.crt`, `API_KEY_PEPPER_HASH`, `API_KEY_PEPPER_CHK`, `DOCUMENT_IA_API_KEY`, `ANALYTICS_POSTGRESQL_URL`, `DBT_PASSWORD`, `DBT_PG_PASSWORD` |
| `docia-redis-ca-secret` | `document-ia-api` & `document-ia-worker` (read-only volume mount `/etc/ssl/redis/ca.crt` only — **never** `envFrom`) | `redis-ca.crt` | All DB, Redis, S3, OpenAI, Pepper, Webhook, API Key, PG CA, and Loki credentials |
| `docia-pg-main-ca-secret` | `document-ia-api` (main container + `initContainer: migrate`), `document-ia-worker`, `remove-ppi` & `replicate-analytics` (read-only volume mount `/etc/ssl/postgres/main/ca.crt` only — **never** `envFrom`) | `pg-main-ca.crt` | All DB, Redis, Redis CA, PG Analytics CA, S3, OpenAI, Pepper, Webhook, API Key, and Loki credentials |
| `docia-pg-analytics-ca-secret` | `replicate-analytics` CronJob only (read-only volume mount `/etc/ssl/postgres/analytics/ca.crt` only — **never** `envFrom`) | `pg-analytics-ca.crt` | All DB, Redis, Redis CA, PG Main CA, S3, OpenAI, Pepper, Webhook, API Key, and Loki credentials |
| `docia-cron-ppi-secret` | `remove-ppi` CronJob (`envFrom`) | `POSTGRESQL_URL` (`docia_<env>_worker`), `LOKI_BEARER_TOKEN` | `REDIS_URL`, `redis-ca.crt`, `pg-main-ca.crt`, `pg-analytics-ca.crt`, `S3_*`, `ANALYTICS_POSTGRESQL_URL`, `OPENAI_API_KEY`, `API_KEY_PEPPER_*`, `WEBHOOK_SECRET_ENCRYPTION_KEY`, `DOCUMENT_IA_API_KEY`, `DBT_PASSWORD`, `DBT_PG_PASSWORD` |
| `docia-cron-analytics-secret` | `replicate-analytics` CronJob (`envFrom`) | `POSTGRESQL_URL` (`docia_<env>_worker`), `ANALYTICS_POSTGRESQL_URL` (`docia_<env>_analytics`), `LOKI_BEARER_TOKEN` | `REDIS_URL`, `redis-ca.crt`, `pg-main-ca.crt`, `pg-analytics-ca.crt`, `S3_*`, `OPENAI_API_KEY`, `API_KEY_PEPPER_*`, `WEBHOOK_SECRET_ENCRYPTION_KEY`, `DOCUMENT_IA_API_KEY`, `DBT_PASSWORD`, `DBT_PG_PASSWORD` |
| `docia-keda-redis-secret` | KEDA `TriggerAuthentication` (`docia-keda-redis-auth`) | `username`, `password`, `ca` (`DataStackSecrets.redis_ca_cert`) | All DBs, `pg-main-ca.crt`, `pg-analytics-ca.crt`, S3, OpenAI, Peppers, Webhook, API Key, Loki |
| `docia-registry-pull-secret` | `imagePullSecrets` on all Pods & CronJobs | `.dockerconfigjson` (`type: kubernetes.io/dockerconfigjson`) | N/A |

> [!NOTE]
> **Runtime Architectural Notes (Aligned with `document-ia` Codebase Audit)**
> 1. **`WEBHOOK_SECRET_ENCRYPTION_KEY` in `docia-worker-secret`**: In `document-ia-worker` (`workflow_manager.py`), finishing a workflow calls `WebHookRepository.list_webhooks_by_organization()`, which decrypts `encrypted_headers` via `webhook_encryption_service.decrypt_headers()`. Including `WEBHOOK_SECRET_ENCRYPTION_KEY` in `docia-worker-secret` is therefore required at runtime until `document-ia` introduces a header-free webhook ID lookup query.
> 2. **Zero `PG_ANALYTICS` access on `document-ia-api`**: `document-ia-api` strictly excludes `ANALYTICS_POSTGRESQL_URL` and has no network path to `<analytics_db_private_host>/32:5432`. Analytics schema (`data_<env>`) Alembic migration ownership is moving into `replicate-analytics` in `document-ia` so each CronJob owns its own destination database.
> 3. **Redis TLS with Strict IP-SAN Verification & Scaleway Per-Cluster CA**: `docia-redis-ca-secret` stores `redis-ca.crt`, mounted read-only at `/etc/ssl/redis/ca.crt` on API and Worker pods. Live verification on Scaleway Managed Redis confirmed the Private Network IP is present in `X509v3 Subject Alternative Name` (matching KEDA's strict Go TLS verification). `REDIS_URL` is built with percent-encoded credentials and full peer identity verification:
>    `rediss://<username>:<password>@<redis_private_host>:<redis_port>/0?ssl_ca_certs=/etc/ssl/redis/ca.crt&ssl_cert_reqs=required&ssl_check_hostname=true`.
> 4. **PostgreSQL TLS with Strict Scaleway RDB CA Verification (`SEC-06` — `verify-ca`)**: `apps:pg_ssl_mode` defaults to `"verify-ca"` and `validate_apps_config` strictly restricts it to `{"verify-ca", "verify-full"}` (rejecting `None`, `""`, `disable`, `allow`, `prefer`, and `require` fail-closed). Following [etalab-ia/document-ia#325](https://github.com/etalab-ia/document-ia/pull/325), `docia-pg-main-ca-secret` (`DataStackSecrets.pg_ca_certificate`) is mounted read-only (`0444`) at `/etc/ssl/postgres/main/ca.crt` on all 4 workloads (`POSTGRES_SSL_MODE=verify-ca`, `POSTGRES_SSL_ROOT_CERT=/etc/ssl/postgres/main/ca.crt`), while `docia-pg-analytics-ca-secret` (`PostgresAnalyticsStackSecrets.pg_ca_certificate`) is mounted exclusively on `replicate-analytics` at `/etc/ssl/postgres/analytics/ca.crt` (`ANALYTICS_POSTGRES_SSL_MODE=verify-ca`, `ANALYTICS_POSTGRES_SSL_ROOT_CERT=/etc/ssl/postgres/analytics/ca.crt`), each with a dedicated SHA-256 rollout checksum annotation.

---

## 3. Secret Generation & Encryption Guide (`pulumi config set --secret`)

> [!CAUTION]
> **Never commit plaintext secrets to Git** and **never reuse default development peppers** (`default_pepper_hash_value` / `default_pepper_chk_value`). All external secrets are encrypted using the stack's `PULUMI_CONFIG_PASSPHRASE` via `pulumi config set --secret` inside `stacks/apps/Pulumi.<env>.yaml`. Plan-time guardrails in `stacks/apps/config.py` fail closed if any secret is missing, malformed, or uses a default/placeholder value.

Before running `make preview stack=apps env=<env>` or `make up stack=apps env=<env>` for the first time, generate and store each secret below for the target environment (`<env>` = `staging`, `sandbox`, or `prod`).

> [!IMPORTANT]
> **Strict Ordering Requirement**: Generate **`api_key_pepper_hash`** and **`api_key_pepper_chk`** **FIRST**, then pass those exact two values along with `APP_ENV=<env>` to `document-ia-api/scripts/generate_api_key.py` to generate **`document_ia_api_key`**. Document IA v2 API keys cryptographically bind `APP_ENV`, version, prefix, body, and HMAC checksum using both peppers — if the peppers or `APP_ENV` do not match, initial Alembic seeding and authentication will fail.

### Step-by-Step Secret Generation & Configuration Checklist

Run all `pulumi` commands from the root of **`document-ia-infra`** inside your `nix develop` shell (so `PULUMI_CONFIG_PASSPHRASE_FILE` is loaded). Avoid leaving secrets in shell history (prefix commands with a leading space or use `read -rs` / stdin).

#### 1. API Key Peppers (`apps:api_key_pepper_hash` & `apps:api_key_pepper_chk`)
- **Used by**: `document-ia-api` (`docia-api-secret`).
- **Format**: High-entropy random string, minimum **32 characters** (256-bit recommended). Must be distinct per environment (`staging` ≠ `sandbox` ≠ `prod`) and distinct from each other (`hash` ≠ `chk`).
- **How to generate** (Python stdlib, 256-bit URL-safe = 43 characters):
  ```bash
  # Generate two distinct 256-bit peppers (store them temporarily in shell variables without echoing)
  PEPPER_HASH="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
  PEPPER_CHK="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
  ```
- **How to encrypt into Pulumi config**:
  ```bash
  printf '%s' "$PEPPER_HASH" | pulumi -C stacks/apps config set --stack <env> --secret apps:api_key_pepper_hash
  printf '%s' "$PEPPER_CHK"  | pulumi -C stacks/apps config set --stack <env> --secret apps:api_key_pepper_chk
  ```

#### 2. Initial PlatformAdmin API Key (`apps:document_ia_api_key`)
- **Used by**: `document-ia-api` (initial Alembic seed of `Document IA Default Organization`).
- **Format**: `dia_<env>_2_<prefix>_<body>_<checksum>` bound to `APP_ENV=<env>`, `API_KEY_PEPPER_HASH`, and `API_KEY_PEPPER_CHK`.
- **How to generate** (using the official script in the **`document-ia`** repository, passing the exact `APP_ENV` and peppers from Step 1):
  ```bash
  # From the sibling `document-ia` repository root:
  APP_ENV=<env> \
  API_KEY_PEPPER_HASH="$PEPPER_HASH" \
  API_KEY_PEPPER_CHK="$PEPPER_CHK" \
    uv run --directory document-ia-api python scripts/generate_api_key.py
  ```
  Copy the printed **`API key (presented)`** value (`dia_<env>_2_...`).
- **How to encrypt into Pulumi config** (and immediately clear temporary shell variables):
  ```bash
  # From `document-ia-infra` root:
  pulumi -C stacks/apps config set --stack <env> --secret apps:document_ia_api_key
  # Paste the presented key when prompted (hidden stdin), then press Enter.

  unset PEPPER_HASH PEPPER_CHK
  ```

#### 3. Webhook Header Encryption Key (`apps:webhook_secret_encryption_key`)
- **Used by**: `document-ia-api` (encrypts/decrypts webhook headers) and `document-ia-worker` (reads webhooks on completion).
- **Format**: Valid **Fernet key** — exactly **44 characters** (32 random bytes, URL-safe Base64 encoded with `=` padding).
- **How to generate** (Python stdlib — equivalent to `cryptography.fernet.Fernet.generate_key()`):
  ```bash
  python3 -c 'import base64, os; print(base64.urlsafe_b64encode(os.urandom(32)).decode())' \
    | pulumi -C stacks/apps config set --stack <env> --secret apps:webhook_secret_encryption_key
  ```

#### 4. Albert / OpenAI-Compatible API Key (`apps:openai_api_key`)
- **Used by**: `document-ia-worker` (`docia-worker-secret`) for OCR / LLM extraction calls against `apps:openai_base_url` (`https://albert.api.etalab.gouv.fr/v1`).
- **Source**: Provisioned from the DINUM Albert API portal (use distinct keys for non-prod vs `prod`).
- **How to encrypt into Pulumi config**:
  ```bash
  pulumi -C stacks/apps config set --stack <env> --secret apps:openai_api_key
  ```

#### 5. Scaleway Private Container Registry Pull Credentials (`apps:registry_pull_username` & `apps:registry_pull_password`)
- **Used by**: `docia-registry-pull-secret` (`kubernetes.io/dockerconfigjson`) referenced by `imagePullSecrets` on all Deployments and CronJobs to pull images from `rg.fr-par.scw.cloud/registry-documentia-shared`.
- **Source**: Pre-created DINUM Scaleway IAM Application with **read-only** permission set **`ContainerRegistryReadOnly`** scoped to project `DocumentIA` (zero write/delete/admin rights).
  - `apps:registry_pull_username`: defaults to `"nologin"` (standard Scaleway Registry Docker login username).
  - `apps:registry_pull_password`: the IAM Application's `SCW_SECRET_KEY` (UUID).
- **How to encrypt into Pulumi config**:
  ```bash
  pulumi -C stacks/apps config set --stack <env> --secret apps:registry_pull_password
  ```

### Summary Table of `stacks/apps/Pulumi.<env>.yaml` Secrets

| Pulumi Config Key | Encrypted (`--secret`) | Required When | Validation Guardrail (`config.py`) |
|---|---|---|---|
| `apps:api_key_pepper_hash` | Yes | Always | `>= 32` chars, rejects default `default_pepper_hash_value` |
| `apps:api_key_pepper_chk` | Yes | Always | `>= 32` chars, rejects default `default_pepper_chk_value`, strictly `!= api_key_pepper_hash` |
| `apps:document_ia_api_key` | Yes | Always | Strict `dia_<env>_<1\|2>_<prefix>_<body>_<chk>` matching `ctx.env` |
| `apps:webhook_secret_encryption_key` | Yes | Always | Valid 44-char URL-safe Base64 Fernet key decoding to 32 bytes |
| `apps:openai_api_key` | Yes | Always | Non-empty |
| `apps:registry_pull_password` | Yes | Always | Non-empty (paired with `apps:registry_pull_username`, default `"nologin"`) |

---

## 4. Per-Workload Non-Sensitive Environment Variables Matrix

Obsolete Scalingo buildpack variables (`PROJECT_DIR`, `UV_NO_EDITABLE`, `PIP_NO_CACHE_DIR`, `POETRY_*`) are intentionally excluded (runtime dependencies are baked into the Nix `FROM scratch` OCI images).

| Workload | Non-Sensitive `env:` Variables | Key Design Decisions |
|---|---|---|
| **`document-ia-api`** | `APP_ENV`, `HOST=0.0.0.0`, `PORT=8000`, `BASE_URL` (`apps:base_url`, fallback `https://<api_host>`), `WEB_CONCURRENCY` (`1` non-prod / `2` `prod`), `GUNICORN_CMD_ARGS="--graceful-timeout 65 --timeout 70"`, `FORWARDED_ALLOW_IPS=100.64.0.0/10,127.0.0.1`, `AUTO_MIGRATE=false`, `API_KEY_VERSION=2`, `API_KEY_ALLOW_V1=false` (`apps:api_key_allow_v1`), `MAX_FILE_SIZE=26214400`, `FILE_ALLOW_INSECURE_HTTP=false`, `FILE_ALLOW_LOCAL_NETWORK=false`, `RATE_LIMIT_REQUESTS_PER_MINUTE`, `RATE_LIMIT_REQUESTS_PER_DAY`, `SYNC_EXECUTION_TIMEOUT_SECONDS=30`, `SYNC_EXECUTION_MAX_WAIT_SECONDS=60`, `SYNC_EXECUTION_POLL_INTERVAL_MS=250`, `PUBLISH_RETRY_AFTER_SECONDS=5`, `PUBLISH_TIMEOUT_SECONDS=5.0`, `IDEMPOTENCY_KEY_TTL_SECONDS=43200`, `IDEMPOTENCY_LOCK_TTL_SECONDS=60`, `EVENT_STREAM_NAME=event_stream`, `EVENT_CONSUMER_GROUP`, `WEBHOOK_STREAM_NAME=webhook_stream`, `WEBHOOK_CONSUMER_GROUP=webhook_consumer`, `S3_ENDPOINT_URL`, `S3_BUCKET_NAME`, `S3_REGION_NAME`, `S3_USE_SSL=true`, `LOKI_URL`, `LOKI_LOGGING_ENABLED=true`, `POSTGRES_SSL_MODE=verify-ca`, `POSTGRES_SSL_ROOT_CERT=/etc/ssl/postgres/main/ca.crt` | Main DB Alembic migrations run exclusively inside the hardened `migrate` `initContainer` (`python -m document_ia_infra.data.migrate`, serialized by PostgreSQL `pg_advisory_lock`) before Gunicorn starts, with `AUTO_MIGRATE=false` on the main container — safely enabling `WEB_CONCURRENCY >= 2` and `api_replicas >= 2` with zero DDL races or Gunicorn `--max-requests` migration replays. `RollingUpdate` (`maxSurge=0, maxUnavailable=1`) is kept when `api_replicas == 1` solely to avoid `Insufficient memory` deadlocks on a single-node `api-system` pool. `terminationGracePeriodSeconds: 75` and `GUNICORN_CMD_ARGS="--graceful-timeout 65 --timeout 70"` prevent rolling updates from aborting in-flight 60s synchronous executions. `FORWARDED_ALLOW_IPS=100.64.0.0/10,127.0.0.1` restricts trusted `X-Forwarded-*` proxy headers to Kapsule Cilium pod CIDR + loopback (Traefik is the sole allowed `:8000` ingress peer) so FastAPI 307 redirects preserve `https://`. |
| **`document-ia-api` (`initContainer: migrate`)** | `APP_ENV`, `API_KEY_VERSION=2`, `API_KEY_ALLOW_V1`, `POSTGRES_SSL_MODE=verify-ca`, `POSTGRES_SSL_ROOT_CERT=/etc/ssl/postgres/main/ca.crt`, `LOKI_URL`, `LOKI_LOGGING_ENABLED=true` (+ `envFrom: docia-api-secret`) | Same `api_image` and PSA `restricted` `securityContext` (`100m/256Mi` req, `500m/512Mi` limit, mounts `/tmp` and `/etc/ssl/postgres/main` RO). Runs `python -m document_ia_infra.data.migrate` once per pod boot before Gunicorn and before `startupProbe` starts counting. |
| **`document-ia-worker`** | `APP_ENV`, `REDIS_WORKER_NUMBER=10`, `WORKER_DB_MAX_CONNECTIONS=5`, `WORKER_DRAIN_TIMEOUT_S` (`apps:worker_drain_timeout_s`, default `150.0`), `WORKER_SHUTDOWN_TIMEOUT_S` (`apps:worker_shutdown_timeout_s`, default `170.0`), `EVENT_STREAM_NAME=event_stream`, `EVENT_CONSUMER_GROUP`, `WEBHOOK_STREAM_NAME=webhook_stream`, `EVENT_STREAM_RECLAIM_IDLE_MS=90000`, `STREAM_MAINTENANCE_ENABLED=true`, `STREAM_MAINTENANCE_INTERVAL_SECONDS=60.0`, `OPENAI_BASE_URL`, `OPENAI_TIMEOUT=30`, `OPENAI_MAX_RETRIES=1`, `LIGHT_ON_OCR_PARALLEL_CALLS=3`, `QRDET_MODEL_SIZE=s` (restricted to `{"s"}` — only `qrdet-s.pt` is bundled), `YOLO_OFFLINE=true`, `YOLO_CONFIG_DIR=/tmp/Ultralytics`, `MALLOC_ARENA_MAX=2`, `OMP_NUM_THREADS` / `MKL_NUM_THREADS` / `OPENBLAS_NUM_THREADS` / `NUMEXPR_NUM_THREADS` / `VECLIB_MAXIMUM_THREADS` / `OPENCV_FOR_THREADS_NUM` (`apps:worker_omp_num_threads`, default `2`), `OMP_THREAD_LIMIT` (`apps:worker_omp_thread_limit`, default `2`), `TWO_D_DOC_CRL_REFRESH_ENABLED=true`, `MAX_FILE_SIZE=26214400`, `FILE_ALLOW_INSECURE_HTTP=false`, `FILE_ALLOW_LOCAL_NETWORK=false`, `S3_ENDPOINT_URL`, `S3_BUCKET_NAME`, `S3_REGION_NAME`, `S3_USE_SSL=true`, `LOKI_URL`, `LOKI_LOGGING_ENABLED=true`, `POSTGRES_SSL_MODE=verify-ca`, `POSTGRES_SSL_ROOT_CERT=/etc/ssl/postgres/main/ca.crt` | Does **not** override `TESSDATA_PREFIX` so the Nix Dockerfile path (`/app/document-ia-worker/.models/tessdata`) stays intact for SHA-256 model verification. Drain/shutdown timeouts (`150s`/`170s`) fit strictly inside `terminationGracePeriodSeconds: 180`. No `limits.cpu` is set (dedicated `workers` pool) to avoid CFS throttling; `requests.cpu` (`apps:worker_cpu_request`, default `1500m`) governs pod density per node while in-process worker locks (`_PDF_LOCK`, `_BARCODE_LOCK`, `_YOLO_LOCK`) allow safe multi-threaded CPU execution. |
| **`remove-ppi` CronJob** | `APP_ENV`, `EVENT_STORE_PPI_RETENTION_DAYS=7`, `EVENT_STORE_PPI_BATCH_SIZE=1000`, `LOKI_URL`, `LOKI_LOGGING_ENABLED=true`, `POSTGRES_SSL_MODE=verify-ca`, `POSTGRES_SSL_ROOT_CERT=/etc/ssl/postgres/main/ca.crt` | Strictly scoped to GDPR 7-day PII anonymization (`document-ia-remove-ppi` lightweight image, no AI weights). |
| **`replicate-analytics` CronJob** | `APP_ENV`, `ANALYTICS_POSTGRES_SCHEMA=data_<env>`, `ANALYTICS_EVENT_BATCH_SIZE=2000`, `LOKI_URL`, `LOKI_LOGGING_ENABLED=true`, `POSTGRES_SSL_MODE=verify-ca`, `POSTGRES_SSL_ROOT_CERT=/etc/ssl/postgres/main/ca.crt`, `ANALYTICS_POSTGRES_SSL_MODE=verify-ca`, `ANALYTICS_POSTGRES_SSL_ROOT_CERT=/etc/ssl/postgres/analytics/ca.crt` | Strictly scoped to anonymized replication (`document-ia-replicate-analytics` lightweight image); `ANALYTICS_POSTGRES_SCHEMA` comes directly from `DataStackOutput.analytics_db_schema` (`data_<env>`). |

### 4.1 Safe Main Database Migrations (`initContainer` + PostgreSQL Advisory Lock)

Previously, running `AUTO_MIGRATE=true` inside FastAPI's `lifespan` caused every Gunicorn worker (and every Kubernetes replica during a `RollingUpdate`) to invoke `alembic upgrade head` concurrently, risking PostgreSQL DDL collisions (`CREATE INDEX`, `DuplicateObject`, deadlocks) and re-triggering migrations on Gunicorn `--max-requests` worker recycles.

Document IA now uses a **belt-and-suspenders** migration architecture:
1. **Pod-level serialization (`initContainer: migrate`)**: Each `document-ia-api` pod executes `python -m document_ia_infra.data.migrate` in a dedicated PSA-`restricted` `initContainer` before Gunicorn starts. The main Gunicorn container sets `AUTO_MIGRATE=false`, so worker threads never execute DDL and `startupProbe` only starts after migrations finish. If a migration fails, the new pod stays in `Init:CrashLoopBackOff`: when `api_replicas >= 2`, the default Kubernetes `RollingUpdate` strategy (`maxSurge=25%, maxUnavailable=25%`) halts the rollout while preserving healthy existing pods; when `api_replicas == 1`, the forced `RollingUpdate` (`maxSurge=0, maxUnavailable=1`) terminates the old pod before creating the new one, so a failing `initContainer: migrate` causes API downtime until rolled back (`kubectl rollout undo` or `make up`).
2. **Cluster-wide serialization (`pg_advisory_lock`)**: Inside `MigrationService._run_migrations()`, a deterministic 64-bit PostgreSQL session advisory lock is acquired on a dedicated connection before reading `alembic_version` and running `alembic upgrade head`, then released in `finally` (or automatically by PostgreSQL if the pod is `SIGKILL`ed). Concurrent `initContainer` pods during a multi-replica rollout wait cleanly and observe `before == head` (no-op).

```mermaid
sequenceDiagram
    participant Pod1 as Pod 1 (initContainer: migrate)
    participant Pod2 as Pod 2 (initContainer: migrate)
    participant PG as PostgreSQL 16 Main
    participant Gunicorn as Gunicorn (WEB_CONCURRENCY=2, AUTO_MIGRATE=false)

    Pod1->>PG: SELECT pg_advisory_lock(key)
    Pod2->>PG: SELECT pg_advisory_lock(key) (waits)
    PG-->>Pod1: Lock acquired
    Pod1->>PG: alembic upgrade head (DDL + version bump)
    Pod1->>PG: SELECT pg_advisory_unlock(key)
    PG-->>Pod2: Lock acquired
    Pod1->>Gunicorn: initContainer exits 0 -> start 2 Gunicorn workers
    Pod2->>PG: alembic upgrade head (already at head -> no-op)
    Pod2->>PG: SELECT pg_advisory_unlock(key)
    Pod2->>Gunicorn: initContainer exits 0 -> start 2 Gunicorn workers
```

---

## 5. Network Isolation (`NetworkPolicy`), Pod Hardening & KEDA Autoscaling

### 5.1 Cilium / Kubernetes `NetworkPolicy` Matrix

```mermaid
flowchart LR
    TRAEFIK["Namespace: traefik"]
    DNS["kube-system / kube-dns (:53)"]
    PG_MAIN[("PG Main<br/>&lt;pg_main_ip&gt;/32:5432")]
    REDIS[("Redis TLS<br/>&lt;redis_ip&gt;/32:6379")]
    PG_ANA[("PG Analytics<br/>&lt;analytics_ip&gt;/32:5432")]
    PUB["Public HTTPS (:443)<br/>0.0.0.0/0 EXCEPT RFC1918,<br/>CGNAT 100.64/10, 169.254/16"]
    LOKI["Cockpit Loki Host (:443)<br/>CiliumNetworkPolicy toFQDNs (SEC-13)"]
    CRL["8 ANTS 2D-Doc CRL Hosts (:80)<br/>CiliumNetworkPolicy toFQDNs"]

    subgraph NS["Namespace docia-&lt;env&gt; (PSA: restricted · default-deny-all Ingress &amp; Egress)"]
        API["document-ia-api (:8000)"]
        WRK["document-ia-worker"]
        PPI["CronJob: remove-ppi"]
        ANA["CronJob: replicate-analytics"]
    end

    TRAEFIK -->|":8000"| API

    API & WRK & PPI & ANA -->|":5432"| PG_MAIN
    API & WRK -->|":6379"| REDIS
    ANA -->|":5432"| PG_ANA
    API & WRK -->|":443"| PUB
    PPI & ANA -->|":443 toFQDNs"| LOKI
    WRK -->|":80 toFQDNs"| CRL
    API & WRK & PPI & ANA -.->|":53"| DNS
```

- **Namespace PodSecurityAdmission (`SEC-09`)**: `docia-<env>` enforces `pod-security.kubernetes.io/{enforce,audit,warn}: restricted` via shared `PSA_RESTRICTED_LABELS` (`lib/infra_lib/k8s.py`), rejecting any non-compliant pod at the Kubernetes API admission layer.
- **Anti-SSRF Dual Layer on `document-ia-worker`**:
  1. Application layer (`SafeAsyncHTTPTransport`): blocks RFC 1918, CGNAT, Link-Local, loopback, and DNS rebinding for user-supplied `file_url`.
  2. Kernel/CNI layer (`netpol-document-ia-worker` + `cnp-document-ia-worker-2ddoc-crl`): allows private egress **exclusively** to `<pg_main_private_host>/32:5432` and `<redis_private_host>/32:6379`, excludes `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10`, and `169.254.0.0/16` from `:443` egress, and permits TCP `:80` egress **strictly** via Cilium `toFQDNs` to the 8 ANTS 2D-Doc CRL Distribution Point hosts (`crl.ants.gouv.fr`, `crl.pki-2ddoc.ariadnext.fr`, `pki-g2.ariadnext.fr`, `pki-g3.ariadnext.fr`, `crl.certigna.fr`, `crl.dhimyotis.com`, `pki2.sunnystamp.com`, `pki3.sunnystamp.com`) with Cilium DNS proxy interception on `kube-dns:53`. Zero ingress rules.
- **CronJob FQDN Egress Restriction (`SEC-13`)**: Neither `netpol-cron-remove-ppi` nor `netpol-cron-replicate-analytics` opens broad `0.0.0.0/0:443` egress. HTTPS `:443` egress is restricted strictly via dedicated `CiliumNetworkPolicy` resources (`cnp-cron-remove-ppi-egress` and `cnp-cron-replicate-analytics-egress`) using `toFQDNs` dynamically extracted from `loki_url` (with Cilium DNS proxy interception on `kube-dns:53`). Private PostgreSQL `:5432` egress remains enforced via Kubernetes `NetworkPolicy`.
- **Analytics Isolation**: Within `docia-<env>`, `<analytics_db_private_host>/32:5432` is permitted **only** on `netpol-cron-replicate-analytics` (`dbt-transform` runs separately in its own isolated `docia-dbt` namespace managed by `stacks/dbt` — see [`docs/STACK_DBT.md`](STACK_DBT.md)).
- **Traefik Pod-Scoped Ingress & ACME HTTP-01 Solver**: Ingress rules from Traefik match both `namespaceSelector: {kubernetes.io/metadata.name: traefik}` and `podSelector: {app.kubernetes.io/name: traefik}`. When `ingress_enabled=true`, `allow-cert-manager-http01-solver` permits TCP `:8089` Ingress from Traefik exclusively to ephemeral `cert-manager` solver pods (`acme.cert-manager.io/http01-solver: "true"`).

### 5.2 KEDA Scaling Profile & Environment Sizing

| Parameter | `staging` | `sandbox` | `prod` |
|---|---|---|---|
| `apps:network_env` / `apps:cluster_env` | `staging` / `staging` | `sandbox` / `sandbox` | `prod` / `prod` |
| `apps:app_image_version` | `staging-0142b77` *(currently overridden per workload via `apps:*_image` pinned `@sha256:...`)* | `sandbox-739120f` | `v1.1.1` |
| `apps:*_image_digest` (4 workloads) | Optional *(mutually exclusive with `apps:*_image` overrides; `staging` currently uses `@sha256:...` `apps:*_image` overrides)* | Optional *(mutually exclusive with `apps:*_image` overrides)* | **Mandatory** (`^sha256:[0-9a-f]{64}$`, `*_image` overrides forbidden — `SEC-10`) |
| `apps:pg_ssl_mode` | `verify-ca` | `verify-ca` | `verify-ca` |
| `apps:api_hostname` (resolved) | `scw.staging.api.document-ia.beta.gouv.fr` | `api.sandbox.document-ia.beta.gouv.fr` | `api.document-ia.beta.gouv.fr` |
| `apps:event_consumer_group` | `document-ia-worker-workflow` | `document-ia-worker-workflow` | `document-ia-worker-workflow` |
| `apps:api_replicas` / `web_concurrency` | `1` / `1` | `1` / `1` | `1` *(multi-replica unblocked via `migrate` initContainer + `pg_advisory_lock`)* / **`2`** |
| API Deployment `strategy` | `RollingUpdate` (`maxSurge=0, maxUnavailable=1` if `api_replicas == 1`; K8s default if `> 1`) | `RollingUpdate` (`maxSurge=0, maxUnavailable=1` if `api_replicas == 1`; K8s default if `> 1`) | `RollingUpdate` (`maxSurge=0, maxUnavailable=1` if `api_replicas == 1`; K8s default if `> 1`) |
| API `terminationGracePeriodSeconds` | `75` (`GUNICORN_CMD_ARGS="--graceful-timeout 65 --timeout 70"`) | `75` | `75` |
| `apps:rate_limit_requests_per_minute` / `_day` | `100` / `1000` | `100` / `1000` | `300` / `5000` |
| `apps:keda_min_replicas` / `keda_max_replicas` | `1` / `3` | `1` / `3` | **`2`** *(enforced + initial `spec.replicas`)* / `5` |
| KEDA `lagCount` / `pollingInterval` / `enableTLS` | `"10"` / `30` / `"true"` | `"10"` / `30` / `"true"` | `"10"` / `30` / `"true"` |
| HPA `scaleUp` / `scaleDown` | `30s` + `+1/120s` · `300s` + `-1/300s` | `30s` + `+1/120s` · `300s` + `-1/300s` | `30s` + `+1/120s` · `300s` + `-1/300s` |
| `apps:worker_cpu_request` / CPU `limits` | `1500m` / *(none — no CFS throttling)* | `1500m` / *(none — no CFS throttling)* | `1500m` / *(none — no CFS throttling)* |
| `apps:worker_omp_num_threads` / `worker_omp_thread_limit` | `2` / `2` | `2` / `2` | `2` / `2` |
| Worker `terminationGracePeriodSeconds` | `180` (`150s` drain / `170s` shutdown) | `180` (`150s` drain / `170s` shutdown) | `180` (`150s` drain / `170s` shutdown) |
| CronJobs (`Etc/UTC`, `Forbid`, `1800s` deadline) | `remove-ppi` `0 3 * * *` · `replicate-analytics` `0 5 * * *` | `remove-ppi` `0 3 * * *` · `replicate-analytics` `0 5 * * *` | `remove-ppi` `0 3 * * *` · `replicate-analytics` `0 5 * * *` |

---

## 6. Typed Output Contract (`stacks/apps/outputs.py`)

`stacks/apps` exports **only** non-sensitive `stack_data` (zero `stack_secrets`, as all credentials are materialized directly as Kubernetes Secrets):

```python
class AppsStackOutput(TypedDict):
    env: str                 # "staging" | "sandbox" | "prod"
    cluster_boundary: str    # e.g. "staging" (Topology A) or "non-prod" (Topology B)
    namespace: str           # e.g. "docia-staging"
    api_url: str             # https://<api_hostname> (staging: https://scw.staging.api.document-ia.beta.gouv.fr)
```

---

## 7. Operational Runbooks

### 7.1 Initial Deployment (`staging`, `sandbox`, `prod`)
1. Ensure Layers 0 → 3 (`base`, `network`, `analytics`, `postgres_analytics`, `data`, `cluster`) are deployed for the target environment.
2. Push all 4 core OCI images (`document-ia-api`, `document-ia-worker`, `document-ia-remove-ppi`, `document-ia-replicate-analytics`) with tag `apps:app_image_version` (e.g. `v1.1.1`) to `rg.fr-par.scw.cloud/registry-documentia-shared`.
3. **(`prod` mandatory — `SEC-10`)** Resolve and populate the 4 `apps:*_image_digest` keys in `stacks/apps/Pulumi.prod.yaml` before running `make preview stack=apps env=prod` (otherwise Pulumi fails closed at plan-time):
   ```bash
   make resolve-app-digests version=<tag>
   # Paste the 4 `apps:*_image_digest` keys into stacks/apps/Pulumi.prod.yaml
   # (or run the printed `pulumi -C stacks/apps config set --stack prod ...` commands)
   ```
4. Configure all encrypted secrets in `stacks/apps/Pulumi.<env>.yaml` following [Section 3](#3-secret-generation--encryption-guide-pulumi-config-set---secret).
5. Configure the target domain when ready (e.g. future `*.numerique.gouv.fr` domain):
   ```bash
   pulumi -C stacks/apps config set --stack <env> apps:base_domain "<target-domain>"
   # Or override API hostname individually:
   # pulumi -C stacks/apps config set --stack <env> apps:api_hostname "scw.staging.api.document-ia.beta.gouv.fr"
   # Or deploy workloads before DNS cutover without Ingress:
   # pulumi -C stacks/apps config set --stack <env> apps:ingress_enabled false
   ```
6. Validate and deploy:
   ```bash
   make check && make gitleaks
   make preview stack=apps env=<env>
   make up stack=apps env=<env>
   ```

### 7.2 Upgrading Application Images & Immutable Digest Pinning (`SEC-10`)
All 4 core workloads (`document-ia-api`, `document-ia-worker`, `document-ia-remove-ppi`, `document-ia-replicate-analytics`) share `apps:app_image_version` and support immutable `@sha256:...` digest pinning via:
- `apps:api_image_digest`
- `apps:worker_image_digest`
- `apps:remove_ppi_image_digest`
- `apps:replicate_analytics_image_digest`

**Security policy (fail-closed, `SEC-10`)**:
- **`prod` (`ctx.is_prod=True`)**: All 4 `*_image_digest` keys are **mandatory** (`^sha256:[0-9a-f]{64}$`, all-zero placeholder `sha256:000...` rejected). Every workload image resolves to `<registry>/<image>:<app_image_version>@sha256:<64hex>`. Explicit `*_image` overrides (`apps:api_image`, etc.) are **forbidden** in `prod` to guarantee a single auditable source of truth in `registry-documentia-shared`.
- **`staging` / `sandbox` (`ctx.is_prod=False`)**: `*_image_digest` keys remain optional (validated and appended as `@sha256:...` whenever provided). Explicit `*_image` overrides remain permitted for targeted rollouts (with an explicit tag `!= latest` or `@sha256:...`, non-placeholder), but **`apps:<workload>_image` and `apps:<workload>_image_digest` are strictly mutually exclusive** for the same workload (`validate_apps_config` and `resolve_workload_image` raise `ValueError` if both are set — remove any `apps:*_image` override before switching a workload to `apps:*_image_digest`). Tag `:latest` is always rejected at plan-time.

**Resolving digests for a release tag** (read-only helper using `skopeo inspect --override-os linux --override-arch amd64` with an ephemeral `chmod 600` authfile inside `nix develop`):
```bash
# Print ready-to-paste YAML block and `pulumi config set` commands for the 4 workloads
make resolve-app-digests version=v1.1.1
```

> [!IMPORTANT]
> **Deployment Ordering Prerequisite (`initContainer: migrate`)**: Before applying `make up stack=apps env=prod`, ensure the target `prod` image release includes [etalab-ia/document-ia#326](https://github.com/etalab-ia/document-ia/pull/326) providing `python -m document_ia_infra.data.migrate` (otherwise the `migrate` `initContainer` will fail with `ModuleNotFoundError`).

**Full `prod` upgrade procedure (`SEC-10`)**:
```bash
# 1. Resolve immutable linux/amd64 digests from registry-documentia-shared
make resolve-app-digests version=vX.Y.Z

# 2. Update the 5 keys (apps:app_image_version + 4 apps:*_image_digest) in stacks/apps/Pulumi.prod.yaml
#    (or run the printed `pulumi -C stacks/apps config set --stack prod ...` commands):
pulumi -C stacks/apps config set --stack prod apps:app_image_version "vX.Y.Z"
pulumi -C stacks/apps config set --stack prod apps:api_image_digest "sha256:<api-digest>"
pulumi -C stacks/apps config set --stack prod apps:worker_image_digest "sha256:<worker-digest>"
pulumi -C stacks/apps config set --stack prod apps:remove_ppi_image_digest "sha256:<remove-ppi-digest>"
pulumi -C stacks/apps config set --stack prod apps:replicate_analytics_image_digest "sha256:<replicate-analytics-digest>"

# 3. Preview and deploy (or commit to main before publishing the vX.Y.Z GitHub Release)
make preview stack=apps env=prod
make up stack=apps env=prod
```

In `staging` / `sandbox`, upgrading without digest pinning remains a single version bump:
```bash
pulumi -C stacks/apps config set --stack staging apps:app_image_version "v1.1.1"
make up stack=apps env=staging
```

### 7.3 Zero-Downtime Secret Rotation
Updating any secret via `pulumi -C stacks/apps config set --stack <env> --secret apps:<key>` automatically updates the SHA-256 annotation `docia.beta.gouv.fr/secret-checksum` (or `docia.beta.gouv.fr/redis-ca-checksum`, `docia.beta.gouv.fr/pg-main-ca-checksum`, and `docia.beta.gouv.fr/pg-analytics-ca-checksum` when the corresponding Redis or PostgreSQL CA rotates) on the affected `PodTemplateSpec`s during `make up stack=apps env=<env>`, triggering a clean Kubernetes rolling update without exposing secret values in annotations.

### 7.4 Live E2E Smoke Tests (Post-Deploy Gate)
```bash
# 1. Extract kubeconfig (chmod 600, isolated runtime dir)
scripts/kubeconfig.sh staging
export KUBECONFIG="${TMPDIR:-/tmp}/docia-kubeconfig-staging.yaml"

# 2. Check TLS certificate, Traefik TLSOption/Middleware, pods, initContainer migrate logs, NetworkPolicies & KEDA ScaledObject
kubectl -n docia-staging get certificate,ingress,tlsoption,middleware,pods,networkpolicy,ciliumnetworkpolicy,scaledobject,cronjob
kubectl -n docia-staging logs deploy/document-ia-api -c migrate
kubectl -n docia-staging describe scaledobject document-ia-worker-scaler

# 3. API health & security headers check
curl -fsS https://scw.staging.api.document-ia.beta.gouv.fr/api/v1/health
curl -sI https://scw.staging.api.document-ia.beta.gouv.fr/api/v1/health | grep -iE 'strict-transport-security|x-content-type-options|x-frame-options|referrer-policy'

# 4. Manual CronJob smoke tests
kubectl -n docia-staging create job --from=cronjob/remove-ppi smoke-remove-ppi
kubectl -n docia-staging create job --from=cronjob/replicate-analytics smoke-replicate-analytics
kubectl -n docia-staging wait --for=condition=complete --timeout=300s job/smoke-remove-ppi job/smoke-replicate-analytics

# 5. (`prod` — SEC-10) Confirm 100 % of application containers run immutable @sha256: digests
kubectl get deploy,cronjob -n docia-prod -o jsonpath='{..image}' | tr ' ' '\n'

# 6. Idempotence check (must show 0 diff) & kubeconfig cleanup
make preview stack=apps env=staging
rm -f "${KUBECONFIG}"
```
