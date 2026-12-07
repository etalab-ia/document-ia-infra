# Layer 4 — `stacks/apps` (`staging`, `sandbox`, `prod`) Technical Reference

This document specifies the architecture, security invariants, least-privilege role-scoped Kubernetes Secrets, environment variable matrices, Cilium/Kubernetes `NetworkPolicy` isolation, KEDA autoscaling, secret generation & encryption procedures (`pulumi config set --secret`), and operational runbooks for **`stacks/apps`**, the **Layer 4** per-environment application workloads stack of **Document IA** on Scaleway Kapsule.

---

## 1. Scope, Topology Support & Position in the Stack DAG

`stacks/apps` is **always instantiated per environment** (`staging`, `sandbox`, `prod`) in both **Topology A** (3 symmetric clusters) and **Topology B** (shared `non-prod` + dedicated `prod`), strictly rejecting `env="shared"`.

It deploys the complete Document IA application runtime into the environment's isolated Kubernetes namespace (`docia-<env>`) provisioned by `stacks/cluster`:

1. **6 Role-Scoped Kubernetes Secrets + Private Registry Pull Secret** (`stacks/apps/secrets.py`): strictly compartmentalized per workload (`docia-api-secret`, `docia-worker-secret`, `docia-evals-secret`, `docia-cron-ppi-secret`, `docia-cron-analytics-secret`, `docia-keda-redis-secret`) plus `docia-registry-pull-secret` (`kubernetes.io/dockerconfigjson` targeting `BaseStackOutput.registry_endpoint`). Zero monolithic secret, zero plaintext credentials in Pod `env:` specs, and automatic SHA-256 rollout checksum annotations (`docia.beta.gouv.fr/secret-checksum`) on every `PodTemplateSpec`.
2. **Cilium / Kubernetes `NetworkPolicy` Defense-in-Depth** (`stacks/apps/network_policies.py`): namespace-wide `default-deny-all` (Ingress + Egress), `allow-coredns-egress` (UDP/TCP `:53` to `kube-system/kube-dns`), `allow-cert-manager-http01-solver` (Ingress TCP `:8089` from Traefik pods to ephemeral `acme.cert-manager.io/http01-solver: "true"` pods when `ingress_enabled=true`), and 5 dedicated per-role policies (`api`, `worker`, `evals`, `cron-ppi`, `cron-analytics`) with `/32`-pinned private data store egress and explicit private CIDR exclusions (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10`, `169.254.0.0/16`) on public `:443` egress. All `Deployment`, `CronJob`, and `Ingress` resources explicitly `depends_on` their respective `NetworkPolicy` objects so no pod starts unfiltered.
3. **Hardened Non-Root Workloads** (`stacks/apps/workloads.py`): UID/GID `10001:10001`, `runAsNonRoot: true`, `seccompProfile: RuntimeDefault`, `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]`, `automountServiceAccountToken: false`:
   - **`document-ia-api`**: FastAPI (`:8000`, `api-system` pool, `1` replica at launch with `WEB_CONCURRENCY=1` and `AUTO_MIGRATE=true`, generous `startupProbe` + `/api/v1/health` probes, zero access to `pg-analytics`).
   - **`document-ia-worker`**: AI/OCR/LLM Redis Streams consumer (`workers` pool with `workload=worker:NoSchedule` toleration, `2Gi` request / `3Gi` limit, `terminationGracePeriodSeconds: 180` aligned with `WORKER_DRAIN_TIMEOUT_S=150.0` / `WORKER_SHUTDOWN_TIMEOUT_S=170.0`, `ignore_changes=["spec.replicas"]` for KEDA).
   - **`document-ia-evals`** (**`prod` only by default**): Streamlit evaluation console (`:8501`, `api-system` pool, ProConnect OIDC, zero database access). Enabled exclusively in `prod` (`apps:evals_enabled: "true"`) and disabled by default in `staging` and `sandbox` (`apps:evals_enabled: "false"` — zero pod, zero ProConnect secret required, zero `console.*` Ingress route).
4. **KEDA Event-Driven Autoscaling** (`stacks/apps/keda.py`): `TriggerAuthentication` (`docia-keda-redis-auth` with TLS `ca`, `username`, `password`) and `ScaledObject` (`document-ia-worker-scaler` on `redis-streams`, `enableTLS: "true"`, `lagCount: "10"`, unified `EVENT_CONSUMER_GROUP`, HPA `scaleUp` `+1/120s` & `scaleDown` `300s` stabilization + `-1/300s`).
5. **2 Native Kubernetes `CronJob`s** (`stacks/apps/cronjobs.py`):
   - **`remove-ppi`** (`0 3 * * *` `Etc/UTC`, lightweight `document-ia-remove-ppi` image, GDPR 7-day PII purge on `pg-main` only).
   - **`replicate-analytics`** (`0 5 * * *` `Etc/UTC`, lightweight `document-ia-replicate-analytics` image, incremental anonymized replication from `pg-main` to `pg-analytics` schema `data_<env>`).
   - *Note*: **`dbt-transform`** (`docia-cron-dbt-secret`, `netpol-cron-dbt-transform`, `30 5 * * *` `CronJob`) is intentionally isolated from this initial Layer 4 rollout and tracked in [etalab-ia/document-ia-infra#28](https://github.com/etalab-ia/document-ia-infra/issues/28) pending publication of the `docia-dbt` image.
6. **Automated HTTPS-Only Ingress (Traefik + `cert-manager`)** (`stacks/apps/ingress.py`): `networking.v1.Ingress` (`docia-ingress`, toggleable via `apps:ingress_enabled`) targeting Traefik (`ingressClassName: traefik`) and `cert-manager` (`letsencrypt-prod`) with explicit annotations `traefik.ingress.kubernetes.io/router.entrypoints: "websecure"` and `traefik.ingress.kubernetes.io/router.tls: "true"` (ensuring HTTP `:80` traffic always hits Traefik's `priority: 1` permanent 301 redirect without exposing cleartext API/Console routes, while ACME HTTP-01 solvers remain reachable on `web`). Traefik negotiates TLS 1.3 (with TLS 1.2 default compatibility fallback unless a stricter `TLSOption` CRD is applied). Supports `api.<env>.<base_domain>` / `console.<env>.<base_domain>` (prod: `api.<base_domain>` / `console.<base_domain>`) plus explicit `api_hostname` / `console_hostname` overrides ready for `*.numerique.gouv.fr` domains.

### Upstream Stack Dependencies

```mermaid
flowchart TB
    subgraph UP["Upstream Stacks (Read-Only StackReferences)"]
        BASE["stacks/base (shared)<br/>registry_endpoint, cockpit_loki_url"]
        NET["stacks/network (network_env)<br/>secret: cockpit_loki_token"]
        PG_ANA["stacks/postgres_analytics (shared)<br/>secret: env_db_passwords[env]"]
        DATA["stacks/data (ctx.env)<br/>s3_*, pg_main_*, redis_*, analytics_db_*<br/>secrets: s3/pg/redis creds + redis_ca_cert"]
        CLU["stacks/cluster (cluster_env)<br/>namespaces[env], ingress_class_name, issuer<br/>secret: kubeconfig"]
        CFG["stacks/apps/Pulumi.&lt;env&gt;.yaml<br/>Encrypted secrets (pulumi config set --secret)"]
    end

    KPROV["k8s.Provider<br/>(secret kubeconfig)"]

    subgraph NS["Namespace docia-&lt;env&gt;"]
        SECS["6 Role-Scoped Secrets + docia-registry-pull-secret<br/>(SHA-256 rollout checksum per workload)"]
        NP["Cilium / K8s NetworkPolicies<br/>default-deny-all · allow-coredns · 5 role policies"]
        API["Deployment + Service<br/>document-ia-api (:8000 · api-system)"]
        WRK["Deployment<br/>document-ia-worker (180s grace · workers)"]
        KEDA["KEDA TriggerAuth (TLS+CA)<br/>+ ScaledObject (lagCount=10)"]
        EVL["Deployment + Service<br/>document-ia-evals (:8501 · api-system)"]
        CRONS["CronJobs (Etc/UTC · Forbid)<br/>remove-ppi (03:00) · replicate-analytics (05:00)"]
        ING["Ingress 'docia-ingress'<br/>Traefik + cert-manager TLS 1.3"]
    end

    OUT[["Export stack_data: AppsStackOutput<br/>(env, cluster_boundary, namespace, api_url, console_url)"]]

    UP --> KPROV
    KPROV --> SECS & NP
    SECS & NP --> API & WRK & EVL & CRONS
    WRK & SECS --> KEDA
    API & EVL --> ING
    ING & KEDA & CRONS --> OUT
```

---

## 2. Role-Scoped Kubernetes Secrets Matrix (`stacks/apps/secrets.py`)

Every secret is enforced declaratively at build time via `SECRET_ALLOWED_KEYS` and `SECRET_FORBIDDEN_KEYS` (fail-closed if any unexpected or forbidden key is ever injected). All secret payloads are wrapped in `pulumi.Output.secret(...)` and mounted exclusively via `envFrom: secretRef` (plus a read-only `ca.crt` volume mount for Redis TLS). Plaintext credential keys are rejected at build time if passed in `container.env`.

| Kubernetes `core.v1.Secret` | Mounted Exclusively By | Allowed Keys (Least Privilege) | Explicitly Excluded (Enforced & Unit-Tested) |
|---|---|---|---|
| `docia-api-secret` | `document-ia-api` | `POSTGRESQL_URL` (`docia_<env>_api`), `REDIS_URL` (`rediss://...`), `redis-ca.crt`, `S3_ACCESS_KEY_ID`, `S3_SECRET_ACCESS_KEY`, `API_KEY_PEPPER_HASH`, `API_KEY_PEPPER_CHK`, `WEBHOOK_SECRET_ENCRYPTION_KEY`, `DOCUMENT_IA_API_KEY`, `LOKI_BEARER_TOKEN` | `ANALYTICS_POSTGRESQL_URL`, `OPENAI_API_KEY`, `PROCONNECT_CLIENT_SECRET`, `PROCONNECT_COOKIE_SECRET`, `DBT_PG_PASSWORD` |
| `docia-worker-secret` | `document-ia-worker` | `POSTGRESQL_URL` (`docia_<env>_worker`), `REDIS_URL` (`rediss://...`), `redis-ca.crt`, `S3_ACCESS_KEY_ID`, `S3_SECRET_ACCESS_KEY`, `OPENAI_API_KEY`, `WEBHOOK_SECRET_ENCRYPTION_KEY` *(see note below)*, `LOKI_BEARER_TOKEN` | `API_KEY_PEPPER_HASH`, `API_KEY_PEPPER_CHK`, `DOCUMENT_IA_API_KEY`, `PROCONNECT_CLIENT_SECRET`, `PROCONNECT_COOKIE_SECRET`, `ANALYTICS_POSTGRESQL_URL`, `DBT_PG_PASSWORD` |
| `docia-evals-secret` *(when `evals_enabled=true`)* | `document-ia-evals` | `PROCONNECT_CLIENT_SECRET`, `PROCONNECT_COOKIE_SECRET`, `DOCUMENT_IA_API_KEY`, `LOKI_BEARER_TOKEN` | `POSTGRESQL_URL`, `ANALYTICS_POSTGRESQL_URL`, `REDIS_URL`, `redis-ca.crt`, `S3_ACCESS_KEY_ID`, `S3_SECRET_ACCESS_KEY`, `OPENAI_API_KEY`, `API_KEY_PEPPER_HASH`, `API_KEY_PEPPER_CHK`, `WEBHOOK_SECRET_ENCRYPTION_KEY`, `DBT_PG_PASSWORD` |
| `docia-cron-ppi-secret` | `remove-ppi` CronJob | `POSTGRESQL_URL` (`docia_<env>_worker`), `LOKI_BEARER_TOKEN` | `REDIS_URL`, `redis-ca.crt`, `S3_*`, `ANALYTICS_POSTGRESQL_URL`, `OPENAI_API_KEY`, `API_KEY_PEPPER_*`, `WEBHOOK_SECRET_ENCRYPTION_KEY`, `DOCUMENT_IA_API_KEY`, `PROCONNECT_*`, `DBT_PG_PASSWORD` |
| `docia-cron-analytics-secret` | `replicate-analytics` CronJob | `POSTGRESQL_URL` (`docia_<env>_worker`), `ANALYTICS_POSTGRESQL_URL` (`docia_<env>_analytics`), `LOKI_BEARER_TOKEN` | `REDIS_URL`, `redis-ca.crt`, `S3_*`, `OPENAI_API_KEY`, `API_KEY_PEPPER_*`, `WEBHOOK_SECRET_ENCRYPTION_KEY`, `DOCUMENT_IA_API_KEY`, `PROCONNECT_*`, `DBT_PG_PASSWORD` |
| `docia-keda-redis-secret` | KEDA `TriggerAuthentication` (`docia-keda-redis-auth`) | `username`, `password`, `ca` (`DataStackSecrets.redis_ca_cert`) | All DBs, S3, OpenAI, ProConnect, Peppers, Webhook, API Key, Loki |
| `docia-registry-pull-secret` | `imagePullSecrets` on all Pods & CronJobs | `.dockerconfigjson` (`type: kubernetes.io/dockerconfigjson`) | N/A |

> [!NOTE]
> **Runtime Architectural Notes (Aligned with `document-ia` Codebase Audit)**
> 1. **`WEBHOOK_SECRET_ENCRYPTION_KEY` in `docia-worker-secret`**: In `document-ia-worker` (`workflow_manager.py`), finishing a workflow calls `WebHookRepository.list_webhooks_by_organization()`, which decrypts `encrypted_headers` via `webhook_encryption_service.decrypt_headers()`. Including `WEBHOOK_SECRET_ENCRYPTION_KEY` in `docia-worker-secret` is therefore required at runtime until `document-ia` introduces a header-free webhook ID lookup query.
> 2. **Zero `PG_ANALYTICS` access on `document-ia-api`**: `document-ia-api` strictly excludes `ANALYTICS_POSTGRESQL_URL` and has no network path to `<analytics_db_private_host>/32:5432`. Analytics schema (`data_<env>`) Alembic migration ownership is moving into `replicate-analytics` in `document-ia` so each CronJob owns its own destination database.
> 3. **Redis TLS with Scaleway Per-Cluster CA**: Both `docia-api-secret` and `docia-worker-secret` store `redis-ca.crt`, mounted read-only at `/etc/ssl/redis/ca.crt`, and build `REDIS_URL` with percent-encoded credentials as:
>    `rediss://<username>:<password>@<redis_private_host>:<redis_port>/0?ssl_ca_certs=/etc/ssl/redis/ca.crt&ssl_cert_reqs=required&ssl_check_hostname=false`.
> 4. **PostgreSQL SSL (`POSTGRES_SSL_MODE`)**: Left unset by default (`apps:pg_ssl_mode` omitted) because `document-ia`'s `DatabaseSettings.get_ssl_context()` enables `ssl.CERT_REQUIRED` against the Mozilla CA bundle whenever `POSTGRES_SSL_MODE` is `prefer`/`require`, which fails against Scaleway RDB's private CA. Traffic remains strictly confined to the isolated RFC 1918 Private Network. Once RDB CA certificates are exported and mounted, `apps:pg_ssl_mode` can be enabled per environment (`allow` / `prefer` / `require` / `verify-ca` / `verify-full`; `disable` is strictly forbidden at plan-time).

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
- **Used by**: `document-ia-api` (initial Alembic seed of `Document IA Default Organization`) and `document-ia-evals` (internal API calls).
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

#### 6. ProConnect OIDC Credentials (`prod` Only — Required when `apps:evals_enabled = "true"`)
- **Used by**: `document-ia-evals` (`docia-evals-secret` + non-secret `PROCONNECT_CLIENT_ID`).
- **Keys (`Pulumi.prod.yaml` only — omitted from `staging`/`sandbox`)**:
  1. `apps:proconnect_metadata_url` *(non-secret, pre-configured in `Pulumi.prod.yaml`)*: `https://auth.agentconnect.gouv.fr/api/v2/.well-known/openid-configuration`.
  2. `apps:proconnect_scopes` *(non-secret, pre-configured in `Pulumi.prod.yaml`)*: `openid email profile`.
  3. `apps:proconnect_client_id` *(non-secret)*: OIDC Client ID registered in ProConnect (`auth.agentconnect.gouv.fr`).
  4. `apps:proconnect_client_secret` *(secret)*: OIDC Client Secret issued by ProConnect.
  5. `apps:proconnect_cookie_secret` *(secret)*: High-entropy random key (64 hex chars / 256-bit) signing Streamlit OIDC session cookies across pod restarts.
- **How to generate & configure**:
  ```bash
  # 1) Client ID (non-secret)
  pulumi -C stacks/apps config set --stack <env> apps:proconnect_client_id "<PROCONNECT_CLIENT_ID>"

  # 2) Client Secret (encrypted)
  pulumi -C stacks/apps config set --stack <env> --secret apps:proconnect_client_secret

  # 3) Cookie Secret (256-bit random hex, generated and piped directly into Pulumi config)
  python3 -c 'import secrets; print(secrets.token_hex(32))' \
    | pulumi -C stacks/apps config set --stack <env> --secret apps:proconnect_cookie_secret
  ```
- *Note*: Because `apps:evals_enabled` defaults to `"false"` in `staging` and `sandbox`, **ProConnect credentials are NOT required for non-prod deployments**. They are required only in `prod` (or if you explicitly enable `apps:evals_enabled="true"` in a non-prod environment to test an OIDC change).

### Summary Table of `stacks/apps/Pulumi.<env>.yaml` Secrets

| Pulumi Config Key | Encrypted (`--secret`) | Required When | Validation Guardrail (`config.py`) |
|---|---|---|---|
| `apps:api_key_pepper_hash` | Yes | Always | `>= 32` chars, rejects default `default_pepper_hash_value` |
| `apps:api_key_pepper_chk` | Yes | Always | `>= 32` chars, rejects default `default_pepper_chk_value`, strictly `!= api_key_pepper_hash` |
| `apps:document_ia_api_key` | Yes | Always | Strict `dia_<env>_<1\|2>_<prefix>_<body>_<chk>` matching `ctx.env` |
| `apps:webhook_secret_encryption_key` | Yes | Always | Valid 44-char URL-safe Base64 Fernet key decoding to 32 bytes |
| `apps:openai_api_key` | Yes | Always | Non-empty |
| `apps:registry_pull_password` | Yes | Always | Non-empty (paired with `apps:registry_pull_username`, default `"nologin"`) |
| `apps:proconnect_client_id` | No | `prod` (`evals_enabled=true`) | Non-empty |
| `apps:proconnect_client_secret` | Yes | `prod` (`evals_enabled=true`) | Non-empty |
| `apps:proconnect_cookie_secret` | Yes | `prod` (`evals_enabled=true`) | Non-empty, `>= 32` chars |

---

## 4. Per-Workload Non-Sensitive Environment Variables Matrix

Obsolete Scalingo buildpack variables (`PROJECT_DIR`, `UV_NO_EDITABLE`, `PIP_NO_CACHE_DIR`, `POETRY_*`) are intentionally excluded (runtime dependencies are baked into the Nix `FROM scratch` OCI images).

| Workload | Non-Sensitive `env:` Variables | Key Design Decisions |
|---|---|---|
| **`document-ia-api`** | `APP_ENV`, `HOST=0.0.0.0`, `PORT=8000`, `BASE_URL` (`apps:base_url`, fallback `https://<api_host>`), `WEB_CONCURRENCY=1`, `AUTO_MIGRATE=true`, `API_KEY_VERSION=2`, `API_KEY_ALLOW_V1=false` (`apps:api_key_allow_v1`), `MAX_FILE_SIZE=26214400`, `FILE_ALLOW_INSECURE_HTTP=false`, `FILE_ALLOW_LOCAL_NETWORK=false`, `RATE_LIMIT_REQUESTS_PER_MINUTE`, `RATE_LIMIT_REQUESTS_PER_DAY`, `SYNC_EXECUTION_TIMEOUT_SECONDS=30`, `SYNC_EXECUTION_MAX_WAIT_SECONDS=60`, `SYNC_EXECUTION_POLL_INTERVAL_MS=250`, `PUBLISH_RETRY_AFTER_SECONDS=5`, `PUBLISH_TIMEOUT_SECONDS=5.0`, `IDEMPOTENCY_KEY_TTL_SECONDS=43200`, `IDEMPOTENCY_LOCK_TTL_SECONDS=60`, `EVENT_STREAM_NAME=event_stream`, `EVENT_CONSUMER_GROUP`, `WEBHOOK_STREAM_NAME=webhook_stream`, `WEBHOOK_CONSUMER_GROUP=webhook_consumer`, `S3_ENDPOINT_URL`, `S3_BUCKET_NAME`, `S3_REGION_NAME`, `S3_USE_SSL=true`, `LOKI_URL`, `LOKI_LOGGING_ENABLED=true` *(+ optional `POSTGRES_SSL_MODE`)* | `WEB_CONCURRENCY=1` and `api_replicas=1` prevent concurrent Alembic DDL race conditions at boot while `AUTO_MIGRATE=true`. |
| **`document-ia-worker`** | `APP_ENV`, `REDIS_WORKER_NUMBER=10`, `WORKER_DB_MAX_CONNECTIONS=5`, `WORKER_DRAIN_TIMEOUT_S` (`apps:worker_drain_timeout_s`, default `150.0`), `WORKER_SHUTDOWN_TIMEOUT_S` (`apps:worker_shutdown_timeout_s`, default `170.0`), `EVENT_STREAM_NAME=event_stream`, `EVENT_CONSUMER_GROUP`, `WEBHOOK_STREAM_NAME=webhook_stream`, `EVENT_STREAM_RECLAIM_IDLE_MS=90000`, `STREAM_MAINTENANCE_ENABLED=true`, `STREAM_MAINTENANCE_INTERVAL_SECONDS=60.0`, `OPENAI_BASE_URL`, `OPENAI_TIMEOUT=30`, `OPENAI_MAX_RETRIES=1`, `LIGHT_ON_OCR_PARALLEL_CALLS=3`, `QRDET_MODEL_SIZE` (`apps:qrdet_model_size`, default `s`), `YOLO_OFFLINE=true`, `YOLO_CONFIG_DIR=/tmp/Ultralytics`, `MALLOC_ARENA_MAX=2`, `OMP_NUM_THREADS=1`, `OMP_THREAD_LIMIT=1`, `MKL_NUM_THREADS=1`, `OPENBLAS_NUM_THREADS=1`, `NUMEXPR_NUM_THREADS=1`, `VECLIB_MAXIMUM_THREADS=1`, `OPENCV_FOR_THREADS_NUM=1`, `TWO_D_DOC_CRL_REFRESH_ENABLED=true`, `MAX_FILE_SIZE=26214400`, `FILE_ALLOW_INSECURE_HTTP=false`, `FILE_ALLOW_LOCAL_NETWORK=false`, `S3_ENDPOINT_URL`, `S3_BUCKET_NAME`, `S3_REGION_NAME`, `S3_USE_SSL=true`, `LOKI_URL`, `LOKI_LOGGING_ENABLED=true` *(+ optional `POSTGRES_SSL_MODE`)* | Does **not** override `TESSDATA_PREFIX` so the Nix Dockerfile path (`/app/document-ia-worker/.models/tessdata`) stays intact for SHA-256 model verification. Drain/shutdown timeouts (`150s`/`170s`) fit strictly inside `terminationGracePeriodSeconds: 180`. |
| **`document-ia-evals`** | `APP_ENV`, `PORT=8501`, `CONTAINER=true`, `AUTH_BYPASS_LOCAL=false`, `STREAMLIT_SERVER_ENABLE_STATIC_SERVING=true`, `ALLOW_INSECURE_REQUESTS=false`, `DOCUMENT_IA_BASE_URL=http://document-ia-api:8000/`, `PROCONNECT_CLIENT_ID`, `PROCONNECT_METADATA_URL`, `PROCONNECT_REDIRECT_URI=https://<console_host>/oauth2callback`, `PROCONNECT_SCOPES`, `LOKI_URL`, `LOKI_LOGGING_ENABLED=true` | Overrides `command` to skip `alembic upgrade head` (zero DB access). Mounts `emptyDir` on `/tmp`, `/app/document-ia-evals/.streamlit`, and `/app/document-ia-evals/src/document_ia_evals/static/review-pdfs`; `STREAMLIT_SERVER_ENABLE_STATIC_SERVING=true` preserves static PDF preview serving under `readOnlyRootFilesystem: true`. |
| **`remove-ppi` CronJob** | `APP_ENV`, `EVENT_STORE_PPI_RETENTION_DAYS=7`, `EVENT_STORE_PPI_BATCH_SIZE=1000`, `LOKI_URL`, `LOKI_LOGGING_ENABLED=true` *(+ optional `POSTGRES_SSL_MODE`)* | Strictly scoped to GDPR 7-day PII anonymization (`document-ia-remove-ppi` lightweight image, no AI weights). |
| **`replicate-analytics` CronJob** | `APP_ENV`, `ANALYTICS_POSTGRES_SCHEMA=data_<env>`, `ANALYTICS_EVENT_BATCH_SIZE=2000`, `LOKI_URL`, `LOKI_LOGGING_ENABLED=true` *(+ optional `POSTGRES_SSL_MODE` & `ANALYTICS_POSTGRES_SSL_MODE`)* | Strictly scoped to anonymized replication (`document-ia-replicate-analytics` lightweight image); `ANALYTICS_POSTGRES_SCHEMA` comes directly from `DataStackOutput.analytics_db_schema` (`data_<env>`). |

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

    subgraph NS["Namespace docia-&lt;env&gt; (default-deny-all Ingress &amp; Egress)"]
        API["document-ia-api (:8000)"]
        WRK["document-ia-worker"]
        EVL["document-ia-evals (:8501)"]
        PPI["CronJob: remove-ppi"]
        ANA["CronJob: replicate-analytics"]
    end

    TRAEFIK -->|":8000"| API
    TRAEFIK -->|":8501"| EVL
    EVL -->|":8000"| API

    API & WRK & PPI & ANA -->|":5432"| PG_MAIN
    API & WRK -->|":6379"| REDIS
    ANA -->|":5432"| PG_ANA
    API & WRK & EVL & PPI & ANA -->|":443"| PUB
    API & WRK & EVL & PPI & ANA -.->|":53"| DNS
```

- **Anti-SSRF Dual Layer on `document-ia-worker`**:
  1. Application layer (`SafeAsyncHTTPTransport`): blocks RFC 1918, CGNAT, Link-Local, loopback, and DNS rebinding for user-supplied `file_url`.
  2. Kernel/CNI layer (`netpol-document-ia-worker`): allows private egress **exclusively** to `<pg_main_private_host>/32:5432` and `<redis_private_host>/32:6379`, and excludes `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10`, and `169.254.0.0/16` from `:443` egress. Zero ingress rules.
- **Analytics Isolation**: `<analytics_db_private_host>/32:5432` is permitted **only** on `netpol-cron-replicate-analytics` (until `dbt-transform` is added in #28).
- **Traefik Pod-Scoped Ingress & ACME HTTP-01 Solver**: Ingress rules from Traefik match both `namespaceSelector: {kubernetes.io/metadata.name: traefik}` and `podSelector: {app.kubernetes.io/name: traefik}`. When `ingress_enabled=true`, `allow-cert-manager-http01-solver` permits TCP `:8089` Ingress from Traefik exclusively to ephemeral `cert-manager` solver pods (`acme.cert-manager.io/http01-solver: "true"`).

### 5.2 KEDA Scaling Profile & Environment Sizing

| Parameter | `staging` | `sandbox` | `prod` |
|---|---|---|---|
| `apps:network_env` / `apps:cluster_env` | `staging` / `staging` | `sandbox` / `sandbox` | `prod` / `prod` |
| `apps:app_image_version` | `v1.0.0` | `v1.0.0` | `v1.0.0` |
| `apps:evals_enabled` (Console `document-ia-evals`) | **`false`** *(disabled)* | **`false`** *(disabled)* | **`true`** *(prod only)* |
| `apps:event_consumer_group` | `document-ia-worker-workflow` | `document-ia-worker-workflow` | `document-ia-worker-workflow` |
| `apps:api_replicas` / `web_concurrency` | `1` / `1` | `1` / `1` | **`1`** *(launch constraint §4.6)* / `1` |
| `apps:rate_limit_requests_per_minute` / `_day` | `100` / `1000` | `100` / `1000` | `300` / `5000` |
| `apps:keda_min_replicas` / `keda_max_replicas` | `1` / `3` | `1` / `3` | **`2`** *(enforced)* / `5` |
| KEDA `lagCount` / `pollingInterval` / `enableTLS` | `"10"` / `30` / `"true"` | `"10"` / `30` / `"true"` | `"10"` / `30` / `"true"` |
| HPA `scaleUp` / `scaleDown` | `30s` + `+1/120s` · `300s` + `-1/300s` | `30s` + `+1/120s` · `300s` + `-1/300s` | `30s` + `+1/120s` · `300s` + `-1/300s` |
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
    api_url: str             # https://api.<env>.<base_domain> (prod: https://api.<base_domain>)
    console_url: str         # https://console.<base_domain> in prod ("" in staging/sandbox where evals_enabled=False)
```

---

## 7. Operational Runbooks

### 7.1 Initial Deployment (`staging`, `sandbox`, `prod`)
1. Ensure Layers 0 → 3 (`base`, `network`, `analytics`, `postgres_analytics`, `data`, `cluster`) are deployed for the target environment.
2. Push all 5 OCI images (`document-ia-api`, `document-ia-worker`, `document-ia-evals`, `document-ia-remove-ppi`, `document-ia-replicate-analytics`) with tag `apps:app_image_version` (e.g. `v1.0.0`) to `rg.fr-par.scw.cloud/registry-documentia-shared`.
3. Configure all encrypted secrets in `stacks/apps/Pulumi.<env>.yaml` following [Section 3](#3-secret-generation--encryption-guide-pulumi-config-set---secret).
4. Configure the target domain when ready (e.g. future `*.numerique.gouv.fr` domain):
   ```bash
   pulumi -C stacks/apps config set --stack <env> apps:base_domain "<target-domain>"
   # Or override hostnames individually:
   # pulumi -C stacks/apps config set --stack <env> apps:api_hostname "api.staging.<target-domain>"
   # pulumi -C stacks/apps config set --stack <env> apps:console_hostname "console.staging.<target-domain>"
   # Or deploy workloads before DNS cutover without Ingress:
   # pulumi -C stacks/apps config set --stack <env> apps:ingress_enabled false
   ```
5. Validate and deploy:
   ```bash
   make check && make gitleaks
   make preview stack=apps env=<env>
   make up stack=apps env=<env>
   ```

### 7.2 Upgrading Application Images (Single Version Bump)
Because all 5 images share `apps:app_image_version`, upgrading an environment is a single configuration update:
```bash
pulumi -C stacks/apps config set --stack staging apps:app_image_version "v1.1.0"
make up stack=apps env=staging
```
For targeted rollouts or immutable digest pinning on a single workload, set an explicit override (`apps:api_image`, `apps:worker_image`, `apps:evals_image`, `apps:remove_ppi_image`, `apps:replicate_analytics_image`) with a full OCI reference (`rg.fr-par.scw.cloud/registry-documentia-shared/document-ia-api@sha256:...`). Tag `:latest` is rejected at plan-time.

### 7.3 Zero-Downtime Secret Rotation
Updating any secret via `pulumi -C stacks/apps config set --stack <env> --secret apps:<key>` automatically updates the SHA-256 annotation `docia.beta.gouv.fr/secret-checksum` on the affected `PodTemplateSpec`s during `make up stack=apps env=<env>`, triggering a clean Kubernetes rolling update without exposing secret values in annotations.

### 7.4 Live E2E Smoke Tests (Post-Deploy Gate)
```bash
# 1. Extract kubeconfig (chmod 600, isolated runtime dir)
scripts/kubeconfig.sh staging

# 2. Check TLS certificate, pods, NetworkPolicies & KEDA ScaledObject
kubectl -n docia-staging get certificate,ingress,pods,networkpolicy,scaledobject,cronjob
kubectl -n docia-staging describe scaledobject document-ia-worker-scaler

# 3. API health (and Console ProConnect redirect in prod where evals_enabled=true)
curl -fsS https://api.staging.<domain>/api/v1/health
# In prod only:
# curl -sI https://console.<domain>

# 4. Manual CronJob smoke tests
kubectl -n docia-staging create job --from=cronjob/remove-ppi smoke-remove-ppi
kubectl -n docia-staging create job --from=cronjob/replicate-analytics smoke-replicate-analytics
kubectl -n docia-staging wait --for=condition=complete --timeout=300s job/smoke-remove-ppi job/smoke-replicate-analytics

# 5. Idempotence check (must show 0 diff)
make preview stack=apps env=staging
```
