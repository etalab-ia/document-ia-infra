# Layer 4C — `stacks/evals` (`env=shared`) Technical Reference

This document specifies the architecture, singleton design, isolated PostgreSQL database contract (`document_ia_evals` on `pg-main`), least-privilege Kubernetes Secrets, `ENABLE_EVALS=false` alignment (`etalab-ia/document-ia#311`), Cilium/Kubernetes `NetworkPolicy` isolation, Pod hardening, Traefik ANSSI TLS/Headers configuration, and operational runbooks for **`stacks/evals`**, the **Layer 4C** singleton console stack of **Document IA** on Scaleway Kapsule.

---

## 1. Scope, Singleton Design & Position in the Stack DAG

`stacks/evals` is a **strictly singleton stack (`env="shared"` enforced fail-closed at plan-time)**, decoupled from the per-environment `stacks/apps` (`staging`, `sandbox`, `prod`) lifecycle — following the exact same architectural pattern as Layer 4B `stacks/dbt`.

### Why a Dedicated `shared` Stack (Instead of `stacks/apps`)?
1. **Single Shared Console**: `document-ia-evals` is an internal Streamlit console authenticated via **ProConnect OIDC** (`Home`, `API Playground`, `Prompt Playground`, `Tool`, `Administration`) and is **not** deployed per environment.
2. **Independent Image Release Lifecycle**: `document-ia-evals` is published alongside the core images (`is_core=True` in `etalab-ia/document-ia`'s CD workflow, e.g. `staging-<sha>` on `develop` and `vX.Y.Z` on releases). Decoupling it into `stacks/evals` allows pinning an immutable tag + `@sha256:` digest independently of `apps:app_image_version` rollouts.
3. **Minimal Blast Radius & Secret Isolation**: `stacks/evals` deploys into its own isolated Kubernetes namespace (`docia-evals`) on the host Kapsule cluster selected via `evals:cluster_env`. It consumes **only** the isolated `document_ia_evals` database credentials (`docia_<data_env>_evals`, `is_admin=False`) from `stacks/data` (`data_env == cluster_env` enforced fail-closed) and has **zero access** to `document_ia`, Redis, S3, `pg-analytics`, `OPENAI_API_KEY`, API key peppers, or webhook Fernet keys.
4. **Feature-Flagged Minimal Footprint (`ENABLE_EVALS=false`)**: Aligned with [`etalab-ia/document-ia#311`](https://github.com/etalab-ia/document-ia/pull/311), `ENABLE_EVALS="false"` disables all S3 and Label Studio evaluation pages while preserving ProConnect RBAC (`evals_users`), audit logging (`evals_access_logs`), Alembic migrations (`alembic upgrade head`), and the core console pages.

### Upstream Stack Dependencies & Intra-Stack DAG

```mermaid
flowchart TB
    subgraph UP["Upstream Stacks (Read-Only StackReferences)"]
        BASE["stacks/base (shared)<br/>registry_endpoint, cockpit_loki_url"]
        DATA["stacks/data (data_env == cluster_env)<br/>pg_main_private_host/port,<br/>pg_main_evals_db_name (document_ia_evals),<br/>pg_main_evals_user (docia_&lt;env&gt;_evals)<br/>secret: pg_main_evals_password"]
        NET["stacks/network (network_env)<br/>secret: cockpit_loki_token"]
        CLU["stacks/cluster (cluster_env)<br/>secret: kubeconfig"]
        CLU_ADD["stacks/cluster_addons (cluster_env)<br/>ingress_class_name, cert_manager_issuer_name"]
        CFG["stacks/evals/Pulumi.shared.yaml<br/>cluster_env, network_env, data_env, console_hostname,<br/>enable_evals=false, document_ia_base_url, image_version/digest<br/>secrets: proconnect_*, document_ia_api_key, registry_pull_password"]
    end

    KPROV["k8s.Provider<br/>(secret kubeconfig from host cluster)"]

    subgraph NS["Dedicated Namespace: docia-evals"]
        SECS["2 Kubernetes Secrets<br/>docia-evals-secret (POSTGRESQL_URL, ProConnect, API key, Loki)<br/>docia-registry-pull-secret (.dockerconfigjson)"]
        NP["4 Cilium / K8s NetworkPolicies<br/>default-deny-all · allow-coredns-egress<br/>allow-cert-manager-http01-solver<br/>netpol-document-ia-evals (Traefik :8501 / PG Main /32:5432 / Public :443)"]
        DEP["Deployment + Service: document-ia-evals<br/>1 replica (Recreate) · UID 10001 · RO rootfs · 5 bounded emptyDirs<br/>ENABLE_EVALS=false · CONTAINER=true · AUTH_BYPASS_LOCAL=false<br/>Probes: /_stcore/health :8501"]
        ING["Traefik TLSOption (ANSSI) + Middleware (SAMEORIGIN)<br/>Ingress HTTPS TLS 1.2+/1.3 ANSSI (cert-manager HTTP-01)"]
    end

    OUT[["Export stack_data: EvalsStackOutput<br/>(env, cluster_boundary, data_env, namespace, console_url, image, db_name, db_user, enable_evals)"]]

    UP --> KPROV
    KPROV --> SECS & NP
    SECS & NP --> DEP
    DEP --> ING
    ING --> OUT
```

---

## 2. Isolated PostgreSQL Database (`document_ia_evals` on `pg-main`)

`document-ia-evals` requires PostgreSQL from the very first HTTP request (`start_evals.sh` runs `alembic upgrade head`, and `auth_service.py` queries `evals_users` and writes `evals_access_logs`).

To avoid any `alembic_version` table collision with `document-ia-api` and guarantee strict least-privilege isolation without requiring an SSH Bastion tunnel, `stacks/data` provisions on `pg-main`:
- **Database**: `document_ia_evals` (`scaleway.databases.Database`, `protect=True` in `prod`).
- **Role**: `docia_<env>_evals` (`scaleway.databases.User`, **`is_admin=False`**, 32-character URL-safe generated password).
- **Privilege**: `scaleway.databases.Privilege(permission="all")` granted **exclusively** on `document_ia_evals` — **zero access** to `document_ia` and zero `rdb` admin privileges.
- **Same-Boundary Invariant**: `stacks/evals` enforces `data_env == cluster_env` fail-closed at plan-time because `pg-main` lives inside the Private Network of `cluster_env` and Scaleway VPC Network ACLs drop all cross-PN traffic between `staging`, `sandbox`, and `prod`.

---

## 3. Least-Privilege Kubernetes Secrets Matrix (`stacks/evals/secrets.py`)

`docia-evals-secret` is validated fail-closed at plan-time against `EVALS_SECRET_ALLOWED_KEYS` and `EVALS_SECRET_FORBIDDEN_KEYS`. Secret payloads are wrapped in `pulumi.Output.secret(...)`, mounted exclusively via `envFrom: secretRef`, and hashed into a non-sensitive SHA-256 annotation (`docia.beta.gouv.fr/secret-checksum`) on the `PodTemplateSpec` for deterministic rotation rollouts. Plaintext sensitive keys are rejected if ever passed in `container.env`.

| Kubernetes `core.v1.Secret` | Mounted Exclusively By | Allowed Keys (Least Privilege) | Explicitly Excluded (Enforced & Unit-Tested) |
|---|---|---|---|
| `docia-evals-secret` | `document-ia-evals` Deployment | `POSTGRESQL_URL` (`postgresql://docia_<data_env>_evals:<pwd>@<pg_main_host>:<port>/document_ia_evals?sslmode=require`), `PROCONNECT_CLIENT_ID`, `PROCONNECT_CLIENT_SECRET`, `PROCONNECT_COOKIE_SECRET`, `DOCUMENT_IA_API_KEY`, `LOKI_BEARER_TOKEN` | `ANALYTICS_POSTGRESQL_URL`, `DBT_PASSWORD`, `REDIS_URL`, `redis-ca.crt`, `OPENAI_API_KEY`, `API_KEY_PEPPER_HASH`, `API_KEY_PEPPER_CHK`, `WEBHOOK_SECRET_ENCRYPTION_KEY`, `S3_ACCESS_KEY_ID`, `S3_SECRET_ACCESS_KEY`, `S3_ACCESS_KEY`, `S3_SECRET_KEY`, `LABEL_STUDIO_API_KEY` |
| `docia-registry-pull-secret` | `imagePullSecrets` on `document-ia-evals` | `.dockerconfigjson` (`type: kubernetes.io/dockerconfigjson`) targeting `BaseStackOutput.registry_endpoint` | N/A |

### Secret Configuration (`stacks/evals/Pulumi.shared.yaml`)

> [!CAUTION]
> **Never commit plaintext secrets to Git.** Encrypt all 5 application/registry secrets using `pulumi config set --secret` inside `nix develop`. Database (`pg_main_evals_password`) and Loki (`cockpit_loki_token`) credentials are consumed directly from upstream encrypted Pulumi `stack_secrets`.

```bash
# Run from document-ia-infra root inside `nix develop`:
pulumi -C stacks/evals config set --stack shared --secret evals:proconnect_client_id "<PROCONNECT_CLIENT_ID>"
pulumi -C stacks/evals config set --stack shared --secret evals:proconnect_client_secret "<PROCONNECT_CLIENT_SECRET>"
pulumi -C stacks/evals config set --stack shared --secret evals:proconnect_cookie_secret "$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
pulumi -C stacks/evals config set --stack shared --secret evals:document_ia_api_key "<DOCUMENT_IA_API_KEY>"
pulumi -C stacks/evals config set --stack shared --secret evals:registry_pull_password "<SCW_REGISTRY_SECRET_KEY>"
```

| Pulumi Config Key | Encrypted (`--secret`) | Default (`Pulumi.shared.yaml`) | Validation Guardrail (`stacks/evals/config.py`) |
|---|---|---|---|
| `evals:cluster_env` | No | `"staging"` | Boundary slug (`!= "shared"`) selecting the host Kapsule cluster |
| `evals:network_env` | No | `"staging"` (defaults to `cluster_env`) | Boundary slug (`!= "shared"`) supplying `cockpit_loki_token` |
| `evals:data_env` | No | `"staging"` (defaults to `cluster_env`) | Must equal `cluster_env` fail-closed (private network reachability to `pg-main`) |
| `evals:base_env` | No | `"shared"` | Upstream `stacks/base` env slug |
| `evals:namespace_name` | No | `"docia-evals"` | Strict DNS-1123 label (`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`) |
| `evals:console_hostname` | No | `"scw.console.document-ia.beta.gouv.fr"` | Strict FQDN (placeholders/localhost forbidden) |
| `evals:document_ia_base_url` | No | `"https://scw.staging.api.document-ia.beta.gouv.fr/"` | Strict public `https://` URL (no embedded credentials, no private/local IPs) |
| `evals:enable_evals` | No | `false` | Strict boolean (`false` disables S3 & Label Studio per `document-ia#311`) |
| `evals:ingress_enabled` | No | `true` | Strict boolean |
| `evals:image_version` | No | `"staging-372ed6e"` | Explicit OCI tag (`:latest` strictly forbidden) |
| `evals:image_digest` | No | *(pinned in `Pulumi.shared.yaml`)* | Optional immutable SHA-256 digest (`^sha256:[0-9a-f]{64}$`); all-zeros placeholder rejected |
| `evals:image` | No | *(unset)* | Optional full OCI override (pinned tag `!= :latest` or `@sha256:<64 hex>`) |
| `evals:pg_ssl_mode` | No | `"require"` | Must be `"require"` (TLS mandatory; `disable`/`allow`/`prefer` forbidden; although `DataStackSecrets.pg_ca_certificate` is now exported, `verify-ca`/`verify-full` remain rejected fail-closed until the RDB CA is mounted in the `stacks/evals` pod via `PGSSLROOTCERT` / `POSTGRES_SSL_ROOT_CERT`) |
| `evals:proconnect_metadata_url` | No | `"https://auth.agentconnect.gouv.fr/api/v2/.well-known/openid-configuration"` | Strict public `https://` URL |
| `evals:proconnect_scopes` | No | `"openid email profile"` | Non-empty whitespace-delimited OIDC scopes (`openid` mandatory) |
| `evals:registry_pull_username` | No | `"nologin"` | Non-empty, no whitespace, no `:` |
| `evals:proconnect_client_id` | **Yes** | *(required)* | Non-empty secret |
| `evals:proconnect_client_secret` | **Yes** | *(required)* | Non-empty secret |
| `evals:proconnect_cookie_secret` | **Yes** | *(required)* | Non-empty secret, minimum 32 characters |
| `evals:document_ia_api_key` | **Yes** | *(required)* | Non-empty secret |
| `evals:registry_pull_password` | **Yes** | *(required)* | Non-empty secret |

---

## 4. Non-Sensitive Environment Variables Contract

| Environment Variable | Value / Source | Purpose |
|---|---|---|
| `APP_ENV` | `"shared"` | Identifies the singleton shared console workload in structured logs |
| `PORT` | `"8501"` | Streamlit HTTP listening port |
| `ENABLE_EVALS` | `"false"` (`evals:enable_evals`) | Disables Pipeline Evaluation & Data Export pages (zero S3 / Label Studio) |
| `CONTAINER` | `"true"` | Defense-in-depth flag enforced by `auth_service.is_local_bypass_allowed()` |
| `AUTH_BYPASS_LOCAL` | `"false"` *(hardcoded fail-closed)* | Strictly disables local authentication bypass |
| `POSTGRES_SSL_MODE` | `"require"` (`evals:pg_ssl_mode`) | Enforces TLS encryption to `pg-main` |
| `DOCUMENT_IA_BASE_URL` | `evals:document_ia_base_url` | Target Document IA REST API base URL |
| `PROCONNECT_METADATA_URL` | `evals:proconnect_metadata_url` | ProConnect OIDC discovery endpoint |
| `PROCONNECT_REDIRECT_URI` | `https://<console_hostname>/oauth2callback` | OIDC authorization callback URL |
| `PROCONNECT_POST_LOGOUT_REDIRECT_URI` | `https://<console_hostname>/` | Post-logout redirect URL |
| `PROCONNECT_SCOPES` | `evals:proconnect_scopes` | OIDC scopes (`openid email profile`) |
| `STREAMLIT_SERVER_ENABLE_STATIC_SERVING` | `"true"` | Enables static serving for `/app/static/review-pdfs/` |
| `STREAMLIT_BROWSER_GATHER_USAGE_STATS` | `"false"` | Disables outbound Streamlit telemetry |
| `LOKI_URL` | `BaseStackOutput.cockpit_loki_url` | Cockpit Loki HTTPS push endpoint |
| `LOKI_LOGGING_ENABLED` | `"true"` | Enables structured log forwarding to Cockpit Loki |
| `LOKI_SERVICE_NAME` | `"document-ia-evals"` | Structured log service label |

---

## 5. Network Isolation, Pod Hardening & Ingress TLS 1.2+/1.3 ANSSI

### 5.1 Cilium / Kubernetes `NetworkPolicy` Matrix (`docia-evals`)

```mermaid
flowchart LR
    TRAEFIK["traefik / traefik<br/>(Ingress Controller)"]
    DNS["kube-system / kube-dns (:53)"]
    PG_MAIN[("PG Main (document_ia_evals)<br/>&lt;pg_main_private_host&gt;/32:5432")]
    PUBLIC["Public HTTPS (:443)<br/>ProConnect OIDC · Document IA API · Loki<br/>0.0.0.0/0 EXCEPT RFC1918, CGNAT 100.64/10, 169.254/16"]
    BLOCKED["PG Analytics · Redis · S3 ·<br/>docia-* Namespaces · Other PNs"]

    subgraph NS["Namespace: docia-evals (default-deny-all Ingress &amp; Egress)"]
        EVALS["Deployment: document-ia-evals (:8501)"]
        ACME["cert-manager http01-solver (:8089)"]
    end

    TRAEFIK -->|"TCP :8501"| EVALS
    TRAEFIK -->|"TCP :8089"| ACME
    EVALS -->|"TCP :5432 (TLS)"| PG_MAIN
    EVALS -->|"TCP :443"| PUBLIC
    EVALS -.->|"UDP/TCP :53"| DNS
    EVALS -. "DENIED (Cilium + VPC ACL)" .-> BLOCKED
```

### 5.2 Pod Hardening & Writable `emptyDir` Volumes
- **Strategy**: `replicas=1`, `strategy.type="Recreate"` (prevents concurrent Alembic migration races in `start_evals.sh` and Streamlit session split-brain).
- **Placement & Resources**: `nodeSelector: {"workload": "api-system"}`, `requests: {cpu: "100m", memory: "256Mi"}`, `limits: {cpu: "1000m", memory: "1Gi"}`.
- **Namespace PodSecurityAdmission (`SEC-09`)**: `docia-evals` enforces `pod-security.kubernetes.io/{enforce,audit,warn}: restricted` via shared `PSA_RESTRICTED_LABELS` (`lib/infra_lib/k8s.py`).
- **SecurityContext**: `runAsNonRoot: true`, UID/GID/fsGroup `10001:10001`, `seccompProfile: RuntimeDefault`, `automountServiceAccountToken: false`, `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]`.
- **Bounded `emptyDir` Volumes** (strictly scoped for `readOnlyRootFilesystem: true`):
  - `/app/document-ia-evals/.streamlit` (`16Mi`, `medium: Memory` / `tmpfs`) — runtime `secrets.toml` generated by `auth_secrets.py` (`chmod 0600`).
  - `/app/document-ia-evals/src/document_ia_evals/static/review-pdfs` (`256Mi`) — local PDF preview storage.
  - `/app/document-ia-evals/data` (`256Mi`) — runtime data directory (`config.ensure_directories()`).
  - `/tmp` (`256Mi`) — Python/Streamlit temporary files.
  - `/home/appuser` (`64Mi`) — user home/cache directory.
- **Health Probes**: HTTP GET `/_stcore/health` on port `8501` (`startupProbe` up to 180s (`periodSeconds=5`, `failureThreshold=36`) for Alembic migrations, `readinessProbe`, `livenessProbe`).

### 5.3 Traefik v3 ANSSI TLS & Security Headers (`stacks/evals/ingress.py`)
- **`TLSOption` (`docia-tls-options`)** in `docia-evals` (required by `core.strictTLSOptions: true`): `minVersion: VersionTLS12`, `sniStrict: true`, 6 ANSSI ECDHE AEAD cipher suites (no CBC).
- **`Middleware` (`docia-security-headers`)**: HSTS (`31536000s`, `includeSubDomains`, `forceSTSHeader`), `contentTypeNosniff: true`, `referrerPolicy: strict-origin-when-cross-origin`, **`customFrameOptionsValue: "SAMEORIGIN"`** (instead of `DENY`, allowing same-origin embedded PDF previews in Streamlit while preventing cross-origin clickjacking), `contentSecurityPolicy: "frame-ancestors 'self'"`, and `permissionsPolicy: "camera=(), microphone=(), geolocation=()"`.
- **`Ingress` (`docia-evals-ingress`)**: `cert-manager.io/cluster-issuer`, TLS secret `docia-shared-evals-tls`, routing `console_hostname` -> `document-ia-evals:8501`.

---

## 6. Typed Output Contract (`stacks/evals/outputs.py`)

`stacks/evals` exports **only** non-sensitive `stack_data` (zero `stack_secrets`):

```python
class EvalsStackOutput(TypedDict):
    env: str                 # "shared"
    cluster_boundary: str    # e.g. "staging" (or "prod")
    data_env: str            # must equal cluster_boundary
    namespace: str           # "docia-evals"
    console_url: str | None  # "https://scw.console.document-ia.beta.gouv.fr" (or None if ingress_enabled=False)
    image: str               # e.g. "rg.fr-par.scw.cloud/registry-documentia-shared/document-ia-evals:staging-372ed6e@sha256:6a3578a..."
    db_name: str             # "document_ia_evals"
    db_user: str             # "docia_<data_env>_evals"
    enable_evals: bool       # False
```

---

## 7. Operational Runbooks

### 7.1 Initial Deployment & Mandatory Staging Validation (Issue #40 Gate)
1. **Provision the `document_ia_evals` DB & role in `staging`**:
   ```bash
   make preview stack=data env=staging
   make up stack=data env=staging
   ```
2. **Pin `document-ia-evals` OCI image** published by `etalab-ia/document-ia` CD (`staging-<sha>` or `vX.Y.Z`) via `evals:image_version` and `evals:image_digest` in `stacks/evals/Pulumi.shared.yaml` (list available tags and SHA-256 digests with `make registry-tags app=eval`).
3. **Configure encrypted secrets** in `stacks/evals/Pulumi.shared.yaml` (see Section 3) and create DNS record `scw.console.document-ia.beta.gouv.fr` -> `staging` cluster Load Balancer IP (`stacks/cluster_addons` `load_balancer_ip`).
4. **Deploy `stacks/evals`**:
   ```bash
   make check && make gitleaks
   make preview stack=evals env=shared
   make up stack=evals env=shared
   ```
5. **Live E2E Validation in `staging` (beyond `/_stcore/health`)**:
   ```bash
   scripts/kubeconfig.sh staging
   kubectl -n docia-evals get namespace,secret,networkpolicy,deploy,pod,svc,ingress,certificate
   kubectl -n docia-evals logs deploy/document-ia-evals --tail=100
   # Verify Alembic migrations succeeded & HTTP 200 on both health and root page:
   curl -fsS https://scw.console.document-ia.beta.gouv.fr/_stcore/health
   curl -fsSI https://scw.console.document-ia.beta.gouv.fr/
   # Verify 0-diff idempotence:
   make preview stack=evals env=shared
   ```
   Finally, open `https://scw.console.document-ia.beta.gouv.fr/` in a browser, complete a real ProConnect OIDC login, verify `evals_users` / `evals_access_logs` persistence, and confirm Pipeline Evaluation / Data Export pages are hidden (`ENABLE_EVALS=false`).

### 7.2 Promoting `stacks/evals` from `staging` to `prod`
1. Ensure `make up stack=data env=prod` has provisioned `document_ia_evals` + `docia_prod_evals` on `pg-main-documentia-prod`.
2. Update `stacks/evals/Pulumi.shared.yaml`:
   ```bash
   pulumi -C stacks/evals config set --stack shared evals:cluster_env "prod"
   pulumi -C stacks/evals config set --stack shared evals:network_env "prod"
   pulumi -C stacks/evals config set --stack shared evals:data_env "prod"
   pulumi -C stacks/evals config set --stack shared evals:console_hostname "console.document-ia.beta.gouv.fr"
   pulumi -C stacks/evals config set --stack shared evals:document_ia_base_url "https://api.document-ia.beta.gouv.fr/"
   pulumi -C stacks/evals config set --stack shared evals:proconnect_metadata_url "<PROCONNECT_PROD_METADATA_URL>"
   ```
3. Update ProConnect production secrets (`proconnect_client_id`, `proconnect_client_secret`, `document_ia_api_key`), update DNS `console.document-ia.beta.gouv.fr` -> `prod` LB IP, and deploy with `make up stack=evals env=shared`.

### 7.3 Automated CI/CD Deployment (`develop` → `staging`)
Merges to `develop` automatically deploy `stacks/evals` (`PULUMI_ENV=shared`) via the `deploy-evals` job in `.github/workflows/deploy-staging.yml` (`needs: [deploy-staging]`, `environment: staging`, `runs-on: ubuntu-latest`, executing `scripts/ci_pulumi_deploy.sh evals shared`). See [`docs/CICD_DEPLOYMENT.md`](CICD_DEPLOYMENT.md) for the full CI/CD DAG and Policy D7 hardening.
