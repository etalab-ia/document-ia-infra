# Document IA Infrastructure — Technical Architecture & Design Decisions

This document describes the technical architecture of **`document-ia-infra`**, the rationale behind each structural choice, how Nix, Pulumi (Python 3.14 + `uv`), and Scaleway work together, the target cloud architecture for hosting **Document IA** on Scaleway, and the stack-by-stack decomposition with typed inter-stack dependency contracts.

---

## 1. System Overview

All **Document IA** cloud resources live inside a single Scaleway Project (**`DocumentIA`**) within the **DINUM** Organization. Environments (`staging`, `sandbox`, `prod`, plus `shared` for project-wide stacks) are isolated at the **Pulumi stack**, **Private Network**, and **resource naming/tagging** levels rather than across separate Scaleway projects.

```mermaid
flowchart LR
    DEV["Developer Workstation<br/>(Personal Scaleway IAM Key)"] --> NIX["nix develop<br/>(Isolated DevShell)"]
    GIT["Git Repository<br/>(infra.env, flake.nix, stacks/*)"] --> NIX
    NIX --> LOADER["scripts/load_env.sh"]
    LOADER -->|"scw secret access-by-path"| VAULT["Scaleway Secret Manager<br/>(/pulumi/config, key_value)"]
    VAULT -->|"PULUMI_CONFIG_PASSPHRASE<br/>PULUMI_STATE_BUCKET"| RUNTIME["Ephemeral Runtime Dir (0700)<br/>passphrase + aws-credentials (0600)"]
    RUNTIME --> PULUMI["Pulumi CLI (Python 3.14 + uv)<br/>PULUMI_HOME=.pulumi"]
    PULUMI -->|"S3 Backend (profile=scw-pulumi-backend)"| STATE["Scaleway Object Storage<br/>(Versioned State Bucket)"]
    PULUMI -->|"pulumiverse-scaleway"| SCW["Scaleway Project: DocumentIA<br/>(staging / sandbox / prod)"]
```

### Core Design Goals

1. **Zero-friction onboarding**: Cloning the repository and running `nix develop` provisions every tool, Python dependency, secret, and backend configuration automatically.
2. **Strict host isolation**: Entering the Nix shell never reads from or writes to `~/.pulumi`, `~/.config/scw`, or `~/.aws`.
3. **Zero sensitive or internal identifiers in Git**: No credentials, no DINUM project UUID, and no state bucket name are committed.
4. **Per-developer auditability**: Every Secret Manager read, S3 state write, and Scaleway API mutation is authenticated under the developer's personal IAM identity for Scaleway Audit Trail / Cockpit (Grafana) visibility.
5. **Single environment-agnostic shell**: `nix develop` loads one shared tooling context; Pulumi stacks manage environment-specific state and configuration.
6. **Strict private-network isolation**: Only frontal HTTPS entry points (the cluster Load Balancers for API, Evals, and Metabase) are publicly reachable; all compute nodes, PostgreSQL databases (both Main and Shared Analytics), and Redis clusters run exclusively inside private networks without public IP addresses.

---

## 2. Shell Bootstrap Sequence (`nix develop`)

```mermaid
sequenceDiagram
    actor Dev as Developer
    participant Nix as flake.nix (shellHook)
    participant UV as uv + Python 3.14
    participant Loader as scripts/load_env.sh
    participant Vault as Scaleway Secret Manager
    participant S3 as Scaleway Object Storage

    Dev->>Nix: nix develop
    Nix->>UV: UV_PYTHON=nix/python3.14 -> uv sync (.venv)
    Nix->>Loader: source scripts/load_env.sh
    Loader->>Loader: Isolate PULUMI_HOME, SCW_CONFIG_PATH (0600), AWS_*
    Loader->>Loader: Load infra.env (region, zone, vault path/name)
    alt .env.local missing
        Loader->>Dev: Prompt SCW_ACCESS_KEY / SCW_SECRET_KEY / Project ID
        Dev-->>Loader: Personal IAM credentials (optional save to .env.local 0600)
    else .env.local present
        Loader->>Loader: Enforce chmod 600 & source .env.local
    end
    Loader->>Loader: Write ephemeral S3 profile [scw-pulumi-backend] (0600)
    Loader->>Vault: scw secret version access-by-path (/pulumi/config)
    Vault-->>Loader: key_value JSON (PULUMI_CONFIG_PASSPHRASE, PULUMI_STATE_BUCKET)
    Loader->>Loader: Write passphrase file (0600), export PULUMI_CONFIG_PASSPHRASE_FILE
    Loader->>Loader: Export PULUMI_BACKEND_URL=s3://<bucket>?...&profile=scw-pulumi-backend
    Dev->>S3: make preview / make up (authenticated as personal IAM user)
```

---

## 3. Architecture Decision Records (ADRs)

### ADR-001: Pulumi Python 3.14 with `uv` Shared Virtualenv

* **Decision**: Use **Pulumi Python** on **Python 3.14**, managed by **`uv`** with a single root `.venv`, strict **Pyright** typechecking, and **Ruff** linting.
* **Rationale**:
  * Directly aligned with the main application repository (`document-ia`, which already uses Nix + Python 3.14 + `uv`).
  * Pulumi natively supports `toolchain: uv` in `Pulumi.yaml` with a shared relative `virtualenv: ../../.venv`, avoiding the slower `virtualenv` + `pipx` + `poetry` chain and eliminating per-stack venv duplication.
  * Setting `UV_PYTHON` to the Nix store's `python314` binary with `UV_PYTHON_DOWNLOADS=never` guarantees bit-for-bit runtime consistency across macOS (`aarch64-darwin`) and Linux (`x86_64-linux`, `aarch64-linux`).
* **Alternatives rejected**:
  * *TypeScript Pulumi*: Would introduce a second primary language stack for a Python-first team.
  * *Poetry*: Slower cold boot in Nix `shellHook` and redundant now that `uv` is natively supported by Pulumi.

### ADR-002: Single Environment-Agnostic Nix Shell

* **Decision**: `nix develop` takes no `ENV=` parameter and always builds a single unified shell. Environment selection (`staging`, `sandbox`, `prod`, plus `shared` for project-wide stacks) is handled exclusively by Pulumi stacks (`--stack <env>` / `make up stack=<name> env=<env>`).
* **Rationale**:
  * Eliminates the need to restart Nix or switch secret profiles when comparing or deploying across environments.
  * Stack-specific secrets are either encrypted in `Pulumi.<env>.yaml` (using the shared `PULUMI_CONFIG_PASSPHRASE` fetched from Scaleway Secret Manager) or fetched dynamically at deployment time via the Scaleway Pulumi provider (`pulumiverse-scaleway`).
* **Alternatives rejected**:
  * *Novops with per-environment shells (`NOVOPS_ENVIRONMENT=dev|prod`)*: Novops does not natively support Scaleway Secret Manager, and coupling the Nix shell lifecycle to a single environment adds unnecessary friction when Pulumi already provides multi-stack isolation.

### ADR-003: Scaleway Object Storage (S3) as Self-Hosted Pulumi Backend

* **Decision**: Store Pulumi state in a versioned **Scaleway Object Storage** bucket (`fr-par`) via the `s3://` backend URL:
  ```text
  s3://<bucket>?endpoint=s3.fr-par.scw.cloud&region=fr-par&s3ForcePathStyle=true&profile=scw-pulumi-backend
  ```
* **Rationale**:
  * Keeps all infrastructure state inside the sovereign DINUM Scaleway perimeter (no external SaaS dependency on Pulumi Cloud).
  * Bucket hardening is enforced at two levels: `scripts/bootstrap.sh` idempotently applies `acl="private"`, Object Versioning (protecting against accidental state corruption), and default `SSE-S3` (`AES256`) encryption, while **`stacks/base` (`env=shared`, Issue #48 / `SEC-01`)** declaratively locks `$PULUMI_STATE_BUCKET` with `scaleway.object.BucketAcl(acl="private", protect=True)`, `S3BucketServerSideEncryption(sse_algorithm="AES256", protect=True)`, and a strict **Allowlist `scaleway.object.BucketPolicy`** (`Version: "2023-04-17"`, `Effect: "Allow"`, `protect=True`, evaluated in intersection `IAM Policy ∩ BucketPolicy`).
  * **Dedicated ephemeral AWS profile (`scw-pulumi-backend`)**: Avoids exporting global `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY`, preventing credential collisions if any future Pulumi stack targets AWS or Outscale alongside Scaleway.
  * **AWS SDK Go v2 checksum compatibility**: Recent Pulumi releases default to trailing payload checksums rejected by Scaleway S3 (`InvalidDigest`). Both `AWS_REQUEST_CHECKSUM_CALCULATION=when_required` and `AWS_RESPONSE_CHECKSUM_VALIDATION=when_required` are enforced via environment variables and the ephemeral `aws-config` profile.

### ADR-004: Scaleway Secret Manager (`key_value`) as Infrastructure Vault

* **Decision**: Store shared infrastructure bootstrap secrets (`PULUMI_CONFIG_PASSPHRASE`, `PULUMI_STATE_BUCKET`, and any future common tooling secrets) in **Scaleway Secret Manager** at `/pulumi/config` (`type=key_value`, `protected=true`).
* **Rationale**:
  * Zero dependency on external secret vaults (such as Vaultwarden/Bitwarden CLI or Node.js `@bitwarden/cli`).
  * Eliminates shared static decryption keys (such as a shared SOPS `age.key` file passed out-of-band).
  * Native IAM access control, versioning, and Scaleway Audit Trail integration.
  * Pulumi does not natively support Scaleway KMS as a `--secrets-provider`; storing a 256-bit `PULUMI_CONFIG_PASSPHRASE` in Scaleway Secret Manager and materializing it as `PULUMI_CONFIG_PASSPHRASE_FILE` (`chmod 600` outside the repo) is the cleanest native pattern.

### ADR-005: Personal Scaleway IAM API Key per Developer (No Shared Key, No Dynamic Key Generation)

* **Decision**: Each developer authenticates both Secret Manager and the Pulumi S3 state backend with their **personal Scaleway IAM API key** (configured with **Preferred Project for Object Storage = `DocumentIA`**).
* **Rationale**:
  * Scaleway uses the same IAM API key pair (`SCW_ACCESS_KEY` / `SCW_SECRET_KEY`) for Scaleway APIs and S3 Object Storage.
  * Every action is logged under the individual developer's `principal_id` in **Scaleway Audit Trail / Cockpit (Grafana)** — impossible with a shared vault S3 key.
  * Instant individual revocation during offboarding without rotating shared infrastructure credentials.
  * **Why dynamic key generation in Nix was rejected**: Creating API keys via `scw iam api-key create` would require granting high-privilege `IAMManager` permissions to every developer and would leak orphan keys on every shell start.
  * **Future CI/CD**: Automated pipelines will authenticate through a dedicated Scaleway **IAM Application** (e.g., `document-ia-ci`) so human and automated actions remain clearly distinguishable in audit logs.

### ADR-006: Multi-Stack Layout & Shared Typed Library (`lib/infra_lib`)

* **Decision**: Organize infrastructure into **8 layered, independent Pulumi projects** under `stacks/<name>/` sharing a common editable Python package `lib/infra_lib/`:
  * **Layer 0 — `stacks/base` (`env=shared`)**: Project-wide shared foundation unique to Scaleway project `DocumentIA`: **Shared Regional VPC** (Scaleway VPC v2 native routing enabled by default, `enable_transitivity=False`, `protect=True`), Scaleway Cockpit log & metrics datasources (`scaleway.observability.get_grafana_output` + `scaleway.observability.get_config_output` + `scaleway.observability.Source(type="logs"|"metrics")`, `protect=True`), shared private Container Registry (`is_public=False`, `protect=True`), and **Pulumi S3 State Bucket Hardening (`SEC-01`)** on `$PULUMI_STATE_BUCKET` (`state_bucket_acl` `BucketAcl(private)`, `state_bucket_sse` `S3BucketServerSideEncryption(AES256)`, and Allowlist `state_bucket_policy` `BucketPolicy` `Version: "2023-04-17"` with `DenyInsecureTransport` (`aws:SecureTransport == "false"`, `SEC-13`), all `protect=True`). Zero `scaleway.iam.*` / `scaleway.secrets.*` resources are provisioned in `stacks/base` (under DINUM organization governance, the CI push IAM Application `ci-registry-documentia-shared` is pre-created out-of-band by the DINUM organization administrator).
  * **Layer 1A — `stacks/network` (per network boundary)**: Isolated `PrivateNetwork` (dedicated non-overlapping CIDR inside the shared VPC), Public Gateway (NAT + static egress IP + SSH Bastion), Reserved Ingress Load Balancer IP, and scoped Cockpit logging token.
  * **Layer 1B-1 — `stacks/analytics` (`env=shared`, 100 % Scaleway, zero SSH)**: Dedicated `pn-analytics` Private Network (`pn-analytics-documentia-shared` via `InfraContext.resource_name("pn", "analytics")`, `172.16.0.0/24`) inside the shared VPC, **100 % private** Shared Analytics PostgreSQL 16 RDB (`pg-analytics-documentia-shared`, `enable_ipam=True`, `sbs_5k`, zero public IP, database `docia_analytics`), and **IPv4 + IPv6 VPC Network ACLs** (`scaleway.network.Acl`, `default_policy="drop"`, dynamically pinned to `<analytics_db_ip>/32:5432` with return ports `32768-65535`).
  * **Layer 1B-2 — `stacks/postgres_analytics` (`env=shared`, via `scripts/with_analytics_tunnel.sh`)**: SQL schemas (`data_staging`, `data_sandbox`, `data_prod`, `dbt_dev`, `dbt_prod`, plus `public`) and least-privilege RBAC (`docia_<env>_analytics`, `dbt`, `metabase` with `postgresql.GrantRole` for PG 16) via `pulumi-postgresql` (exporting `metabase_db_user`/`metabase_db_password` to Layer 4D `stacks/metabase`).
  * **Layer 1C — `stacks/observability` (`env=shared`, via `scripts/with_observability_auth.sh`)**: Declarative observability-as-code on Scaleway Cockpit — versioned Grafana dashboards provisioned via `pulumiverse-grafana` (IAM `X-Auth-Token` injected strictly at runtime via `GRAFANA_HTTP_HEADERS` so `SCW_SECRET_KEY` is never persisted in S3 state — `SEC-08`, dynamic datasource UID resolution), `scaleway.observability.AlertManager` (preconfigured managed-metric infra alerts, zero email) paired with declarative Slack/Mattermost or generic webhook routing (`CockpitAlertmanagerConfig`), and versioned custom Loki (LogQL) & Prometheus/Mimir Metrics (PromQL) alerting rules (`CockpitRuleGroup`).
  * **Layer 2 — `stacks/data` (always per environment: `staging`, `sandbox`, `prod`)**: Dedicated S3 Documents bucket (7-day lifecycle, SSE-S3 `AES256`, private ACL & S3 Bucket Policy (with `DenyInsecureTransport` enforcing TLS-only access, `SEC-13`) evaluated in intersection (`IAM Policy ∩ BucketPolicy`) with the out-of-band DINUM-managed IAM App holding minimal object-level IAM permissions on `DocumentIA` — never `ObjectStorageFullAccess`; zero `scaleway.iam.*` resources created in Pulumi), Main PostgreSQL 16 RDB (private only), and Managed Redis 8.6.6 (TLS, `noeviction`, private only), exporting non-sensitive coordinates in `stack_data` and generated credentials in encrypted `stack_secrets`.
  * **Layer 3A — `stacks/cluster` (per Kubernetes cluster, Scaleway API `:443`, zero `k8s.Provider`)**: Scaleway Kapsule cluster (`cni="cilium"`), private Node Pools (`api-system`, `workers`), and **`scaleway.kubernetes.Acl`** (`SEC-04`, `scaleway_ranges=True`, `protect=True` on all environments, optional break-glass IPv4 CIDRs).
  * **Layer 3B — `stacks/cluster_addons` (per Kubernetes cluster, K8s API `:6443` / ARC CI)**: Kubernetes Namespaces (`docia-<env>`, `arc-systems`, `arc-runners`) enforcing **PodSecurityAdmission `restricted` (`SEC-09`)**, **Traefik** bound to the reserved LB IP via Scaleway CCM (TCP L4 + Proxy Protocol v2), **`cert-manager`** (Let's Encrypt HTTP-01), KEDA Operator, `k8s-monitoring` (Alloy → Cockpit Metrics), **ARC** ephemeral CI/CD runners (`docia-arc-<env>` with `CiliumNetworkPolicy` FQDN `:6443` + `:443` confinement, `SEC-13`), and `default-deny` **System Namespace `NetworkPolicies` / `CiliumNetworkPolicies` (`SEC-09`)** across `traefik`, `cert-manager`, `keda`, `monitoring`, and `arc-systems` (`stacks/cluster_addons/network_policies.py`).
  * **Layer 4A — `stacks/apps` (always per environment: `staging`, `sandbox`, `prod`)**: Application Kubernetes workloads (`document-ia-api`, `document-ia-worker`, 2 `CronJob`s: `remove-ppi` & `replicate-analytics`, KEDA `ScaledObject`, Cilium `NetworkPolicy`, `Ingress` with automated TLS, **6 least-privilege role-scoped `core.v1.Secret`s** built from upstream encrypted `stack_secrets` + external secrets stored via `pulumi config set --secret` in `stacks/apps/Pulumi.<env>.yaml`, and **fail-closed immutable `@sha256:` digest pinning (`SEC-10`)** mandatory on all 4 workloads in `prod` with `*_image` overrides forbidden in `prod` and mutually exclusive with `*_image_digest` in non-prod).
  * **Layer 4B — `stacks/dbt` (`env=shared`, singleton)**: Dedicated cross-environment analytics transformation stack deploying `dbt-transform` (`30 5 * * *` `Etc/UTC`, `DBT_TARGET=prod` / `DBT_SCHEMA=dbt_prod` exclusively) into its own isolated `docia-dbt` namespace on the host Kapsule cluster (`dbt:cluster_env`), with `docia-cron-dbt-secret` (`DBT_PASSWORD` + `LOKI_BEARER_TOKEN` only), Kubernetes `NetworkPolicy` (`<analytics_db_ip>/32:5432`) + `CiliumNetworkPolicy` `toFQDNs` Loki `:443` (`SEC-13`), and zero dependency on `stacks/data` (`PG_MAIN`, `Redis`, `S3`). See [`docs/STACK_DBT.md`](STACK_DBT.md).
  * **Layer 4C — `stacks/evals` (`env=shared`, singleton)**: Dedicated shared console stack deploying `document-ia-evals` (ProConnect OIDC, `ENABLE_EVALS=false` by default per `etalab-ia/document-ia#311`, zero S3/Label Studio) into its own isolated `docia-evals` namespace on the host Kapsule cluster (`evals:cluster_env`, starting on `staging`), backed by an isolated `document_ia_evals` database and least-privilege `docia_<data_env>_evals` (`is_admin=False`) role on `pg-main`, with `docia-evals-secret`, Cilium `NetworkPolicy` (`<pg_main_private_host>/32:5432` + public `:443` only, zero Redis/PG Analytics), and Traefik ANSSI TLS 1.3 + `SAMEORIGIN` Ingress. See [`docs/STACK_EVALS.md`](STACK_EVALS.md).
  * **Layer 4D — `stacks/metabase` (`env=shared`, singleton)**: Dedicated shared BI stack deploying Metabase OSS and `oauth2-proxy` (`v7.15.5`, ProConnect OIDC) into an isolated `docia-metabase` namespace on `cluster/prod` (`api-system` pool), fronted by Traefik v3 native `ForwardAuth` with a dedicated public-dashboard `Ingress`, Cilium zero-egress isolation on Metabase (`<analytics_db_private_host>/32:5432` only) and `CiliumNetworkPolicy` `toFQDNs` `:443` ProConnect confinement on `oauth2-proxy` (`SEC-13`), and immutable `@sha256:` images from `registry-documentia-shared`. See [`docs/STACK_METABASE.md`](STACK_METABASE.md).
* **Rationale**:
  * **Strict lifecycle separation**: Decoupling slow-changing cluster infrastructure (`stacks/cluster`) from fast-moving application releases (`stacks/apps`) and separating dashboards/alerts (`stacks/observability`) from critical networking (`stacks/base`) keeps blast radius minimal—tweaking a Grafana panel or alert threshold never touches the shared VPC or ACLs.
  * **Zero public IP on any database, zero `--target` bootstrap & clean DAG**: Putting the shared VPC in `stacks/base`, the Scaleway-only Private Network / RDB / `/32`-pinned IPv4+IPv6 default-deny VPC Network ACLs in `stacks/analytics`, and the SQL schemas/RBAC in `stacks/postgres_analytics` preserves a cycle-free DAG, eliminates two-phase `--target` bootstrap hacks, ensures the VPC ACLs are enforced before any `stacks/data`, `stacks/cluster`, or `stacks/apps` stack is deployed, and keeps 100 % of analytics replication and Metabase BI traffic inside private RFC 1918 networks.
  * **No Scaleway project-level resource conflicts**: Scaleway Cockpit is unique per Scaleway project and OCI images (~1.5 GiB worker images) should be built once and promoted by immutable digest across environments; placing them in `stacks/base` (`env=shared`) prevents state collisions and image duplication.
  * **Topology flexibility without code duplication**: Separating `network` and `cluster` from `data` and `apps` enables both a **fully symmetric topology** (1 cluster per environment) and a **2-cluster topology** (`non-prod` shared by `staging` + `sandbox`, `prod` dedicated) using the exact same `stacks/data` and `stacks/apps` code (see [ADR-012](#adr-012-environment-isolation-topologies-symmetric-vs-2-cluster-non-prod--prod)).
  * **Consistent naming & tagging in a single Scaleway project**: `InfraContext.resource_name(component, suffix=None)` (`<component>-documentia-<env>` / `<component>-<suffix>-documentia-<env>`) and `InfraContext.default_tags()` prevent resource name collisions across environments inside the shared `DocumentIA` project.
  * **Typed cross-stack contracts (`stack_data` + `stack_secrets`)**: Each stack exports a non-sensitive `stack_data` `TypedDict` (via `outputs.py`, readable in plain text during `pulumi preview`) and, when it generates credentials, a separate encrypted `stack_secrets` output (`pulumi.Output.secret(...)`), consumed by downstream stacks via `infra_lib.get_stack_data(...)` / `infra_lib.get_stack_secrets(...)` (`organization/<project_name>/<env>`).

```mermaid
flowchart TD
    LIB["lib/infra_lib/<br/>InfraContext, naming, tags, StackReference"]
    TEST["stacks/test/<br/>(Validation stack)"]
    BASE["Layer 0: stacks/base (env=shared)<br/>Shared VPC (enable_transitivity=False),<br/>Cockpit Log/Metrics Sources, Shared Container Registry,<br/>S3 State Hardening (SEC-01/SEC-13: ACL, SSE-S3, Allowlist + DenyInsecureTransport)"]
    NET["Layer 1A: stacks/network (per topology)<br/>Private Network (isolated CIDR), Public Gateway (NAT/Bastion),<br/>Reserved LB IP, Scoped Cockpit Token"]
    ANALYTICS["Layer 1B-1: stacks/analytics (env=shared, 0 SSH)<br/>pn-analytics-documentia-shared, Private PG 16 (enable_ipam=True, sbs_5k),<br/>docia_analytics DB, VPC ACL IPv4+IPv6 (DROP, /32)"]
    PG_ANALYTICS["Layer 1B-2: stacks/postgres_analytics (env=shared, SSH tunnel)<br/>Schemas (data_*, dbt_dev, dbt_prod) & RBAC (pulumi-postgresql)"]
    OBS["Layer 1C: stacks/observability (env=shared)<br/>Grafana Dashboards (pulumiverse-grafana JSON),<br/>Cockpit AlertManager (Webhook, 0 Email) & Custom Loki/Metrics Rules"]
    DATA["Layer 2: stacks/data (per env)<br/>S3 Bucket (7d Lifecycle, SSE-S3 AES256 + Bucket Policy),<br/>Main PostgreSQL 16 RDB, Managed Redis 8.6.6 (TLS, noeviction)"]
    CLUSTER["Layer 3A: stacks/cluster (per topology — Scaleway API :443)<br/>Kapsule Private Cluster (Cilium), Node Pools, ACL :6443 (SEC-04)"]
    CLUSTER_ADDONS["Layer 3B: stacks/cluster_addons (per topology — ARC / K8s :6443)<br/>Namespaces (PSA restricted), Traefik (LB via CCM), cert-manager, KEDA, Alloy,<br/>ARC (+ CNP FQDN :6443 & :443, SEC-13), System NetPols/CNPs (SEC-09)"]
    APPS["Layer 4: stacks/apps (per env)<br/>7 Role-Scoped v1.Secrets (Pulumi), NetworkPolicies, API, Worker,<br/>KEDA ScaledObject, Console/Evals (ProConnect), 3 CronJobs,<br/>Ingress (Automated TLS)"]

    LIB --> TEST & BASE & NET & ANALYTICS & PG_ANALYTICS & OBS & DATA & CLUSTER & CLUSTER_ADDONS & APPS
    BASE -->|"vpc_id, boundary_subnet_cidrs, cockpit_loki_url"| NET
    BASE -->|"vpc_id, analytics_subnet_cidr, boundary_subnet_cidrs"| ANALYTICS
    BASE -->|"registry_endpoint"| PG_ANALYTICS
    BASE -->|"cockpit_grafana_url, cockpit_loki_url, cockpit_metrics_url"| OBS
    BASE -->|"registry_endpoint"| APPS
    ANALYTICS -->|"analytics_private_network_id, analytics_db_private_host + admin secret"| PG_ANALYTICS
    NET -->|"private_network_id"| DATA
    NET -->|"private_network_id"| CLUSTER
    NET -->|"private_subnet_cidr, lb_reserved_ip_id, lb_public_ip, cockpit_metrics_*"| CLUSTER_ADDONS
    CLUSTER -->|"apiserver_url + stack_secrets (kubeconfig)"| CLUSTER_ADDONS
    NET -->|"stack_secrets (cockpit_loki_token)"| APPS
    PG_ANALYTICS -->|"analytics_db_private_host, env_schemas[env]"| DATA
    PG_ANALYTICS -->|"stack_secrets (env_db_passwords[env], dbt_db_password)"| APPS
    DATA -->|"main_db, redis, s3 + stack_secrets (creds)"| APPS
    CLUSTER -->|"stack_secrets (kubeconfig)"| APPS
    CLUSTER_ADDONS -->|"namespaces, ingress_class_name, cert_manager_issuer_name"| APPS
```

### ADR-007: Scaleway Kubernetes Kapsule with Private Node Pools, Separated Cluster/App Stacks & Traefik + `cert-manager` Ingress

* **Decision**: Run all Document IA application workloads (`api`, `worker`, `evals`, `CronJob`s) on **Scaleway Kubernetes Kapsule** using **100% private Node Pools** (`public_ip_disabled=True`) attached to their environment's `PrivateNetwork`, fronted by a **single Scaleway Load Balancer** per cluster in **TCP L4 (Proxy Protocol v2)** mode feeding **Traefik** + **`cert-manager`**, split across `stacks/cluster` (Layer 3A: Kapsule control plane, private pools & `scaleway.kubernetes.Acl` `SEC-04`), `stacks/cluster_addons` (Layer 3B: namespaces, Traefik, `cert-manager`, KEDA, `k8s-monitoring` & ARC), and `stacks/apps` (Layer 4: workloads).
* **Rationale**:
  * **Strict network perimeter**: Compute nodes have zero public IPv4/IPv6 addresses and cannot be reached directly from the Internet.
  * **Single HTTPS entry point (no duplicate LB, future-proof Ingress)**: `stacks/network` reserves a static `scaleway.loadbalancers.Ip`. In `stacks/cluster_addons`, **Traefik** (replacing upstream `ingress-nginx`, which reached EOL in early 2026, and natively supporting both `Ingress` and Kubernetes Gateway API) is installed with Scaleway CCM annotations binding its `LoadBalancer` Service directly to that reserved IP over the `PrivateNetwork` with Proxy Protocol v2 enabled (`scw-loadbalancer-proxy-protocol-v2: "true"`), **`service.beta.kubernetes.io/scw-loadbalancer-use-hostname: "true"`** (mandatory to prevent Cilium/`kube-proxy` from short-circuiting in-cluster traffic like `cert-manager` HTTP-01 self-checks directly to Traefik without Proxy Protocol v2 headers), and Traefik `entryPoints.{web,websecure}.proxyProtocol.trustedIPs` restricted to the boundary's `PrivateNetwork` CIDR (`172.16.x.0/22`). **Traefik** terminates TLS 1.3 using automated Let's Encrypt HTTP-01 certificates issued and renewed by **`cert-manager`** for Host-based routing:
    * `api.<env>.*` (prod: `api.*`) $\rightarrow$ `document-ia-api` (FastAPI REST API).
    * `console.<env>.*` (prod: `console.*`) $\rightarrow$ `document-ia-evals` (Streamlit evaluation console, authenticated via **ProConnect** OIDC).
  * **Native Kubernetes CronJobs & NetworkPolicies**: Replaces custom PaaS schedulers with native Kubernetes `CronJob` resources (`remove-ppi`, `replicate-analytics`, `dbt-transform`) and **Cilium `NetworkPolicy`** rules providing defense-in-depth against SSRF lateral movement and cross-environment isolation.
  * **Least-Privilege Role-Scoped Kubernetes Secrets in `stacks/apps`**: Rather than mounting a monolithic secret across every pod (or placing plaintext credentials in `Deployment` `env:` specs), `stacks/apps` reads infra-generated credentials from upstream encrypted Pulumi `stack_secrets` outputs (`stacks/data`, `stacks/postgres_analytics`, `stacks/network`) and external application secrets from `pulumi config set --secret` (`stacks/apps/Pulumi.<env>.yaml`), then materializes **7 dedicated `core.v1.Secret` objects per workload role** (`docia-api-secret`, `docia-worker-secret`, `docia-evals-secret`, `docia-cron-ppi-secret`, `docia-cron-analytics-secret`, `docia-cron-dbt-secret`, `docia-keda-redis-secret`). Each pod only mounts the exact credentials it requires via `envFrom: secretRef`. *(Migrating to External Secrets Operator remains a non-breaking future evolution if automated secret rotation without `pulumi up` is needed later).*
* **Alternatives rejected**:
  * *Scaleway Serverless Containers for API/Worker*: Cold-start and RAM/disk constraints with the ~418 MiB pre-bundled AI/OCR models (`yolov8m-world.pt`, `ViT-B-32.pt`, `qrdet-s.pt`, `fra.traineddata`) and Redis Streams KEDA worker pooling. *(Metabase BI was also migrated from Serverless Containers to Kapsule Layer 4D `stacks/metabase` to enforce ProConnect OIDC via `oauth2-proxy` + Traefik `ForwardAuth` — see [docs/STACK_METABASE.md](STACK_METABASE.md)).*
  * *Raw Scaleway Instances (VMs)*: Requires custom tooling for rolling deployments, health probing, cron orchestration, and node auto-scaling.

### ADR-008: Scaleway Public Gateway (NAT Egress & SSH Bastion) for Private Compute Nodes

* **Decision**: Attach a **Scaleway Public Gateway** (`scaleway.network.PublicGateway` + `scaleway.network.GatewayNetwork` with `enable_masquerade=True`, configurable SSH Bastion support, and a reserved static `scaleway.network.PublicGatewayIp`) to each compute `PrivateNetwork` in `stacks/network`, enforcing a **universal break-glass SSH Bastion policy across all environments** (`bastion_enabled=False` by default in `staging`, `sandbox`, and `prod`, SEC-03) and requiring strict fail-closed `bastion_allowed_ips` IPv4 allowlisting (`>= /16`, public routable only) whenever the bastion is temporarily enabled.
* **Rationale**:
  * On Scaleway, **Managed PostgreSQL (RDB)** (both per-env Main DB and Shared Analytics DB via VPC Routing) and **Managed Redis** attach directly to `PrivateNetwork`s with private RFC 1918 IPs (`172.16.x.x`) and are accessed directly over L2/L3 without traversing any Public Gateway.
  * Conversely, **regional Scaleway services**—including **Scaleway Object Storage (`s3.fr-par.scw.cloud`)**, **Scaleway Container Registry (`rg.fr-par.scw.cloud`)**, **Scaleway Cockpit (`logs.cockpit.fr-par.scw.cloud`)**, and **Scaleway Secret Manager**—do not provide private VPC Endpoint IPs; their DNS names resolve to Scaleway public IPs.
  * Because Kapsule nodes have `public_ip_disabled=True`, any outbound packet addressed outside the VPC CIDR requires an L3 NAT default gateway (**Scaleway Public Gateway**):
    1. **Intra-Scaleway regional traffic** (S3 document uploads/downloads, container image pulls, Loki log pushes) is NATed by the Public Gateway while remaining physically on the internal Scaleway `fr-par` backbone.
    2. **External Internet egress** is routed through the static Public Gateway IP to reach **Albert API** (`https://albert.api.etalab.gouv.fr/v1`) for OCR/LLM calls, external document download URLs (`file_url` protected by `SafeAsyncHTTPTransport` anti-SSRF socket pinning), customer **Webhook** endpoints, and **ProConnect** OIDC endpoints.
    3. Having a **static egress IP** allows partner webhook receivers and Albert API to whitelist Document IA's outbound traffic deterministically, while the built-in **managed SSH Bastion** (TCP port-forwarding relay on port `61000`, no shell) enables authenticated operator/CI tunneling (`ssh -N -L ...`) to private VPC databases without exposing public DB endpoints.
  * **Universal break-glass security (`staging`, `sandbox`, `prod` — SEC-03)**: Because Scaleway's Public Gateway Bastion accepts all SSH keys registered in the shared `DocumentIA` project, defaults to `0.0.0.0/0` if `bastion_allowed_ips` is omitted, and `staging`/`sandbox` can reach `pg-analytics-documentia-shared:5432` (which hosts `data_prod`), **all environments keep `bastion_enabled=False` by default** (zero SSH attack surface 99.9% of the time). CI/CD deployments run exclusively on in-VPC ARC runners (`MAIN_DB_DIRECT_CONNECT=1` / `ANALYTICS_DIRECT_CONNECT=1`). For local DB/Redis debugging or break-glass recovery, an operator temporarily enables the target Bastion with their public IPv4 `/32` in `bastion_allowed_ips`, completes the intervention, and disables it immediately afterward (all 5 SSH tunnel scripts fail fast before reading secrets and print the exact open/close commands when the Bastion is closed).

### ADR-009: Shared Private Analytics PostgreSQL (`stacks/analytics` + `stacks/postgres_analytics`)

* **Decision**:
  1. **Two-Stack Layer 1B Split (Zero `--target` Bootstrap)**: Split Layer 1B into two singleton stacks (`env="shared"` strictly enforced on both):
     * **Layer 1B-1 — `stacks/analytics` (100 % Scaleway API, zero SSH)**: Provisions the dedicated `pn-analytics` Private Network (`pn-analytics-documentia-shared` via `InfraContext.resource_name("pn", "analytics")`, CIDR `172.16.0.0/24`) inside `vpc-documentia-shared`, the **100 % private** PostgreSQL 16 RDB (`pg-analytics-documentia-shared`, `enable_ipam=True`, `sbs_5k` 20 GB, `encryption_at_rest=True`, empty public ACL, database `docia_analytics`), and both **default-deny VPC Network ACLs** (`scaleway.network.Acl` IPv4 `/32`-pinned + IPv6 DROP) on `vpc_id`.
     * **Layer 1B-2 — `stacks/postgres_analytics` (SQL schemas & RBAC, via `scripts/with_analytics_tunnel.sh`)**: Consumes `stacks/analytics` and `stacks/base` outputs to provision PostgreSQL schemas/roles/grants via `pulumi-postgresql` (exporting `metabase_db_user`/`metabase_db_password` to Layer 4D `stacks/metabase`).
  2. **Schema-Level RBAC via `pulumi-postgresql` (`stacks/postgres_analytics`)**: Declaratively manage 5 protected schemas (`data_staging`, `data_sandbox`, `data_prod`, `dbt_dev`, `dbt_prod`) plus `public`, and enforce strict least-privilege RBAC (using `postgresql.GrantRole` for PostgreSQL 16 `DefaultPrivileges` idempotency):
     * `docia_<env>_analytics` (`staging`, `sandbox`, `prod`): RW strictly on `data_<env>` (`search_path=data_<env>`), zero access to `public`, `dbt_*`, or other `data_*` schemas.
     * `dbt`: RW on `dbt_dev` & `dbt_prod` + RO (`SELECT` + `DefaultPrivileges`) on `data_*`, zero access to `public`.
     * `metabase`: RW on `public` + RO (`SELECT` + `DefaultPrivileges` for owner `dbt`) **exclusively on `dbt_prod`** (zero access to `dbt_dev` or `data_*`).
  3. **Metabase BI Behind `oauth2-proxy` + Traefik `ForwardAuth` (Layer 4D `stacks/metabase`, superseding Serverless Container Option M1)**: Host **Metabase** in its own dedicated singleton Kubernetes stack **`stacks/metabase` (`env=shared`)** in namespace `docia-metabase` on `cluster/prod` (`api-system` pool, isolated from tainted `workers`), behind **Traefik v3 native `ForwardAuth`** + **`oauth2-proxy` (`v7.15.5`, ProConnect OIDC restricted to `beta.gouv.fr`, `ext.beta.gouv.fr` & `numerique.gouv.fr`)**, with a dedicated `Ingress` exposing public dashboards (`/public`, `/api/public`, and strict static `/app/*` asset prefixes) without `ForwardAuth`. See [docs/STACK_METABASE.md](STACK_METABASE.md).
  4. **In-VPC `dbt-core` Transformations (Replacing dbt Cloud)**: Run analytics SQL transformations via **`dbt-core` + `dbt-postgres`** (using the `dbt` role reading all three `data_*` schemas and materializing models exclusively in `dbt_prod`; `dbt_dev` is strictly local over SSH tunnel) as a dedicated singleton Layer 4B Kubernetes `CronJob` stack **`stacks/dbt` (`env=shared`)** (`dbt-transform`, `05:30 UTC` right after `replicate-analytics`, `concurrencyPolicy: Forbid`, `activeDeadlineSeconds: 1800`, isolated `docia-dbt` namespace) rather than external dbt Cloud SaaS. To prevent running against an incomplete replication if `replicate-analytics` overruns 30 minutes, `dbt-transform` executes a startup completion/freshness guard (checking a replication completion watermark/metadata table updated at the end of `replicate-analytics` or running `dbt source freshness`); if freshness fails or is not yet met, the run aborts cleanly and catches up automatically on the next daily run (J+1), with optional future evolution to a single chained sequential Job. *(Note: Kubernetes `CronJob` is chosen over Scaleway Serverless Jobs because Scaleway Serverless Jobs do not yet support Private Network attachments in `pulumiverse-scaleway`, whereas Kapsule pods already have VPC-routed private access to `<analytics_db_ip>/32:5432`.)*
* **Rationale**:
  * **Zero public database exposure**: Every database in Document IA (all per-env Main RDBs AND the Shared Analytics RDB) is 100 % private on RFC 1918 IPs. Using `enable_ipam=True` on `pg-analytics-documentia-shared` guarantees Scaleway VPC vRouter cross-PN routing (`pn-<env>` $\rightarrow$ `<analytics_db_ip>/32:5432`) and `.internal` DNS registration, while the stateless IPv4 and IPv6 VPC Network ACLs (`default_policy="drop"`) guarantee that **zero cross-environment traffic** is ever allowed between `pn-staging`, `pn-sandbox`, and `pn-prod`.
  * **Stateless VPC Network ACLs hardened to `/32`, ephemeral return ports `32768-65535` & IPv6 DROP (anti-source-port-5432 bypass)**: Because Scaleway VPC ACLs are stateless, `stacks/analytics` instantiates two `scaleway.network.Acl` resources on `vpc_id`: (1) an **IPv4 ACL** (`is_ipv6=False`, `default_policy="drop"`) pairing each inbound rule (`pn-<boundary> -> <analytics_db_ip>/32:5432`, `src_port_high=65535`) with a restricted return rule (`<analytics_db_ip>/32:5432 -> pn-<boundary>:32768-65535`, matching Linux's ephemeral port range `net.ipv4.ip_local_port_range` and excluding PG `5432`, Redis `6379`, Kubelet `10250`, and Kubernetes NodePorts `30000-32767`), and (2) an **IPv6 ACL** (`is_ipv6=True`, `default_policy="drop"`) blocking all inter-PN IPv6 traffic. **Pinning the IPv4 rules dynamically to `<analytics_db_ip>/32` (rather than the entire `172.16.0.0/24` subnet) is mandatory**: a subnet-wide `/24` return rule would allow any third-party host attached to `pn-analytics` to spoof local source port `5432` and initiate outbound TCP connections toward compute PNs. With `/32` pinning, only return packets originating from `<analytics_db_ip>:5432` are permitted, and any packet from another IP in `pn-analytics` toward compute PNs is unconditionally dropped by the VPC vRouter. *Threat model note*: Because Scaleway VPC ACLs are stateless, a residual attack surface remains on destination ports `32768-65535` in compute PNs if the managed Analytics RDB host itself were compromised; this risk is mitigated by Scaleway's managed RDB OS/hypervisor hardening and pod-side Cilium `NetworkPolicy` ingress rules.
  * **Perimeter ProConnect OIDC on Metabase (Layer 4D `stacks/metabase`)**: Metabase is 100 % stateless (all dashboards, users, and metadata live in PostgreSQL schema `public`). Migrating it from Scaleway Serverless Containers to a dedicated singleton Kapsule stack (`stacks/metabase`, namespace `docia-metabase` on `cluster/prod`) enables perimeter ProConnect OIDC authentication via Traefik v3 `ForwardAuth` + `oauth2-proxy`, zero-egress Cilium isolation on Metabase, and safe public dashboard sharing without extra Load Balancer cost. See [docs/STACK_METABASE.md](STACK_METABASE.md).
  * **Schema-level RBAC via `pulumi-postgresql`**: Scaleway's native `scaleway.databases.Privilege` only grants database-level rights. Using `pulumi-postgresql` (`postgresql.Schema`, `postgresql.Role`, `postgresql.GrantRole`, `postgresql.Grant`, `postgresql.DefaultPrivileges`) enforces strict per-schema isolation between raw replication (`data_*`), dbt development (`dbt_dev`), dbt production (`dbt_prod`), and Metabase internal state (`public`).
  * *Operational note (Zero `--target` bootstrap & SSH tunneling)*: Splitting Layer 1B into `stacks/analytics` (100 % Scaleway API) and `stacks/postgres_analytics` (SQL schemas & RBAC) **completely eliminates two-phase `--target` bootstrap**: `make up stack=analytics env=shared` runs directly against Scaleway without SSH, provisions `pg-analytics-documentia-shared` and the VPC ACLs, and exports `analytics_db_private_host`. Subsequently, `make preview`/`make up`/`make refresh`/`make destroy` on `stacks/postgres_analytics` automatically invokes `scripts/with_analytics_tunnel.sh`, which reads `analytics_db_private_host` from `stacks/analytics`, opens an SSH ControlSocket (`chmod 700` dir `/tmp/docia-tun.XXXXXX/s`, `trap EXIT INT TERM`) through the staging Public Gateway Bastion (or `ANALYTICS_BASTION_ENV=sandbox`), and forwards `127.0.0.1:15432 -> <analytics_db_ip>:5432`. Inside a private VPC CI runner, setting `ANALYTICS_DIRECT_CONNECT=1` bypasses the SSH tunnel and connects directly to `<analytics_db_ip>:5432`. For interactive developer/IDE SQL connections (`psql`, DataGrip, DBeaver), `scripts/dbAnalyticsConnection.sh` opens a dedicated local SSH tunnel using the same Bastion routing.

### ADR-010: Event-Driven Worker Auto-Scaling with KEDA on Redis Streams (`lagCount` + HPA Cooldowns)

* **Decision**: Use **KEDA (Kubernetes Event-driven Autoscaling)** (`redis-streams` trigger on `lagCount`) paired with **Kubernetes HPA `behavior` policies** and the **Kapsule Cluster Autoscaler** to dynamically scale `document-ia-worker` pods and underlying worker VM nodes while strictly replicating the hysteresis and cooldown behavior of the legacy `document-ia-auto-scaler`.
* **Rationale**:
  * Replaces the legacy `document-ia-auto-scaler` daemon (which was built around the Scalingo REST API because Scalingo lacked Redis queue-based auto-scaling) with a native Kubernetes controller requiring zero custom daemon code.
  * **Exact metric parity**: Uses KEDA's `lagCount` parameter (`XINFO GROUPS` consumer group lag = `nb_execution_undelivered`, excluding already in-flight PEL entries), matching the exact signal previously read from `/api/v1/health`.
  * **Anti-flapping cooldowns (`minReplicaCount >= 1`)**: Because KEDA's `spec.cooldownPeriod` only governs `1 -> 0` scale-to-zero transitions, anti-oscillation between `N -> minReplicaCount` is enforced via Kubernetes HPA `behavior` rules (`scaleUp`: max `+1 Pod / 120s` with `30s` stabilization; `scaleDown`: `300s` stabilization window + max `-1 Pod / 300s`).
  * **Graceful drain & zero-loss reclaim on scale-down**: `document-ia-worker` sets `terminationGracePeriodSeconds: 180` (vs. Kubernetes' 30s default) so in-flight OCR/Albert threads finish cleanly and `XACK` before pod termination, backed by already-tested graceful shutdown and Redis Streams `XAUTOCLAIM` reclaim logic inside `document-ia-worker` to guarantee zero data loss on scale-down or unexpected pod restarts.
  * KEDA's operator is provisioned in `stacks/cluster_addons`, while each environment's `ScaledObject` lives alongside `document-ia-worker` in `stacks/apps` (see [Section 4.6](#46-event-driven-worker-auto-scaling-keda--hpa--kapsule-cluster-autoscaler)).

### ADR-011: Shared Private Scaleway Container Registry, Project-Level Cockpit & Observability-as-Code (`stacks/base` + `stacks/observability`)

* **Decision**:
  1. Provision a **single shared private Scaleway Container Registry** (`rg.fr-par.scw.cloud/registry-documentia-shared`, `is_public=False`, `protect=True`) in `stacks/base` (`env=shared`), paired with a dedicated CI push IAM Application (`ci-registry-documentia-shared`, pre-created out-of-band by the DINUM organization administrator — zero `scaleway.iam.*` / `scaleway.secrets.*` resources created by `stacks/base`), so `document-ia` builds immutable multi-stage Nix `FROM scratch` images once and promotes them across `staging`, `sandbox`, and `prod`.
  2. Rely on **Scaleway Cockpit** (project-level prerequisite, enabled by default on Scaleway projects) via **`scaleway.observability.get_grafana_output(...)`** and **`scaleway.observability.get_config_output(...)`** (dynamic `retention_days` bounds validation) and provision a dedicated custom **`scaleway.observability.Source` (`type="logs"`)** once in `stacks/base` (`env=shared`) — automatically wired as a Loki datasource in Cockpit Grafana and exposing its HTTPS `push_url` — while creating per-boundary **write-only** `scaleway.observability.Token` credentials (`write_logs=True`, `query_logs=False`, `write_metrics=False`, `setup_*_rules=False`) in `stacks/network` (no mTLS enrollment required; zero read/admin rights if a pod token leaks).
  3. Manage **Grafana dashboards and alerting declaratively as code** in a dedicated stack **`stacks/observability` (`env=shared`)**:
     * **Dashboards**: Versioned JSON files (`stacks/observability/dashboards/*.json`, zero hardcoded Scaleway UUIDs via dynamic `${DOCIA_LOKI_DATASOURCE_UID}` substitution) provisioned into a custom `Document IA` folder via **`pulumiverse-grafana`**, authenticating to Scaleway Cockpit's Grafana endpoint using Scaleway IAM (`auth="anonymous"`, `store_dashboard_sha256=True` — no legacy Grafana user/password) with `X-Auth-Token: <SCW_SECRET_KEY>` injected strictly at runtime via `GRAFANA_HTTP_HEADERS` (`scripts/with_observability_auth.sh` in local `Makefile` and `scripts/ci_pulumi_deploy.sh` in CI) so `SCW_SECRET_KEY` is never persisted in the shared Pulumi S3 state (`SEC-08`).
     * **Infrastructure Alerts & Webhook-Only Routing (Zero Email)**: Scaleway's native managed-metric alerts (Kubernetes Kapsule, PostgreSQL RDB, Redis, Load Balancer) are dynamically selected via `scaleway.observability.get_preconfigured_alert_output` and enabled on **`scaleway.observability.AlertManager`** with `contact_points=[]` (zero email notifications). Because Scaleway's `AlertManager` Terraform/Pulumi resource only supports email contact points, webhook delivery (Slack / Mattermost `slack_configs` by default, or generic `webhook_configs`) is provisioned declaratively via an autonomous Pulumi dynamic resource (`CockpitAlertmanagerConfig`) targeting Cockpit's Alertmanager API (`POST /api/v1/alerts`, authenticated by a least-privilege token with `setup_alerts=True`) whenever the encrypted `observability:webhook_url` secret is set.
     * **Custom Application & K8s Alerts (Loki / LogQL & Prometheus/Mimir Metrics / PromQL)**: Document IA emits application logs and operational metrics (`redis_delivery`, `event_purge`) to Loki (`logs-documentia-shared`) while Kubernetes pod/cluster metrics (`k8s-monitoring` / `kube-state-metrics`) are scraped into Cockpit Prometheus Metrics (`cockpit_metrics_url`). Because Scaleway Cockpit evaluates rules at the data-source level, custom alert rules are versioned as YAML in `stacks/observability/alerts/*.yaml` (LogQL, pushed to Loki Ruler `/loki/api/v1/rules/<namespace>`) and `stacks/observability/metrics_alerts/*.yaml` (PromQL, pushed to Prometheus/Mimir Metrics Ruler `/prometheus/config/v1/rules/<namespace>`) via `CockpitRuleGroup` using a least-privilege token (`setup_logs_rules=True`, `setup_metrics_rules=True`, `setup_alerts=True`; all 6 data read/write scopes `False`), routed through Cockpit's Alert Manager.
* **Rationale**:
  * Scaleway Cockpit is a **singleton per Scaleway Project** (`DocumentIA`); declaring its custom log `observability.Source` and Grafana lookup in `stacks/base` prevents duplicate-resource conflicts across per-environment stacks.
  * Isolating dashboards and alert rules into **`stacks/observability`** guarantees zero blast radius on `stacks/base` (VPC, Registry) or `stacks/analytics` (VPC Network ACLs) whenever dashboards or alert thresholds are updated, and makes the entire observability setup reproducible with a single `make up stack=observability env=shared`.
  * A shared Container Registry avoids triplicating ~1.5 GiB worker images (containing 418 MiB of SHA-256 verified AI/OCR weights) and keeps image pulls inside the local `fr-par` Scaleway backbone during worker scale-up events.
  * `document-ia-api` and `document-ia-worker` natively emit structured JSON logs and fixed-schema operational metrics (`redis_delivery`, `event_purge`) directly to Loki (`/loki/api/v1/push`) with Bearer authentication.

### ADR-012: Environment Isolation Topologies (Symmetric vs. 2-Cluster `non-prod` / `prod`)

* **Decision**: Design the stack contracts (`stacks/network`, `stacks/cluster`, `stacks/cluster_addons`, `stacks/data`, `stacks/apps`) to natively support **two deployment topologies** inside the shared VPC without duplicating application or data stack code. Both topologies are documented side-by-side below until the final trade-off (cost/operations vs. strict cluster symmetry) is ratified:
  * **Topology A — Fully Symmetric (3 Clusters: `staging`, `sandbox`, `prod`)**: Every environment owns its dedicated Private Network (non-overlapping CIDR in the shared VPC), Public Gateway, Load Balancer, and Kapsule cluster (`stacks/network`, `stacks/cluster`, and `stacks/cluster_addons` instantiated 3 times).
  * **Topology B — Shared Non-Prod + Dedicated Prod (2 Clusters: `non-prod`, `prod`)**: `staging` and `sandbox` share a single `non-prod` Private Network, Public Gateway, Load Balancer, and Kapsule cluster, isolated by dedicated **Kubernetes Namespaces** (`docia-staging`, `docia-sandbox`) and strict **Cilium `NetworkPolicy`** rules; `prod` remains 100% physically isolated in its own `prod` Private Network and cluster.
* **Key Invariant Across Both Topologies**:
  * **100 % Private Analytics & Metabase**: Both topologies share the exact same `stacks/base` (Shared VPC), `stacks/analytics` (`pn-analytics-documentia-shared` + private Analytics RDB + default-deny IPv4/IPv6 VPC ACLs), `stacks/postgres_analytics` (SQL schemas/RBAC), and `stacks/metabase` (Layer 4D singleton BI stack on `cluster/prod`).
  * **`stacks/data` is ALWAYS 100% isolated per environment** (`staging`, `sandbox`, `prod` each have their own dedicated Main PostgreSQL 16 RDB, Managed Redis 8.6.6 TLS, S3 Bucket with 7-day lifecycle + SSE-S3 `AES256`, and S3 Bucket Policy).
  * **`stacks/apps` is ALWAYS deployed per environment** (`staging`, `sandbox`, `prod`), consuming `network_env` and `cluster_env` from Pulumi stack config (`network_env == env` in Topology A; `network_env == "non-prod"` for `staging`/`sandbox` in Topology B).

| Dimension | Topology A — Fully Symmetric (`staging` / `sandbox` / `prod`) | Topology B — 2 Clusters (`non-prod` + `prod`) |
|---|---|---|
| **Shared VPC & Analytics** | 1 VPC (`stacks/base`) + `pn-analytics` (`172.16.0.0/24`) + Private PG 16 + Default-Deny IPv4/IPv6 VPC ACLs (`stacks/analytics`) + SQL RBAC (`stacks/postgres_analytics`) + Metabase BI (`stacks/metabase` on `prod`) | *Identical* |
| **Private Networks (CIDRs)** | `pn-staging` (`172.16.4.0/22`), `pn-sandbox` (`172.16.8.0/22`), `pn-prod` (`172.16.12.0/22`) | `pn-non-prod` (`172.16.4.0/22`), `pn-prod` (`172.16.12.0/22`) |
| **Network & Compute Stacks** | 3x `stacks/network` + 3x `stacks/cluster` + 3x `stacks/cluster_addons` | 2x `stacks/network` (`non-prod`, `prod`) + 2x `stacks/cluster` + 2x `stacks/cluster_addons` (`non-prod`, `prod`) |
| **Data & App Stacks** | 3x `stacks/data` + 3x `stacks/apps` | 3x `stacks/data` + 3x `stacks/apps` *(identical)* |
| **Fixed Infra Overhead** | 3 Load Balancers, 3 Public Gateways, 3x `api-system` + `workers` Node Pools | 2 Load Balancers, 2 Public Gateways, 2x `api-system` + `workers` Node Pools (~30–35% lower baseline cost on non-prod) |
| **Cluster Upgrade & K8s Ops** | 3 Kapsule clusters to upgrade/monitor; `staging` mirrors `prod` 1:1 | 2 Kapsule clusters to upgrade/monitor; `non-prod` hosts both `docia-staging` and `docia-sandbox` namespaces |
| **Blast Radius (`staging` ↔ `sandbox`)** | Network L2/L3 (separate PNs blocked by VPC ACL) + separate K8s control planes & nodes | Logical (separate K8s Namespaces, Cilium `NetworkPolicy`, separate RDB/Redis/S3; shared K8s control plane, ingress LB & NAT IP) |
| **Prod Isolation** | 100% isolated (dedicated PN blocked by VPC ACL + dedicated cluster) | 100% isolated *(identical to Topology A)* |

### ADR-013: DNS Hosting on OVH & Fully Automated Let's Encrypt TLS

* **Decision**:
  1. **Keep the DNS zone on OVH** (no NS delegation to Scaleway DNS required at launch). Because Load Balancer IPv4 addresses are reserved statically in `stacks/network` (`lb_public_ip`), only static `A` DNS entries are maintained in OVH for `api.*`, `console.*`, and `metabase.*` (hosted in Layer 4D `stacks/metabase` on `cluster/prod`).
  2. **Public Hostname Convention**:
     * API: `api.<env>.<domain>` (prod: `api.<domain>`)
     * Evaluation Console (`document-ia-evals`): **`console.<env>.<domain>`** (prod: **`console.<domain>`**)
     * Metabase BI: `metabase.<domain>`
  3. **100 % Automated Let's Encrypt TLS (DNS-Provider Agnostic)**:
     * **Kapsule clusters (`api.*`, `console.*` & `metabase.*`)**: Scaleway LB forwards raw TCP `80`/`443` with Proxy Protocol v2 to **Traefik**, and **`cert-manager`** (`ClusterIssuer` using ACME **HTTP-01**) automatically issues and renews TLS certificates per Kubernetes `Ingress` without requiring any OVH DNS API credentials. See [`docs/STACK_METABASE.md`](STACK_METABASE.md) for `metabase.<domain>` Ingress and `ForwardAuth` details.
* **Rationale**:
  * **Zero-risk incremental migration from Scalingo**: Preserves all existing OVH records (MX, SPF/DKIM, active Scalingo routes) and allows switching one environment at a time (`staging` $\rightarrow$ `sandbox` $\rightarrow$ `prod`) with instant DNS rollback.
  * **Minimal static DNS footprint**: Only 7 static `A` records total across all environments (all pointing to immutable reserved LB IPs), never broken by cluster rebuilds.
  * *Operational check on OVH*: If the OVH zone defines `CAA` records, ensure `0 issue "letsencrypt.org"` is permitted so `cert-manager` can issue certificates.
  * *Future evolution*: Delegating a subdomain to Scaleway DNS (or automating OVH records via `pulumi-ovh`) remains a non-breaking option if dynamic preview environments or wildcard (`DNS-01`) certificates are ever needed.

#### OVH DNS Records Matrix

| Hostname | Record Type | Target (Topology A — 3 Clusters) | Target (Topology B — 2 Clusters) | TLS Issued Automatically By |
|---|---|---|---|---|
| `api.staging.<domain>` | `A` | `lb_public_ip` (`network/staging`) | `lb_public_ip` (`network/non-prod`) | `cert-manager` (HTTP-01) + Traefik |
| `console.staging.<domain>` | `A` | `lb_public_ip` (`network/staging`) | `lb_public_ip` (`network/non-prod`) | `cert-manager` (HTTP-01) + Traefik |
| `api.sandbox.<domain>` | `A` | `lb_public_ip` (`network/sandbox`) | `lb_public_ip` (`network/non-prod`) | `cert-manager` (HTTP-01) + Traefik |
| `console.sandbox.<domain>` | `A` | `lb_public_ip` (`network/sandbox`) | `lb_public_ip` (`network/non-prod`) | `cert-manager` (HTTP-01) + Traefik |
| `api.<domain>` | `A` | `lb_public_ip` (`network/prod`) | `lb_public_ip` (`network/prod`) | `cert-manager` (HTTP-01) + Traefik |
| `console.<domain>` | `A` | `lb_public_ip` (`network/prod`) | `lb_public_ip` (`network/prod`) | `cert-manager` (HTTP-01) + Traefik |
| `metabase.<domain>` | `A` | `lb_public_ip` (`network/prod`) | `lb_public_ip` (`network/prod`) | `cert-manager` (HTTP-01) + Traefik (`stacks/metabase`) |

### ADR-014: Native Scaleway Backup, GDPR-Aligned Retention & Disaster Recovery Policy

* **Decision**: Rely exclusively on **Scaleway-native managed backups, snapshots, HA, and versioning** (zero custom backup scripts), enforce **`backup_same_region=True`** (`fr-par`) for DINUM data sovereignty, align **`pg-main` backup retention to 7 days** with Document IA's GDPR anonymization cycle, retain **`pg-analytics` backups for 30 days**, and enforce **`pulumi.ResourceOptions(protect=True)`** on critical stateful production resources.
* **Rationale**:
  * **GDPR / PPI consistency**: Because `remove-ppi` anonymizes Main DB `event_store` payloads after 7 days (`EVENT_STORE_PPI_RETENTION_DAYS=7`) and S3 expires uploaded documents after 7 days, keeping `pg-main` backups for 30+ days would retain un-anonymized PPI well past its retention horizon. Capping `pg-main` at **`backup_schedule_retention=7`** keeps backup retention aligned with GDPR minimization.
  * **Compensating for no native WAL PITR on Scaleway RDB**: On production `RDB-DEDICATED3-2C-8G` (`sbs_5k` Block Storage) instances, Scaleway automated backups are fast **Block Storage snapshots** rather than continuous WAL Point-in-Time Recovery (PITR). Scheduling **`backup_schedule_frequency=6` or `12` hours** on `prod` `pg-main` bounds the logical RPO (accidental drop / bad migration) without adding custom WAL-archiving infrastructure, while **`is_ha_cluster=True`** provides zero-data-loss failover against hardware failures.
  * **Longer retention for anonymized Analytics & Metabase**: `pg-analytics-documentia-shared` stores only anonymized events (`data_staging`/`data_sandbox`/`data_prod` and `dbt_dev`/`dbt_prod` schemas) plus Metabase dashboards/metadata (`public` schema), allowing a safe **30-day retention** to protect BI work.
  * **Accidental deletion guard**: Enabling Pulumi `protect=True` on production `pg-main`, `pg-analytics`, and critical secrets prevents accidental destruction or destructive replacement via `make destroy` / `make up`. See [Section 4.7](#47-backup-retention--disaster-recovery-policy) for the full policy matrix and recovery procedure.

---

## 4. Target Scaleway Cloud Architecture (Document IA Hosting)

### 4.0. Big Picture — Global Cloud Architecture Overview

This high-level view summarizes the complete request and data path from **Public Internet** users through the **public entry/egress gateways** into the **100 % private Scaleway VPC** and **regional managed services** (`fr-par`). Detailed deep-dive views follow in Sections 4.1–4.6.

```mermaid
flowchart LR
    classDef internet fill:#e8f4fd,stroke:#1d6fa5,stroke-width:2px,color:#0d3b66
    classDef gateway fill:#fff3cd,stroke:#d97706,stroke-width:2px,color:#78350f
    classDef privateCompute fill:#e6f4ea,stroke:#1e7e34,stroke-width:2px,color:#14532d
    classDef privateData fill:#f3e8ff,stroke:#7c3aed,stroke-width:2px,color:#4c1d95
    classDef security fill:#fee2e2,stroke:#dc2626,stroke-width:2px,color:#7f1d1d
    classDef scwService fill:#f1f5f9,stroke:#475569,stroke-width:2px,color:#1e293b

    subgraph INBOUND["Internet (Inbound)"]
        USERS(["Users & API Consumers"]):::internet
        DNS["DNS (OVH)"]:::internet
    end

    subgraph ENTRY["Public Entry Points"]
        LB["Public Load Balancer<br/>(api.* · console.*)"]:::gateway
        METABASE["Metabase BI<br/>(metabase.*)"]:::gateway
    end

    subgraph VPC["Scaleway Private VPC — Zero Public IP"]
        subgraph PN_ENV["Environment Private Network"]
            KAPSULE["Kapsule Kubernetes Cluster"]:::privateCompute
            PG_MAIN[("PostgreSQL")]:::privateData
            REDIS[("Redis")]:::privateData
        end

        VPC_ACL{{"VPC Network ACL (Default DROP)<br/>Allows SQL to Analytics only"}}:::security

        subgraph PN_ANA["Analytics Private Network"]
            PG_ANA[("PostgreSQL Analytics")]:::privateData
        end
    end

    subgraph EGRESS["NAT Egress & Bastion"]
        PGW["Public Gateway<br/>(Outbound NAT · SSH Bastion)"]:::gateway
    end

    subgraph OUTBOUND["Outbound Destinations"]
        EXT["External Services<br/>(Albert · ProConnect · Webhooks)"]:::internet
        S3[("Object Storage S3")]:::scwService
        REG["Container Registry"]:::scwService
        COCKPIT["Cockpit (Observability)"]:::scwService
    end

    USERS -->|"HTTPS"| DNS
    DNS -->|"api.* / console.*"| LB
    DNS -->|"metabase.*"| METABASE
    LB --> KAPSULE
    METABASE -->|"Private network"| PG_ANA

    KAPSULE --> PG_MAIN
    KAPSULE --> REDIS
    KAPSULE --> VPC_ACL
    VPC_ACL --> PG_ANA

    KAPSULE -->|"NAT"| PGW
    PGW -->|"HTTPS"| EXT
    PGW --> S3
    PGW --> REG
    PGW --> COCKPIT
```

---

### 4.1. Application Workloads & Data Stores Overview

Document IA consists of **5 runtime workloads** built from hardened multi-stage Nix `FROM scratch` container images (running as UID `10001:10001` with read-only `/app`, `.venv`, and `.models/`), **1 BI Serverless Container** (`Metabase`), and **4 managed data/storage services**:

```mermaid
classDiagram
    class DocumentIA_API {
        +Image: document-ia-api
        +InitContainer: migrate (Alembic + pg_advisory_lock, Main DB only)
        +Runtime: FastAPI (Gunicorn + Uvicorn :8000, AUTO_MIGRATE=false, WEB_CONCURRENCY=1/2)
        +Background: AsyncIoConsumer (webhook_stream)
        +Admission: Redis Lua quota & backlog hysteresis
    }
    class DocumentIA_Worker {
        +Image: document-ia-worker (--target worker)
        +Runtime: ThreadConsumer (event_stream, REDIS_WORKER_NUMBER=8)
        +Models: YOLOWorld + CLIP ViT-B-32 + QRDet + Tesseract fra
        +Resources: 1500m CPU req (no CPU limit), OMP_NUM_THREADS=2 (configurable), MALLOC_ARENA_MAX=2, 2Gi-3Gi RAM
        +Security: YOLO_OFFLINE=true, SHA-256 verify, SafeAsyncHTTPTransport
    }
    class DocumentIA_Evals {
        +Image: document-ia-evals
        +Runtime: Streamlit (:8501)
        +Auth: ProConnect (OIDC)
        +Exposure: Public HTTPS via Load Balancer
    }
    class Cron_RemovePPI {
        +Image: document-ia-worker (--target remove_ppi)
        +Schedule: 0 3 * * * (Daily 03:00 UTC)
        +Sizing: Small (Scalingo S equivalent)
        +Action: In-place GDPR anonymization in Main DB (> 7 days)
    }
    class Cron_ReplicateAnalytics {
        +Image: document-ia-worker (--target replicate_analytics)
        +Schedule: 0 5 * * * (Daily 05:00 UTC, concurrencyPolicy=Forbid)
        +Sizing: Large (Scalingo L equivalent)
        +Startup: Alembic auto_migrate_analytics() on schema=data_<env>
        +Action: Incremental anonymized upsert + updates completion watermark
    }
    class Cron_DbtTransform {
        +Image: docia-dbt (dbt-core + dbt-postgres, Shared Registry)
        +Schedule: 30 5 * * * (Daily 05:30 UTC, concurrencyPolicy=Forbid)
        +Guard: Watermark / dbt source freshness check (J+1 catch-up if overrun)
        +Action: Runs dbt models on Analytics DB (reads data_*, writes dbt_prod, 100% private)
    }
    class Metabase_BI {
        +Runtime: Scaleway Serverless Container (min_scale=1, :3000, https_connections_only=True)
        +Network: Attached to pn-analytics (100% private DB link)
        +Exposure: Native HTTPS endpoint or Managed TLS Custom Domain (metabase.*)
    }

    DocumentIA_API --> DocumentIA_Worker : "Publishes via Redis event_stream"
    DocumentIA_Worker --> DocumentIA_API : "Publishes webhooks via webhook_stream"
    Cron_RemovePPI ..> DocumentIA_API : "Sanitizes Main DB event_store"
    Cron_ReplicateAnalytics ..> Cron_RemovePPI : "Replicates to Analytics DB schema=data_<env>"
    Cron_DbtTransform ..> Cron_ReplicateAnalytics : "Transforms data_* -> dbt_prod (role: dbt)"
    Metabase_BI ..> Cron_DbtTransform : "Queries dbt_prod (RO) & public (RW)"
```

---

### 4.2. Network Topology: Shared VPC with Default-Deny ACL & 100% Private Databases

The diagram below illustrates the standard per-cluster network perimeter inside the **shared Regional VPC** (`vpc-documentia-shared`, with Scaleway VPC Routing + default-deny IPv4/IPv6 VPC Network ACLs managed in `stacks/analytics`):

```mermaid
flowchart TB
    subgraph INTERNET["Public Internet"]
        CLIENT["API Consumers"]
        EVAL_USER["Internal Evaluators & BI Users"]
        PROCONNECT["ProConnect (Gouv OIDC)"]
        WEBHOOK_DST["Customer Webhook Endpoints"]
        EXT_DOC["External Document Hosts<br/>(file_url HTTPS / Presigned S3)"]
        ALBERT["Albert API (DINUM)<br/>https://albert.api.etalab.gouv.fr/v1"]
    end

    subgraph SCW_SHARED["External DNS (OVH) & Scaleway Regional Services (fr-par — Reached via NAT)"]
        DNS["OVH DNS Zone<br/>api.* / console.* (A) · metabase.* (CNAME)"]
        S3_APP[("Scaleway Object Storage<br/>documents-documentia-env<br/>(Private + 7d Lifecycle + Bucket Policy)")]
        REGISTRY["Shared Container Registry<br/>rg.fr-par.scw.cloud/registry-documentia-shared"]
        SECRETS["Scaleway Secret Manager<br/>(/docia/env/*)"]
        COCKPIT["Scaleway Cockpit (Project Singleton)<br/>(Managed Loki & Grafana)"]
    end

    subgraph SHARED_VPC["Shared Regional VPC (vpc-documentia-shared — VPC Routing Enabled + Default-Deny VPC Network ACL)"]
        VPC_ACL["VPC Network ACL (stacks/analytics · IPv4+IPv6 · default_policy=DROP)<br/>Allows ONLY: pn-&lt;env&gt; -> pg-analytics (&lt;analytics_db_ip&gt;/32:5432) (+ return 32768-65535)<br/>Blocks ALL cross-env & Metabase -> env traffic"]

        subgraph ENV_PN["stacks/network — Environment Private Network (172.16.x.0/22 — ZERO PUBLIC IP ON NODES & DATA)"]
            LB["Scaleway Load Balancer (Single Public Ingress)<br/>Managed by Traefik CCM on Reserved IP - TCP L4 + Proxy Protocol v2"]
            PGW["Scaleway Public Gateway (NAT Egress & SSH Bastion)<br/>Reserved Static Outbound IP"]

            subgraph KAPSULE["stacks/cluster + stacks/apps — Kapsule Cluster (Private Node Pools: public_ip_disabled=True)"]
                INGRESS["Traefik + cert-manager<br/>Automated Let's Encrypt TLS 1.3 & Host Routing"]
                API["Deployment: document-ia-api<br/>(FastAPI + AsyncIoConsumer Webhooks)"]
                EVALS["Deployment: document-ia-evals<br/>(Streamlit Console + ProConnect Auth)"]
                WORKER["Deployment: document-ia-worker<br/>(ThreadConsumer + OCR/YOLO/CLIP/QRDet)"]
                KEDA["KEDA Operator<br/>(Redis Streams Lag Trigger)"]
                CRON_PPI["CronJob: remove-ppi<br/>(03:00 UTC - J+7 Anonymization)"]
                CRON_REPL["CronJob: replicate-analytics<br/>(05:00 UTC -> schema=data_&lt;env&gt;)"]
                CRON_DBT["CronJob: dbt-transform<br/>(05:30 UTC -> data_* to dbt_prod)"]
            end

            subgraph ENV_DATA["stacks/data (per env) — Managed Data Stores (Private Network Endpoints Only)"]
                PG_MAIN[("Scaleway RDB PostgreSQL Main<br/>(event_store, organization, api_key, webhook)")]
                REDIS[("Scaleway Managed Redis 7+<br/>(maxmemory-policy=noeviction)")]
            end
        end

        subgraph PN_ANALYTICS["Layer 1B (stacks/analytics + stacks/postgres_analytics) — pn-analytics-documentia-shared (172.16.0.0/24)"]
            METABASE["Metabase Serverless Container (stacks/postgres_analytics)<br/>(min_scale=1, https_connections_only=True, Optional Custom Domain)"]
            PG_ANALYTICS[("Shared RDB PostgreSQL 16 Analytics (stacks/analytics — 100% PRIVATE, sbs_5k)<br/>(Schemas & RBAC via stacks/postgres_analytics / pulumi-postgresql)<br/>• schema 'public' : Metabase internal (RW metabase)<br/>• schemas 'data_staging' | 'data_sandbox' | 'data_prod' : anonymized events<br/>• schemas 'dbt_dev' | 'dbt_prod' : dbt models (RO metabase on dbt_prod only)")]
        end
    end

    %% Inbound Traffic
    CLIENT -->|"HTTPS 443 (api.*)"| DNS
    EVAL_USER -->|"HTTPS 443 (console.* / metabase.*)"| DNS
    DNS -->|"api.* / console.* (A)"| LB
    DNS -->|"metabase.* (CNAME)"| METABASE
    LB -->|"TCP 80/443 + Proxy Protocol v2 (RFC 1918)"| INGRESS
    INGRESS -->|"api.*"| API
    INGRESS -->|"console.*"| EVALS

    %% East-West Private Network Traffic (Direct L2/L3)
    API -->|"Private SQL (5432)"| PG_MAIN
    API -->|"Lua Admission / Quotas / XADD (6379)"| REDIS
    EVALS -->|"Internal HTTP"| API
    WORKER -->|"XREADGROUP / XCLAIM / DLQ (6379)"| REDIS
    WORKER -->|"Private SQL Event Store (5432)"| PG_MAIN
    KEDA -->|"Inspect Consumer Group Lag (6379)"| REDIS
    KEDA -.->|"Scale 1..N Replicas & Nodes (HPA Cooldowns)"| WORKER
    CRON_PPI -->|"Anonymize J+7 Payloads (5432)"| PG_MAIN
    CRON_REPL -->|"1. Incremental Read (5432)"| PG_MAIN

    %% Private VPC-Routed Analytics Traffic (Zero Public IP — replicate-analytics & dbt-transform CronJobs ONLY)
    CRON_REPL & CRON_DBT -->|"Private VPC Route (5432)"| VPC_ACL
    VPC_ACL -->|"Allowed TCP 5432"| PG_ANALYTICS
    METABASE -->|"Private SQL on pn-analytics (5432)"| PG_ANALYTICS

    %% Outbound Traffic (NAT Egress via Public Gateway)
    API & WORKER & EVALS & CRON_REPL & CRON_DBT -->|"Default Route (NAT)"| PGW
    PGW -->|"Scaleway Backbone (HTTPS)"| S3_APP & REGISTRY & COCKPIT & SECRETS
    PGW -->|"OIDC HTTPS"| PROCONNECT
    PGW -->|"OCR & LLM (HTTPS)"| ALBERT
    PGW -->|"Anti-SSRF Pinned Socket (HTTPS)"| EXT_DOC
    PGW -->|"Webhook Notifications (HTTPS)"| WEBHOOK_DST
```

---

### 4.3. Topology Comparison Diagrams (Option A vs. Option B)

#### Topology A — Fully Symmetric (3 Dedicated Clusters & 3 Isolated PNs Inside the Shared VPC)

```mermaid
flowchart TB
    BASE["stacks/base (env=shared)<br/>Shared VPC + Cockpit Log Source + Shared Registry"]

    subgraph SHARED_VPC_A["Shared Regional VPC (vpc-documentia-shared — VPC ACL IPv4+IPv6: default_policy=DROP)"]
        ANA["Layer 1B: stacks/analytics + stacks/postgres_analytics (shared)<br/>pn-analytics-documentia-shared (172.16.0.0/24) + VPC ACL (/32)<br/>Private PG 16 (enable_ipam=True, sbs_5k) + RBAC (data_*, dbt_dev/prod)<br/>+ Metabase Serverless Container (https_connections_only=True)"]

        subgraph STG["Environment: staging (100% Dedicated Cluster & PN)"]
            N_STG["stacks/network (staging)<br/>pn-staging (172.16.4.0/22) + PGW + LB IP"]
            D_STG["stacks/data (staging)<br/>PG Main + Redis + S3"]
            C_STG["stacks/cluster + stacks/cluster_addons (staging)<br/>Kapsule + ACL (SEC-04) + Traefik + cert-manager + KEDA + ARC"]
            A_STG["stacks/apps (staging)<br/>Namespace: docia-staging"]
            N_STG --> D_STG & C_STG
            C_STG & D_STG --> A_STG
        end

        subgraph SBX["Environment: sandbox (100% Dedicated Cluster & PN)"]
            N_SBX["stacks/network (sandbox)<br/>pn-sandbox (172.16.8.0/22) + PGW + LB IP"]
            D_SBX["stacks/data (sandbox)<br/>PG Main + Redis + S3"]
            C_SBX["stacks/cluster + stacks/cluster_addons (sandbox)<br/>Kapsule + ACL (SEC-04) + Traefik + cert-manager + KEDA + ARC"]
            A_SBX["stacks/apps (sandbox)<br/>Namespace: docia-sandbox"]
            N_SBX --> D_SBX & C_SBX
            C_SBX & D_SBX --> A_SBX
        end

        subgraph PRD["Environment: prod (100% Dedicated Cluster & PN)"]
            N_PRD["stacks/network (prod)<br/>pn-prod (172.16.12.0/22) + PGW + LB IP"]
            D_PRD["stacks/data (prod)<br/>PG Main (HA) + Redis (HA) + S3"]
            C_PRD["stacks/cluster + stacks/cluster_addons (prod)<br/>Kapsule + ACL (SEC-04) + Traefik + cert-manager + KEDA + ARC"]
            A_PRD["stacks/apps (prod)<br/>Namespace: docia-prod"]
            N_PRD --> D_PRD & C_PRD
            C_PRD & D_PRD --> A_PRD
        end
    end

    BASE --> ANA & N_STG & N_SBX & N_PRD
    A_STG -.->|"Private VPC Route :5432 (schema=data_staging)"| ANA
    A_SBX -.->|"Private VPC Route :5432 (schema=data_sandbox)"| ANA
    A_PRD -.->|"Private VPC Route :5432 (schema=data_prod)"| ANA
```

#### Topology B — 2 Clusters (`non-prod` Hosting `staging` + `sandbox`, Dedicated `prod` Inside the Shared VPC)

```mermaid
flowchart TB
    BASE["stacks/base (env=shared)<br/>Shared VPC + Cockpit Log Source + Shared Registry"]

    subgraph SHARED_VPC_B["Shared Regional VPC (vpc-documentia-shared — VPC ACL IPv4+IPv6: default_policy=DROP)"]
        ANA["Layer 1B: stacks/analytics + stacks/postgres_analytics (shared)<br/>pn-analytics-documentia-shared (172.16.0.0/24) + VPC ACL (/32)<br/>Private PG 16 (enable_ipam=True, sbs_5k) + RBAC (data_*, dbt_dev/prod)<br/>+ Metabase Serverless Container (https_connections_only=True)"]

        subgraph NONPROD["Shared Non-Prod Boundary (1 PN, 1 PGW, 1 LB, 1 Kapsule Cluster)"]
            N_NP["stacks/network (non-prod)<br/>pn-non-prod (172.16.4.0/22) + PGW + LB IP"]
            C_NP["stacks/cluster + stacks/cluster_addons (non-prod)<br/>Kapsule (Cilium) + ACL (SEC-04) + Traefik + cert-manager + KEDA + ARC<br/>Namespaces: docia-staging | docia-sandbox"]

            subgraph NP_STG["Staging Slice (Dedicated Data + Isolated Namespace)"]
                D_STG_B["stacks/data (staging)<br/>PG Main + Redis + S3 (Private on pn-non-prod)"]
                A_STG_B["stacks/apps (staging)<br/>NS: docia-staging + Cilium NetPol"]
            end

            subgraph NP_SBX["Sandbox Slice (Dedicated Data + Isolated Namespace)"]
                D_SBX_B["stacks/data (sandbox)<br/>PG Main + Redis + S3 (Private on pn-non-prod)"]
                A_SBX_B["stacks/apps (sandbox)<br/>NS: docia-sandbox + Cilium NetPol"]
            end

            N_NP --> C_NP & D_STG_B & D_SBX_B
            C_NP & D_STG_B --> A_STG_B
            C_NP & D_SBX_B --> A_SBX_B
        end

        subgraph PRD_B["Production Boundary (100% Dedicated Cluster & PN)"]
            N_PRD_B["stacks/network (prod)<br/>pn-prod (172.16.12.0/22) + PGW + LB IP"]
            D_PRD_B["stacks/data (prod)<br/>PG Main (HA) + Redis (HA) + S3"]
            C_PRD_B["stacks/cluster (prod)<br/>Kapsule (Cilium) + Traefik + cert-manager + KEDA"]
            A_PRD_B["stacks/apps (prod)<br/>Namespace: docia-prod"]
            N_PRD_B --> D_PRD_B & C_PRD_B
            C_PRD_B & D_PRD_B --> A_PRD_B
        end
    end

    BASE --> ANA & N_NP & N_PRD_B
    A_STG_B -.->|"Private VPC Route :5432 (schema=data_staging)"| ANA
    A_SBX_B -.->|"Private VPC Route :5432 (schema=data_sandbox)"| ANA
    A_PRD_B -.->|"Private VPC Route :5432 (schema=data_prod)"| ANA
```

> [!NOTE]
> In **Topology B**, Cilium `NetworkPolicy` rules strictly isolate `docia-staging` and `docia-sandbox`: pods in `docia-staging` can only connect to `pg-main-staging`, `redis-staging`, and `pg-analytics` (`<analytics_db_ip>/32:5432`) (never to `sandbox` pods or `sandbox` databases), and vice versa. In both topologies, the **VPC Network ACL (`default_policy="drop"`)** prevents any packet from crossing between `pn-prod` and non-prod Private Networks.

---

### 4.4. Deep Dive — Network Isolation & Defense-in-Depth

Network isolation is enforced across **two complementary layers**:
1. **Layer L3 Inter-Private-Network (Scaleway VPC Network ACL)** — stateless `/32`-pinned firewall isolating environments (`staging`, `sandbox`, `prod`) and blocking Metabase from reaching any compute network.
2. **Layer L3/L4 Intra-Cluster (Cilium `NetworkPolicy`)** — per-pod East-West and Egress allowlists inside each Kapsule namespace (`docia-<env>`).

#### 4.4.1. Inter-Private-Network Isolation (Shared VPC, VPC ACL `/32`, Gateways & Managed Services)

```mermaid
flowchart LR
    classDef internet fill:#e8f4fd,stroke:#1d6fa5,stroke-width:2px,color:#0d3b66
    classDef gateway fill:#fff3cd,stroke:#d97706,stroke-width:2px,color:#78350f
    classDef prod fill:#dcfce7,stroke:#15803d,stroke-width:2px,color:#14532d
    classDef nonprod fill:#e0f2fe,stroke:#0369a1,stroke-width:2px,color:#0c4a6e
    classDef analytics fill:#f3e8ff,stroke:#7c3aed,stroke-width:2px,color:#4c1d95
    classDef acl fill:#fee2e2,stroke:#dc2626,stroke-width:2px,color:#7f1d1d
    classDef scwService fill:#f1f5f9,stroke:#475569,stroke-width:2px,color:#1e293b

    subgraph INTERNET_IN["Internet (Inbound)"]
        USERS(["Users & API Consumers"]):::internet
        DNS["DNS (OVH)"]:::internet
    end

    subgraph PUBLIC_IN["Public Entry Points"]
        LB["Public Load Balancer<br/>(1 per cluster · api.* / console.*)"]:::gateway
        METABASE["Metabase BI<br/>(metabase.* · Serverless Container)"]:::gateway
    end

    subgraph VPC["Scaleway Private VPC (vpc-documentia-shared · fr-par · Zero Public IP)"]
        subgraph PN_STG["pn-staging (172.16.4.0/22)"]
            STG_RES["Kapsule + PG Main + Redis"]:::nonprod
        end

        subgraph PN_SBX["pn-sandbox (172.16.8.0/22)"]
            SBX_RES["Kapsule + PG Main + Redis"]:::nonprod
        end

        subgraph PN_PRD["pn-prod (172.16.12.0/22)"]
            PRD_RES["Kapsule + PG Main (HA) + Redis (HA)"]:::prod
        end

        VPC_ACL{{"VPC Network ACL (stacks/analytics · IPv4+IPv6 · default_policy=DROP)<br/>Blocks all cross-environment & Metabase -> env traffic<br/>Allows ONLY pn-* -> &lt;analytics_db_ip&gt;/32:5432 (+ return 32768-65535)"}}:::acl

        subgraph PN_ANA["pn-analytics (172.16.0.0/24)"]
            PG_ANA[("PostgreSQL Analytics<br/>IPAM IP: &lt;analytics_db_ip&gt;/32 (:5432)")]:::analytics
        end
    end

    subgraph PUBLIC_OUT["Public Gateway Egress"]
        PGW["Public Gateway (Outbound NAT)<br/>Also provides SSH Bastion access<br/>(all envs: break-glass / OFF by default)"]:::gateway
    end

    subgraph DEST_OUT["Internet (Outbound) & Scaleway Managed Services"]
        EXT["Internet — External Services<br/>(Albert · ProConnect · Webhooks)"]:::internet
        subgraph MANAGED["Scaleway Managed Services (fr-par)"]
            S3[("Object Storage S3<br/>(Strict BucketPolicy)")]:::scwService
            REG["Container Registry"]:::scwService
            COCKPIT["Cockpit (Loki / Grafana)"]:::scwService
        end
    end

    %% Inbound Internet -> Public Entry Points -> VPC
    USERS -->|"HTTPS"| DNS
    DNS -->|"api.* / console.*"| LB
    DNS -->|"metabase.*"| METABASE

    LB --> STG_RES
    LB --> SBX_RES
    LB --> PRD_RES
    METABASE -->|"Local L2 pn-analytics (:5432)"| PG_ANA

    %% Cross-network isolation via VPC ACL
    STG_RES -.-x|"DROP"| SBX_RES
    SBX_RES -.-x|"DROP"| PRD_RES
    STG_RES -->|"SQL :5432"| VPC_ACL
    SBX_RES -->|"SQL :5432"| VPC_ACL
    PRD_RES -->|"SQL :5432"| VPC_ACL
    VPC_ACL -->|"Allowed /32"| PG_ANA

    %% Outbound VPC -> Public Gateway -> Internet & Managed Services
    STG_RES -->|"NAT"| PGW
    SBX_RES -->|"NAT"| PGW
    PRD_RES -->|"NAT"| PGW

    PGW -->|"HTTPS"| EXT
    PGW --> S3
    PGW --> REG
    PGW --> COCKPIT
```

#### 4.4.2. Intra-Cluster Isolation (Cilium `NetworkPolicy` & Role-Scoped Secrets in `docia-<env>`)

```mermaid
flowchart LR
    classDef ingress fill:#fff3cd,stroke:#d97706,stroke-width:2px,color:#78350f
    classDef app fill:#e6f4ea,stroke:#1e7e34,stroke-width:2px,color:#14532d
    classDef cron fill:#e0f2fe,stroke:#0369a1,stroke-width:2px,color:#0c4a6e
    classDef data fill:#f3e8ff,stroke:#7c3aed,stroke-width:2px,color:#4c1d95
    classDef egress fill:#f1f5f9,stroke:#475569,stroke-width:2px,color:#1e293b

    LB["Scaleway LB (Public)<br/>1 per cluster · TCP 80/443 · PPv2<br/>use-hostname=true"]:::ingress

    subgraph KAPSULE["Kapsule Cluster in pn-&lt;env&gt;"]
        TRAEFIK["Traefik + cert-manager<br/>(Cluster System Namespace)<br/>trustedIPs: 172.16.x.0/22"]:::ingress

        subgraph NS["Namespace docia-&lt;env&gt; (Cilium Default-Deny + 7 Role-Scoped Secrets)"]
            EVALS["Console: document-ia-evals (:8501)<br/>Secret: docia-evals-secret<br/>(No DB / Redis access)"]:::app
            CORE["Core Runtime: API · Worker · KEDA<br/>Secrets: docia-api / worker / keda-redis<br/>(No PG Analytics access)"]:::app
            CRON_PPI["CronJob: remove-ppi (03:00)<br/>Secret: docia-cron-ppi-secret"]:::cron
            CRON_REPL["CronJob: replicate-analytics (05:00)<br/>Secret: docia-cron-analytics-secret"]:::cron
            CRON_DBT["CronJob: dbt-transform (05:30)<br/>Secret: docia-cron-dbt-secret<br/>(No PG Main access)"]:::cron
        end
    end

    subgraph TARGETS["Allowed Destinations (Loki :443 allowed for all)"]
        NAT_EXT["NAT Egress (:443)<br/>ProConnect · S3 · Albert · Webhooks"]:::egress
        REDIS[("Redis (:6379 TLS + CA)<br/>API · Worker · KEDA")]:::data
        PG_MAIN[("PG Main (:5432)<br/>API · Worker · PPI · Replicate")]:::data
        PG_ANA[("PG Analytics (:5432)<br/>&lt;analytics_db_ip&gt;/32")]:::data
    end

    LB -->|"PPv2"| TRAEFIK
    TRAEFIK -->|"console.*"| EVALS
    TRAEFIK -->|"api.*"| CORE

    EVALS -->|"HTTP :8000"| CORE
    EVALS -->|"ProConnect :443"| NAT_EXT

    CORE -->|"S3 / Albert / Webhooks"| NAT_EXT
    CORE -->|"TLS :6379"| REDIS
    CORE -->|"SQL :5432"| PG_MAIN

    CRON_PPI -->|"SQL :5432"| PG_MAIN
    CRON_REPL -->|"Read :5432"| PG_MAIN
    CRON_REPL -->|"Write :5432"| PG_ANA
    CRON_DBT -->|"Transform :5432"| PG_ANA
```

#### 4.4.3. Deep Dive — Inside the Kapsule Kubernetes Cluster (Node Pools, Operators & Workloads)

```mermaid
flowchart LR
    classDef ingress fill:#fff3cd,stroke:#d97706,stroke-width:2px,color:#78350f
    classDef control fill:#e0e7ff,stroke:#4338ca,stroke-width:2px,color:#1e1b4b
    classDef sys fill:#f1f5f9,stroke:#475569,stroke-width:2px,color:#1e293b
    classDef app fill:#e6f4ea,stroke:#1e7e34,stroke-width:2px,color:#14532d
    classDef worker fill:#dcfce7,stroke:#15803d,stroke-width:2px,color:#14532d
    classDef cron fill:#e0f2fe,stroke:#0369a1,stroke-width:2px,color:#0c4a6e
    classDef data fill:#f3e8ff,stroke:#7c3aed,stroke-width:2px,color:#4c1d95

    LB["Scaleway Load Balancer<br/>TCP 80/443 · Proxy Protocol v2"]:::ingress

    subgraph KAPSULE["Scaleway Kubernetes Kapsule (Managed Control Plane · CNI Cilium)"]
        CP["Managed Control Plane<br/>API Server · Scheduler · Cluster Autoscaler"]:::control

        subgraph POOL_SYS["Node Pool: api-system (public_ip_disabled=True · autohealing=True · 2x PRO2-XXS Prod)"]
            subgraph NS_SYS["System Namespaces (stacks/cluster)"]
                TRAEFIK["Traefik Ingress Controller<br/>TLS 1.3 · trustedIPs: 172.16.x.0/22"]:::ingress
                CERTMGR["cert-manager<br/>Let's Encrypt HTTP-01"]:::sys
                KEDA_OP["KEDA Operator<br/>Polls Redis Lag (30s)"]:::sys
            end

            subgraph NS_APP_SYS["Namespace docia-&lt;env&gt; — Services & CronJobs (stacks/apps)"]
                EVALS["Deployment: document-ia-evals<br/>Streamlit :8501 · ProConnect OIDC"]:::app
                API["Deployment: document-ia-api<br/>FastAPI :8000 · 1Gi · startupProbe"]:::app
                CRON_PPI["CronJob: remove-ppi<br/>(03:00 UTC)"]:::cron
                CRON_REPL["CronJob: replicate-analytics<br/>(05:00 UTC)"]:::cron
                CRON_DBT["CronJob: dbt-transform<br/>(05:30 UTC · PG Analytics only)"]:::cron
            end
        end

        subgraph POOL_WRK["Node Pool: workers (public_ip_disabled=True · autoscaling=True · 1..5x PRO2-XXS Prod)"]
            subgraph NS_APP_WRK["Namespace docia-&lt;env&gt; — AI/OCR Processing (stacks/apps)"]
                KEDA_SO["KEDA ScaledObject + TriggerAuth<br/>lagCount=10 · +1/2min · -1/5min"]:::sys
                WORKERS["Deployment: document-ia-worker<br/>2Gi RAM/pod · ~2 pods/PRO2-XXS<br/>1 CPU thread (semaphore) + 7 HTTP I/O<br/>Graceful drain 180s + XAUTOCLAIM"]:::worker
            end
        end
    end

    subgraph PN_DATA["Private Services (pn-&lt;env&gt; & pn-analytics)"]
        REDIS[("Managed Redis 7+ (:6379 TLS)<br/>event_stream · webhook_stream")]:::data
        PG_MAIN[("PG Main (:5432)<br/>event_store · api_key")]:::data
        PG_ANA[("PG Analytics (:5432)<br/>&lt;analytics_db_ip&gt;/32")]:::data
    end

    %% Ingress & TLS
    LB -->|"PPv2"| TRAEFIK
    CERTMGR -.->|"TLS 1.3 Certificates"| TRAEFIK
    TRAEFIK -->|"console.*"| EVALS
    TRAEFIK -->|"api.*"| API
    EVALS -->|"HTTP :8000"| API

    %% Scaling loop (KEDA -> Workers -> Cluster Autoscaler)
    KEDA_OP --> KEDA_SO
    KEDA_SO -.->|"Scale 1..N pods"| WORKERS
    WORKERS -.->|"Pod Pending -> Adds PRO2-XXS VM"| CP

    %% Private Data Flows
    API -->|"XADD / Quotas"| REDIS
    API -->|"SQL :5432"| PG_MAIN
    CRON_PPI -->|"SQL :5432"| PG_MAIN
    CRON_REPL -->|"Read :5432"| PG_MAIN
    CRON_REPL -->|"Write :5432"| PG_ANA
    CRON_DBT -->|"Transform :5432"| PG_ANA
    WORKERS -->|"XREADGROUP / XACK"| REDIS
    WORKERS -->|"SQL :5432"| PG_MAIN
    KEDA_OP -->|"XINFO GROUPS (TLS+CA)"| REDIS
```

#### 4.4.4. Defense-in-Depth Network Security Matrix

| Source Component | Allowed Private Network Destinations | Allowed Outbound Egress (via Public Gateway NAT) | Blocked by VPC ACL, Application & Cilium `NetworkPolicy` |
|---|---|---|---|
| **Scaleway Load Balancer** | **Traefik** Controller (TCP 80/443 + Proxy Protocol v2) | *None* | Direct access to PostgreSQL, Redis, or Worker pods |
| **`document-ia-api`** | Own env `PostgreSQL Main (:5432)`, Own env `Redis (:6379)`, `CoreDNS (:53)` | Scaleway S3, Cockpit Loki, Customer Webhook HTTPS endpoints (`:443`) | Shared Analytics RDB (`pn-analytics`), any pod in another namespace (Topology B), other env PNs (VPC ACL), Worker or Evals pods |
| **`document-ia-worker`** | Own env `PostgreSQL Main (:5432)`, Own env `Redis (:6379)`, `CoreDNS (:53)` | Scaleway S3, Albert API (`:443`), External `file_url` (`:443` filtered by `SafeAsyncHTTPTransport`), Cockpit Loki | **`SafeAsyncHTTPTransport`** (user-supplied `file_url`): all RFC 1918 (`10/8`, `172.16/12`, `192.168/16`), CGNAT (`100.64/10`), Link-Local (`169.254/16`). **Cilium `NetworkPolicy`**: all private CIDRs except own env `PG Main:5432` & `Redis:6379` (blocks `pn-analytics`, API pods, other env data stores) |
| **`document-ia-evals`** | Own env `document-ia-api (:8000)`, `CoreDNS (:53)` | ProConnect OIDC (`:443`), Scaleway S3, Cockpit Loki | Direct access to PostgreSQL Main, Analytics DB, or Redis |
| **`remove-ppi` CronJob** | Own env `PostgreSQL Main (:5432)`, `CoreDNS (:53)` | Cockpit Loki (`:443`) | All external Internet, S3, Redis, Analytics DB |
| **`replicate-analytics` CronJob** | Own env `PostgreSQL Main (:5432)`, Shared Analytics RDB (`<analytics_db_ip>/32:5432`), `CoreDNS (:53)` | Cockpit Loki (`:443`) | S3, Redis, arbitrary external hosts, other env PNs |
| **`dbt-transform` CronJob** | Shared Analytics RDB (`<analytics_db_ip>/32:5432`), `CoreDNS (:53)` | Cockpit Loki (`:443`) | `PostgreSQL Main`, S3, Redis, arbitrary external hosts, other env PNs |
| **`metabase` (`docia-metabase`)** | Shared Analytics RDB (`<analytics_db_ip>/32:5432`), `CoreDNS (:53)` | **Zero Internet egress** | All Internet, `PostgreSQL Main`, S3, Redis, other namespaces (see [`docs/STACK_METABASE.md`](STACK_METABASE.md)) |
| **`oauth2-proxy` (`docia-metabase`)** | `CoreDNS (:53)` | ProConnect OIDC HTTPS (`:443`, excluding RFC 1918 / CGNAT / link-local) | All private CIDRs, databases, Redis, other namespaces |

---

### 4.5. Shared Analytics & Metabase Architecture (`stacks/analytics` + `stacks/postgres_analytics`)

To preserve the multi-environment analytics design with **zero public IP on the database**, **zero `--target` bootstrap**, and **zero coupling to Kubernetes clusters**, Layer 1B is split into two singleton stacks (`env=shared`):
* **`stacks/analytics` (Layer 1B-1 — 100 % Scaleway, zero SSH)**: provisions `pn-analytics-documentia-shared` (`InfraContext.resource_name("pn", "analytics")`, `172.16.0.0/24`), the 100 % private PostgreSQL 16 instance (`pg-analytics-documentia-shared`, `enable_ipam=True`, `sbs_5k`, database `docia_analytics`), and the `/32`-pinned IPv4 + IPv6 VPC Network ACLs (`default_policy="drop"`).
* **`stacks/postgres_analytics` (Layer 1B-2 — via `scripts/with_analytics_tunnel.sh`)**: provisions the 5 protected SQL schemas (`data_staging`, `data_sandbox`, `data_prod`, `dbt_dev`, `dbt_prod`) plus `public`, and the least-privilege RBAC matrix (`docia_<env>_analytics`, `dbt`, `metabase` with `postgresql.GrantRole` for PG 16). Metabase BI itself runs in Layer 4D `stacks/metabase` on `cluster/prod` (see [`docs/STACK_METABASE.md`](STACK_METABASE.md)).

```mermaid
flowchart LR
    subgraph ENVS["Document IA Environments (Inside Shared VPC — Private RFC 1918 Traffic)"]
        STG_WR["pn-staging (172.16.4.0/22)<br/>replicate-analytics (role: docia_staging_analytics)"]
        SBX_WR["pn-sandbox (172.16.8.0/22)<br/>replicate-analytics (role: docia_sandbox_analytics)"]
        PRD_WR["pn-prod (172.16.12.0/22)<br/>replicate-analytics (role: docia_prod_analytics)<br/>dbt-transform (role: dbt)"]
    end

    VPC_ACL["VPC Network ACL (stacks/analytics · IPv4+IPv6)<br/>default_policy=DROP<br/>Allow ONLY pn-* -> &lt;analytics_db_ip&gt;/32:5432 (+ return 32768-65535)"]

    subgraph ANALYTICS_STACK["Layer 1B (stacks/analytics + stacks/postgres_analytics) — pn-analytics-documentia-shared (172.16.0.0/24)"]
        subgraph RDB_ANALYTICS["Scaleway RDB PostgreSQL 16 (pg-analytics-documentia-shared — 100% PRIVATE, sbs_5k)<br/>Schemas & RBAC managed by stacks/postgres_analytics (pulumi-postgresql)"]
            SCH_PUB["Schema: public<br/>(Metabase internal — RW metabase)"]
            SCH_DATA["Schemas: data_staging | data_sandbox | data_prod<br/>(RW docia_&lt;env&gt;_analytics · RO dbt)"]
            SCH_DBT_DEV["Schema: dbt_dev<br/>(RW dbt — isolated from Metabase)"]
            SCH_DBT_PRD["Schema: dbt_prod<br/>(RW dbt · RO metabase)"]
        end
    end

    MB["Layer 4D: stacks/metabase (cluster/prod, docia-metabase)<br/>Traefik ForwardAuth + oauth2-proxy (ProConnect OIDC) -> Metabase (:3000)"]
    BI_USERS["Internal BI Users (HTTPS 443)"] -->|"Traefik TLS + ProConnect"| MB
    STG_WR & SBX_WR & PRD_WR -->|"Private VPC Route :5432"| VPC_ACL
    MB -->|"Private VPC Route :5432<br/>RW public / RO dbt_prod only"| VPC_ACL
    VPC_ACL --> SCH_DATA
    VPC_ACL -->|"role: dbt"| SCH_DBT_DEV & SCH_DBT_PRD
    VPC_ACL -->|"role: metabase"| SCH_PUB & SCH_DBT_PRD
```

> [!NOTE]
> **Validated Architecture — Metabase OSS Behind `oauth2-proxy` + Traefik `ForwardAuth` (`stacks/metabase`, Layer 4D)**:
> * Metabase OSS is deployed on Kapsule `prod` (`docia-metabase` namespace) behind **Traefik v3 native `ForwardAuth`** + **`oauth2-proxy` (`v7.15.5`)** configured on **ProConnect OIDC** (`beta.gouv.fr`, `numerique.gouv.fr`) as a perimeter authentication layer in front of Metabase's native login (`MB_PASSWORD_COMPLEXITY=strong`, `MB_PASSWORD_LENGTH=12`).
> * Public Metabase dashboards (`/public`, `/api/public`, and strict static frontend asset prefixes) are routed via a separate Traefik `Ingress` without `ForwardAuth` (avoiding `OAUTH2_PROXY_SKIP_AUTH_ROUTES` wildcard regexes and CVE-2025-54576). See [docs/STACK_METABASE.md](STACK_METABASE.md).

---

### 4.6. Event-Driven Worker Auto-Scaling (KEDA + HPA + Kapsule Cluster Autoscaler)

Worker scaling operates in **two coordinated tiers**—zero custom autoscaler daemon required:
1. **Pod Tier (KEDA + Kubernetes HPA)**: KEDA polls Redis Streams (`XINFO GROUPS event_stream`) every `30s`, computes desired worker replicas from consumer group lag (`lagCount`), and delegates step-rate limits and stabilization cooldowns to the underlying Kubernetes HPA (`behavior.scaleUp` / `behavior.scaleDown`).
2. **Node Tier (Scaleway Kapsule Cluster Autoscaler)**: Whenever a newly scheduled `document-ia-worker` pod (`2Gi`–`3Gi` RAM request) cannot fit on existing nodes in the `workers` pool, the pod enters `Pending` and Kapsule automatically provisions a new private VM node (`public_ip_disabled=True`) within `min_size..max_size` (~1m30–2m30), pulls the image over the local `fr-par` Scaleway Registry backbone, and later decommissions idle nodes after scale-down.

```mermaid
sequenceDiagram
    autonumber
    participant Redis as Managed Redis 7+ (event_stream)
    participant KEDA as KEDA Operator (ScaledObject)
    participant HPA as Kubernetes HPA (behavior cooldowns)
    participant CA as Kapsule Cluster Autoscaler (Pool: workers)
    participant Reg as Shared Scaleway Registry (fr-par)

    loop Every pollingInterval (30s)
        KEDA->>Redis: XINFO GROUPS event_stream (lag on workflow_execution_consumer)
        Redis-->>KEDA: Undelivered Lag L
        alt Lag L > current_replicas * lagCount (10) & scaleUp cooldown (120s) satisfied
            KEDA->>HPA: Request ceil(L / 10) -> HPA clamps to +1 Pod / 120s
            alt Insufficient RAM on existing worker nodes (2Gi-3Gi per pod)
                HPA-->>CA: Pod Pending (Unschedulable)
                CA->>CA: Provision private VM in Pool 'workers' (public_ip_disabled=True)
                CA->>Reg: Pull document-ia-worker image over Scaleway fr-par backbone
            end
            HPA->>Redis: Worker verifies SHA-256 models (_prewarm_models) & joins XREADGROUP
        else Lag L == 0 for scaleDown stabilizationWindowSeconds (300s)
            KEDA->>HPA: Recommend minReplicaCount -> HPA clamps to -1 Pod / 300s
            HPA->>Redis: Pod receives SIGTERM (terminationGracePeriodSeconds: 180), finishes threads & XACKs
            CA->>CA: Decommission underutilized worker VM node after idle grace period
        end
    end
```

#### Parity Mapping with Legacy `document-ia-auto-scaler`

| Legacy `document-ia-auto-scaler` Parameter | KEDA + HPA Equivalent | Operational Effect |
|---|---|---|
| `CHECK_INTERVAL = 30` | `spec.pollingInterval: 30` | Polls Redis Streams lag every 30 seconds |
| `nb_execution_undelivered` (API `/health`) | Trigger `redis-streams` with **`lagCount: "10"`** | Scales on unconsumed consumer-group lag (`ceil(lag / 10)`), aligned with `THREAD_PER_WORKER` |
| `MIN_WORKERS` / `MAX_WORKERS` | `minReplicaCount` / `maxReplicaCount` | Enforces hot baseline replicas and hard upper bound per environment |
| `SCALE_UP_COOLDOWN = 120` (+1 worker/step) | `behavior.scaleUp`: `stabilizationWindowSeconds: 30` + policy **`+1 Pod / 120s`** | Prevents spawning multiple pods on transient micro-bursts; scales smoothly one worker at a time |
| `SCALE_DOWN_COOLDOWN = 300` (-1 worker/step) | `behavior.scaleDown`: **`stabilizationWindowSeconds: 300`** + policy **`-1 Pod / 300s`** | Requires 5 continuous minutes of calm before removing any pod, then scales down one worker every 5 minutes |
| Graceful worker drain | `Deployment` **`terminationGracePeriodSeconds: 180`** | Overrides K8s' 30s default so in-flight OCR / Albert calls finish and `XACK` cleanly on `SIGTERM` |

> [!IMPORTANT]
> **KEDA `cooldownPeriod` vs. HPA `stabilizationWindowSeconds`**:
> In KEDA, `spec.cooldownPeriod` applies **only** when scaling down from `1` to `0` (`minReplicaCount: 0`). Because Document IA keeps at least 1 warm worker (`minReplicaCount >= 1`), anti-flapping cooldowns between `N` and `minReplicaCount` **must** be configured via `spec.advanced.horizontalPodAutoscalerConfig.behavior.scaleDown`.

#### Reference `TriggerAuthentication` & `ScaledObject` Configuration (`stacks/apps`)

> [!IMPORTANT]
> **Scaleway Managed Redis TLS & Auth for KEDA**: Scaleway Managed Redis 7+ enforces authentication (`username`/`password`) and TLS signed by a per-cluster Scaleway CA (`cluster.certificate`, exported in `DataStackSecrets.redis_ca_cert`). The `ScaledObject` **must** set `enableTLS: "true"` and reference a `TriggerAuthentication` backed by `docia-keda-redis-secret` (`username`, `password`, `ca`); otherwise KEDA fails with TLS/NOAUTH errors and workers never scale.

```yaml
apiVersion: keda.sh/v1alpha1
kind: TriggerAuthentication
metadata:
  name: docia-keda-redis-auth
  namespace: docia-<env>
spec:
  secretTargetRef:
    - parameter: username
      name: docia-keda-redis-secret
      key: username
    - parameter: password
      name: docia-keda-redis-secret
      key: password
    - parameter: ca
      name: docia-keda-redis-secret
      key: ca
---
apiVersion: keda.sh/v1alpha1
kind: ScaledObject
metadata:
  name: document-ia-worker-scaler
  namespace: docia-<env>
spec:
  scaleTargetRef:
    name: document-ia-worker
  pollingInterval: 30
  minReplicaCount: <min_replicas>   # Per-env profile (see table below: 1 staging/sandbox, 2 prod)
  maxReplicaCount: <max_replicas>   # Per-env profile (see table below: 3 staging/sandbox, 5-10 prod)
  advanced:
    horizontalPodAutoscalerConfig:
      behavior:
        scaleUp:
          stabilizationWindowSeconds: 30
          policies:
            - type: Pods
              value: 1
              periodSeconds: 120    # Max +1 worker every 2 min
        scaleDown:
          stabilizationWindowSeconds: 300  # 5 min sustained calm before scale-down
          policies:
            - type: Pods
              value: 1
              periodSeconds: 300    # Max -1 worker every 5 min
  triggers:
    - type: redis-streams
      metadata:
        address: "<redis_private_host>:6379"
        stream: "event_stream"
        consumerGroup: "workflow_execution_consumer"
        lagCount: "10"              # Target lag per worker replica (= THREAD_PER_WORKER)
        enableTLS: "true"           # Mandatory for Scaleway Managed Redis TLS
      authenticationRef:
        name: docia-keda-redis-auth
```

#### Baseline Scaling Profiles by Environment

| Parameter | `staging` / `sandbox` | `prod` |
|---|---|---|
| **`document-ia-api` Replicas** | 1 (`1Gi` RAM, fixed) | **1 (`1Gi` RAM) at launch** *(see multi-replica note below)* |
| **`document-ia-worker` `minReplicaCount` / `maxReplicaCount`** | `1` / `3` (`2Gi` RAM/pod) | `2` / `5`–`10` (`2Gi` RAM/pod, 1 CPU-bound thread via semaphore + 7 HTTP I/O threads) |
| **`lagCount` (Messages / Worker)** | `10` | `10` (aligned with `THREAD_PER_WORKER`) |
| **Scale-Up Policy** | `+1 Pod / 120s` (`stabilizationWindow: 30s`) | `+1 Pod / 120s` (`stabilizationWindow: 30s`) |
| **Scale-Down Policy** | `-1 Pod / 300s` (`stabilizationWindow: 300s`) | `-1 Pod / 300s` (`stabilizationWindow: 300s`) |
| **`terminationGracePeriodSeconds`** | `180` *(+ built-in `XAUTOCLAIM` zero-loss reclaim)* | `180` *(+ built-in `XAUTOCLAIM` zero-loss reclaim)* |
| **Kapsule `workers` Node Pool (`min_size..max_size`)** | `1..3` (`DEV1-M` 4 GiB, 1 pod/node with `request <= 2Gi`, aligned with `maxReplicaCount: 3`) | `1..5` (`PRO2-XXS` 2 vCPU / 8 GiB, ~2 worker pods/node) |

> [!NOTE]
> **`document-ia-api` Migration Serialization & Multi-Replica Readiness**:
> Main DB Alembic migrations are now serialized via a dedicated PSA-`restricted` `initContainer: migrate` (`python -m document_ia_infra.data.migrate`) guarded by PostgreSQL `pg_advisory_lock`, with `AUTO_MIGRATE=false` on the main Gunicorn container. `prod` currently runs **1 API replica (`1Gi` RAM)** with `WEB_CONCURRENCY=2` (and `WEB_CONCURRENCY=1` in non-prod) and a generous `startupProbe`; scaling `document-ia-api` to $\ge 2$ replicas (+ `PodDisruptionBudget`) is now technically unblocked.

---

### 4.7. Backup, Retention & Disaster Recovery Policy

All persistence layers rely on **Scaleway-native mechanisms** with strict regional residency (`backup_same_region=True` in `fr-par`), eliminating custom backup cron jobs while respecting Document IA's 7-day GDPR PPI retention rules.

#### Retention, Resilience & Recovery Matrix

| Component | Backup / Resilience Mechanism | Schedule / RPO | Retention | Sovereignty & Deletion Protection | Recovery Procedure (RTO) |
|---|---|---|---|---|---|
| **Main PostgreSQL (`pg-main` — `prod`)** | Scaleway RDB automated **Block Storage snapshots** (`RDB-DEDICATED3-2C-8G`, `sbs_5k`) + **HA 2-node cluster** (`is_ha_cluster=True`) | **Every 6–12h** (logical RPO); **0s** on node crash (HA failover) | **7 days** *(GDPR-aligned with `remove-ppi` J+7)* | `backup_same_region=True` (`fr-par`), Pulumi `protect=True` | Restore snapshot into a new isolated RDB instance (~5–15 min) and repoint secret / re-import state |
| **Main PostgreSQL (`pg-main` — `staging` / `sandbox`)** | Scaleway RDB automated backups (1 node) | **Every 24h** | **7 days** | `backup_same_region=True` (`fr-par`), empty `pg_acl` (`protect=True` on ALL envs — `SEC-11`) | Restore backup into a new RDB instance |
| **Shared Analytics PostgreSQL (`pg-analytics`)** | Scaleway RDB automated snapshots / backups | **Every 24h** | **30 days** *(zero PPI; protects Metabase `public` dashboards & historical metrics)* | `backup_same_region=True` (`fr-par`), Pulumi `protect=True` | Restore snapshot into a new RDB instance on `pn-analytics` |
| **Documents S3 Bucket (`documents-documentia-<env>`)** | Native Scaleway Object Storage **Standard** (`fr-par`, `protect=True` in `prod`) + **SSE-S3 `AES256`** | Continuous (platform-managed) | **7-day automatic object expiration** (GDPR) + 1-day incomplete multipart abort | `fr-par`, private `BucketAcl` + `S3BucketServerSideEncryption` (`AES256`) + `BucketPolicy` (**`protect=True` on ALL envs** — `SEC-11`) | No backup needed (ephemeral user documents) |
| **Managed Redis 7+ (`redis-documentia-<env>`)** | **HA / Replica** in `prod` (ephemeral broker/queue; source of truth lives in `pg-main`) | N/A | Ephemeral (streams trimmed once processed) | Private Network only (`fr-par`) | Recreate via `make up stack=data` |
| **Pulumi State Bucket (S3)** | **Object Versioning** + `acl="private"` + **SSE-S3 `AES256`** (`scripts/bootstrap.sh`) + declarative `stacks/base` hardening (`SEC-01`) | Every state write | Historical state versions retained | `fr-par`, `BucketAcl(private)` + `S3BucketServerSideEncryption(AES256)` + Allowlist `BucketPolicy` (`IAM Policy ∩ BucketPolicy`, `protect=True`) | Restore previous `.pulumi/stacks/<stack>/<env>.json` object version |
| **Scaleway Secret Manager** | Native secret versioning + `protected=True` | Every version update | Historical versions retained | `fr-par`, IAM-gated, Pulumi `protect=True` | Promote previous secret version |
| **Kapsule, Workloads, Metabase, Grafana & Alerts** | **100 % stateless / Declarative IaC in Git** | Every Git commit | Full Git history | Zero persistent local volumes | Rebuild deterministically via `make up` in DAG order |

> [!NOTE]
> **Scaleway RDB Snapshots vs. Continuous PITR & Non-Destructive Recovery Drills**:
> * Scaleway Managed PostgreSQL does not provide native second-by-second WAL Point-in-Time Recovery (PITR). For `prod` `pg-main`, setting `backup_schedule_frequency` to `6` or `12` hours narrows the logical RPO window without introducing custom WAL-shipping tooling.
> * Restoring a Scaleway RDB snapshot always provisions a **brand-new isolated database instance** without overwriting production, making **quarterly restore drills** on `staging` safe and fast to verify backup integrity.

---

### 4.8. Comprehensive Scaleway Resource Inventory & Sizing Matrix

#### Layer 0 — Stack `stacks/base` (`env=shared`, Project-Wide Shared Foundation)

| Resource | Pulumi Class (`pulumiverse_scaleway`) | Key Configuration | Scope |
|---|---|---|---|
| **Shared Regional VPC** | `network.Vpc` | Native VPC v2 routing enabled by default, `enable_transitivity=False`, `protect=True` (`vpc-documentia-shared`, `fr-par`); hosts all isolated Private Networks with non-overlapping CIDRs (VPC ACLs applied in `stacks/analytics`) | Project-wide |
| **Scaleway Cockpit Log Source** | `observability.get_grafana_output` + `observability.get_config_output` + `observability.Source` (`type="logs"`) | Assumes Cockpit is activated at the Scaleway project level (enabled by default); reads the Grafana endpoint, validates `retention_days` dynamically against regional `custom_logs_retentions`, and provisions the custom application Loki datasource (`logs-documentia-shared`, `protect=True`, `push_url`, auto-wired in Cockpit Grafana; read access strictly via Scaleway IAM SSO) | Project singleton |
| **Shared Container Registry** | `registry.Namespace` | `is_public=False`, `protect=True`, regional `fr-par` OCI registry (`registry-documentia-shared`) hosting immutable images promoted across environments | Project-wide |
| **Pulumi State Bucket ACL (`state_bucket_acl`)** | `object.BucketAcl` | `acl="private"`, `protect=True` (`state-bucket-acl-documentia-shared`) on pre-bootstrapped `$PULUMI_STATE_BUCKET` (secret `base:state_bucket_name`, `additional_secret_outputs=["bucket"]`) | Project-wide (`SEC-01`) |
| **Pulumi State Bucket SSE (`state_bucket_sse`)** | `S3BucketServerSideEncryption` (`lib/infra_lib/s3_sse.py`) | `sse_algorithm="AES256"`, `protect=True` (`state-bucket-sse-documentia-shared`), SigV4 `PutBucketEncryption` without CRC32 headers (`additional_secret_outputs=["bucket_name"]`) | Project-wide (`SEC-01`) |
| **Pulumi State Bucket Policy (`state_bucket_policy`)** | `object.BucketPolicy` | Allowlist `Version: "2023-04-17"`, `Effect: "Allow"` (`IAM Policy ∩ BucketPolicy`), `protect=True`, `depends_on=[state_bucket_acl, state_bucket_sse]`, encrypted principals `base:state_bucket_allowed_principals` (`document-ia`, `document-ia-ci`), excludes `s3:DeleteObjectVersion`/`PutObjectAcl`/`PutLifecycleConfiguration`, `additional_secret_outputs=["bucket", "policy"]` | Project-wide (`SEC-01`) |

> **DINUM Organization IAM Governance**: `stacks/base` provisions **zero** `scaleway.iam.*` and **zero** `scaleway.secrets.*` resources. The CI push IAM Application (`ci-registry-documentia-shared`, `ContainerRegistryFullAccess` scoped strictly to Project `DocumentIA`) is pre-created out-of-band by the DINUM organization administrator.

#### Layer 1A — Stack `stacks/network` (Per Topology Boundary: `staging`/`sandbox`/`prod` in Option A, `non-prod`/`prod` in Option B)

| Resource | Pulumi Class (`pulumiverse_scaleway`) | Key Configuration | Sizing (`staging`/`sandbox` or `non-prod`) | Sizing (`prod`) |
|---|---|---|---|---|
| **Private Network** | `network.PrivateNetwork` | Attached to shared `vpc_id` from `stacks/base` with non-overlapping IPAM CIDR (`172.16.4.0/22`, `172.16.8.0/22`, `172.16.12.0/22`) | `/22` subnet | `/22` subnet |
| **Public Gateway IP** | `network.PublicGatewayIp` | Static outbound IPv4 for NAT egress & optional SSH Bastion | 1 static IPv4 | 1 static IPv4 |
| **Public Gateway** | `network.PublicGateway` + `network.GatewayNetwork` | `enable_masquerade=True`, attached to `PrivateNetwork`; **`bastion_enabled=False` by default across all environments (`SEC-03`)** (break-glass toggle + mandatory strict public IPv4 `>= /16` `bastion_allowed_ips` via Pulumi config; CI runs on in-VPC ARC runners) | `VPC-GW-S` (`bastion=off`, break-glass) | `VPC-GW-M` (`bastion=off`, break-glass) |
| **Reserved Ingress IP** | `loadbalancers.Ip` | Static public IPv4 reserved early, pointed to by OVH DNS `A` records, and bound to Traefik via Scaleway CCM in `stacks/cluster` | 1 static IPv4 | 1 static IPv4 |
| **Cockpit Push Token** | `observability.Token` | **Write-only** (`write_logs=True`, `query_logs=False`, `setup_*_rules=False`, HTTPS `X-Token` / `Bearer` — no mTLS needed), exported via encrypted Pulumi `stack_secrets` (`cockpit_loki_token`) | 1 token per boundary | 1 token |

#### Layer 1B-1 — Stack `stacks/analytics` (`env=shared`, 100 % Scaleway — Zero SSH)

| Resource | Pulumi Class (`pulumiverse_scaleway`) | Key Configuration | Sizing |
|---|---|---|---|
| **Analytics Private Network** | `scaleway.network.PrivateNetwork` | `pn-analytics-documentia-shared` via `InfraContext.resource_name("pn", "analytics")` (`172.16.0.0/24`) attached to shared `vpc_id` from `stacks/base` | `/24` subnet |
| **Analytics PostgreSQL (100% Private)** | `scaleway.databases.Instance` + `Database` + `Acl` | PostgreSQL 16 (`pg-analytics-documentia-shared`, database `docia_analytics`, `protect=True`), attached **exclusively to `pn-analytics-documentia-shared`** with **`enable_ipam=True`** (zero `ip_net`, zero `load_balancer`; exports dynamic IPAM IP `analytics_db_private_host`), `volume_type="sbs_5k"` (20 GB), `encryption_at_rest=True`, **empty public ACL (`acl_rules=[]`)**, `backup_same_region=True`, **24h schedule / 30-day retention** | `DB-DEV-M` (`sbs_5k` 20 GB) or `DB-PRO2-XS` |
| **VPC Network ACLs (IPv4 & IPv6)** | `scaleway.network.Acl` (2 resources, `protect=True`) | Attached to shared `vpc_id`: **IPv4** (`is_ipv6=False`, `default_policy="drop"`) with 6 stateless rules dynamically pinned to `<analytics_db_ip>/32:5432` (`src_port_high=65535`) and matching return `<analytics_db_ip>/32:5432 -> pn-<boundary>:32768-65535` (ephemeral Linux ports only); **IPv6** (`is_ipv6=True`, `default_policy="drop"`, `rules=[]`) blocking all inter-PN IPv6 traffic | Project-wide VPC isolation |
| **Admin Credentials** | Pulumi `stack_secrets` (`pulumi.Output.secret`) | Encrypted cross-stack export of `analytics_db_admin_password` consumed exclusively by `stacks/postgres_analytics` | Encrypted in Pulumi S3 state |

#### Layer 1B-2 — Stack `stacks/postgres_analytics` (`env=shared`, Schema RBAC via SSH Tunnel)

| Resource | Pulumi Class (`pulumi_postgresql`) | Key Configuration | Sizing |
|---|---|---|---|
| **PostgreSQL Provider** | `postgresql.Provider` | `sslmode="require"`, `superuser=False`; connects to `127.0.0.1:15432` via `scripts/with_analytics_tunnel.sh` (or directly to `<analytics_db_ip>:5432` when `ANALYTICS_DIRECT_CONNECT=1`) | Private tunnel or VPC CI |
| **Schemas & Roles** | `postgresql.Schema` + `Role` + `GrantRole` + `Grant` + `DefaultPrivileges` | 5 protected schemas (`data_staging`, `data_sandbox`, `data_prod`, `dbt_dev`, `dbt_prod`) + `public`; `docia_<env>_analytics` (RW own `data_<env>`, `search_path=data_<env>`); `dbt` (RW `dbt_dev`/`dbt_prod`, RO `data_*`, zero `public`); `metabase` (RW `public`, RO **exclusively `dbt_prod`**); `postgresql.GrantRole` ensures PG 16 `DefaultPrivileges` idempotency | Least-privilege schema RBAC |
| **Analytics Credentials** | Pulumi `stack_secrets` (`pulumi.Output.secret`) | Encrypted cross-stack export of `metabase_db_password`, `dbt_db_password`, and per-env `env_db_passwords` (`staging`, `sandbox`, `prod`) consumed by `stacks/apps`, `stacks/dbt`, and Layer 4D `stacks/metabase` (see [`docs/STACK_METABASE.md`](STACK_METABASE.md)) | Encrypted in Pulumi S3 state |

#### Layer 1C — Stack `stacks/observability` (`env=shared`, Grafana Dashboards & Alerting as Code)

| Resource | Pulumi Class (`pulumiverse_grafana` / `pulumiverse_scaleway`) | Key Configuration | Scope |
|---|---|---|---|
| **Grafana Provider (Cockpit IAM)** | `grafana.Provider` | Targets `cockpit_grafana_url` from `stacks/base` using `auth="anonymous"` and `store_dashboard_sha256=True` (no legacy user/password); `http_headers` is omitted so `SCW_SECRET_KEY` is never persisted in S3 state (`SEC-08`) — `X-Auth-Token` is injected strictly at runtime via `GRAFANA_HTTP_HEADERS` (`scripts/with_observability_auth.sh` / `scripts/ci_pulumi_deploy.sh`) | Project-wide |
| **Grafana Folder & Dashboards** | `grafana.oss.get_data_source_output` + `Folder` + `Dashboard` | Custom `Document IA` folder hosting versioned JSON dashboards from `stacks/observability/dashboards/*.json` with dynamic `${DOCIA_LOKI_DATASOURCE_UID}` injection (zero UUIDs in Git; baseline `cockpit-logs-overview.json` + domain dashboards in Issue #22) | Project-wide |
| **Cockpit Alert Manager & Webhook** | `scaleway.observability.AlertManager` + `Token` (`setup_logs_rules`, `setup_metrics_rules`, `setup_alerts`) + `CockpitAlertmanagerConfig` | Dynamically enables Scaleway managed-metric `preconfigured_alert_ids` (`Kubernetes`, `PostgreSQL`, `Redis`, `Load Balancer`) with `contact_points=[]` (zero email); pushes declarative Slack/Mattermost or generic JSON webhook config to `<alert_manager_url>/api/v1/alerts` when secret `observability:webhook_url` is set | Project-wide |
| **Custom Loki & Metrics Rules (LogQL & PromQL)** | `CockpitRuleGroup` (`stacks/observability/alerts/*.yaml` & `metrics_alerts/*.yaml`) | Application LogQL alert groups pushed to `<loki_source_url>/loki/api/v1/rules/<namespace>` and K8s PromQL alert groups pushed to `<metrics_source_url>/prometheus/config/v1/rules/<namespace>` via least-privilege token (`setup_logs_rules=True`, `setup_metrics_rules=True`, `setup_alerts=True`; all 6 data scopes `False`), routed through Cockpit Alert Manager | Project-wide |

#### Layer 2 — Stack `stacks/data` (Always Per Environment: `staging`, `sandbox`, `prod`)

| Resource | Pulumi Class (`pulumiverse_scaleway`) | Key Configuration | Sizing (`staging` / `sandbox`) | Sizing (`prod`) |
|---|---|---|---|---|
| **Documents S3 Bucket** | `object.Bucket` + `object.BucketAcl` + `S3BucketServerSideEncryption` + `object.BucketPolicy` | `BucketAcl(acl="private")`, `S3BucketServerSideEncryption` (`lib/infra_lib/s3_sse.py`, SigV4 `PutBucketEncryption` **`SSE-ONE` / `SSE-S3` `AES256`** default encryption at rest, bypassing the `aws-sdk-go-v2` checksum `SignatureDoesNotMatch` bug in `pulumiverse-scaleway@1.62.1`), `force_destroy=False`, **7-day object expiration lifecycle rule** aligned with `EVENT_STORE_PPI_RETENTION_DAYS=7` + 1-day `AbortIncompleteMultipartUpload`, `Bucket` `protect=True` in `prod`, and **`BucketAcl`/`BucketSSE`/`BucketPolicy` `protect=True` on ALL envs (`SEC-11`)**; **`scaleway.object.BucketPolicy`** granting `s3:ListBucket`/`GetObject`/`PutObject`/`DeleteObject`/`AbortMultipartUpload` exclusively to `Principal: {"SCW": ["application_id:<app_id>"]}` on `["<bucket>", "<bucket>/*"]` | Standard (`fr-par`, guardrails `protect=True`) | Standard (`fr-par`, `protect=True`) |
| **Runtime S3 IAM App** | *Pre-created by DINUM org admin (zero `scaleway.iam.*` in Pulumi)* | `s3-app-documentia-<env>` with a **minimal object-level IAM Policy** on project `DocumentIA` (`ObjectStorageObjectsRead`, `ObjectStorageObjectsWrite`, `ObjectStorageObjectsDelete`, plus `ObjectStorageBucketsRead` if required for `ListBucket` — **strictly NOT `ObjectStorageFullAccess`**) and Preferred Project = `DocumentIA`; evaluated in intersection (`IAM Policy ∩ BucketPolicy`) with each bucket's `BucketPolicy` for cross-env isolation; `s3_iam_application_id`, `s3_access_key`, and `s3_secret_key` stored encrypted via `pulumi config set --secret` access to `$PULUMI_STATE_BUCKET` is blocked by default (`403 AccessDenied`) via the Allowlist `BucketPolicy` in `stacks/base` (`env=shared`, Issue #48 / `SEC-01`) | 1 IAM App per env | 1 IAM App |
| **Main PostgreSQL RDB** | `databases.Instance` + `Acl` + 2x `Database` + 3x `User` + 3x `Privilege` | PostgreSQL 16 (`pg-main-documentia-<env>`), attached **exclusively to `PrivateNetwork`** (`enable_ipam=True`, empty public `Acl` with **`protect=True` on ALL envs — `SEC-11`**), `sbs_5k`, `encryption_at_rest=True`, `backup_same_region=True`, **7-day GDPR-aligned retention** (`24h` non-prod / `6h` prod), stateful resources `protect=True` in `prod`; `docia_<env>_admin` (state-only) + 3 least-privilege `is_admin=False` users (`SEC-05`): `docia_<env>_api` (`all` on `document_ia`), `docia_<env>_worker` (`readwrite` on `document_ia`, tightened to strict DML by `stacks/postgres_main`), and `docia_<env>_evals` (`all` on `document_ia_evals`) | `DB-DEV-S` (1 node, `sbs_5k` 20 Go, `pg_acl` `protect=True`) | `RDB-DEDICATED3-2C-8G` (**HA 2 nodes**, `sbs_5k` 50 Go) |
| **Managed Redis 8.6.6 (`>= 7.0`)** | `redis.Cluster` | **Version `8.6.6` (`>= 7.0` mandatory)**, **`settings={"maxmemory-policy": "noeviction"}` mandatory**, attached **exclusively to `PrivateNetwork`** (zero public ACL), `tls_enabled=True` (CA PEM exported in `stack_secrets`), `protect=True` in `prod`; `cluster_size` restricted to `1` (Standalone) or `2` (HA Primary+Standby — `>= 3` sharded cluster forbidden) | `RED1-micro` (2 Go, `cluster_size=1`) | `RED1-2XS` (4 Go, **`cluster_size=2` HA**) |
| **Generated Infra Credentials** | Pulumi `stack_secrets` (`pulumi.Output.secret`) | Exports encrypted `s3_iam_application_id`, `s3_access_key`, `s3_secret_key`, `pg_main_api_password`, `pg_main_worker_password`, `pg_main_evals_password`, `redis_username`, `redis_password`, and `redis_ca_cert` in `stack_secrets` (separate from `stack_data`) for `stacks/apps` | Encrypted in Pulumi S3 state | Encrypted in Pulumi S3 state |

#### Layer 3 — Stack `stacks/cluster` (Per Topology Boundary: `staging`/`sandbox`/`prod` in Option A, `non-prod`/`prod` in Option B)

| Resource | Pulumi Class (`pulumiverse_scaleway` / `pulumi_kubernetes`) | Key Configuration | Sizing (`staging`/`sandbox` or `non-prod`) | Sizing (`prod`) |
|---|---|---|---|---|
| **Kapsule Cluster** | `scaleway.kubernetes.Cluster` | Managed control plane (`cni="cilium"`, K8s minor branch `1.37`, `delete_additional_resources=False`, `upgrade_pools=True`, `auto_upgrade` enabled: Sat 03:00 UTC non-prod / Sun 03:00 UTC prod), attached to `PrivateNetwork` | Kapsule (`fr-par-1`) | Kapsule (`fr-par-2` pools, `protect=True`) |
| **Node Pool `api-system`** | `scaleway.kubernetes.Pool` | **`public_ip_disabled=True`**, `autohealing=True`; runs API (`1Gi`), Console/Evals, CronJobs, Traefik, `cert-manager`, KEDA | 1–2x `DEV1-M` (3 vCPU, 4 GiB) | 2x `PRO2-XXS` (2 vCPU, 8 GiB) |
| **Node Pool `workers`** | `scaleway.kubernetes.Pool` | **`public_ip_disabled=True`**, `autoscaling=True`, `autohealing=True`; dedicated to `document-ia-worker` pods (`2Gi` RAM/pod, 1 CPU-bound inference thread via semaphore + 7 HTTP I/O threads, see [Section 4.6](#46-event-driven-worker-auto-scaling-keda--hpa--kapsule-cluster-autoscaler)) | 1..3x `DEV1-M` (4 GiB, 1 pod/node with `request <= 2Gi`, aligned with `maxReplicaCount: 3`) | 1..5x `PRO2-XXS` (2 vCPU, 8 GiB, ~2 worker pods/node) |
| **Traefik Gateway + LB** | `helm.v3.Release` (`traefik`) | Provisioned with Scaleway CCM annotations binding the single Scaleway Load Balancer (`LB-S` / `LB-GP-M`) to `lb_reserved_ip_id` in **TCP L4 + Proxy Protocol v2** mode (`scw-loadbalancer-proxy-protocol-v2: "true"`, **`scw-loadbalancer-use-hostname: "true"`** to prevent `cert-manager` HTTP-01 hairpinning failures, and `proxyProtocol.trustedIPs` set to `private_subnet_cidr`) | 1 LB per cluster | 1 LB |
| **Automated TLS (`cert-manager`)** | `helm.v3.Release` (`cert-manager`) + `ClusterIssuer` | ACME Let's Encrypt **HTTP-01** `ClusterIssuer` (`letsencrypt-prod`); issues & renews TLS 1.3 certs automatically for every `Ingress` (DNS-provider agnostic, works with OVH) | 1 per cluster | 1 |
| **KEDA Operator** | `helm.v3.Release` (`keda`) | Installs KEDA controller & `ScaledObject` CRDs before `stacks/apps` runs | 1 per cluster | 1 |
| **Kubernetes Namespaces** | `core.v1.Namespace` | Option A: `docia-<env>` / Option B: `docia-staging` + `docia-sandbox` (on `non-prod`), `docia-prod` (on `prod`) | 1 or 2 namespaces | 1 namespace |
| **Kubeconfig Export** | Pulumi `stack_secrets` (`pulumi.Output.secret`) | Exports cluster kubeconfig via encrypted `stack_secrets` (separate from `stack_data`, zero plaintext kubeconfig in `stack_data`) | Encrypted in Pulumi S3 state | Encrypted in Pulumi S3 state |

#### Layer 4 — Stack `stacks/apps` (Always Per Environment: `staging`, `sandbox`, `prod`)

| Resource | Pulumi Class (`pulumi_kubernetes`) | Key Configuration | Sizing (`staging` / `sandbox`) | Sizing (`prod`) |
|---|---|---|---|---|
| **Role-Scoped Runtime Secrets** | `core.v1.Secret` (7 dedicated secrets) | Least-privilege secrets materialized per workload (`docia-api-secret`, `docia-worker-secret`, `docia-evals-secret`, `docia-cron-ppi-secret`, `docia-cron-analytics-secret`, `docia-cron-dbt-secret`, `docia-keda-redis-secret`) from upstream Pulumi `stack_secrets` + external secrets stored via `pulumi config set --secret` (`stacks/apps/Pulumi.<env>.yaml`: `OPENAI_API_KEY`, `PROCONNECT_CLIENT_SECRET`, `API_KEY_PEPPER_*`, `WEBHOOK_SECRET_ENCRYPTION_KEY`, `DOCUMENT_IA_API_KEY`). Zero plaintext passwords in Pod `env:` specs | 7 scoped Secrets per env | 7 scoped Secrets |
| **Cilium Isolation** | `networking.v1.NetworkPolicy` | Strict East-West & anti-SSRF rules isolating pods to their own env's Main RDB, Redis, `pg-analytics` (`<analytics_db_ip>/32:5432`, for **`replicate-analytics` & `dbt-transform` CronJobs only**), and authorized egress | Applied per env namespace | Applied per env namespace |
| **API & Console (Evals)** | `apps.v1.Deployment` + `core.v1.Service` | • `document-ia-api` (`1Gi` RAM, `initContainer: migrate` + `pg_advisory_lock`, `AUTO_MIGRATE=false`, `WEB_CONCURRENCY=1` non-prod / `2` prod, `startupProbe` + `/api/v1/health` probes)<br/>• `document-ia-evals` (Streamlit Console + ProConnect OIDC) | 1 API replica (`WEB_CONCURRENCY=1`), 1 Console replica | 1 API replica (`WEB_CONCURRENCY=2`, multi-replica unblocked), 1–2 Console replicas |
| **Workers & KEDA** | `apps.v1.Deployment` + `keda.sh/v1alpha1.TriggerAuthentication` + `ScaledObject` | `document-ia-worker` (prewarms 4 SHA-256 AI models, consumes `event_stream`, `terminationGracePeriodSeconds: 180`) + KEDA `TriggerAuthentication` (Redis TLS `ca` + auth) & `ScaledObject` (`lagCount: "10"`, `enableTLS: "true"`, `+1/120s` up, `300s` stabilization & `-1/300s` down) | 1..3 replicas | 1–2..5–10 replicas |
| **Scheduled Jobs** | `batch.v1.CronJob` | All 3 set `concurrencyPolicy: Forbid` & `activeDeadlineSeconds`:<br/>• `remove-ppi` (`0 3 * * *`, size `S` equivalent)<br/>• `replicate-analytics` (`0 5 * * *`, `ANALYTICS_POSTGRES_SCHEMA=<env>`, size `L` equivalent, writes completion watermark)<br/>• `dbt-transform` (`30 5 * * *`, `dbt-core` + `dbt-postgres` on `schema=<env>`, startup completion/freshness guard with J+1 catch-up, replaces dbt Cloud) | 3 CronJobs | 3 CronJobs |
| **Ingress (Automated TLS)** | `networking.v1.Ingress` | Host-based TLS 1.3 routing (`api.<env>.*`, `console.<env>.*`; prod: `api.*`, `console.*`) targeting **Traefik** with `cert-manager.io/cluster-issuer: letsencrypt-prod` (DNS `A` records hosted on OVH) | Per-env hostnames | Prod hostnames |

---

## 5. Stack-by-Stack Decomposition & Inter-Stack Dependency Contracts

To eliminate circular dependencies, separate cluster lifecycle from application deployments, isolate observability changes from core networking, keep all databases 100 % private, and support both isolation topologies cleanly, the infrastructure is decomposed into **8 layered Pulumi stacks** forming a strict **Directed Acyclic Graph (DAG)**.

> [!NOTE]
> **Pulumi Provider Dependencies (`pyproject.toml`)**: The repository starts with `pulumiverse-scaleway` in `pyproject.toml`; additional providers (`pulumi-kubernetes`, `pulumi-postgresql`, `pulumiverse-grafana`) are declared in `pyproject.toml` as their corresponding stacks (`stacks/analytics`, `stacks/observability`, `stacks/cluster`, `stacks/apps`) are implemented.

### 5.1. Global Inter-Stack Dependency DAG & Deployment Ordering

```mermaid
flowchart TB
    subgraph LAYER_0["Layer 0: Project-Wide Shared Foundation (Global: env=shared)"]
        S_BASE["stacks/base (env=shared)<br/>Shared VPC (enable_transitivity=False) + Cockpit Log/Metrics Sources + Shared Registry + S3 State Hardening (SEC-01)<br/>Exports: BaseStackOutput"]
    end

    subgraph LAYER_1A["Layer 1A: Network & Egress (Opt A: staging/sandbox/prod · Opt B: non-prod/prod)"]
        S_NET["stacks/network (env=&lt;boundary&gt;)<br/>Isolated PN (in Shared VPC), PGW (NAT/Bastion), Reserved LB IP, Cockpit Token<br/>Exports: NetworkStackOutput"]
    end

    subgraph LAYER_1B["Layer 1B: Private Analytics & Metabase BI (Global: env=shared — 2 Stacks, Zero --target)"]
        S_ANALYTICS["Layer 1B-1: stacks/analytics (env=shared, 0 SSH)<br/>pn-analytics-documentia-shared, Private PG 16 (enable_ipam=True, sbs_5k),<br/>docia_analytics DB, VPC ACL IPv4+IPv6 (DROP, /32)<br/>Exports: AnalyticsStackOutput + AnalyticsStackSecrets"]
        S_PG_ANALYTICS["Layer 1B-2: stacks/postgres_analytics (env=shared, SSH tunnel)<br/>Schemas (data_*, dbt_dev, dbt_prod) & RBAC PG 16 (pulumi-postgresql)<br/>Exports: PostgresAnalyticsStackOutput + PostgresAnalyticsStackSecrets"]
    end

    subgraph LAYER_1C["Layer 1C: Observability-as-Code (Global: env=shared)"]
        S_OBS["stacks/observability (env=shared)<br/>Grafana Dashboards (pulumiverse-grafana JSON),<br/>Cockpit AlertManager (Webhook, 0 Email) & Custom Loki/Metrics Rules<br/>Exports: ObservabilityStackOutput"]
    end

    subgraph LAYER_2["Layer 2: Environment Data Stores (Always per env: staging, sandbox, prod)"]
        S_DATA["stacks/data (env=&lt;env&gt;)<br/>S3 (+ Bucket Policy), Main PG 16, Redis 7+<br/>Exports: DataStackOutput + stack_secrets"]
    end

    subgraph LAYER_3A["Layer 3A: Kapsule Control Plane & ACL (Opt A: staging/sandbox/prod · Opt B: non-prod/prod)"]
        S_CLUSTER["stacks/cluster (env=&lt;boundary&gt; — Scaleway API :443)<br/>Kapsule (Cilium), Private Pools, scaleway.kubernetes.Acl (SEC-04)<br/>Exports: ClusterStackOutput (incl. apiserver_url) + stack_secrets (kubeconfig)"]
    end

    subgraph LAYER_3B["Layer 3B: Kubernetes Platform Addons & ARC (ARC / K8s API :6443)"]
        S_CLUSTER_ADDONS["stacks/cluster_addons (env=&lt;boundary&gt;)<br/>Namespaces, Traefik (LB), cert-manager, KEDA, Alloy, ARC (+ CNP :6443)<br/>Exports: ClusterAddonsStackOutput"]
    end

    subgraph LAYER_4["Layer 4: Application Workloads (Always per env: staging, sandbox, prod)"]
        S_APPS["stacks/apps (env=&lt;env&gt;)<br/>7 Role-Scoped v1.Secrets, NetPol, API, Worker + KEDA SO, Console/Evals, 3 CronJobs, Ingress (TLS)<br/>Exports: AppsStackOutput"]
    end

    S_BASE -->|"vpc_id, boundary_subnet_cidrs, cockpit_loki_url"| S_NET
    S_BASE -->|"vpc_id, analytics_subnet_cidr, boundary_subnet_cidrs"| S_ANALYTICS
    S_BASE -->|"registry_endpoint"| S_PG_ANALYTICS
    S_BASE -->|"cockpit_grafana_url, cockpit_loki_url"| S_OBS
    S_BASE -->|"registry_endpoint"| S_APPS
    S_ANALYTICS -->|"analytics_private_network_id, analytics_db_private_host + admin secret"| S_PG_ANALYTICS
    S_NET -->|"private_network_id"| S_DATA
    S_NET -->|"private_network_id"| S_CLUSTER
    S_NET -->|"private_subnet_cidr, lb_reserved_ip_id, lb_public_ip, cockpit_metrics_*"| S_CLUSTER_ADDONS
    S_CLUSTER -->|"apiserver_url + stack_secrets (kubeconfig)"| S_CLUSTER_ADDONS
    S_NET -->|"stack_secrets (cockpit_loki_token)"| S_APPS
    S_PG_ANALYTICS -->|"analytics_db_private_host, env_schemas[env], dbt_schemas"| S_DATA
    S_PG_ANALYTICS -->|"stack_secrets (env_db_passwords[env], dbt_db_password)"| S_APPS
    S_DATA -->|"main_db, redis, s3 + stack_secrets (creds)"| S_APPS
    S_CLUSTER -->|"stack_secrets (kubeconfig)"| S_APPS
    S_CLUSTER_ADDONS -->|"namespaces, ingress_class_name, cert_manager_issuer_name"| S_APPS
```

#### Deterministic Rollout & Teardown Sequence

Because `stacks/analytics` and `stacks/observability` depend only on `stacks/base` in the Pulumi resource graph, **Layer 1A (`stacks/network`), Layer 1B-1 (`stacks/analytics`), and Layer 1C (`stacks/observability`) have no circular dependency**. **Security ordering invariant**: `stacks/analytics` (Layer 1B-1, 100 % Scaleway, zero SSH) applies the `default_policy="drop"` IPv4 + IPv6 VPC Network ACLs on the Shared VPC **before** any `stacks/data`, `stacks/cluster`, or `stacks/apps` stack is deployed, guaranteeing that no compute or data workloads ever run without inter-PN isolation. Next, deploy **Layer 1B-2 (`stacks/postgres_analytics`)**, which depends on `stacks/analytics` + `stacks/base` and automatically opens an SSH ControlSocket tunnel via `scripts/with_analytics_tunnel.sh` through the staging Public Gateway Bastion (or `ANALYTICS_BASTION_ENV=sandbox`, or `ANALYTICS_DIRECT_CONNECT=1` inside a VPC CI runner) — with **zero `--target` bootstrap**. Once `stacks/network` is up, configure the static `A` records in **OVH** using the exported `lb_public_ip` outputs (`api.*`, `console.*`, and `metabase.*` pointing to `prod` `lb_public_ip`) so Let's Encrypt HTTP-01 validation succeeds automatically. Finally, mirror the Metabase and `oauth2-proxy` images (`make mirror-metabase`, `make mirror-oauth2-proxy`) and deploy Layer 4D `stacks/metabase` (`env=shared`, see [`docs/STACK_METABASE.md`](STACK_METABASE.md)).

1. **Provisioning (`make up`) — Topology A (Fully Symmetric: 3 Clusters)**:
   ```bash
   # Layer 0: Shared VPC + Cockpit Log Source + Shared Registry
   make up stack=base env=shared

   # Layer 1A: Per-environment isolated Private Networks, PGWs (NAT/Bastion) & Reserved LB IPs
   make up stack=network env=staging
   make up stack=network env=sandbox
   make up stack=network env=prod

   # Layer 1B-1 (0 SSH): pn-analytics-documentia-shared + Private PG 16 (enable_ipam=True, sbs_5k)
   #                     + VPC ACLs (IPv4 /32 + IPv6 DROP) — MUST complete before Layer 2/3/4
   make up stack=analytics env=shared

   # Layer 1B-2 (SSH tunnel via staging Bastion): SQL schemas (data_*, dbt_dev, dbt_prod) & RBAC PG 16
   make up stack=postgres_analytics env=shared

   # Layer 1C: Grafana dashboards (JSON), Cockpit AlertManager (webhook, 0 email) & custom Loki alert rules
   make up stack=observability env=shared

   # -> One-time OVH DNS setup: point api.*, console.*, and prod metabase.* (A) -> lb_public_ip

   # Layer 2: Per-environment S3, Main PostgreSQL, Redis 7+ & Secret Manager bundles (0 SSH)
   make up stack=data env=staging
   make up stack=data env=sandbox
   make up stack=data env=prod

   # Layer 2B (SSH tunnel via break-glass Bastion or in-VPC ARC runner): PG 16 Main SQL RBAC (api -> worker DefaultPrivileges & Grants)
   make up stack=postgres_main env=staging
   make up stack=postgres_main env=sandbox
   make up stack=postgres_main env=prod

   # Layer 3A (Scaleway API :443): Per-environment Kapsule clusters, Private Pools & ACL (SEC-04)
   make up stack=cluster env=staging
   make up stack=cluster env=sandbox
   make up stack=cluster env=prod

   # Layer 3B (K8s API :6443 / ARC CI): Namespaces, Traefik (LB), cert-manager, KEDA, Alloy & ARC
   make up stack=cluster_addons env=staging
   make up stack=cluster_addons env=sandbox
   make up stack=cluster_addons env=prod

   # Layer 4: Per-environment application workloads (API, Workers, Console/Evals, 3 CronJobs, Ingress TLS)
   make up stack=apps env=staging
   make up stack=apps env=sandbox
   make up stack=apps env=prod
   ```

   > **Universal break-glass Bastion across all environments (`staging`, `sandbox`, `prod` — `SEC-03`, Layer 2B `postgres_main`)**: All environments (`staging`, `sandbox`, `prod`) run with `network:bastion_enabled=false` by default (zero permanent SSH surface). To run `make up stack=postgres_main env=<env>` from an operator workstation, temporarily enable the `<env>` Bastion with a strict public IPv4 CIDR (`/32` or `>= /16`), apply `postgres_main`, and immediately disable the Bastion again — or run `MAIN_DB_DIRECT_CONNECT=1 make up stack=postgres_main env=<env>` from an in-VPC ARC CI runner. See [`docs/STACK_NETWORK.md#52-break-glass-bastion-activation-staging--sandbox--prod-adr-008--sec-03`](STACK_NETWORK.md#52-break-glass-bastion-activation-staging--sandbox--prod-adr-008--sec-03) and [`docs/STACK_POSTGRES_MAIN.md#42-local-operator-break-glass-deployment-staging--sandbox--prod--sec-03`](STACK_POSTGRES_MAIN.md#42-local-operator-break-glass-deployment-staging--sandbox--prod--sec-03).
2. **Provisioning (`make up`) — Topology B (2 Clusters: `non-prod` + `prod`)**:
   ```bash
   # Layer 0: Shared VPC + Cockpit Log Source + Shared Registry
   make up stack=base env=shared

   # Layer 1A: Two network boundaries (non-prod + prod) inside the shared VPC
   make up stack=network env=non-prod
   make up stack=network env=prod

   # Layer 1B-1 (0 SSH): pn-analytics-documentia-shared + Private PG 16 (enable_ipam=True, sbs_5k)
   #                     + VPC ACLs (IPv4 /32 + IPv6 DROP) — MUST complete before Layer 2/3/4
   make up stack=analytics env=shared

   # Layer 1B-2 (SSH tunnel via non-prod Bastion): SQL schemas (data_*, dbt_dev, dbt_prod) & RBAC PG 16
   make up stack=postgres_analytics env=shared

   # Layer 1C: Grafana dashboards (JSON), Cockpit AlertManager (webhook, 0 email) & custom Loki alert rules
   make up stack=observability env=shared

   # -> One-time OVH DNS setup: point staging/sandbox api.*, console.* (A) -> non-prod lb_public_ip,
   #    and prod api.*, console.*, metabase.* (A) -> prod lb_public_ip

   # Layer 2: Per-environment isolated data stores (staging & sandbox attach to network=non-prod, 0 SSH)
   make up stack=data env=staging
   make up stack=data env=sandbox
   make up stack=data env=prod

   # Layer 2B (SSH tunnel via break-glass Bastion or in-VPC ARC runner): PG 16 Main SQL RBAC (api -> worker DefaultPrivileges & Grants)
   make up stack=postgres_main env=staging
   make up stack=postgres_main env=sandbox
   make up stack=postgres_main env=prod

   # Layer 3A: Two Kapsule clusters + ACL (SEC-04)
   make up stack=cluster env=non-prod
   make up stack=cluster env=prod

   # Layer 3B: Platform operators, Namespaces (docia-staging & docia-sandbox on non-prod) & ARC
   make up stack=cluster_addons env=non-prod
   make up stack=cluster_addons env=prod

   # Layer 4: Per-environment application workloads (staging & sandbox target cluster=non-prod)
   make up stack=apps env=staging
   make up stack=apps env=sandbox
   make up stack=apps env=prod
   ```
3. **Teardown (`make destroy`)**: Always execute in the exact **reverse topological order** (`apps` $\rightarrow$ `cluster_addons` $\rightarrow$ `cluster` $\rightarrow$ `postgres_main` $\rightarrow$ `data` $\rightarrow$ `observability` & `postgres_analytics` $\rightarrow$ `analytics` & `network` $\rightarrow$ `base`) so Kubernetes and managed services release all `PrivateNetwork` DHCP leases before the `PrivateNetwork`s and shared `VPC` are deleted.

### 5.2. Security Rule for Cross-Stack Contracts (`stack_data` vs. `stack_secrets`)

> [!IMPORTANT]
> **Strict Separation of Non-Sensitive Outputs (`stack_data`) & Encrypted Secrets (`stack_secrets`)**:
> * Every stack exports non-sensitive network coordinates (`ip`, `host`, `port`, `bucket_name`, `namespace`) under `STACK_DATA_KEY = "stack_data"` consumed via `infra_lib.get_stack_data(project_name, env)`.
> * **Never place a `pulumi.Output.secret(...)` inside `stack_data`** (Pulumi taints the entire exported dictionary as `[secret]`, hiding all non-sensitive IPs/URLs from `pulumi preview` and `pulumi stack output`).
> * Infra-generated credentials (DB/Redis passwords, S3 IAM keys, Cockpit Loki token, kubeconfig) are exported in a **separate encrypted output** `STACK_SECRETS_KEY = "stack_secrets"` (`pulumi.Output.secret({...})`), encrypted with `PULUMI_CONFIG_PASSPHRASE` in the S3 state backend and read only by `stacks/apps` via `infra_lib.get_stack_secrets(project_name, env)`.
> * **External / manually-supplied application secrets** (`OPENAI_API_KEY` Albert, `PROCONNECT_CLIENT_SECRET`, `API_KEY_PEPPER_HASH`, `API_KEY_PEPPER_CHK`, `WEBHOOK_SECRET_ENCRYPTION_KEY`, `DOCUMENT_IA_API_KEY`) are stored per environment via **`pulumi config set --secret`** in `stacks/apps/Pulumi.<env>.yaml`.
> * **Zero monolithic Kubernetes Secret & zero plaintext `env:` passwords**: `stacks/apps` materializes **7 dedicated `core.v1.Secret` objects per workload role** (`docia-api-secret`, `docia-worker-secret`, `docia-evals-secret`, `docia-cron-ppi-secret`, `docia-cron-analytics-secret`, `docia-cron-dbt-secret`, `docia-keda-redis-secret`) so each pod (and KEDA `TriggerAuthentication`) receives strictly the credentials it needs via `envFrom: secretRef`.

---

### 5.3. Layer 0 — `stacks/base` (Project-Wide Shared Foundation)

* **Scope**: Global shared stack (`env="shared"`).
* **Upstream Stack Dependencies**: **None** (DAG root).

#### Intra-Stack Resource Dependency Graph (`stacks/base`)

```mermaid
flowchart LR
    VPC["scaleway.network.Vpc<br/>(vpc-documentia-shared, enable_transitivity=False, protect=True)"]
    COCKPIT["scaleway.observability.get_grafana_output<br/>+ get_config_output + Sources (type='logs'|'metrics', protect=True)"]
    REG["scaleway.registry.Namespace<br/>(registry-documentia-shared, is_public=False, protect=True)"]
    SEC_CFG["Pulumi.shared.yaml (Encrypted Secrets)<br/>state_bucket_name + state_bucket_allowed_principals"]
    S_ACL["scaleway.object.BucketAcl<br/>(state_bucket_acl: private, protect=True)"]
    S_SSE["S3BucketServerSideEncryption<br/>(state_bucket_sse: AES256, protect=True)"]
    S_POL["scaleway.object.BucketPolicy<br/>(state_bucket_policy: Allowlist 2023-04-17, protect=True)"]

    SEC_CFG --> S_ACL & S_SSE
    S_ACL & S_SSE --> S_POL
    VPC & COCKPIT & REG --> OUT[["Export: BaseStackOutput<br/>(stack_data — 9 non-sensitive fields)"]]
```

#### Typed Output Contract (`stacks/base/outputs.py`)

```python
class BaseStackOutput(TypedDict):
    region: str
    vpc_id: str                       # Shared Regional VPC (vpc-documentia-shared)
    analytics_subnet_cidr: str        # e.g. "172.16.0.0/24"
    boundary_subnet_cidrs: dict[str, str]  # e.g. {"staging": "172.16.4.0/22", ...} or {"non-prod": "172.16.4.0/22", "prod": "172.16.12.0/22"}
    cockpit_grafana_url: str          # Cockpit Grafana URL (consumed by stacks/observability)
    cockpit_loki_url: str             # https://logs.cockpit.fr-par.scw.cloud/loki/api/v1/push
    cockpit_metrics_url: str          # https://metrics.cockpit.fr-par.scw.cloud/api/v1/push
    registry_namespace_id: str
    registry_endpoint: str            # rg.fr-par.scw.cloud/registry-documentia-shared
```

---

### 5.4. Layer 1A — `stacks/network` (Per-Boundary Private Network, NAT/Bastion & Reserved Ingress IP)

* **Scope**: Instantiated per network boundary (`staging`, `sandbox`, `prod` in Topology A; `non-prod`, `prod` in Topology B).
* **Upstream Stack Dependencies**: `stacks/base` (`env="shared"`) $\rightarrow$ provides `vpc_id`, `boundary_subnet_cidrs[boundary]`, and `cockpit_loki_url`.

#### Intra-Stack Resource Dependency Graph (`stacks/network`)

```mermaid
flowchart LR
    REF_BASE[["StackReference: stacks/base (shared)<br/>-> vpc_id, boundary_subnet_cidrs, cockpit_loki_url"]]
    REF_BASE --> PN["scaleway.network.PrivateNetwork<br/>(pn-documentia-boundary, CIDR in shared VPC)"]
    PGW_IP["scaleway.network.PublicGatewayIp<br/>(pgw-ip-documentia-boundary)"] --> PGW["scaleway.network.PublicGateway<br/>(pgw-documentia-boundary, bastion: break-glass off by default everywhere + strict allowed_ips)"]
    PN & PGW --> GW_NET["scaleway.network.GatewayNetwork<br/>(enable_masquerade=True)"]

    LB_IP["scaleway.loadbalancers.Ip<br/>(lb-ip-documentia-boundary)"]
    REF_BASE --> C_TOK["scaleway.observability.Token<br/>(write_logs=True)"]

    GW_NET & LB_IP --> OUT[["Export: NetworkStackOutput<br/>(stack_data)"]]
    C_TOK --> OUT_SEC[["Export: NetworkStackSecrets<br/>(stack_secrets — encrypted)"]]
```

#### Typed Output Contracts (`stacks/network/outputs.py`)

```python
class NetworkStackOutput(TypedDict):
    boundary: str                     # e.g. "staging", "sandbox", "non-prod", "prod"
    region: str
    zone: str
    vpc_id: str                       # Forwarded from stacks/base
    private_network_id: str
    private_subnet_cidr: str
    pgw_id: str
    pgw_network_id: str
    pgw_public_ip: str                # Static egress IPv4 & SSH Bastion endpoint
    pgw_bastion_enabled: bool         # Effective Bastion state (False by default everywhere, SEC-03)
    pgw_bastion_host_key: str | None  # Auto-pinned Ed25519 Bastion host key (BastionHostKey, None when disabled)
    lb_reserved_ip_id: str            # Bound to Traefik Load Balancer in stacks/cluster_addons
    lb_public_ip: str                 # Static public ingress IPv4 (target for OVH DNS 'A' records)
    cockpit_loki_url: str             # Forwarded from stacks/base
    cockpit_metrics_url: str          # Forwarded from stacks/base (Prometheus remote-write)


class NetworkStackSecrets(TypedDict): # Exported via pulumi.Output.secret(...) under stack_secrets
    cockpit_loki_token: str           # LOKI_BEARER_TOKEN consumed by stacks/apps
    cockpit_metrics_token: str        # Write-only Metrics push token (write_metrics=True only, consumed by stacks/cluster_addons)
```

---

### 5.5. Layer 1B — `stacks/analytics` & `stacks/postgres_analytics` (Private Analytics PG 16, VPC ACLs & Schema RBAC)

Layer 1B is split into two singleton stacks (`env="shared"` strictly enforced on both) to eliminate two-phase `--target` bootstrap hacks and keep Scaleway network/RDB lifecycle cleanly separated from SQL RBAC. See [`docs/STACK_ANALYTICS.md`](./STACK_ANALYTICS.md) for the complete operational runbook, and [`docs/STACK_METABASE.md`](./STACK_METABASE.md) for Layer 4D Metabase BI on Kapsule.

#### 5.5.1. Layer 1B-1 — `stacks/analytics` (100 % Scaleway, Zero SSH)

* **Scope**: Global shared stack (`env="shared"`).
* **Upstream Stack Dependencies**:
  * `stacks/base` (`env="shared"`) $\rightarrow$ `vpc_id`, `analytics_subnet_cidr` (`172.16.0.0/24`), and `boundary_subnet_cidrs`.
* **Resources**:
  * Creates `pn-analytics-documentia-shared` via `InfraContext.resource_name("pn", "analytics")` (`172.16.0.0/24`) inside `vpc_id`.
  * Provisions `pg-analytics-documentia-shared` (PostgreSQL 16, `enable_ipam=True`, `volume_type="sbs_5k"` 20 GB, `encryption_at_rest=True`, `protect=True`, zero `ip_net`, zero `load_balancer`), empty public ACL (`acl_rules=[]`, `protect=True` — `SEC-11`), and database `docia_analytics` (`protect=True`).
  * Reads the dynamically assigned IPAM IP (`analytics_db_private_host`, `<analytics_db_ip>`) and instantiates both **`scaleway.network.Acl`** resources on `vpc_id` (`protect=True`): **IPv4** (`is_ipv6=False`, `default_policy="drop"`, 6 rules pinned to `<analytics_db_ip>/32:5432` with `src_port_high=65535` + return `32768-65535`) and **IPv6** (`is_ipv6=True`, `default_policy="drop"`, `rules=[]`).

```mermaid
flowchart LR
    REF_BASE[["StackReference: stacks/base (shared)<br/>-> vpc_id, analytics_subnet_cidr, boundary_subnet_cidrs"]] --> PN_ANA["scaleway.network.PrivateNetwork<br/>(pn-analytics-documentia-shared, 172.16.0.0/24)"]

    PN_ANA --> RDB["scaleway.databases.Instance<br/>(pg-analytics-documentia-shared, PG 16, enable_ipam=True, sbs_5k, Private Only)"]
    RDB --> ACL["scaleway.databases.Acl<br/>(Empty public ACL — Zero public IP, protect=True)"]
    RDB --> DB["scaleway.databases.Database<br/>(docia_analytics, protect=True)"]
    RDB & REF_BASE --> VPC_ACL_V4["scaleway.network.Acl (IPv4, protect=True)<br/>(default_policy='drop', pn-* -> &lt;analytics_db_ip&gt;/32:5432 + return 32768-65535)"]
    REF_BASE --> VPC_ACL_V6["scaleway.network.Acl (IPv6, protect=True)<br/>(is_ipv6=True, default_policy='drop', rules=[])"]

    ACL & DB & VPC_ACL_V4 & VPC_ACL_V6 --> OUT[["Export: AnalyticsStackOutput<br/>(stack_data)"]]
    RDB --> OUT_SEC[["Export: AnalyticsStackSecrets<br/>(stack_secrets — 2 encrypted keys: admin password + RDB CA PEM)"]]
```

##### Typed Output Contracts (`stacks/analytics/outputs.py`)

```python
class AnalyticsStackOutput(TypedDict):
    analytics_private_network_id: str
    analytics_subnet_cidr: str        # "172.16.0.0/24"
    analytics_instance_id: str
    analytics_db_private_host: str    # IPAM-assigned Private Network IP (e.g. "172.16.0.x" — dynamically pinned /32 in VPC ACL, zero public IP)
    analytics_db_port: int            # 5432
    analytics_db_name: str            # "docia_analytics"
    analytics_db_admin_user: str      # Admin role consumed by stacks/postgres_analytics


class AnalyticsStackSecrets(TypedDict): # Exported via pulumi.Output.secret(...) under stack_secrets
    analytics_db_admin_password: str
    pg_ca_certificate: str            # Scaleway Managed PostgreSQL RDB TLS CA PEM (SEC-06)
```

#### 5.5.2. Layer 1B-2 — `stacks/postgres_analytics` (SQL Schemas & RBAC)

* **Scope**: Global shared stack (`env="shared"`).
* **Upstream Stack Dependencies**:
  * `stacks/analytics` (`env="shared"`) $\rightarrow$ `analytics_db_private_host`, `analytics_db_port`, `analytics_db_name`, `analytics_db_admin_user`, plus `stack_secrets.analytics_db_admin_password`.
* **Connectivity & Resources**:
  * `make preview`/`up`/`refresh`/`destroy` automatically runs through `scripts/with_analytics_tunnel.sh` (SSH ControlSocket `/tmp/docia-tun.XXXXXX/s` `chmod 700` via staging Public Gateway Bastion, or `ANALYTICS_BASTION_ENV=sandbox`; `ANALYTICS_DIRECT_CONNECT=1` for private VPC CI runners). Interactive developer SQL access uses `scripts/dbAnalyticsConnection.sh`.
  * Configures `postgresql.Provider` (`sslmode="require"`, `superuser=False`) to manage 5 protected schemas (`data_staging`, `data_sandbox`, `data_prod`, `dbt_dev`, `dbt_prod`) + `public`, roles (`docia_<env>_analytics`, `dbt`, `metabase`), `postgresql.GrantRole` (PG 16 `DefaultPrivileges` idempotency), and least-privilege grants.
  * Exports `metabase_db_user` and `stack_secrets.metabase_db_password` consumed downstream by Layer 4D `stacks/metabase` (`env=shared`, see [`docs/STACK_METABASE.md`](./STACK_METABASE.md)).

```mermaid
flowchart LR
    REF_ANA[["StackReference: stacks/analytics (shared)<br/>-> analytics_db_* + admin secret"]]

    REF_ANA --> PG_PROV["pulumi_postgresql.Provider<br/>(sslmode='require', via scripts/with_analytics_tunnel.sh or VPC CI)"]
    PG_PROV --> SCH["postgresql.Schema (protect=True)<br/>(data_staging, data_sandbox, data_prod, dbt_dev, dbt_prod)"]
    PG_PROV --> R_ENV["postgresql.Role + Grant (x3)<br/>(docia_&lt;env&gt;_analytics: RW own data_&lt;env&gt;)"]
    PG_PROV --> R_DBT["postgresql.Role + GrantRole + Grant + DefaultPrivileges<br/>(dbt: RW dbt_dev/dbt_prod, RO data_*, zero public)"]
    PG_PROV --> R_MB["postgresql.Role + GrantRole + Grant + DefaultPrivileges<br/>(metabase: RW public, RO dbt_prod only)"]
    SCH --> R_ENV & R_DBT & R_MB

    R_ENV & R_DBT & R_MB --> OUT[["Export: PostgresAnalyticsStackOutput<br/>(stack_data)"]]
    R_ENV & R_DBT & R_MB --> OUT_SEC[["Export: PostgresAnalyticsStackSecrets<br/>(stack_secrets — encrypted)"]]
```

##### Typed Output Contracts (`stacks/postgres_analytics/outputs.py`)

```python
class AnalyticsEnvSchemaContract(TypedDict):
    schema_name: str                  # e.g. "data_staging", "data_sandbox", "data_prod"
    db_user: str                      # e.g. "docia_staging_analytics"


class PostgresAnalyticsStackOutput(TypedDict):
    analytics_db_private_host: str    # Forwarded IPAM-assigned Private Network IP (e.g. "172.16.0.x")
    analytics_db_port: int            # 5432
    analytics_db_name: str            # "docia_analytics"
    metabase_db_user: str             # "metabase"
    dbt_db_user: str                  # "dbt"
    dbt_schemas: dict[str, str]       # {"dev": "dbt_dev", "prod": "dbt_prod"}
    env_schemas: dict[str, AnalyticsEnvSchemaContract]


class PostgresAnalyticsStackSecrets(TypedDict): # Exported via pulumi.Output.secret(...) under stack_secrets
    metabase_db_password: str
    dbt_db_password: str
    env_db_passwords: dict[str, str]    # {"staging": "...", "sandbox": "...", "prod": "..."}
    pg_ca_certificate: str              # Forwarded Scaleway RDB TLS CA PEM (SEC-06)
```

---

### 5.6. Layer 1C — `stacks/observability` (Grafana Dashboards & Cockpit Alerting as Code)

* **Scope**: Global shared stack (`env="shared"`, all stateless resources use `protect=False`). See [`docs/STACK_OBSERVABILITY.md`](./STACK_OBSERVABILITY.md) for the complete technical reference, security controls, and smoke-test runbook.
* **Upstream Stack Dependencies**:
  * `stacks/base` (`env="shared"`) $\rightarrow$ `cockpit_grafana_url`, `cockpit_loki_url`, `cockpit_metrics_url` (ensures Cockpit, `logs-documentia-shared`, and the Prometheus Metrics source are provisioned before dashboards and alerts).
* **Zero Blast Radius**: Iterating on dashboard JSON files, webhook config, or Loki/Metrics alert thresholds never runs against `stacks/base` (VPC / Registry), `stacks/analytics` (VPC Network ACLs), or any Kubernetes cluster.

#### Intra-Stack Resource Dependency Graph (`stacks/observability`)

```mermaid
flowchart LR
    REF_BASE[["StackReference: stacks/base (shared)<br/>-> cockpit_grafana_url, cockpit_loki_url, cockpit_metrics_url"]]
    ENV["Runtime Env: GRAFANA_HTTP_HEADERS<br/>(from SCW_SECRET_KEY via with_observability_auth.sh / ci_pulumi_deploy.sh — 0 secret in S3 state, SEC-08)"]

    REF_BASE & ENV --> G_PROV["pulumiverse_grafana.Provider<br/>(auth='anonymous', 0 http_headers input, store_dashboard_sha256=True)"]
    G_PROV --> G_DS["grafana.oss.get_data_source_output<br/>('<source.name> - <region>' -> UID)"]
    G_PROV --> G_FLD["grafana.oss.Folder<br/>('Document IA', uid='document-ia')"]
    G_FLD & G_DS --> G_DASH["grafana.oss.Dashboard[]<br/>(Versioned dashboards/*.json + dynamic UID)"]

    REF_BASE --> AM["scaleway.observability.AlertManager<br/>(preconfigured_alert_ids by product, contact_points=[] — 0 email)"]
    REF_BASE --> TOK["scaleway.observability.Token<br/>(setup_logs_rules=True, setup_metrics_rules=True, setup_alerts=True; 6 data scopes False)"]
    AM & TOK --> WH["CockpitAlertmanagerConfig (optional)<br/>(Slack/Mattermost or generic webhook -> /api/v1/alerts)"]
    AM & TOK --> RULES["CockpitRuleGroup[]<br/>(alerts/*.yaml -> Loki Ruler /loki/api/v1/rules<br/>metrics_alerts/*.yaml -> Metrics Ruler /prometheus/config/v1/rules)"]

    G_DASH & AM & WH & RULES --> OUT[["Export: ObservabilityStackOutput<br/>(stack_data — 5 non-sensitive keys)"]]
```

#### Typed Output Contract (`stacks/observability/outputs.py`)

```python
class ObservabilityStackOutput(TypedDict):
    grafana_url: str                      # Cockpit Grafana URL
    grafana_folder_uid: str               # UID of the 'Document IA' Grafana folder
    dashboard_uids: list[str]             # Provisioned dashboard UIDs
    alert_manager_enabled: bool
    alert_manager_webhook_configured: bool  # True when secret observability:webhook_url is active
```

---

### 5.7. Layer 2 — `stacks/data` (Per-Environment S3, Main PostgreSQL 16, Redis 8.6.6 & Secrets)

* **Scope**: **Always** instantiated per environment (`staging`, `sandbox`, `prod`) in both Topology A and Topology B (`env="shared"` rejected). See [`docs/STACK_DATA.md`](./STACK_DATA.md) for the complete technical reference, security guardrails, and live smoke-test runbook.
* **Upstream Stack Dependencies**:
  1. `stacks/network` (`get_network_stack_output(network_env)`) $\rightarrow$ `private_network_id` (where `network_env` defaults to `ctx.env` in Topology A, or `"non-prod"` for `staging`/`sandbox` in Topology B).
  2. `stacks/postgres_analytics` (`get_postgres_analytics_stack_output("shared")`) $\rightarrow$ `analytics_db_private_host`, `analytics_db_port`, `analytics_db_name`, and `env_schemas[ctx.env]`.

> [!IMPORTANT]
> **Mandatory Scaleway S3 Per-Bucket Isolation Pattern (`IAM Policy ∩ BucketPolicy`, Single Project `DocumentIA` & DINUM Org Governance)**:
> All environments and the Pulumi S3 state bucket coexist in a single Scaleway project (`DocumentIA`). On Scaleway Object Storage (verified live), access authorization is evaluated as the **intersection of IAM Policy and BucketPolicy (`IAM Policy ∩ BucketPolicy`)**:
> 1. **Zero `scaleway.iam.*` resources in Pulumi & minimal object-level IAM Policy**: Under DINUM organization governance, `s3-app-documentia-{staging,sandbox,prod}` and their API keys (`Preferred Project for Object Storage = DocumentIA`) are pre-created out-of-band by the DINUM organization administrator. Each IAM Application receives a **minimal object-level IAM Policy** on project `DocumentIA`: **`ObjectStorageObjectsRead`**, **`ObjectStorageObjectsWrite`**, **`ObjectStorageObjectsDelete`** (and **`ObjectStorageBucketsRead`** if required for `ListBucket`) — and **strictly NOT `ObjectStorageFullAccess`** (which would grant `PutBucketPolicy` / `DeleteBucketPolicy` / `CreateBucket` / `DeleteBucket`). All three identifiers (`s3_iam_application_id`, `s3_access_key`, `s3_secret_key`) are stored encrypted via `pulumi config set --secret` in `stacks/data/Pulumi.<env>.yaml`.
> 2. **Cross-environment isolation via `scaleway.object.BucketAcl` (`acl="private"`) & `scaleway.object.BucketPolicy`** on `documents-documentia-<env>`: Uses Scaleway's native bucket policy format (`Version: "2023-04-17"`, bare bucket resource names `["<bucket_name>", "<bucket_name>/*"]`, `Principal: {"SCW": ["application_id:<app_uuid>"]}`, zero `Deny`) to grant **only** 5 S3 actions (`s3:ListBucket`, `s3:GetObject`, `s3:PutObject`, `s3:DeleteObject`, `s3:AbortMultipartUpload`) exclusively to that environment's IAM Application. This isolates `staging` / `sandbox` / `prod` from one another and deliberately locks out bucket content reads even for operators in the Scaleway Console (PII protection), while operators retain break-glass policy management (`DeleteBucketPolicy` / `PutBucketPolicy`).
> 3. **Pulumi State Bucket Isolation (`$PULUMI_STATE_BUCKET` — Closed via Issue #48 / `SEC-01`)**: `$PULUMI_STATE_BUCKET` is explicitly hardened in **`stacks/base` (`env=shared`)** (see [`docs/STACK_BASE.md` §3.5](./STACK_BASE.md#35-pulumi-s3-state-bucket-hardening-sec-01)) with `scaleway.object.BucketAcl(acl="private", protect=True)`, `S3BucketServerSideEncryption(sse_algorithm="AES256", protect=True)` (`lib/infra_lib/s3_sse.py`), and a strict **Allowlist `scaleway.object.BucketPolicy`** (`Version: "2023-04-17"`, `Effect: "Allow"`, `protect=True`, evaluated in intersection `IAM Policy ∩ BucketPolicy`) authorizing exclusively the encrypted operator/CI principals (`document-ia` and `document-ia-ci`). All three `s3-app-documentia-{staging,sandbox,prod}` identities — and any future IAM Application created in project `DocumentIA` — are **denied by default (`403 AccessDenied`)** on `$PULUMI_STATE_BUCKET`.

* **S3 SSE-ONE (`AES256`) Dynamic Provider & Ordering Invariant** (see [`docs/STACK_DATA.md` §2.1](./STACK_DATA.md#21-s3-per-bucket-isolation-iam-policy--bucketpolicy-dinum-governance)): Default bucket encryption is enforced via the 100% Python stdlib dynamic provider `S3BucketServerSideEncryption` (`lib/infra_lib/s3_sse.py`) to work around the `aws-sdk-go-v2` CRC32 checksum `403 SignatureDoesNotMatch` bug affecting `scaleway.object.BucketServerSideEncryptionConfiguration` in `pulumiverse-scaleway@1.62.1`. Because applying `s3_bucket_policy` immediately restricts operator access to the bucket, it explicitly enforces `depends_on=[s3_bucket_acl, s3_bucket_sse]` so the private ACL and `AES256` encryption are always applied first.

#### Intra-Stack Resource Dependency Graph (`stacks/data`)

```mermaid
flowchart LR
    REF_NET[["StackReference: stacks/network (network_env)<br/>-> private_network_id"]]
    REF_ANA[["StackReference: stacks/postgres_analytics (shared)<br/>-> analytics_db_private_host, env_schemas[env]"]]
    CFG_IAM[["Pulumi.&lt;env&gt;.yaml (Encrypted DINUM IAM Secrets)<br/>s3_iam_application_id, s3_access_key, s3_secret_key"]]

    subgraph S3_BLOCK["1. Private S3 & Bucket Policy (Zero scaleway.iam.*)"]
        BKT["scaleway.object.Bucket<br/>(documents-documentia-env, Lifecycle 7d, protect=prod)"]
        BKT_ACL["scaleway.object.BucketAcl<br/>(acl=private, protect=True ALL envs)"]
        BKT_SSE["S3BucketServerSideEncryption<br/>(SSE-ONE / AES256, protect=True ALL envs)"]
        BKT_POL["scaleway.object.BucketPolicy<br/>(IAM Policy ∩ BucketPolicy: Allow ONLY env application_id, protect=True ALL envs)"]
        BKT --> BKT_ACL & BKT_SSE
        BKT_ACL & BKT_SSE --> BKT_POL
        CFG_IAM --> BKT_POL
    end

    subgraph PG_BLOCK["2. Main PostgreSQL 16 (Private Only, RGPD 7d)"]
        PG["scaleway.databases.Instance<br/>(pg-main-documentia-env, enable_ipam=True, sbs_5k, docia_env_admin)"]
        PG --> PG_ACL["scaleway.databases.Acl<br/>(Empty public ACL, protect=True ALL envs)"]
        PG --> PG_DB["2x scaleway.databases.Database<br/>(document_ia, document_ia_evals, protect=prod)"]
        PG & PG_DB --> PG_USRS["3x databases.User (is_admin=False) + 3x databases.Privilege<br/>(api: all, worker: readwrite, evals: all on document_ia_evals)"]
    end

    subgraph REDIS_BLOCK["3. Managed Redis 8.6.6 (Private Only, TLS, noeviction)"]
        REDIS["scaleway.redis.Cluster<br/>(redis-documentia-env, v8.6.6, size=1 / 2 HA prod, protect=prod)"]
    end

    REF_NET --> PG & REDIS
    BKT_ACL & BKT_POL & PG_ACL & PG_USRS & REDIS & REF_ANA --> OUT[["Export: DataStackOutput<br/>(stack_data — 22 non-sensitive keys)"]]
    CFG_IAM & PG & PG_USRS & REDIS --> OUT_SEC[["Export: DataStackSecrets<br/>(stack_secrets — 10 encrypted keys)"]]
```

#### Typed Output Contracts (`stacks/data/outputs.py`)

```python
class DataStackOutput(TypedDict):
    env: str
    network_boundary: str             # e.g. "staging" (Opt A) or "non-prod" (Opt B)
    s3_bucket_name: str
    s3_endpoint_url: str              # https://s3.fr-par.scw.cloud
    s3_region: str                    # fr-par
    pg_main_instance_id: str
    pg_main_private_host: str         # Private Network IP (172.16.x.x)
    pg_main_port: int                 # 5432
    pg_main_db_name: str              # document_ia
    pg_main_api_user: str             # docia_<env>_api
    pg_main_worker_user: str          # docia_<env>_worker
    pg_main_evals_db_name: str        # document_ia_evals
    pg_main_evals_user: str           # docia_<env>_evals
    redis_cluster_id: str
    redis_private_host: str           # Private Network IP (172.16.x.x)
    redis_port: int                   # 6379
    redis_tls_enabled: bool           # True
    analytics_db_private_host: str    # Forwarded IPAM-assigned private IP (e.g. "172.16.0.x") from stacks/postgres_analytics
    analytics_db_port: int
    analytics_db_name: str
    analytics_db_schema: str          # ANALYTICS_POSTGRES_SCHEMA=data_<env>
    analytics_db_user: str            # docia_<env>_analytics


class DataStackSecrets(TypedDict):    # Exported via pulumi.Output.secret(...) under stack_secrets
    s3_iam_application_id: str        # DINUM IAM Application UUID (encrypted)
    s3_access_key: str
    s3_secret_key: str
    pg_main_api_password: str
    pg_main_worker_password: str
    pg_main_evals_password: str
    pg_ca_certificate: str            # Scaleway Managed PostgreSQL RDB TLS CA PEM (SEC-06)
    redis_username: str
    redis_password: str
    redis_ca_cert: str                # Scaleway Managed Redis TLS CA certificate (for apps + KEDA TriggerAuthentication)
```

---

### 5.8. Layer 3A (`stacks/cluster`) & Layer 3B (`stacks/cluster_addons`) — Kapsule Cluster, ACL (`SEC-04`), Platform Addons, PSA & System NetPols (`SEC-09`)

* **Scope**: Both stacks are instantiated per cluster boundary (`staging`, `sandbox`, `prod` in Topology A; `non-prod`, `prod` in Topology B; `env="shared"` rejected). See [`docs/STACK_CLUSTER.md`](./STACK_CLUSTER.md) for the complete technical reference, `scaleway.kubernetes.Acl` (`SEC-04`), PodSecurityAdmission `restricted` + `default-deny` System Namespace `NetworkPolicies`/`CiliumNetworkPolicies` (`SEC-09`, `stacks/cluster_addons/network_policies.py`), Scaleway CCM UUID/PPv2 annotations, Traefik HTTP-01 redirect priority, ARC `CiliumNetworkPolicy` FQDN `:6443` & `:443` (`SEC-13`), and live smoke-test runbooks.
* **Upstream Stack Dependencies**:
  1. **Layer 3A (`stacks/cluster`)**: `stacks/network` (`get_network_stack_output(network_env)`) $\rightarrow$ `private_network_id`.
  2. **Layer 3B (`stacks/cluster_addons`)**: `stacks/cluster` (`apiserver_url`, `stack_secrets.kubeconfig`) and `stacks/network` (`private_subnet_cidr`, `lb_reserved_ip_id`, `lb_public_ip`, `cockpit_metrics_url`, `stack_secrets.cockpit_metrics_token`).

#### Intra-Stack Resource Dependency Graph (`stacks/cluster` → `stacks/cluster_addons`)

```mermaid
flowchart TB
    REF_NET[["StackReference: stacks/network (boundary)<br/>-> private_network_id, private_subnet_cidr, lb_reserved_ip_id,<br/>lb_public_ip, cockpit_metrics_url, cockpit_metrics_token"]]

    subgraph L3A["Layer 3A: stacks/cluster (Scaleway API :443, 0 k8s.Provider)"]
        K8S["scaleway.kubernetes.Cluster<br/>(cni='cilium', private_network_id)"]
        POOL_SYS["scaleway.kubernetes.Pool ('api-system')<br/>(public_ip_disabled=True, autohealing=True)"]
        POOL_WRK["scaleway.kubernetes.Pool ('workers')<br/>(public_ip_disabled=True, autoscaling=True)"]
        ACL["scaleway.kubernetes.Acl (SEC-04)<br/>(scaleway_ranges=True, protect=True on ALL envs)"]
        K8S --> POOL_SYS & POOL_WRK & ACL
    end

    OUT_3A[["Export: ClusterStackOutput (6 keys incl. apiserver_url)<br/>+ ClusterStackSecrets (encrypted kubeconfig)"]]

    subgraph L3B["Layer 3B: stacks/cluster_addons (ARC / K8s API :6443)"]
        K_PROV["pulumi_kubernetes.Provider<br/>(from stacks/cluster stack_secrets.kubeconfig)"]
        NS["core.v1.Namespace (PSA: restricted — SEC-09)<br/>(Opt A: docia-env · Opt B: docia-staging, docia-sandbox)"]
        KEDA_HELM["helm.v3.Release ('keda') + System NetPols/CNP (SEC-09)"]
        CERT_HELM["helm.v3.Release ('cert-manager') + ClusterIssuer + System NetPols/CNP (SEC-09)"]
        ING_HELM["helm.v3.Release ('traefik') + System NetPols/CNP (SEC-09)<br/>(Scaleway CCM -> lb_reserved_ip_id, TCP L4 + Proxy Protocol v2)"]
        MON_HELM["helm.v3.Release ('k8s-monitoring' Alloy) + Secret + System NetPols/CNP (SEC-09)"]
        ARC["ARC 0.15.1 (arc-systems / arc-runners · PSA: restricted)<br/>+ System NetPols/CNP (SEC-09) + CiliumNetworkPolicy FQDN :6443 & :443 (SEC-13)"]

        K_PROV --> NS & KEDA_HELM & CERT_HELM & ING_HELM & MON_HELM & ARC
    end

    REF_NET --> K8S
    K8S & POOL_SYS & POOL_WRK --> OUT_3A
    OUT_3A --> K_PROV & ARC
    REF_NET --> ING_HELM & MON_HELM & ARC
    NS & KEDA_HELM & CERT_HELM & ING_HELM & ARC --> OUT_3B[["Export: ClusterAddonsStackOutput<br/>(stack_data — 6 keys, 0 kubeconfig)"]]
```

#### Typed Output Contracts (`stacks/cluster/outputs.py` & `stacks/cluster_addons/outputs.py`)

```python
class ClusterStackOutput(TypedDict):
    boundary: str                     # e.g. "staging", "non-prod", "prod"
    kapsule_cluster_id: str
    kapsule_version: str
    apiserver_url: str                # Strict https://<fqdn>:6443 (used by ARC CNP & with_k8s_access.sh)
    api_system_pool_id: str
    workers_pool_id: str


class ClusterStackSecrets(TypedDict): # Exported via pulumi.Output.secret(...) under stack_secrets
    kubeconfig: str                   # Cluster kubeconfig consumed by cluster_addons, apps, evals, dbt, metabase


class ClusterAddonsStackOutput(TypedDict):
    boundary: str                     # e.g. "staging", "non-prod", "prod"
    ingress_class_name: str           # "traefik"
    cert_manager_issuer_name: str     # "letsencrypt-prod"
    load_balancer_ip: str             # Forwarded from stacks/network (for reference / OVH DNS)
    namespaces: dict[str, str]        # e.g. {"staging": "docia-staging", "sandbox": "docia-sandbox"}
    arc_runner_scale_set_name: str | None  # e.g. "docia-arc-staging" when arc_enabled=true
```

---

### 5.9. Layer 4 — `stacks/apps` (Per-Environment Application Workloads, Policies & Automated TLS Ingress)

* **Scope**: **Always** instantiated per environment (`staging`, `sandbox`, `prod`) in both Topology A and Topology B.
* **Upstream Stack Dependencies**:
  1. `stacks/base` (`env="shared"`) $\rightarrow$ `registry_endpoint`, `cockpit_loki_url`.
  2. `stacks/network` (`network_env`) $\rightarrow$ `stack_secrets.cockpit_loki_token`.
  3. `stacks/postgres_analytics` (`env="shared"`) $\rightarrow$ `stack_secrets.env_db_passwords[ctx.env]` and `stack_secrets.dbt_db_password`.
  4. `stacks/data` (`ctx.env`) $\rightarrow$ `s3_bucket_name`, `pg_main_private_host`, `pg_main_api_user`, `pg_main_worker_user`, `redis_private_host`, `analytics_db_*`, plus `stack_secrets` (`s3_access_key`, `s3_secret_key`, `pg_main_api_password`, `pg_main_worker_password`, `redis_username`, `redis_password`, `redis_ca_cert`).
  5. `stacks/cluster` (`cluster_env`) $\rightarrow$ `stack_secrets.kubeconfig`.
  6. `stacks/cluster_addons` (`cluster_env`) $\rightarrow$ `namespaces[ctx.env]`, `ingress_class_name`, `cert_manager_issuer_name`.
  7. **External App Secrets (`pulumi config set --secret`)**: Stored encrypted in `stacks/apps/Pulumi.<env>.yaml` (`OPENAI_API_KEY`, `PROCONNECT_CLIENT_SECRET`, `API_KEY_PEPPER_HASH`, `API_KEY_PEPPER_CHK`, `WEBHOOK_SECRET_ENCRYPTION_KEY`, `DOCUMENT_IA_API_KEY`).
* **Immutable Image Digest Pinning (`SEC-10`, fail-closed)**: In `prod`, all 4 workloads (`document-ia-api`, `document-ia-worker`, `document-ia-remove-ppi`, `document-ia-replicate-analytics`) **must** pin an explicit `@sha256:` digest (`apps:*_image_digest`, matching `^sha256:[0-9a-f]{64}$`, all-zero placeholder rejected) resolved via `make resolve-app-digests version=<tag>` (`scripts/resolve_app_digests.sh`), and explicit `*_image` overrides are forbidden. In `staging`/`sandbox`, `*_image_digest` is optional and strictly mutually exclusive with `*_image` overrides.

#### Role-Scoped Kubernetes Secrets Matrix (`stacks/apps`)

| Kubernetes `core.v1.Secret` | Mounted Exclusively By | Contained Secrets (Least Privilege) | Explicitly Excluded |
|---|---|---|---|
| `docia-api-secret` | `document-ia-api` | `PG_MAIN`, `REDIS` (+ CA), `S3`, `API_KEY_PEPPER_*`, `WEBHOOK_SECRET_ENCRYPTION_KEY`, `DOCUMENT_IA_API_KEY`, `LOKI_BEARER_TOKEN` | `PG_ANALYTICS`, `OPENAI_API_KEY` (Albert), `PROCONNECT_CLIENT_SECRET` |
| `docia-worker-secret` | `document-ia-worker` | `PG_MAIN`, `REDIS` (+ CA), `S3`, `OPENAI_API_KEY` (Albert), `LOKI_BEARER_TOKEN` | `API_KEY_PEPPER_*`, `WEBHOOK_SECRET_ENCRYPTION_KEY`, `PROCONNECT_CLIENT_SECRET`, `PG_ANALYTICS` |
| `docia-evals-secret` | `document-ia-evals` | `PROCONNECT_CLIENT_SECRET`, `DOCUMENT_IA_API_KEY` (internal API auth), `LOKI_BEARER_TOKEN` | `PG_MAIN`, `PG_ANALYTICS`, `REDIS`, `S3`, `API_KEY_PEPPER_*`, `WEBHOOK_SECRET_ENCRYPTION_KEY` |
| `docia-cron-ppi-secret` | `remove-ppi` CronJob | `PG_MAIN`, `LOKI_BEARER_TOKEN` | `REDIS`, `S3`, `PG_ANALYTICS`, `OPENAI_API_KEY`, `PROCONNECT_*`, `PEPPERS` |
| `docia-cron-analytics-secret` | `replicate-analytics` CronJob | `PG_MAIN`, `PG_ANALYTICS` (`docia_<env>_analytics`), `LOKI_BEARER_TOKEN` | `REDIS`, `S3`, `OPENAI_API_KEY`, `PROCONNECT_*`, `PEPPERS` |
| `docia-cron-dbt-secret` | `dbt-transform` CronJob | `PG_ANALYTICS` (`dbt`), `LOKI_BEARER_TOKEN` | `PG_MAIN`, `REDIS`, `S3`, `OPENAI_API_KEY`, `PROCONNECT_*`, `PEPPERS` |
| `docia-keda-redis-secret` | KEDA `TriggerAuthentication` (`docia-keda-redis-auth`) | `username`, `password`, `ca` (`DataStackSecrets.redis_ca_cert`) | All DBs, S3, Albert, ProConnect, Peppers, Loki |

#### Intra-Stack Resource Dependency Graph (`stacks/apps`)

```mermaid
flowchart TB
    REFS[["Upstream StackReferences (stack_data + encrypted stack_secrets)<br/>+ External Secrets (pulumi config set --secret in Pulumi.&lt;env&gt;.yaml)"]]

    K_PROV["pulumi_kubernetes.Provider<br/>(loads kubeconfig from cluster stack_secrets)"]
    K_SEC["7 Role-Scoped core.v1.Secrets<br/>(docia-api-secret, docia-worker-secret, docia-evals-secret, docia-cron-ppi-secret,<br/>docia-cron-analytics-secret, docia-cron-dbt-secret, docia-keda-redis-secret)"]
    NETPOL["networking.v1.NetworkPolicy<br/>(Cilium Namespace, East-West, pg-analytics /32:5432 & Anti-SSRF Isolation)"]

    DEPLOY_API["apps.v1.Deployment + Service ('document-ia-api')<br/>(initContainer: migrate + pg_advisory_lock, AUTO_MIGRATE=false)"]
    DEPLOY_WRK["apps.v1.Deployment ('document-ia-worker')<br/>(Prewarms 4 SHA-256 AI models, consumes event_stream)"]
    KEDA_SO["keda.sh/v1alpha1.TriggerAuthentication + ScaledObject ('worker-scaler')<br/>(Redis Streams TLS + CA + Auth, lagCount=10, +1/120s up, 300s cooldown down)"]
    DEPLOY_EVALS["apps.v1.Deployment + Service ('document-ia-evals')<br/>(Streamlit Console + ProConnect OIDC)"]
    CRON_1["batch.v1.CronJob ('remove-ppi' - 03:00 UTC)"]
    CRON_2["batch.v1.CronJob ('replicate-analytics' - 05:00 UTC)"]
    CRON_3["batch.v1.CronJob ('dbt-transform' - 05:30 UTC)"]
    ING_RULES["networking.v1.Ingress ('docia-ingress')<br/>(Traefik + cert-manager TLS 1.3: api.<env>.*, console.<env>.*)"]

    REFS --> K_PROV
    K_PROV --> K_SEC & NETPOL
    K_SEC & NETPOL --> DEPLOY_API
    DEPLOY_API --> DEPLOY_WRK & DEPLOY_EVALS & CRON_1 & CRON_2 & CRON_3
    DEPLOY_WRK --> KEDA_SO
    DEPLOY_API & DEPLOY_EVALS --> ING_RULES
    ING_RULES & KEDA_SO --> OUT[["Export: AppsStackOutput<br/>(stack_data)"]]
```

#### Typed Output Contract (`stacks/apps/outputs.py`)

```python
class AppsStackOutput(TypedDict):
    env: str
    cluster_boundary: str             # e.g. "staging" (Opt A) or "non-prod" (Opt B)
    namespace: str                    # e.g. "docia-staging"
    api_url: str                      # https://api.<env>.<domain> (prod: https://api.<domain>)
    console_url: str                  # https://console.<env>.<domain> (prod: https://console.<domain>)
```

---

### 5.10. Cross-Stack Dependency Matrix (Producer $\rightarrow$ Consumer Summary)

| Exported Output Field | Producer Stack | Consumer Stack(s) | Purpose in Consumer Stack |
|---|---|---|---|
| `vpc_id` / `boundary_subnet_cidrs` / `analytics_subnet_cidr` | `stacks/base (shared)` | `stacks/network (<boundary>)`<br/>`stacks/analytics (shared)` | Attach every isolated `PrivateNetwork` (and `pn-analytics`) to the shared VPC; `stacks/analytics` applies the `/32`-pinned IPv4/IPv6 default-deny VPC Network ACLs using `boundary_subnet_cidrs` |
| `cockpit_grafana_url` / `cockpit_loki_url` | `stacks/base (shared)` | `stacks/observability (shared)`<br/>`stacks/network (<boundary>)`<br/>`stacks/apps (<env>)` | Provision Grafana dashboards & Cockpit alerts in `stacks/observability`, create scoped push tokens, and supply `LOKI_URL` |
| `registry_endpoint` | `stacks/base (shared)` | `stacks/apps (<env>)`<br/>`stacks/metabase (shared)` | Immutable container image references (`rg.fr-par.scw.cloud/registry-documentia-shared/...`) for Metabase, `oauth2-proxy`, API, Worker, Console/Evals, and CronJobs |
| `private_network_id` | `stacks/network (<boundary>)` | `stacks/data (<env>)`<br/>`stacks/cluster (<boundary>)` | Attach Main PostgreSQL RDB, Managed Redis 7+, and Kapsule Cluster to the boundary's private network |
| `lb_reserved_ip_id` / `lb_public_ip` / `private_subnet_cidr` / `stack_secrets.cockpit_metrics_token` | `stacks/network (<boundary>)` | `stacks/cluster_addons (<boundary>)`<br/>*(OVH DNS `A` records)* | Bind the single Scaleway Load Balancer via Traefik CCM, configure Proxy Protocol v2 & ARC SQL egress, push Alloy metrics to Cockpit, and expose the fixed IPv4 for OVH DNS `A` records |
| `stack_secrets.cockpit_loki_token` | `stacks/network (<boundary>)` | `stacks/apps (<env>)` | Materialize `LOKI_BEARER_TOKEN` in each workload's role-scoped Kubernetes `v1.Secret` |
| `analytics_db_private_host` / `port` / `name` + `stack_secrets.analytics_db_admin_password` | `stacks/analytics (shared)` | `stacks/postgres_analytics (shared)` | Authenticate `pulumi-postgresql` over SSH tunnel / VPC CI to manage `docia_analytics` schemas and RBAC |
| `analytics_db_private_host` / `env_schemas[<env>]` / `dbt_schemas` / `metabase_db_user` + `stack_secrets` (`env_db_passwords[<env>]`, `dbt_db_password`, `metabase_db_password`) | `stacks/postgres_analytics (shared)` | `stacks/data (<env>)`<br/>`stacks/apps (<env>)`<br/>`stacks/dbt (shared)`<br/>`stacks/metabase (shared)` | Provide private VPC-routed `ANALYTICS_POSTGRES_*` (`<analytics_db_ip>/32:5432`), `ANALYTICS_POSTGRES_SCHEMA=data_<env>`, `dbt` (`dbt_prod`) and `metabase` credentials, and Cilium `NetworkPolicy` (see [`docs/STACK_METABASE.md`](STACK_METABASE.md)) |
| `pg_main_private_host` / `redis_private_host` | `stacks/data (<env>)` | `stacks/apps (<env>)` | Configure Cilium `NetworkPolicy` allowlists (`:5432`, `:6379`) and KEDA `ScaledObject` Redis Stream address |
| `s3_bucket_name` / `s3_endpoint_url` | `stacks/data (<env>)` | `stacks/apps (<env>)` | Configure `S3_BUCKET_NAME` and `S3_ENDPOINT_URL` on `document-ia-api` and `document-ia-worker` |
| `stack_secrets` (DB/Redis/S3 creds + Redis CA) | `stacks/data (<env>)` | `stacks/apps (<env>)` | Materialize role-scoped Kubernetes `core.v1.Secret` objects (`docia-*-secret`) and KEDA `TriggerAuthentication` |
| `apiserver_url` + `stack_secrets.kubeconfig` | `stacks/cluster (<boundary>)` | `stacks/cluster_addons (<boundary>)`<br/>`stacks/apps (<env>)`<br/>`stacks/evals` / `dbt` / `metabase` | Authenticate `pulumi_kubernetes.Provider`, confine ARC `:6443` `CiliumNetworkPolicy` to exact FQDN, and run `scripts/with_k8s_access.sh` TLS preflight |
| `namespaces[<env>]` / `ingress_class_name` / `cert_manager_issuer_name` / `load_balancer_ip` | `stacks/cluster_addons (<boundary>)` | `stacks/apps (<env>)`<br/>`stacks/evals (shared)`<br/>`stacks/metabase (shared)` | Target the environment's Namespace and attach Traefik + `cert-manager` TLS to `Ingress` |

---

## 6. Repository Layout

```text
document-ia-infra/
├── flake.nix                  # Reproducible Nix DevShell (Python 3.14, uv, Pulumi, scw, awscli2, skopeo)
├── flake.lock                 # Pinned nixpkgs revision
├── infra.env                  # Generic non-sensitive config (region, zone, vault path/name)
├── .env.local.example         # Template for developer-local Scaleway credentials
├── .envrc.example             # Optional direnv integration (`use flake`)
├── pyproject.toml             # uv project & dev tooling config (Ruff, Pyright, Hatchling)
├── uv.lock                    # Locked Python dependency graph
├── pyrightconfig.json         # Strict Pyright configuration shared with Pulumi
├── Makefile                   # Standard operational targets (bootstrap, preview, up, destroy, check)
├── docs/
│   ├── ARCHITECTURE.md                  # This document (ADRs, target cloud topology & stack contracts)
│   ├── STACK_ANALYTICS.md               # Layer 1B runbook (stacks/analytics + stacks/postgres_analytics, RBAC & smoke tests)
│   ├── STACK_OBSERVABILITY.md           # Layer 1C runbook (stacks/observability, Grafana IAM, webhook AlertManager, Loki & Metrics Ruler)
│   ├── STACK_DATA.md                    # Layer 2 runbook (stacks/data: S3 7d + BucketPolicy, PG 16 Main, Redis 8.6.6 TLS & smoke tests)
│   ├── STACK_CLUSTER.md                 # Layer 3A/3B runbook (stacks/cluster + stacks/cluster_addons: Kapsule ACL SEC-04, PSA & System NetPols SEC-09, Traefik, cert-manager, KEDA, Alloy, ARC)
│   ├── SECURITY_AND_SECRETS.md          # Security model, isolation matrix & IAM guidelines
│   └── VULNERABILITY_MANAGEMENT_POLICY.md # CI/CD security policy (OSV/D7, Gitleaks, Dependabot)
├── scripts/
│   ├── load_env.sh                      # Sourced by flake.nix: isolation, vault loader, S3 profile setup
│   ├── bootstrap.sh                     # Idempotent one-time initialization (state bucket + vault secret)
│   ├── with_analytics_tunnel.sh         # Ephemeral SSH ControlSocket wrapper for stacks/postgres_analytics
│   ├── dbAnalyticsConnection.sh         # Interactive local SSH tunnel helper (psql / IDE) to pg-analytics
│   ├── dbMainConnection.sh              # Interactive local SSH tunnel helper (psql / IDE) to pg-main
│   ├── redisConnection.sh               # Interactive local SSH TLS tunnel helper (redis-cli) to Managed Redis
│   ├── kubeconfig.sh                    # Secure chmod 600 kubeconfig extractor from stacks/cluster stack_secrets (+ SEC-04 break-glass hint)
│   ├── with_k8s_access.sh               # Local TLS :6443 preflight wrapper for K8s stacks (SEC-04 fail-fast break-glass)
│   ├── mirror_metabase.sh               # Mirrors Metabase linux/amd64 OCI image via skopeo & pins @sha256 digest
│   ├── resolve_app_digests.sh           # Read-only skopeo helper resolving linux/amd64 @sha256 digests for stacks/apps (SEC-10)
│   ├── check_vulnerability_policy.py    # Policy D7 validator & OSV Union-Find deduplication
│   ├── verify_gitleaks_synthetic.sh     # Synthetic Gitleaks probes & .env.local.example check
│   ├── pre-push                         # Multi-ref Git pre-push hook wrapper
│   └── gitleaks_pre_push.sh             # Outgoing commits Gitleaks scanner
├── lib/infra_lib/
│   ├── config.py              # InfraContext, resource_name(), default_tags()
│   ├── stack_output.py        # Typed StackReference helpers for S3 self-managed backend
│   ├── cidr.py                # Shared fail-closed public IPv4 CIDR allowlist validator (SEC-03 & SEC-04)
│   ├── kapsule.py             # Shared fail-closed Kapsule apiserver_url / FQDN validator (SEC-04)
│   ├── k8s.py                 # Immutable PodSecurityAdmission `restricted` labels (PSA_RESTRICTED_LABELS, SEC-09)
│   ├── cockpit_api.py         # Autonomous dynamic providers for Cockpit Alertmanager, Loki & Metrics Ruler APIs
│   └── s3_sse.py              # Autonomous SigV4 dynamic provider for S3 SSE-ONE / SSE-S3 (AES256)
└── stacks/
    ├── test/                  # Initial validation stack (zero-cost by default)
    ├── base/                  # Layer 0 (shared): Shared VPC, Cockpit Log Source, Shared Registry
    ├── network/               # Layer 1A (per boundary): Isolated Private Network, Public Gateway (NAT/Bastion), Reserved LB IP, Cockpit Token
    ├── analytics/             # Layer 1B-1 (shared, 0 SSH): pn-analytics-documentia-shared, Private PG 16 (enable_ipam=True, sbs_5k), VPC ACLs (IPv4 /32 + IPv6 DROP)
    ├── postgres_analytics/    # Layer 1B-2 (shared, SSH tunnel): SQL schemas (data_*, dbt_dev, dbt_prod) & RBAC PG 16 (pulumi-postgresql)
    ├── observability/         # Layer 1C (shared): Grafana dashboards (JSON via pulumiverse-grafana), Cockpit AlertManager (webhook, 0 email) & custom Loki & Metrics alert rules
    ├── data/                  # Layer 2 (per env): S3 (+ 7d Lifecycle, SSE-S3 AES256 + Bucket Policy), Main PG 16, Redis 8.6.6 TLS
    ├── cluster/               # Layer 3A (per boundary, Scaleway API :443): Kapsule Private Cluster (Cilium), Node Pools, scaleway.kubernetes.Acl (SEC-04)
    ├── cluster_addons/        # Layer 3B (per boundary, ARC / K8s :6443): Namespaces (PSA restricted), Traefik + cert-manager, KEDA, k8s-monitoring (Alloy), ARC (+ CNP :6443), System NetPols/CNPs (network_policies.py, SEC-09)
    ├── apps/                  # Layer 4A (per env): 6 v1.Secrets, NetPol, API, Worker + KEDA SO, Console/Evals, 2 CronJobs, Ingress (TLS), immutable @sha256 digest pinning (SEC-10)
    ├── dbt/                   # Layer 4B (shared): Isolated docia-dbt namespace, docia-cron-dbt-secret, NetPol pg-analytics /32, dbt-transform CronJob (dbt_prod only)
    ├── evals/                 # Layer 4C (shared): Isolated docia-evals namespace, document-ia-evals (ProConnect OIDC)
    └── metabase/              # Layer 4D (shared): Isolated docia-metabase namespace, Metabase + oauth2-proxy (ProConnect OIDC, Traefik ForwardAuth)
```
