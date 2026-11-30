# Layer 0 — `stacks/base` (`env=shared`) Technical Reference

This document specifies the architecture, security invariants, typed cross-stack contract, and operational runbook for **`stacks/base`** (`env=shared`), the root **Layer 0** Pulumi stack of **Document IA** on Scaleway.

---

## 1. Scope & Position in the Stack DAG

`stacks/base` is a **singleton stack** strictly enforced to run with `env="shared"` (`build_base_stack()` raises `ValueError` for any other environment such as `dev`, `staging`, `sandbox`, or `prod`, preventing collisions on shared organization-level IAM resources and `/docia/shared` secrets).

It provisions the **project-wide shared foundation** inside the single Scaleway Project (`DocumentIA`, region `fr-par`) under **Topology A** (three symmetric isolated environments: `staging`, `sandbox`, `prod`):

1. **Shared Regional VPC** (`docia-shared-vpc`, native Scaleway VPC v2 routing enabled by default, `enable_transitivity=False`, `protect=True`) hosting all non-overlapping Private Networks.
2. **Dual Default-Deny Stateless VPC Network ACLs** (`protect=True`):
   - **IPv4 ACL** (`docia-shared-vpc-acl`, `is_ipv6=False`, `default_policy="drop"`): strictly pinned to the `/32` private IP of the shared Analytics PostgreSQL instance (`172.16.0.10/32:5432`) with Linux/Kapsule ephemeral ports (`32768–65535`).
   - **IPv6 ACL** (`docia-shared-vpc-acl-ipv6`, `is_ipv6=True`, `default_policy="drop"`, `rules=[]`): blocks **100% of inter-Private-Network IPv6 traffic** by default, closing the Scaleway VPC auto-assigned `/64` IPv6 bypass vector.
3. **Scaleway Cockpit v2 & Custom Loki Log Source** (`observability.get_grafana_output` + `observability.Source`, `type="logs"`, `retention_days=30`, `protect=True`).
4. **Shared Private Container Registry** (`docia-shared`, `is_public=False`, `protect=True`) and dedicated **GitHub Actions CI Push IAM Application** (`docia-ci-registry`, `protect=True`, scoped strictly to `DocumentIA`) whose rotatable API key is stored in **Scaleway Secret Manager** (`/docia/shared/ci-registry-credentials`, `type="key_value"`, `protected=True`, Pulumi `protect=True`).

- **Upstream dependencies**: None (DAG root).
- **Downstream consumers**: `stacks/network`, `stacks/analytics`, `stacks/observability`, `stacks/cluster`, `stacks/apps`.

```mermaid
flowchart LR
    GUARD["Singleton Guard<br/>ctx.env == 'shared'"] --> VAL["validate_ipam_config()<br/>RFC 1918 + Reserved IPs + Slugs + Retention 1..1825"]
    CFG["Pulumi.shared.yaml<br/>IPAM + retention_days"] --> VAL
    VAL --> VPC["scaleway.network.Vpc<br/>docia-shared-vpc<br/>enable_transitivity=False, protect=True"]
    VPC --> ACL4["scaleway.network.Acl<br/>docia-shared-vpc-acl (IPv4)<br/>default_policy='drop', 6 /32 rules (32768-65535)<br/>protect=True"]
    VPC --> ACL6["scaleway.network.Acl<br/>docia-shared-vpc-acl-ipv6 (IPv6)<br/>default_policy='drop', rules=[]<br/>protect=True"]

    GRAF["observability.get_grafana_output<br/>project_id=DocumentIA"] --> OUT
    LOGS["scaleway.observability.Source<br/>docia-shared-logs<br/>type='logs', retention=30d, protect=True"] --> OUT

    REG["scaleway.registry.Namespace<br/>docia-shared (is_public=False, protect=True)"] --> OUT

    APP["scaleway.iam.Application<br/>docia-ci-registry (protect=True)"] --> POL["scaleway.iam.Policy<br/>ContainerRegistryFullAccess (CI Push only)<br/>project_ids=[DocumentIA], protect=True"]
    APP --> KEY["scaleway.iam.ApiKey<br/>default_project_id=DocumentIA<br/>(rotatable, protect=False)"]
    SEC["scaleway.secrets.Secret<br/>/docia/shared/ci-registry-credentials<br/>protected=True, protect=True"] --> VER["scaleway.secrets.Version<br/>JSON {access_key, secret_key}<br/>Output.secret(...)"]
    KEY --> VER
    POL -.->|depends_on| VER
    REG -.->|depends_on| VER

    ACL4 --> OUT[["Export: BaseStackOutput<br/>(stack_data — 100% non-sensitive)"]]
    ACL6 --> OUT
    VER --> OUT
```

---

## 2. IPAM Addressing Plan & Plan-Time Validation

`stacks/base/Pulumi.shared.yaml` defines the non-overlapping RFC 1918 IPAM layout for Topology A:

| Config Key | Value | Purpose |
|---|---|---|
| `base:analytics_subnet_cidr` | `172.16.0.0/24` | Shared Analytics Private Network (`pn-analytics`, provisioned in `stacks/analytics`) |
| `base:analytics_db_private_ip` | `172.16.0.10` | Deterministic static private IP of `docia-shared-pg-analytics` (pinned as `/32` in VPC ACL) |
| `base:boundary_subnet_cidrs.staging` | `172.16.4.0/22` | Private Network for `staging` (`stacks/network`) |
| `base:boundary_subnet_cidrs.sandbox` | `172.16.8.0/22` | Private Network for `sandbox` (`stacks/network`) |
| `base:boundary_subnet_cidrs.prod` | `172.16.12.0/22` | Private Network for `prod` (`stacks/network`) |
| `base:cockpit_logs_retention_days` | `30` | Retention window (days) for custom application Loki logs (zero PPI) |

Before any Scaleway resource is created, `build_base_stack()` and `validate_ipam_config()` enforce:
- **Singleton environment guard**: `ctx.env == "shared"` is mandatory.
- **Strict RFC 1918 IPv4 CIDRs**: every subnet CIDR is a valid strict IPv4 network (`strict=True`, no host bits set) within RFC 1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`).
- **Scaleway reserved IPs excluded**: `analytics_db_private_ip` must belong to `analytics_subnet_cidr` and cannot be any of the 4 Scaleway-reserved addresses in a Private Network (`network_address` `.0`, vRouter gateway `network_address + 1` `.1`, system `broadcast_address - 1` `.254`, or `broadcast_address` `.255`).
- **Strict boundary names**: `boundary_subnet_cidrs` is non-empty and every key matches `^[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?$` (lowercase slug, 1–32 chars).
- **Zero pairwise subnet overlap**: `net_a.overlaps(net_b)` is rejected across `{analytics_subnet_cidr} ∪ boundary_subnet_cidrs`.
- **Bounded Cockpit logs retention**: `cockpit_logs_retention_days` is a non-boolean integer between `1` and `1825` days (Scaleway Cockpit maximum).

---

## 3. Security Architecture

### 3.1 Dual-Stack Default-Deny VPC Network ACLs & `/32` Pinning (ADR-009)

On Scaleway VPC v2, inter-Private-Network L3 routing is **natively enabled** (the legacy `enable_routing` provider argument is deprecated and omitted). `enable_transitivity` is explicitly set to `False` as defense in depth against transitive routing if VPC peering is ever introduced.

Scaleway enforces **two independent VPC Network ACL tables**: IPv4 (`is_ipv6=False`) and IPv6 (`is_ipv6=True`), **both defaulting to `default_policy="accept"`**. Because Scaleway automatically assigns a `/64` IPv6 subnet and managed IPv6 routes to every Private Network inside the VPC, leaving IPv6 unfiltered would allow any compromised workload to bypass IPv4 isolation over IPv6. `stacks/base` therefore provisions:

1. **IPv6 Default-Deny ACL (`docia-shared-vpc-acl-ipv6`)**: `is_ipv6=True`, `default_policy="drop"`, `rules=[]` — drops all inter-PN IPv6 traffic unconditionally.
2. **IPv4 `/32`-Pinned Stateless ACL (`docia-shared-vpc-acl`)**: `is_ipv6=False`, `default_policy="drop"`:
   - Because Scaleway VPC Network ACLs are **stateless**, every authorized TCP flow requires an explicit forward ("aller") and return ("retour") rule.
   - **Strict `/32` pinning (`172.16.0.10/32:5432`)**: never opens the entire `172.16.0.0/24` subnet, preventing a compromised Metabase Serverless Container on `pn-analytics` from binding local source port `5432` to reach `pn-prod`.
   - **Hardened Linux/Kapsule ephemeral port range (`32768–65535`)**: matches Linux `net.ipv4.ip_local_port_range` (`32768–60999`) and Scaleway's official recommendation, explicitly excluding critical internal service ports (`< 32768`: PostgreSQL `5432`, Redis `6379`, Kubernetes API `6443`, Kubelet `10250`, NodePorts `30000–32767`).

```mermaid
flowchart LR
    STG["pn-staging<br/>172.16.4.0/22"]
    SBX["pn-sandbox<br/>172.16.8.0/22"]
    PRD["pn-prod<br/>172.16.12.0/22"]
    PG["docia-shared-pg-analytics<br/>172.16.0.10/32"]
    META["Metabase Container<br/>(other IP in 172.16.0.0/24)"]

    STG -->|"IPv4 TCP 32768-65535 -> 5432 (accept)"| PG
    PG -->|"IPv4 TCP 5432 -> 32768-65535 (accept)"| STG
    SBX -->|"IPv4 TCP 32768-65535 -> 5432 (accept)"| PG
    PG -->|"IPv4 TCP 5432 -> 32768-65535 (accept)"| SBX
    PRD -->|"IPv4 TCP 32768-65535 -> 5432 (accept)"| PG
    PG -->|"IPv4 TCP 5432 -> 32768-65535 (accept)"| PRD

    META -.->|"L2 local in pn-analytics"| PG
    META -.->|"Cross-PN IPv4 or IPv6 (DROP)"| PRD
    STG -.->|"Cross-env IPv4 or IPv6 (DROP)"| PRD
```

#### IPv4 ACL Rule Matrix (`docia-shared-vpc-acl`, `is_ipv6=False`, `default_policy="drop"`)

| # | Direction | Source | Source Ports | Destination | Dest Ports | Protocol | Action |
|---|---|---|---|---|---|---|---|
| 1 | `staging` → Analytics PG | `172.16.4.0/22` | `32768–65535` | `172.16.0.10/32` | `5432–5432` | `TCP` | `accept` |
| 2 | Analytics PG → `staging` | `172.16.0.10/32` | `5432–5432` | `172.16.4.0/22` | `32768–65535` | `TCP` | `accept` |
| 3 | `sandbox` → Analytics PG | `172.16.8.0/22` | `32768–65535` | `172.16.0.10/32` | `5432–5432` | `TCP` | `accept` |
| 4 | Analytics PG → `sandbox` | `172.16.0.10/32` | `5432–5432` | `172.16.8.0/22` | `32768–65535` | `TCP` | `accept` |
| 5 | `prod` → Analytics PG | `172.16.12.0/22` | `32768–65535` | `172.16.0.10/32` | `5432–5432` | `TCP` | `accept` |
| 6 | Analytics PG → `prod` | `172.16.0.10/32` | `5432–5432` | `172.16.12.0/22` | `32768–65535` | `TCP` | `accept` |
| * | **Default** | `*` | `*` | `*` | `*` | `ANY` | **`drop`** |

#### IPv6 ACL Rule Matrix (`docia-shared-vpc-acl-ipv6`, `is_ipv6=True`, `default_policy="drop"`)

| # | Direction | Source | Source Ports | Destination | Dest Ports | Protocol | Action |
|---|---|---|---|---|---|---|---|
| * | **Default** | `::/0` | `*` | `::/0` | `*` | `ANY` | **`drop`** |

### 3.2 Pulumi Destruction Protection (`protect=True`) on Layer 0 Resources

Because `stacks/base` runs with `env="shared"` (`ctx.is_prod == False`), it explicitly applies `opts=ctx.protect_options(protect=True)` on **all foundational Layer 0 resources** that carry production infrastructure:

| Resource | Pulumi `protect` | Rationale |
|---|---|---|
| `vpc` (`docia-shared-vpc`) | `True` | Root regional VPC for `staging`, `sandbox`, `prod`, and `analytics` |
| `vpc_acl` (`docia-shared-vpc-acl`) | `True` | Deleting the ACL immediately resets the VPC IPv4 policy to **fail-open (`accept`)**; `protect=True` still permits in-place rule updates |
| `vpc_acl_ipv6` (`docia-shared-vpc-acl-ipv6`) | `True` | Deleting the IPv6 ACL immediately resets the VPC IPv6 policy to **fail-open (`accept`)** |
| `logs_source` (`docia-shared-logs`) | `True` | Protects 30-day production Loki log history and ingestion endpoints |
| `registry` (`docia-shared`) | `True` | Protects all production container images against accidental deletion or namespace recreation |
| `ci_app`, `ci_policy` | `True` | Protects CI/CD IAM identity and project-scoped policy |
| `ci_secret` (`/docia/shared/ci-registry-credentials`) | `True` (+ Scaleway `protected=True`) | Dual protection (Pulumi engine + Scaleway Secret Manager API) |
| `ci_api_key`, `ci_secret_version` | `False` | Intentionally left unprotected to allow frictionless CI credential rotation |

### 3.3 Scaleway Cockpit v2 & Application Logs

In `pulumiverse-scaleway >= 1.62`, Scaleway Cockpit is automatically provisioned per project (the legacy `scaleway.observability.Cockpit` activation resource no longer exists). `stacks/base`:
- Queries `scaleway.observability.get_grafana_output(project_id=project_id)` to export the project's IAM-authenticated Grafana URL (`cockpit_grafana_url`).
- Provisions a dedicated custom Loki log source `scaleway.observability.Source` (`name="docia-shared-logs"`, `type="logs"`, `retention_days=30`, `protect=True`), automatically wired into Cockpit Grafana and exporting its ingestion endpoint (`cockpit_loki_url`).
- Per-boundary write-only push tokens (`scaleway.observability.Token`) are provisioned separately in `stacks/network` (Layer 1A) so each boundary has an isolated, revocable write-only credential.

### 3.4 Private Container Registry, Push vs. Pull Separation & Protected CI Secret

- **Private Registry**: `scaleway.registry.Namespace(name="docia-shared", is_public=False)` prevents public pulls or anonymous pushes.
- **Strict Push (CI) vs. Pull (Cluster) Separation**:
  - `docia-ci-registry` (`scaleway.iam.Application`) + `docia-ci-registry-policy` (`ContainerRegistryFullAccess`, strictly scoped to `project_ids=[project_id]`, never organization-wide) is **exclusively reserved for GitHub Actions CI image pushes**.
  - **NEVER reuse `ci-registry-credentials` as a Kubernetes `imagePullSecret`**. `ContainerRegistryFullAccess` allows overwriting production tags or deleting images; a compromised pod in `staging` or `sandbox` could poison `prod` images. Downstream cluster stacks (`stacks/cluster`) MUST provision dedicated per-environment IAM identities granted **`ContainerRegistryReadOnly`** only.
- **Protected Secret Manager Entry**:
  - `scaleway.secrets.Secret(path="/docia/shared", name="ci-registry-credentials", type="key_value", protected=True)` with Pulumi `protect=True`.
  - `scaleway.secrets.Version` writes `{"access_key": ..., "secret_key": ...}` wrapped in `pulumi.Output.secret(...)` (encrypted in the S3 state backend via `PULUMI_CONFIG_PASSPHRASE`) with `depends_on=[ci_policy, registry]`.
  - **Zero secrets in `stack_data`**: `stacks/base` exports only `ci_registry_secret_id` (UUID) in `stack_data` and does **not** export `stack_secrets`.

---

## 4. Typed Cross-Stack Contract (`stacks/base/outputs.py`)

Downstream stacks consume Layer 0 outputs via `get_base_stack_output(env="shared") -> pulumi.Output[BaseStackOutput]`:

```python
class BaseStackOutput(TypedDict):
    region: str
    vpc_id: str
    analytics_subnet_cidr: str
    analytics_db_private_ip: str
    boundary_subnet_cidrs: dict[str, str]
    cockpit_grafana_url: str
    cockpit_loki_url: str
    registry_namespace_id: str
    registry_endpoint: str
    ci_registry_secret_id: str
```

Every field in `BaseStackOutput` is strictly non-sensitive (`is_secret == False`), ensuring `pulumi preview` and `make output stack=base env=shared` display all coordinates in plaintext without `[secret]` tainting.

---

## 5. Operator Runbooks

### 5.1 Required Scaleway IAM Permissions (Deploying Operator)

The developer executing `make up stack=base env=shared` with their personal IAM key (ADR-005) needs:
- **Project `DocumentIA`**: `VPCFullAccess`, `ContainerRegistryFullAccess`, `ObservabilityFullAccess`, `SecretManagerFullAccess`, plus Pulumi S3 state bucket access.
- **Organization (DINUM)**: `IAMManager` (required once for `scaleway.iam.Application`, `Policy`, and `ApiKey` creation).

### 5.2 Deployment & Live Smoke-Test Checklist

```bash
# 1. Offline static checks, unit tests & secret scanning
make check
make gitleaks

# 2. Plan & apply Layer 0 (shared)
make preview stack=base env=shared
make up stack=base env=shared
make output stack=base env=shared
```

Verify each Stage Gate criterion:
1. **Non-sensitive outputs**: `make output stack=base env=shared` prints all 10 `BaseStackOutput` fields in plaintext (zero `[secret]` values).
2. **VPC routing & non-transitivity**: `scw vpc vpc get <vpc_id> region=fr-par` confirms `routing_enabled: true` and `enable_transitivity: false`.
3. **VPC Network ACL (IPv4)**: `scw vpc acl get vpc-id=<vpc_id> is-ipv6=false region=fr-par` confirms `default_policy: drop` and the exact **6 rules** pinned to `172.16.0.10/32:5432` with ephemeral ports `32768–65535` (zero `/24` rule, zero port `< 32768`).
4. **VPC Network ACL (IPv6)**: `scw vpc acl get vpc-id=<vpc_id> is-ipv6=true region=fr-par` confirms `default_policy: drop` and `rules: []`.
5. **Private Registry & CI Secret**:
   - `scw registry namespace list region=fr-par` confirms `docia-shared` with `is_public: false`.
   - Fetch `/docia/shared/ci-registry-credentials` via `scw secret version access-by-path` and test `docker login rg.fr-par.scw.cloud -u nologin --password-stdin`.
6. **Cockpit & Loki**: Open `cockpit_grafana_url` via Scaleway IAM SSO and confirm the custom `docia-shared-logs` Loki datasource is listed.
7. **Idempotence (0 diff)**: Re-run `make preview stack=base env=shared` and confirm **0 resources to create/update/replace/delete**.

### 5.3 CI Registry API Key Rotation Procedure

Because `ci_api_key` and `ci_secret_version` are intentionally not marked `protect=True`, periodic rotation (recommended every 90–180 days, or immediately on suspected compromise) is performed cleanly via Pulumi replacement:

```bash
# 1. Find the exact URN of docia-ci-registry-api-key
API_KEY_URN=$(pulumi -C stacks/base stack --stack shared --show-urns \
  | awk '/docia-ci-registry-api-key/{print $NF}')

# 2. Preview and apply replacement of the API key + new Secret Manager version
pulumi -C stacks/base up --stack shared --replace "$API_KEY_URN" --diff

# 3. Fetch the new latest version from Scaleway Secret Manager and update GitHub Actions secrets
scw secret version access-by-path secret-path=/docia/shared \
  secret-name=ci-registry-credentials revision=latest region=fr-par
```

Update the corresponding GitHub Actions repository/environment secret (`SCW_REGISTRY_SECRET_KEY`), trigger a test build/push workflow to confirm authentication, and confirm the previous IAM API key has been deleted in Scaleway IAM.
