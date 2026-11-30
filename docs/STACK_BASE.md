# Layer 0 — `stacks/base` (`env=shared`) Technical Reference

This document specifies the architecture, security invariants, typed cross-stack contract, and operational runbook for **`stacks/base`** (`env=shared`), the root **Layer 0** Pulumi stack of **Document IA** on Scaleway.

---

## 1. Scope & Position in the Stack DAG

`stacks/base` is a **singleton stack** strictly enforced to run with `env="shared"` (`build_base_stack()` raises `ValueError` for any other environment such as `dev`, `staging`, `sandbox`, or `prod`, preventing collisions on shared organization-level IAM resources and `/docia/shared` secrets).

It provisions the **project-wide shared foundation** inside the single Scaleway Project (`DocumentIA`, region `fr-par`) under **Topology A** (three symmetric isolated environments: `staging`, `sandbox`, `prod`):

1. **Shared Regional VPC** (`docia-shared-vpc`, native Scaleway VPC v2 routing enabled by default, `enable_transitivity=False`, `protect=True`) hosting all non-overlapping Private Networks.
2. **Scaleway Cockpit v2 & Custom Loki Log Source** (`observability.get_grafana_output` + `observability.Source`, `type="logs"`, `retention_days=30`, `protect=True`).
3. **Shared Private Container Registry** (`docia-shared`, `is_public=False`, `protect=True`) and dedicated **GitHub Actions CI Push IAM Application** (`docia-ci-registry`, `protect=True`, scoped strictly to `DocumentIA`) whose rotatable API key is stored in **Scaleway Secret Manager** (`/docia/shared/ci-registry-credentials`, `type="key_value"`, `protected=True`, Pulumi `protect=True`).

> **Note (ADR-009 Option 2A, Issue #9):** The dual-stack VPC Network ACLs (IPv4 `default_policy="drop"` dynamically pinned to the IPAM-allocated `/32` of `docia-shared-pg-analytics` with return port range `32768–65535`, and IPv6 `default_policy="drop"` with `rules=[]`) are **not** provisioned in `stacks/base`. Because `docia-shared-pg-analytics` uses `enable_ipam=True`, both `scaleway.network.Acl` resources (IPv4 + IPv6) are provisioned in **`stacks/analytics`** (Issue #9) once the Managed Database private IP is known.

- **Upstream dependencies**: None (DAG root).
- **Downstream consumers**: `stacks/network`, `stacks/analytics`, `stacks/observability`, `stacks/cluster`, `stacks/apps`.

```mermaid
flowchart LR
    GUARD["Singleton Guard<br/>ctx.env == 'shared'"] --> VAL["validate_ipam_config()<br/>RFC 1918 + Slugs + Non-Overlap + Retention 1..1825"]
    CFG["Pulumi.shared.yaml<br/>IPAM + retention_days"] --> VAL
    VAL --> VPC["scaleway.network.Vpc<br/>docia-shared-vpc<br/>enable_transitivity=False, protect=True"]

    GRAF["observability.get_grafana_output<br/>project_id=DocumentIA"] --> OUT
    LOGS["scaleway.observability.Source<br/>docia-shared-logs<br/>type='logs', retention=30d, protect=True"] --> OUT

    REG["scaleway.registry.Namespace<br/>docia-shared (is_public=False, protect=True)"] --> OUT

    APP["scaleway.iam.Application<br/>docia-ci-registry (protect=True)"] --> POL["scaleway.iam.Policy<br/>ContainerRegistryFullAccess (CI Push only)<br/>project_ids=[DocumentIA], protect=True"]
    APP --> KEY["scaleway.iam.ApiKey<br/>default_project_id=DocumentIA<br/>(rotatable, protect=False)"]
    SEC["scaleway.secrets.Secret<br/>/docia/shared/ci-registry-credentials<br/>protected=True, protect=True"] --> VER["scaleway.secrets.Version<br/>JSON {access_key, secret_key}<br/>Output.secret(...)"]
    KEY --> VER
    POL -.->|depends_on| VER
    REG -.->|depends_on| VER

    VPC --> OUT[["Export: BaseStackOutput<br/>(stack_data — 100% non-sensitive)"]]
    VER --> OUT
```

---

## 2. IPAM Addressing Plan & Plan-Time Validation

`stacks/base/Pulumi.shared.yaml` defines the non-overlapping RFC 1918 IPAM layout for Topology A:

| Config Key | Value | Purpose |
|---|---|---|
| `base:analytics_subnet_cidr` | `172.16.0.0/24` | Shared Analytics Private Network (`pn-analytics`, provisioned in `stacks/analytics`) |
| `base:boundary_subnet_cidrs.staging` | `172.16.4.0/22` | Private Network for `staging` (`stacks/network`) |
| `base:boundary_subnet_cidrs.sandbox` | `172.16.8.0/22` | Private Network for `sandbox` (`stacks/network`) |
| `base:boundary_subnet_cidrs.prod` | `172.16.12.0/22` | Private Network for `prod` (`stacks/network`) |
| `base:cockpit_logs_retention_days` | `30` | Retention window (days) for custom application Loki logs (zero PPI) |

Before any Scaleway resource is created, `build_base_stack()` and `validate_ipam_config()` enforce:
- **Singleton environment guard**: `ctx.env == "shared"` is mandatory.
- **Strict RFC 1918 IPv4 CIDRs**: every subnet CIDR is a valid strict IPv4 network (`strict=True`, no host bits set) within RFC 1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`).
- **Strict boundary names**: `boundary_subnet_cidrs` is non-empty and every key matches `^[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?$` (lowercase slug, 1–32 chars).
- **Zero pairwise subnet overlap**: `net_a.overlaps(net_b)` is rejected across `{analytics_subnet_cidr} ∪ boundary_subnet_cidrs`.
- **Bounded Cockpit logs retention**: `cockpit_logs_retention_days` is a non-boolean integer between `1` and `1825` days (Scaleway Cockpit maximum).

---

## 3. Security Architecture

### 3.1 Regional VPC & Inter-PN Isolation Ownership (ADR-009 Option 2A)

On Scaleway VPC v2, inter-Private-Network L3 routing is **natively enabled** (the legacy `enable_routing` provider argument is deprecated and omitted). `enable_transitivity` is explicitly set to `False` as defense in depth against transitive routing if VPC peering is ever introduced.

Under **ADR-009 Option 2A (Issue #9)**, `docia-shared-pg-analytics` in `stacks/analytics` relies on Scaleway IPAM (`enable_ipam=True`) rather than a static IP hardcoded in Layer 0. Consequently:
- **`stacks/base`** owns the regional VPC (`docia-shared-vpc`) and the non-overlapping RFC 1918 IPAM plan (`analytics_subnet_cidr` + `boundary_subnet_cidrs`).
- **`stacks/analytics`** (Issue #9) owns both VPC Network ACL tables (`scaleway.network.Acl`, `protect=True`):
  - **IPv4 ACL** (`is_ipv6=False`, `default_policy="drop"`): stateless forward and return rules dynamically pinned to the IPAM-assigned `/32` private IP of `docia-shared-pg-analytics` on TCP `5432`, with Linux/Kapsule ephemeral return port range `32768–65535`.
  - **IPv6 ACL** (`is_ipv6=True`, `default_policy="drop"`, `rules=[]`): blocks 100% of inter-Private-Network IPv6 traffic by default, closing the Scaleway VPC auto-assigned `/64` IPv6 bypass vector.

### 3.2 Pulumi Destruction Protection (`protect=True`) on Layer 0 Resources

Because `stacks/base` runs with `env="shared"` (`ctx.is_prod == False`), it explicitly applies `opts=ctx.protect_options(protect=True)` on **all foundational Layer 0 resources** that carry production infrastructure:

| Resource | Pulumi `protect` | Rationale |
|---|---|---|
| `vpc` (`docia-shared-vpc`) | `True` | Root regional VPC for `staging`, `sandbox`, `prod`, and `analytics` |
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
1. **Non-sensitive outputs**: `make output stack=base env=shared` prints all 9 `BaseStackOutput` fields in plaintext (zero `[secret]` values).
2. **VPC routing & non-transitivity**: `scw vpc vpc get <vpc_id> region=fr-par` confirms `routing_enabled: true` and `enable_transitivity: false`. (IPv4 + IPv6 VPC Network ACLs are deployed and verified in `stacks/analytics`, Issue #9.)
3. **Private Registry & CI Secret**:
   - `scw registry namespace list region=fr-par` confirms `docia-shared` with `is_public: false`.
   - Fetch `/docia/shared/ci-registry-credentials` via `scw secret version access-by-path` and test `docker login rg.fr-par.scw.cloud -u nologin --password-stdin`.
4. **Cockpit & Loki**: Open `cockpit_grafana_url` via Scaleway IAM SSO and confirm the custom `docia-shared-logs` Loki datasource is listed.
5. **Idempotence (0 diff)**: Re-run `make preview stack=base env=shared` and confirm **0 resources to create/update/replace/delete**.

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
