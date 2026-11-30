# Layer 0 — `stacks/base` (`env=shared`) Technical Reference

This document specifies the architecture, security invariants, typed cross-stack contract, and operational runbook for **`stacks/base`** (`env=shared`), the root **Layer 0** Pulumi stack of **Document IA** on Scaleway.

---

## 1. Scope & Position in the Stack DAG

`stacks/base` provisions the **project-wide shared foundation** inside the single Scaleway Project (`DocumentIA`, region `fr-par`) under **Topology A** (three symmetric isolated environments: `staging`, `sandbox`, `prod`):

1. **Shared Regional VPC** (`docia-shared-vpc`, `enable_routing=True`) hosting all non-overlapping Private Networks.
2. **Default-Deny Stateless VPC Network ACL** (`docia-shared-vpc-acl`, `is_ipv6=False`, `default_policy="drop"`) strictly pinned to the `/32` private IP of the shared Analytics PostgreSQL instance (`172.16.0.10/32:5432`).
3. **Scaleway Cockpit v2 & Custom Loki Log Source** (`observability.get_grafana_output` + `observability.Source`, `type="logs"`, `retention_days=30`).
4. **Shared Private Container Registry** (`docia-shared`, `is_public=False`) and dedicated **CI Push IAM Application** (`docia-ci-registry`, scoped strictly to `DocumentIA`) whose API key is stored in **Scaleway Secret Manager** (`/docia/shared/ci-registry-credentials`, `type="key_value"`, `protected=True`, Pulumi `protect=True`).

- **Upstream dependencies**: None (DAG root).
- **Downstream consumers**: `stacks/network`, `stacks/analytics`, `stacks/observability`, `stacks/cluster`, `stacks/apps`.

```mermaid
flowchart LR
    CFG["Pulumi.shared.yaml<br/>IPAM + retention_days"] --> VAL["validate_ipam_config()<br/>Strict RFC 1918 + Non-Overlap"]
    VAL --> VPC["scaleway.network.Vpc<br/>docia-shared-vpc<br/>enable_routing=True"]
    VPC --> ACL["scaleway.network.Acl<br/>docia-shared-vpc-acl<br/>default_policy='drop', 6 /32 rules"]

    GRAF["observability.get_grafana_output<br/>project_id=DocumentIA"] --> OUT
    LOGS["scaleway.observability.Source<br/>docia-shared-logs<br/>type='logs', retention=30d"] --> OUT

    REG["scaleway.registry.Namespace<br/>docia-shared (is_public=False)"] --> OUT

    APP["scaleway.iam.Application<br/>docia-ci-registry"] --> POL["scaleway.iam.Policy<br/>ContainerRegistryFullAccess<br/>project_ids=[DocumentIA]"]
    APP --> KEY["scaleway.iam.ApiKey<br/>default_project_id=DocumentIA"]
    SEC["scaleway.secrets.Secret<br/>/docia/shared/ci-registry-credentials<br/>protected=True, protect=True"] --> VER["scaleway.secrets.Version<br/>JSON {access_key, secret_key}<br/>Output.secret(...)"]
    KEY --> VER
    POL -.->|depends_on| VER

    ACL --> OUT[["Export: BaseStackOutput<br/>(stack_data — 100% non-sensitive)"]]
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

Before any Scaleway resource is created, `validate_ipam_config()` enforces:
- Every subnet CIDR is a valid **strict IPv4 network** (`strict=True`, no host bits set) within **RFC 1918** (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`).
- `analytics_db_private_ip` is a valid IPv4 host address inside `analytics_subnet_cidr` and is neither the network address nor the broadcast address.
- `boundary_subnet_cidrs` is non-empty with non-blank boundary names.
- Zero pairwise subnet overlap (`net_a.overlaps(net_b)`) across `{analytics_subnet_cidr} ∪ boundary_subnet_cidrs`.
- `cockpit_logs_retention_days` is a strictly positive integer (`>= 1`, non-boolean).

---

## 3. Security Architecture

### 3.1 `/32`-Pinned Stateless VPC Network ACL (ADR-009)

Scaleway VPC routing (`enable_routing=True`) enables L3 routing between Private Networks inside `docia-shared-vpc`. Without a default-deny ACL, any Private Network could reach any other Private Network.

Because Scaleway VPC Network ACLs are **stateless**, every authorized TCP flow requires an explicit forward ("aller") and return ("retour") rule. **Pinning both directions to `172.16.0.10/32:5432` (never the entire `172.16.0.0/24` subnet) is a mandatory security invariant**:
- TCP port `5432` is unprivileged (`> 1024`).
- If the return rule allowed `172.16.0.0/24:5432 -> pn-prod:1024-65535`, a compromised Metabase Serverless Container residing on `pn-analytics` could bind local source port `5432` and initiate outbound TCP connections toward `pn-prod` services (Main PostgreSQL, Redis, Kubelet).
- With strict `/32` pinning, Metabase talks to `172.16.0.10:5432` over local L2 within `pn-analytics`, while any cross-PN packet originating from Metabase's IP is unconditionally dropped by the VPC vRouter.

```mermaid
flowchart LR
    STG["pn-staging<br/>172.16.4.0/22"]
    SBX["pn-sandbox<br/>172.16.8.0/22"]
    PRD["pn-prod<br/>172.16.12.0/22"]
    PG["docia-shared-pg-analytics<br/>172.16.0.10/32"]
    META["Metabase Container<br/>(other IP in 172.16.0.0/24)"]

    STG -->|"TCP 1024-65535 -> 5432 (accept)"| PG
    PG -->|"TCP 5432 -> 1024-65535 (accept)"| STG
    SBX -->|"TCP 1024-65535 -> 5432 (accept)"| PG
    PG -->|"TCP 5432 -> 1024-65535 (accept)"| SBX
    PRD -->|"TCP 1024-65535 -> 5432 (accept)"| PG
    PG -->|"TCP 5432 -> 1024-65535 (accept)"| PRD

    META -.->|"L2 local in pn-analytics"| PG
    META -.->|"Cross-PN traffic (DROP)"| PRD
    STG -.->|"Cross-env lateral traffic (DROP)"| PRD
```

#### Complete ACL Rule Matrix (`is_ipv6=False`, `default_policy="drop"`)

| # | Direction | Source | Source Ports | Destination | Dest Ports | Protocol | Action |
|---|---|---|---|---|---|---|---|
| 1 | `staging` → Analytics PG | `172.16.4.0/22` | `1024–65535` | `172.16.0.10/32` | `5432–5432` | `TCP` | `accept` |
| 2 | Analytics PG → `staging` | `172.16.0.10/32` | `5432–5432` | `172.16.4.0/22` | `1024–65535` | `TCP` | `accept` |
| 3 | `sandbox` → Analytics PG | `172.16.8.0/22` | `1024–65535` | `172.16.0.10/32` | `5432–5432` | `TCP` | `accept` |
| 4 | Analytics PG → `sandbox` | `172.16.0.10/32` | `5432–5432` | `172.16.8.0/22` | `1024–65535` | `TCP` | `accept` |
| 5 | `prod` → Analytics PG | `172.16.12.0/22` | `1024–65535` | `172.16.0.10/32` | `5432–5432` | `TCP` | `accept` |
| 6 | Analytics PG → `prod` | `172.16.0.10/32` | `5432–5432` | `172.16.12.0/22` | `1024–65535` | `TCP` | `accept` |
| * | **Default** | `*` | `*` | `*` | `*` | `ANY` | **`drop`** |

### 3.2 Scaleway Cockpit v2 & Application Logs

In `pulumiverse-scaleway >= 1.62`, Scaleway Cockpit is automatically provisioned per project (the legacy `scaleway.observability.Cockpit` activation resource no longer exists). `stacks/base`:
- Queries `scaleway.observability.get_grafana_output(project_id=project_id)` to export the project's IAM-authenticated Grafana URL (`cockpit_grafana_url`).
- Provisions a dedicated custom Loki log source `scaleway.observability.Source` (`name="docia-shared-logs"`, `type="logs"`, `retention_days=30`), automatically wired into Cockpit Grafana and exporting its ingestion endpoint (`cockpit_loki_url`).
- Per-boundary write-only push tokens (`scaleway.observability.Token`) are provisioned separately in `stacks/network` (Layer 1A) so each boundary has an isolated, revocable write-only credential.

### 3.3 Private Container Registry, Least-Privilege CI IAM & Protected Secret

- **Private Registry**: `scaleway.registry.Namespace(name="docia-shared", is_public=False)` prevents public pulls or anonymous pushes.
- **Least-Privilege IAM**:
  - `scaleway.iam.Application("docia-ci-registry")` separates CI image pushes from human developer actions in Scaleway Audit Trail.
  - `scaleway.iam.Policy` grants `ContainerRegistryFullAccess` strictly scoped to `project_ids=[project_id]` (never organization-wide).
  - `scaleway.iam.ApiKey` sets `default_project_id=project_id`.
- **Protected Secret Manager Entry**:
  - `scaleway.secrets.Secret(path="/docia/shared", name="ci-registry-credentials", type="key_value", protected=True)` is created with Pulumi `protect=True` (`ctx.protect_options(protect=True)`), providing dual protection against accidental deletion (Scaleway API + Pulumi engine).
  - `scaleway.secrets.Version` writes `{"access_key": ..., "secret_key": ...}` wrapped in `pulumi.Output.secret(...)` (encrypted in the S3 state backend via `PULUMI_CONFIG_PASSPHRASE`) with `depends_on=[ci_policy]`.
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

## 5. Operator Prerequisites & Live Smoke-Test Runbook

### Required Scaleway IAM Permissions (Deploying Operator)
The developer executing `make up stack=base env=shared` with their personal IAM key (ADR-005) needs:
- **Project `DocumentIA`**: `VPCFullAccess`, `ContainerRegistryFullAccess`, `ObservabilityFullAccess`, `SecretManagerFullAccess`, plus Pulumi S3 state bucket access.
- **Organization (DINUM)**: `IAMManager` (required once for `scaleway.iam.Application`, `Policy`, and `ApiKey` creation).

### Deployment & Live Verification Checklist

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
2. **VPC routing**: `scw vpc vpc get <vpc_id> region=fr-par` confirms `routing_enabled: true`.
3. **VPC Network ACL**: Verify `default_policy=drop`, `is_ipv6=false`, and the exact **6 rules** pinned to `172.16.0.10/32:5432` (zero `/24` rule).
4. **Private Registry & CI Secret**:
   - `scw registry namespace list region=fr-par` confirms `docia-shared` with `is_public: false`.
   - Fetch `/docia/shared/ci-registry-credentials` via `scw secret version access-by-path` and test `docker login rg.fr-par.scw.cloud -u nologin --password-stdin`.
5. **Cockpit & Loki**: Open `cockpit_grafana_url` via Scaleway IAM SSO and confirm the custom `docia-shared-logs` Loki datasource is listed.
6. **Idempotence (0 diff)**: Re-run `make preview stack=base env=shared` and confirm **0 resources to create/update/replace/delete**.
