# Layer 3 — `stacks/cluster` (`staging`, `sandbox`, `prod`) Technical Reference

This document specifies the architecture, network/ingress design, security invariants, typed cross-stack contracts, and operational runbooks for **`stacks/cluster`**, the **Layer 3** Kubernetes platform Pulumi stack of **Document IA** on Scaleway.

---

## 1. Scope, Topology Support & Position in the Stack DAG

`stacks/cluster` is instantiated per cluster boundary (`staging`, `sandbox`, `prod` in **Topology A**, or `non-prod`, `prod` in **Topology B**), strictly rejecting `env="shared"`.

It provisions a **100% private Scaleway Kapsule cluster** and its core platform operators inside the single Scaleway Project (`DocumentIA`, region `fr-par`):

1. **Managed Kapsule Control Plane** (`k8s-documentia-<env>`): `scaleway.kubernetes.Cluster` pinned to Kubernetes **`1.37.2`** with **`cni="cilium"`**, attached to the boundary's `PrivateNetwork`, **`delete_additional_resources=False`**, **`upgrade_pools=False`** (decoupled IaC upgrades via explicit `Pool.version`), and **`auto_upgrade` disabled** (100% IaC-driven upgrades via Pulumi, `protect=True` in `prod`).
2. **Two 100% Private Node Pools** (`public_ip_disabled=True`, `autohealing=True`, zero public IPv4/IPv6):
   - **`api-system`**: fixed-size pool (`autoscaling=False`, label `workload=api-system`) hosting platform operators (`traefik`, `cert-manager`, `keda`) as well as future `document-ia-api`, `document-ia-evals`, and `CronJob`s (`DEV1-M` ×1 in `fr-par-1` for `staging`/`sandbox`; `PRO2-XXS` ×2 in `fr-par-2` for `prod` for HA/zero-downtime upgrades).
   - **`workers`**: autoscaled pool (`autoscaling=True`, `ignore_changes=["size"]` to avoid perpetual drift with the Cluster Autoscaler, label `workload=worker`, taint `workload=worker:NoSchedule`) dedicated exclusively to `document-ia-worker` pods (`DEV1-M` 1..3 in `fr-par-1` for `staging`/`sandbox`; `PRO2-XXS` 1..5 in `fr-par-2` for `prod`). Both pools pin `version=kapsule_version` explicitly.
3. **Kubernetes Provider & Application Namespace(s)**: `pulumi_kubernetes.Provider` fed by the cluster's secret kubeconfig (`depends_on=[api_system_pool, workers_pool]`), creating `docia-<env>` (`docia-staging`, `docia-sandbox`, `docia-prod`) with standard Document IA Kubernetes labels (`protect=True` in `prod`).
4. **Traefik Gateway + Single Scaleway Load Balancer (CCM)**: pinned Helm chart **`traefik` `43.0.0`** (App `v3.8.0`) in namespace `traefik`, scheduled on `api-system`, binding its `LoadBalancer` Service (`externalTrafficPolicy: Local`) directly to the static IP reserved in `stacks/network` via Scaleway CCM in **TCP L4 + Proxy Protocol v2** mode (`scw-loadbalancer-use-hostname: "true"`), with HTTP → HTTPS permanent redirection (`priority: 1`), `core.strictTLSOptions: true`, `api.dashboard: false`, and HA scheduling (`replicas=2`, `podDisruptionBudget.minAvailable=1`, `topologySpreadConstraints` per hostname) in `prod`.
5. **Automated TLS (`cert-manager`)**: pinned Helm chart **`cert-manager` `v1.21.3`** (`crds.enabled=true`, `crds.keep=true`, `global.nodeSelector: {"workload": "api-system"}`) plus ACME **HTTP-01** `ClusterIssuer` **`letsencrypt-prod`** (`depends_on=[cert_manager_release]`, `ingressClassName: traefik`). An optional `letsencrypt-staging` `ClusterIssuer` can be toggled via config (`cert_manager_enable_staging_issuer`, `false` by default).
6. **KEDA Operator**: pinned Helm chart **`keda` `2.21.1`** in namespace `keda` (`nodeSelector: {"workload": "api-system"}`), installing `ScaledObject` and `TriggerAuthentication` CRDs before Layer 4 (`stacks/apps`).

- **Upstream dependencies**:
  - `stacks/network` (`network_env`, defaults to `ctx.env`) $\rightarrow$ `private_network_id`, `private_subnet_cidr`, `lb_reserved_ip_id`, `lb_public_ip`.
  - **Security ordering invariant**: `stacks/analytics` (`env="shared"`) **must** be deployed prior to `stacks/cluster` so that the IPv4 `/32`-pinned + IPv6 `default_policy="drop"` VPC Network ACLs are active before any cluster node joins the VPC.
- **Downstream consumers**: `stacks/apps` (`staging`, `sandbox`, `prod`).

```mermaid
flowchart TB
    REF_NET[["StackReference: stacks/network (network_env)<br/>private_network_id, private_subnet_cidr, lb_reserved_ip_id, lb_public_ip"]]

    subgraph STEP1["1. Kapsule Control Plane & 100% Private Node Pools"]
        K8S["scaleway.kubernetes.Cluster<br/>k8s-documentia-&lt;env&gt; · K8s 1.37.2<br/>cni='cilium' · delete_additional_resources=False<br/>auto_upgrade=disabled · protect=prod"]
        POOL_SYS["scaleway.kubernetes.Pool ('api-system')<br/>public_ip_disabled=True · autohealing=True<br/>label: workload=api-system"]
        POOL_WRK["scaleway.kubernetes.Pool ('workers')<br/>public_ip_disabled=True · autoscaling=True · autohealing=True<br/>label: workload=worker · taint: workload=worker:NoSchedule"]
        K8S --> POOL_SYS & POOL_WRK
    end

    subgraph STEP2["2. Kubernetes Provider, Namespaces & Platform Operators (nodeSelector: workload=api-system)"]
        K_PROV["pulumi_kubernetes.Provider<br/>(secret kubeconfig, depends_on=[POOL_SYS, POOL_WRK])"]
        NS["core.v1.Namespace<br/>docia-&lt;env&gt; (protect=prod)"]
        TRAEFIK["helm.v3.Release ('traefik' 43.0.0)<br/>ns: traefik · Scaleway CCM LB IP + PPv2 + use-hostname<br/>trustedIPs=[private_subnet_cidr] · redirect priority=1"]
        CERTMGR["helm.v3.Release ('cert-manager' v1.21.3)<br/>ns: cert-manager · crds.enabled=true, crds.keep=true"]
        ISSUER["ClusterIssuer 'letsencrypt-prod'<br/>(ACME HTTP-01, ingressClassName=traefik)"]
        KEDA["helm.v3.Release ('keda' 2.21.1)<br/>ns: keda · ScaledObject & TriggerAuthentication CRDs"]

        POOL_SYS & POOL_WRK --> K_PROV
        K_PROV --> NS & TRAEFIK & CERTMGR & KEDA
        CERTMGR --> ISSUER
    end

    REF_NET --> K8S & TRAEFIK
    NS & TRAEFIK & ISSUER & KEDA --> OUT[["Export: ClusterStackOutput<br/>(stack_data — 9 non-sensitive keys, 0 kubeconfig)"]]
    K8S --> OUT_SEC[["Export: ClusterStackSecrets<br/>(stack_secrets — encrypted kubeconfig only)"]]
```

---

## 2. Security & Networking Architecture

### 2.1 100% Private Nodes, Workload Isolation & Production Sizing (`PRO2-XXS` on `fr-par-2`)

- **Zero public node exposure**: Both `api-system` and `workers` enforce `public_ip_disabled=True` at the code level (non-overridable via Pulumi config). All outbound traffic from pods exits through the environment's Scaleway Public Gateway static NAT IP (`pgw_public_ip`), while private database/Redis traffic stays inside RFC 1918 Private Networks.
- **Strict worker pool isolation**: The `workers` pool carries both label `workload=worker` and taint `workload=worker:NoSchedule`. System operators (`traefik`, `cert-manager`, `keda`) all pin `nodeSelector: {"workload": "api-system"}` and never tolerate the worker taint, keeping worker VMs 100% dedicated to bursty `document-ia-worker` OCR/AI pods.
- **Scaleway catalog & multi-zone regional pools**: Because Scaleway Kapsule clusters and Private Networks are **regional** (`fr-par`), node pools can be placed in any availability zone of `fr-par` via `cluster:pool_zone` (validated to belong to `ctx.region`). In `prod`, `PRO2-XXS` (2 vCPU / 8 GiB, the actual 8 GiB Pro SKU — `PRO2-S` is 8 vCPU / 32 GiB and out of stock in `fr-par-1`) is deployed in **`fr-par-2`** where capacity is `available`.

### 2.2 Scaleway CCM Load Balancer Binding, Proxy Protocol v2 & `cert-manager` HTTP-01

To guarantee **zero duplicate Load Balancer**, **zero extra public IP**, **accurate client IP preservation**, and **reliable ACME HTTP-01 certificate issuance**, Traefik's `LoadBalancer` Service applies 7 explicit Scaleway CCM annotations:

| Annotation | Value | Architectural Rationale |
|---|---|---|
| `service.beta.kubernetes.io/scw-loadbalancer-zone` | Extracted from `lb_reserved_ip_id` (e.g. `fr-par-1`) | Places the CCM-managed LB in the exact zone owning the reserved IP |
| `service.beta.kubernetes.io/scw-loadbalancer-ip-ids` | **Bare RFC 4122 UUID** extracted from `lb_reserved_ip_id` | Scaleway CCM (`getIPIDs()` $\rightarrow$ `ZonedAPICreateLBRequest.IPIDs`) requires a bare UUID, **not** `<zone>/<uuid>`; binds directly to `lb_public_ip` with zero extra IP |
| `service.beta.kubernetes.io/scw-loadbalancer-type` | `LB-S` (non-prod) / `LB-GP-M` (`prod`) | Matches environment throughput SLA (`LB-S` rejected in `prod` at plan-time) |
| `service.beta.kubernetes.io/scw-loadbalancer-proxy-protocol-v2` | `"true"` | Injects real client IPv4 into TCP L4 connections to Traefik |
| `service.beta.kubernetes.io/scw-loadbalancer-use-hostname` | `"true"` | **Critical**: forces in-cluster traffic (such as `cert-manager` HTTP-01 self-checks) to traverse the LB via its hostname instead of being short-circuited by Cilium/`kube-proxy` without Proxy Protocol v2 headers |
| `service.beta.kubernetes.io/scw-loadbalancer-timeout-server` | `"120s"` (configurable) | Overrides Scaleway LB's 10s default server timeout to prevent premature `504` on document uploads and synchronous API requests |
| `service.beta.kubernetes.io/scw-loadbalancer-target-node-labels` | `"workload=api-system"` | Routes LB backends exclusively to `api-system` nodes, never transient autoscaled `workers` nodes |

```mermaid
sequenceDiagram
    participant Client as Client / Let's Encrypt
    participant LB as Scaleway LB (lb_public_ip)
    participant Traefik as Traefik 43.0.0 (api-system)
    participant CM as cert-manager v1.21.3 (HTTP-01)

    Note over LB,Traefik: Attached to PrivateNetwork (172.16.x.0/22)<br/>PPv2=true · use-hostname=true · timeout-server=120s
    Client->>LB: TCP :80 / :443
    LB->>Traefik: TCP + Proxy Protocol v2 header<br/>Verified against trustedIPs=[private_subnet_cidr]
    alt HTTP /.well-known/acme-challenge/* (port 80)
        Traefik->>CM: Ingress solver route (priority ~100 > redirect priority 1)
        CM-->>Client: 200 OK (ACME challenge token)
    else Any other HTTP request (port 80)
        Traefik-->>Client: 301 Permanent Redirect -> https:// (priority 1)
    else HTTPS request (port 443)
        Traefik->>Traefik: TLS 1.3 termination (strictTLSOptions=true)
    end
```

- **Why `ports.web.http.redirections.entryPoint.priority = 1` is mandatory**: In Traefik v3 (`43.0.0`), global entrypoint redirection defaults to priority `MaxInt32` (`2147483647`), which would intercept `cert-manager`'s temporary HTTP-01 solver `Ingress` (priority ~80–120) and redirect it to HTTPS (`404`). Setting `priority: 1` makes the 301 redirect the lowest-priority fallback so ACME HTTP-01 challenges always succeed on port 80.
- **Traefik TLS & surface hardening**: `core.strictTLSOptions: true` disables unsafe fallback to default TLS options on conflict (mitigating GHSA-g55h-rg46-x9c5), and `api.dashboard: false` disables the internal `:9000` dashboard.
- **Proxy Protocol trust boundary & `externalTrafficPolicy: Local`**: `service.spec.externalTrafficPolicy: "Local"` eliminates cross-node SNAT under Cilium and switches Scaleway CCM health checks to `healthCheckNodePort` (`/healthz`), ensuring Traefik always receives the Load Balancer's real Private Network source IP inside `private_subnet_cidr`. Both `ports.web.proxyProtocol.trustedIPs` and `ports.websecure.proxyProtocol.trustedIPs` are strictly scoped to `[private_subnet_cidr]` (validated as strict RFC 1918 IPv4 CIDR) with `insecure: false`.
- **Production Ingress HA**: In `prod`, `traefik_replicas >= 2` is enforced at plan-time (`2` by default), automatically enabling `podDisruptionBudget` (`minAvailable: 1`) and hostname `topologySpreadConstraints` (`maxSkew: 1`, `DoNotSchedule`) across the 2 `api-system` nodes.

### 2.3 Plan-Time Fail-Closed Guardrails (`validate_cluster_config`)

- Rejects `env == "shared"` and invalid boundary slugs.
- Enforces pinned SemVer `kapsule_version` (`X.Y.Z`, `>= 1.30`, never `latest`).
- Enforces `pool_zone` syntax (`<cc>-<city>-<n>`) and regional prefix match against `ctx.region`.
- Enforces `api_system_size >= 2`, `traefik_replicas >= 2`, and forbids `LB-S` in `prod`.
- Enforces `1 <= workers_min_size <= workers_size <= workers_max_size`.
- Enforces pinned SemVer Helm chart versions for `traefik`, `cert-manager`, and `keda` (never `latest` or empty).
- Validates `acme_email` format and rejects placeholder domains (`example.com`, `localhost`, `test`, etc.).
- Validates `lb_reserved_ip_id` (strict RFC 4122 non-nil UUID, optional `<zone>/` prefix), `private_network_id` (non-empty), and `private_subnet_cidr` (strict RFC 1918 IPv4 CIDR).
- Enforces runtime contract checks on `stack_data` and `stack_secrets`, explicitly asserting `"kubeconfig" not in stack_data`.

### 2.4 Environment Sizing & Protection Matrix

| Parameter | `staging` | `sandbox` | `prod` |
|---|---|---|---|
| `network_env` | `"staging"` | `"sandbox"` | `"prod"` |
| `kapsule_version` | `"1.37.2"` | `"1.37.2"` | `"1.37.2"` |
| `auto_upgrade` | Disabled (`enable=False`) | Disabled (`enable=False`) | Disabled (`enable=False`) |
| `pool_zone` | `"fr-par-1"` | `"fr-par-1"` | **`"fr-par-2"`** |
| `api_system_node_type` / `size` | `DEV1-M` / `1` | `DEV1-M` / `1` | **`PRO2-XXS` / `2`** |
| `workers_node_type` / `min..max` | `DEV1-M` / `1..3` | `DEV1-M` / `1..3` | **`PRO2-XXS` / `1..5`** |
| `lb_type` / `lb_timeout_server` | `LB-S` / `120s` | `LB-S` / `120s` | **`LB-GP-M`** / `120s` |
| `traefik_replicas` | `1` | `1` | **`2`** *(+ PDB & anti-affinity)* |
| `traefik_chart_version` | `"43.0.0"` | `"43.0.0"` | `"43.0.0"` |
| `cert_manager_chart_version` | `"v1.21.3"` | `"v1.21.3"` | `"v1.21.3"` |
| `cert_manager_enable_staging_issuer` | `false` | `false` | `false` |
| `keda_chart_version` | `"2.21.1"` | `"2.21.1"` | `"2.21.1"` |
| `metrics_enabled` | `true` | `true` | `true` |
| `k8s_monitoring_chart_version` | `"4.6.2"` | `"4.6.2"` | `"4.6.2"` |
| `arc_enabled` | `true` | `true` | `true` |
| `arc_controller_chart_version` / `arc_scale_set_chart_version` | `"0.15.1"` | `"0.15.1"` | `"0.15.1"` |
| `arc_min_runners` / `arc_max_runners` | `0` / `2` | `0` / `2` | `0` / `2` |
| `arc_analytics_subnet_cidr` | `None` *(prod only)* | `None` *(prod only)* | `"172.16.0.0/24"` |
| Pulumi `protect` (Cluster, Pools, Namespaces, Operators, ARC, `letsencrypt-prod`) | `false` | `false` | **`true`** *(Secrets: `false`)* |

---

## 3. Typed Cross-Stack Contracts (`stacks/cluster/outputs.py`)

- **`stack_data` (`ClusterStackOutput` — 10 non-sensitive keys, zero kubeconfig / zero ARC secrets)**:
  - `boundary`, `kapsule_cluster_id`, `kapsule_version`, `api_system_pool_id`, `workers_pool_id`, `ingress_class_name` (`"traefik"`), `cert_manager_issuer_name` (`"letsencrypt-prod"`), `load_balancer_ip`, `namespaces` (`{env: f"docia-{env}"}`), `arc_runner_scale_set_name` (`f"docia-arc-{env}"` when `arc_enabled=true`, `None` otherwise).
- **`stack_secrets` (`ClusterStackSecrets` — encrypted in Pulumi S3 state)**:
  - `kubeconfig` (cluster admin kubeconfig consumed by `stacks/apps` and `scripts/kubeconfig.sh`).
- **Helpers**: `get_cluster_stack_output(boundary)` and `get_cluster_stack_secrets(boundary)`.

---

## 4. Operational Runbook & Stage Gate Smoke Tests

### 4.1 Prerequisites

1. Layer 0 (`stacks/base env=shared`), Layer 1A (`stacks/network env=<env>`), and Layer 1B-1 (`stacks/analytics env=shared` — **mandatory for VPC Network ACLs**) are deployed.
2. Enter the Nix DevShell (`nix develop`) and verify static checks:
   ```bash
   make check && make gitleaks
   ```

### 4.2 Deployment (`staging` → `sandbox` → `prod`)

```bash
make preview stack=cluster env=staging
make up stack=cluster env=staging
```

### 4.3 Secure `kubeconfig` Extraction (`scripts/kubeconfig.sh`)

Never write kubeconfig files inside the Git repository or print them to terminal logs. Use the hardened helper script:

```bash
./scripts/kubeconfig.sh staging
export KUBECONFIG="${TMPDIR:-/tmp}/docia-kubeconfig-staging.yaml"
```

`scripts/kubeconfig.sh` validates `<env>`, refuses any destination path inside the Git repository, writes atomically via `mktemp` with `umask 077` / `chmod 600`, and cleans up temporary files on error or signal.

### 4.4 Live Stage Gate Verification (Before Layer 4 `stacks/apps`)

```bash
# 1. All nodes Ready with ZERO public IP (EXTERNAL-IP = <none>)
kubectl get nodes -o wide --show-labels

# 2. Platform operators all Running & Ready on api-system nodes
kubectl get pods -A -o wide

# 3. Single Scaleway Load Balancer attached to lb_public_ip (zero extra IP created)
kubectl -n traefik get svc traefik
scw lb ip list zone=fr-par-1

# 4. cert-manager ClusterIssuer Ready & CRDs installed
kubectl get clusterissuer letsencrypt-prod
kubectl get crd | grep -E 'keda|cert-manager'

# 5. Ephemeral pod network check inside docia-staging:
#    - Outbound NAT egress == pgw_public_ip
#    - Private TCP reachability to pg-main:5432, redis:6379, <analytics_db_private_host>:5432
kubectl -n docia-staging run netcheck --rm -it --restart=Never \
  --image=curlimages/curl:8.12.1 -- sh -c '
    echo "NAT IP: $(curl -s https://ifconfig.me)"
    nc -zv -w 3 <pg_main_private_host> 5432
    nc -zv -w 3 <redis_private_host> 6379
    nc -zv -w 3 <analytics_db_private_host> 5432
  '

# 6. Idempotency check (must show 0 diff)
make preview stack=cluster env=staging
```

Remove the ephemeral kubeconfig file after finishing operations:
```bash
rm -f "${KUBECONFIG}"
```


---

## Kubernetes Metrics Collection (`grafana/k8s-monitoring` → Scaleway Cockpit Metrics)

When `cluster:metrics_enabled` is `true` (default across all environments), `stacks/cluster` deploys a lightweight metrics-only collector into a dedicated `monitoring` namespace:
- **Kubernetes Secret (`cockpit-metrics-push-secret`)**: stores `NetworkStackSecrets.cockpit_metrics_token` (`write_metrics=True` only) under key `bearerToken` (`pulumi.Output.secret`), referenced by the chart via `secret.create=false` so **zero token ever appears in Helm values**.
- **Helm Release (`grafana/k8s-monitoring`, pinned to `4.6.2`)**: uses the v4.x schema with `clusterMetrics.enabled=true` (`collector="alloy-metrics"`), `collectors.alloy-metrics` (`presets=["clustered", "statefulset"]`), `telemetryServices.kube-state-metrics` (`deploy=true`), and `alloy-operator` (+ `waitForAlloyRemoval`) all pinned exclusively to the `api-system` pool (`nodeSelector: {"workload": "api-system"}`), while `telemetryServices.{node-exporter,windows-exporter,opencost,kepler}.deploy=false` and `hostMetrics`, `costMetrics`, `podLogsVia*`, `clusterEvents`, `applicationObservability`, `autoInstrumentation` are disabled (**zero DaemonSet on `workers`**).
- **Multi-Cluster Labeling**: attaches `cluster.name="docia-<env>"` and `extraLabels: {"env": "<env>"}` on all remote-written series so Cockpit Grafana dashboards can filter across `staging`, `sandbox`, `prod`, and `docia-dbt` (`shared`).

---

## GitHub Actions Runner Controller (ARC) — Ephemeral Private CI/CD Runners (`stacks/cluster/arc.py`)

When `cluster:arc_enabled` is `true` (enabled across `staging`, `sandbox`, and `prod`; `false` by default in code if omitted), `stacks/cluster` deploys **GitHub Actions Runner Controller (ARC)** in **scale-to-zero ephemeral mode** (`minRunners: 0`, `maxRunners: 2`).

### Purpose & DAG Preservation

- **Exclusive scope**: ARC runners in Kapsule execute **only** private PostgreSQL Pulumi stacks (`stacks/postgres_main` with `MAIN_DB_DIRECT_CONNECT=1` on `staging`/`sandbox`/`prod`, and `stacks/postgres_analytics` with `ANALYTICS_DIRECT_CONNECT=1` on `prod` only) without requiring an SSH bastion in CI/CD. External PR jobs are never routed to these runners.
- **Zero extra stack dependency (`data ∥ cluster` preserved)**: `stacks/cluster` remains strictly dependent on `stacks/network` only. SQL egress uses `NetworkStackOutput.private_subnet_cidr` (`TCP/5432`) for `pg-main`, and an optional explicit CIDR `cluster:arc_analytics_subnet_cidr` (`172.16.0.0/24` in `prod` only; rejected fail-closed outside `prod`, including `staging` and `sandbox`) for `pg-analytics`.
- **Zero inbound public exposure**: ARC uses outbound HTTPS (`TCP/443`) long-polling to GitHub via the environment's Scaleway Public Gateway NAT IP. Zero `Ingress` or `LoadBalancer` is created.

```mermaid
flowchart TB
    subgraph KAPSULE["Cluster Kapsule (staging | sandbox | prod)"]
        subgraph NS_SYS["Namespace: arc-systems (nodeSelector: workload=api-system)"]
            CTRL["gha-runner-scale-set-controller 0.15.1<br/>SA: arc-controller · watchSingleNamespace=arc-runners<br/>zero ClusterRole · non-root + readOnlyRootFilesystem"]
            LIST["AutoscalingListener pod<br/>nodeSelector: workload=api-system<br/>25m/32Mi..100m/128Mi"]
        end

        subgraph NS_RUN["Namespace: arc-runners (nodeSelector: workload=worker + toleration)"]
            SEC["Secret: arc-github-app-secret<br/>(github_app_id, installation_id, private_key)<br/>pulumi.Output.secret · protect=False"]
            POD["Ephemeral Runner Pod (min=0, max=2)<br/>actions-runner:2.338.2@sha256:6d0b...<br/>automountServiceAccountToken: false"]
            NP["Cilium NetworkPolicies<br/>1. default-deny-all (Ingress+Egress)<br/>2. allow-coredns-egress (:53)<br/>3. netpol-arc-runners"]
        end
    end

    PGW["Public Gateway (NAT Egress)"]
    GH["GitHub API / Scaleway API & S3 / PyPI / Pulumi<br/>(HTTPS :443 public only)"]
    PG_MAIN[("PG Main (private_subnet_cidr:5432)")]
    PG_ANA[("PG Analytics (arc_analytics_subnet_cidr:5432)<br/>prod only")]

    CTRL -->|"manages"| LIST
    CTRL -. "creates/destroys 1 pod per job" .-> POD
    LIST -->|"HTTPS :443"| PGW
    POD -->|"HTTPS :443"| PGW --> GH
    POD -->|"TCP :5432"| PG_MAIN
    POD -. "TCP :5432 (prod)" .-> PG_ANA
```

### Security & Isolation Invariants

- **Single-namespace RBAC least-privilege (zero `ClusterRole`)**: the controller sets `flags.watchSingleNamespace="arc-runners"` (with `depends_on=[systems_namespace, runners_namespace]`), so the Helm chart creates only namespace-scoped `Role`s in `arc-systems` and `arc-runners` and eliminates the cluster-wide `ClusterRole`.
- **GitHub App authentication only (never personal PATs)**: credentials (`github_app_id`, `github_app_installation_id`, `github_app_private_key`) are stored in a dedicated Kubernetes `Secret` (`arc-github-app-secret` in `arc-runners`, `pulumi.Output.secret(...)`, `protect=False` for rotation) and referenced by name (`githubConfigSecret: "arc-github-app-secret"`). Zero private key ever appears in Helm `values`, exception messages, `stack_data`, or `stack_secrets`.
- **Hardened ephemeral pods (zero DinD, zero root, zero K8s API access)**:
  - No `containerMode: dind` or `containerMode: kubernetes`.
  - `automountServiceAccountToken: false`, `runAsNonRoot: true`, `runAsUser: 1001`, `runAsGroup: 1001`, `fsGroup: 1001`, `seccompProfile.type: RuntimeDefault`, `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]`.
  - Scheduled strictly on the tainted `workers` pool (`nodeSelector: {"workload": "worker"}` + toleration `workload=worker:NoSchedule`).
  - Controller and `AutoscalingListener` are pinned to `api-system` (`nodeSelector: {"workload": "api-system"}`) with bounded CPU/RAM and hardened `securityContext`.
- **Supply-chain pinning**: OCI charts (`oci://ghcr.io/actions/actions-runner-controller-charts/*`) are pinned to SemVer `0.15.1` (never `latest`), and the official runner image is strictly pinned by SHA-256 digest (`ghcr.io/actions/actions-runner:2.338.2@sha256:6d0b2d80d80f143f77dcb676e50920100bbb547e39e883454d57f45ab8c31300`).
- **Cilium `NetworkPolicy` confinement in `arc-runners`**:
  1. `default-deny-all`: blocks all Ingress and Egress by default.
  2. `allow-coredns-egress`: allows UDP/TCP `:53` to `kube-system` / `k8s-app=kube-dns`.
  3. `netpol-arc-runners`: `ingress: []`; egress limited to public `TCP/443` (`0.0.0.0/0` excluding RFC 1918, CGNAT `100.64.0.0/10`, and Link-Local/Metadata `169.254.0.0/16`), `private_subnet_cidr:5432`, and (on `prod` only) `arc_analytics_subnet_cidr:5432`.
- **Fail-closed plan-time validation**: static parameters (chart versions, image digest, GitHub HTTPS repo URL, runner bounds `0 <= min <= max <= 5`, RFC 1918 `arc_analytics_subnet_cidr` allowed in `prod` only (rejected outside `prod`, including `staging` and `sandbox`), DNS RFC 1123 scale set name) are validated even when `arc_enabled=false`; GitHub App IDs and PEM private key (PKCS#1 or PKCS#8 with matching header/footer) are enforced when `arc_enabled=true`.

### Configuration Reference (`cluster:arc_*`)

| Key (`cluster:*`) | Default | Validation / Notes |
|---|---|---|
| `arc_enabled` | `false` | Fail-closed feature flag. When `false`, zero ARC resources are created and `arc_runner_scale_set_name` is `None`. |
| `arc_controller_chart_version` | `"0.15.1"` | Pinned SemVer OCI chart version (`latest` rejected). |
| `arc_scale_set_chart_version` | `"0.15.1"` | Pinned SemVer OCI chart version (`latest` rejected). |
| `arc_runner_image` | `ghcr.io/actions/actions-runner:2.338.2@sha256:6d0b...` | Official `ghcr.io/actions/actions-runner:<semver>@sha256:<64-hex>` (non-zero digest required). |
| `arc_github_config_url` | `"https://github.com/etalab-ia/document-ia-infra"` | Strict HTTPS GitHub repository URL without trailing slash. |
| `arc_runner_scale_set_name` | `None` (`docia-arc-<env>`) | DNS RFC 1123 lowercase slug (`<= 32` chars); used as GitHub Actions `runs-on:` label. |
| `arc_min_runners` | `0` | Strict integer `>= 0` (`0` recommended for `scale-to-zero`). |
| `arc_max_runners` | `2` | Strict integer `1 <= max <= 5` and `min <= max`. |
| `arc_analytics_subnet_cidr` | `None` (`"172.16.0.0/24"` in `prod`) | Strict RFC 1918 IPv4 CIDR; `prod` only (rejected outside `prod`, including `staging` and `sandbox`). |
| `arc_github_app_id` | `None` | Required when `arc_enabled=true` (strict numeric ID). |
| `arc_github_app_installation_id` | `None` | Required when `arc_enabled=true` (strict numeric ID). |
| `arc_github_app_private_key` *(secret)* | `None` | Required when `arc_enabled=true`; loaded via `config.get_secret(...)`, validated PEM PKCS#1/PKCS#8 without leaking content. |

### Operational Runbook — GitHub App Setup & Bootstrap

1. **Create a dedicated GitHub App** (e.g. `document-ia-infra-arc`) under the `etalab-ia` organization, installed **only** on `etalab-ia/document-ia-infra`, with minimal repository permissions:
   - **Administration**: `Read and write`
   - **Metadata**: `Read-only`
2. **Download the PEM private key** and configure the encrypted Pulumi stack secrets per environment (`staging`, `sandbox`, `prod` — never commit plaintext keys and never copy-paste `secure: v1:...` ciphertexts across stack files, as each stack uses its own `encryptionsalt`; see [docs/CICD_DEPLOYMENT.md](CICD_DEPLOYMENT.md#arc-runner-isolation--accepted-residual-risk-sec-02) for the accepted residual risk of sharing one GitHub App across environments):
   ```bash
   pulumi -C stacks/cluster config set --stack staging arc_enabled true
   pulumi -C stacks/cluster config set --stack staging arc_github_app_id "<APP_ID>"
   pulumi -C stacks/cluster config set --stack staging arc_github_app_installation_id "<INSTALLATION_ID>"
   pulumi -C stacks/cluster config set --stack staging --secret arc_github_app_private_key < private-key.pem
   # For prod only (required for postgres_analytics direct VPC egress):
   pulumi -C stacks/cluster config set --stack prod arc_analytics_subnet_cidr "172.16.0.0/24"
   ```
3. **Bootstrap ARC locally** (repeat for `sandbox` and `prod` once secrets are configured; note that `make up stack=cluster env=prod` **must** be executed manually once before the first `deploy-prod.yml` release so `docia-arc-prod` is registered and ready):
   ```bash
   make preview stack=cluster env=staging
   make up stack=cluster env=staging
   ```
4. **Verify controller & listener readiness** (with zero idle runner pods in `arc-runners`):
   ```bash
   kubectl -n arc-systems get pods -o wide
   kubectl -n arc-runners get pods,networkpolicy
   ```
