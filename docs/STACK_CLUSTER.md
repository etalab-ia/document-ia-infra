# Layer 3A (`stacks/cluster`) & Layer 3B (`stacks/cluster_addons`) Technical Reference

This document specifies the architecture, Kapsule API ACL (`SEC-04`), network/ingress design, security invariants, typed cross-stack contracts, and operational runbooks for the **Layer 3** Kubernetes platform Pulumi stacks of **Document IA** on Scaleway:

- **Layer 3A — `stacks/cluster`** (`ubuntu-latest`, Scaleway Control API `:443` only, zero `k8s.Provider`): Kapsule control plane, 100% private node pools (`api-system`, `workers`), and `scaleway.kubernetes.Acl`.
- **Layer 3B — `stacks/cluster_addons`** (`docia-arc-<env>`, Kubernetes API `:6443` only): `k8s.Provider`, application namespaces (`docia-<env>`), Traefik Gateway + Scaleway CCM Load Balancer, `cert-manager` + ACME `ClusterIssuer`s, KEDA, `k8s-monitoring` (Alloy → Scaleway Cockpit), and GitHub Actions Runner Controller (**ARC**).

---

## 1. Scope, Layer 3A / 3B Split & Position in the Stack DAG

Both stacks are instantiated per cluster boundary (`staging`, `sandbox`, `prod` in **Topology A**, or `non-prod`, `prod` in **Topology B**), strictly rejecting `env="shared"`.

To eliminate public `0.0.0.0/0` exposure on Kapsule Kubernetes API servers (`:6443`) while keeping Scaleway control-plane operations (`ubuntu-latest`) decoupled from in-cluster Kubernetes operations (`docia-arc-<env>`), Layer 3 is split into two independent stacks:

### Layer 3A — `stacks/cluster` (Scaleway Control Plane & ACL `SEC-04`)

1. **Managed Kapsule Control Plane** (`k8s-documentia-<env>`): `scaleway.kubernetes.Cluster` pinned to Kubernetes minor branch **`1.37`** with **`cni="cilium"`**, attached to the boundary's `PrivateNetwork`, **`delete_additional_resources=False`**, **`upgrade_pools=True`**, and **`auto_upgrade` enabled (`SEC-11`)** with staggered maintenance windows (**`saturday` `03:00` UTC** in `staging`/`sandbox` and **`sunday` `03:00` UTC** in `prod`, `protect=True` in `prod`). Using the minor branch (`X.Y`) lets Scaleway apply security patch releases (`1.37.x -> 1.37.y`) to both control plane and node pools with zero Pulumi drift while keeping minor upgrades (`1.37 -> 1.38`) explicitly Git-driven.
2. **Two 100% Private Node Pools** (`public_ip_disabled=True`, `autohealing=True`, zero public IPv4/IPv6):
   - **`api-system`**: fixed-size pool (`autoscaling=False`, label `workload=api-system`) hosting platform operators (`traefik`, `cert-manager`, `keda`, `k8s-monitoring`, ARC controller/listener) as well as `document-ia-api`, `document-ia-evals`, `metabase`, and `CronJob`s (`DEV1-M` ×1 in `fr-par-1` for `staging`/`sandbox`; `PRO2-XXS` ×2 in `fr-par-2` for `prod` for HA/zero-downtime upgrades).
   - **`workers`**: autoscaled pool (`autoscaling=True`, `ignore_changes=["size"]` to avoid perpetual drift with the Cluster Autoscaler, label `workload=worker`, taint `workload=worker:NoSchedule`) dedicated exclusively to `document-ia-worker` and ephemeral ARC runner pods (`DEV1-M` 1..3 in `fr-par-1` for `staging`/`sandbox`; `PRO2-XXS` 1..5 in `fr-par-2` for `prod`). Neither pool hardcodes `version`: they inherit the cluster version via `upgrade_pools=True` and carry `ignore_changes=["version"]` (combined with `"size"` on `workers`) to guarantee zero drift after automated Scaleway patch upgrades.
3. **Kapsule API Server ACL (`scaleway.kubernetes.Acl`, `SEC-04`)**:
   - Always attaches **`scaleway_ranges=True`** (Scaleway managed services + in-VPC Public Gateway NAT traffic for ARC runners).
   - Optionally appends temporary break-glass operator CIDRs from `cluster:k8s_api_allowed_cidrs` (validated fail-closed via `lib/infra_lib/cidr.py`: strict public routable IPv4 `>= /16`, rejecting `0.0.0.0/0`, RFC 1918, CGNAT, loopback, link-local, multicast/reserved, and IPv6; **never committed in Git**).
   - Enforces **`protect=True` on all environments** (`staging`, `sandbox`, `prod`) so accidental deletion cannot silently reopen `:6443` to `0.0.0.0/0`.

- **Upstream dependencies**:
  - `stacks/network` (`network_env`, defaults to `ctx.env`) $\rightarrow$ `private_network_id`.
  - **Security ordering invariant**: `stacks/analytics` (`env="shared"`) **must** be deployed prior to `stacks/cluster` so that the IPv4 `/32`-pinned + IPv6 `default_policy="drop"` VPC Network ACLs are active before any cluster node joins the VPC.
- **Downstream consumers**: `stacks/cluster_addons`, `stacks/apps`, `stacks/evals`, `stacks/dbt`, `stacks/metabase` (all consume `stack_secrets.kubeconfig`, and `stacks/cluster_addons` + `scripts/with_k8s_access.sh` also consume `stack_data.apiserver_url`).

### Layer 3B — `stacks/cluster_addons` (Kubernetes Platform Operators & ARC)

1. **Kubernetes Provider & Application Namespace(s)**: `pulumi_kubernetes.Provider` fed by `stacks/cluster` secret `kubeconfig`, creating `docia-<env>` (`docia-staging`, `docia-sandbox`, `docia-prod`) with standard Document IA Kubernetes labels and **PodSecurityAdmission (`restricted`)** labels (`pod-security.kubernetes.io/{enforce,audit,warn}: restricted`, `SEC-09`, `protect=True` in `prod`).
2. **Traefik Gateway + Single Scaleway Load Balancer (CCM)**: pinned Helm chart **`traefik` `43.0.0`** (App `v3.8.0`) in namespace `traefik`, scheduled on `api-system`, binding its `LoadBalancer` Service (`externalTrafficPolicy: Local`) directly to the static IP reserved in `stacks/network` via Scaleway CCM in **TCP L4 + Proxy Protocol v2** mode (`scw-loadbalancer-use-hostname: "true"`), with HTTP → HTTPS permanent redirection (`priority: 1`), `core.strictTLSOptions: true`, `api.dashboard: false`, and HA scheduling (`replicas=2`, `podDisruptionBudget.minAvailable=1`, `topologySpreadConstraints` per hostname) in `prod`.
3. **Automated TLS (`cert-manager`)**: pinned Helm chart **`cert-manager` `v1.21.3`** (`crds.enabled=true`, `crds.keep=true`, `global.nodeSelector: {"workload": "api-system"}`) plus ACME **HTTP-01** `ClusterIssuer` **`letsencrypt-prod`** (`depends_on=[cert_manager_release]`, `ingressClassName: traefik`). An optional `letsencrypt-staging` `ClusterIssuer` can be toggled via config (`cluster_addons:cert_manager_enable_staging_issuer`, `false` by default).
4. **KEDA Operator**: pinned Helm chart **`keda` `2.21.1`** in namespace `keda` (`nodeSelector: {"workload": "api-system"}`), installing `ScaledObject` and `TriggerAuthentication` CRDs before Layer 4 (`stacks/apps`).
5. **Kubernetes Metrics Collection (`grafana/k8s-monitoring` `4.6.2`)**: Alloy metrics-only collector in namespace `monitoring` pushing to Scaleway Cockpit Metrics (zero token in Helm values, zero DaemonSet on `workers`).
6. **GitHub Actions Runner Controller (ARC `0.15.1`)**: scale-to-zero ephemeral CI/CD runners (`docia-arc-<env>`) enforcing **PodSecurityAdmission (`restricted`, `SEC-09`)** on both `arc-systems` and `arc-runners`, with 4 confinement policies in `arc-systems` (`default-deny-all`, `allow-coredns-egress`, `netpol-arc-systems`, `cnp-arc-systems-kube-apiserver`) and 5 policies in `arc-runners` (3 Kubernetes `NetworkPolicy` resources + 2 `CiliumNetworkPolicy` resources: `cnp-arc-runners-k8s-apiserver` confining `TCP/6443` egress exclusively to the current cluster's `apiserver_url` FQDN and `cnp-arc-https-egress` confining HTTPS `TCP/443` egress via `toFQDNs`, `SEC-13`).

- **Upstream dependencies**:
  - `stacks/cluster` (`cluster_env`, defaults to `ctx.env`) $\rightarrow$ `apiserver_url`, `stack_secrets.kubeconfig`.
  - `stacks/network` (`network_env`, defaults to `ctx.env`) $\rightarrow$ `private_subnet_cidr`, `lb_reserved_ip_id`, `lb_public_ip`, `cockpit_metrics_url`, `stack_secrets.cockpit_metrics_token`.
- **Downstream consumers**: `stacks/apps`, `stacks/evals`, `stacks/metabase` (`namespaces`, `ingress_class_name`, `cert_manager_issuer_name`, `load_balancer_ip`).

```mermaid
flowchart TB
    REF_NET[["StackReference: stacks/network (network_env)<br/>private_network_id, private_subnet_cidr, lb_reserved_ip_id,<br/>lb_public_ip, cockpit_metrics_url, cockpit_metrics_token"]]

    subgraph L3A["Layer 3A — stacks/cluster (ubuntu-latest, Scaleway API :443, 0 k8s.Provider)"]
        K8S["scaleway.kubernetes.Cluster<br/>k8s-documentia-&lt;env&gt; · K8s 1.37 · cni='cilium'<br/>delete_additional_resources=False · auto_upgrade=enabled (Sat/Sun 03:00 UTC)"]
        POOL_SYS["scaleway.kubernetes.Pool ('api-system')<br/>public_ip_disabled=True · autohealing=True<br/>label: workload=api-system"]
        POOL_WRK["scaleway.kubernetes.Pool ('workers')<br/>public_ip_disabled=True · autoscaling=True · autohealing=True<br/>label: workload=worker · taint: workload=worker:NoSchedule"]
        ACL["scaleway.kubernetes.Acl (SEC-04)<br/>scaleway_ranges=True + optional k8s_api_allowed_cidrs<br/>protect=True on ALL envs"]
        K8S --> POOL_SYS & POOL_WRK & ACL
    end

    OUT_3A[["Export: ClusterStackOutput (6 keys incl. apiserver_url)<br/>+ ClusterStackSecrets (encrypted kubeconfig)"]]

    subgraph L3B["Layer 3B — stacks/cluster_addons (docia-arc-&lt;env&gt;, K8s API :6443)"]
        K_PROV["pulumi_kubernetes.Provider<br/>(secret kubeconfig from stacks/cluster)"]
        NS["core.v1.Namespace<br/>docia-&lt;env&gt; · PSA: restricted (SEC-09) · protect=prod"]
        TRAEFIK["helm.v3.Release ('traefik' 43.0.0)<br/>Scaleway CCM LB IP + PPv2 + use-hostname<br/>trustedIPs=[private_subnet_cidr] · redirect priority=1<br/>+ 4 System NetPols/CNP (SEC-09)"]
        CERTMGR["helm.v3.Release ('cert-manager' v1.21.3)<br/>+ ClusterIssuer 'letsencrypt-prod'<br/>+ 4 System NetPols/CNP (SEC-09)"]
        KEDA["helm.v3.Release ('keda' 2.21.1)<br/>+ 4 System NetPols/CNP (SEC-09)"]
        MON["grafana/k8s-monitoring 4.6.2 (ns: monitoring)<br/>+ Secret cockpit-metrics-push-secret<br/>+ 4 System NetPols/CNP (SEC-09)"]
        ARC["ARC 0.15.1 (arc-systems / arc-runners · PSA: restricted)<br/>4 NetPols/CNP in arc-systems (SEC-09)<br/>+ 5 NetPols/CNPs FQDN :6443 & :443 (SEC-13) in arc-runners"]

        K_PROV --> NS & TRAEFIK & CERTMGR & KEDA & MON & ARC
    end

    OUT_3B[["Export: ClusterAddonsStackOutput<br/>(stack_data — 6 non-sensitive keys, 0 kubeconfig)"]]

    REF_NET --> K8S
    K8S & POOL_SYS & POOL_WRK --> OUT_3A
    OUT_3A --> K_PROV & ARC
    REF_NET --> TRAEFIK & MON & ARC
    NS & TRAEFIK & CERTMGR & KEDA & ARC --> OUT_3B
```

---

## 2. Security & Networking Architecture

### 2.1 100% Private Nodes, Workload Isolation & Production Sizing (`PRO2-XXS` on `fr-par-2`)

- **Zero public node exposure**: Both `api-system` and `workers` enforce `public_ip_disabled=True` at the code level (non-overridable via Pulumi config). All outbound traffic from pods exits through the environment's Scaleway Public Gateway static NAT IP (`pgw_public_ip`), while private database/Redis traffic stays inside RFC 1918 Private Networks.
- **Strict worker pool isolation**: The `workers` pool carries both label `workload=worker` and taint `workload=worker:NoSchedule`. System operators (`traefik`, `cert-manager`, `keda`, `k8s-monitoring`, ARC controller/listener) all pin `nodeSelector: {"workload": "api-system"}` and never tolerate the worker taint, keeping worker VMs 100% dedicated to bursty `document-ia-worker` OCR/AI pods and ephemeral ARC runner pods.
- **Scaleway catalog & multi-zone regional pools**: Because Scaleway Kapsule clusters and Private Networks are **regional** (`fr-par`), node pools can be placed in any availability zone of `fr-par` via `cluster:pool_zone` (validated to belong to `ctx.region`). In `prod`, `PRO2-XXS` (2 vCPU / 8 GiB, the actual 8 GiB Pro SKU — `PRO2-S` is 8 vCPU / 32 GiB and out of stock in `fr-par-1`) is deployed in **`fr-par-2`** where capacity is `available`.

### 2.2 Kapsule API Server ACL (`scaleway.kubernetes.Acl`, `SEC-04`)

- **Default-deny public access**: Every Kapsule cluster (`staging`, `sandbox`, `prod`) attaches a `scaleway.kubernetes.Acl` with `scaleway_ranges=True` only by default, blocking arbitrary public Internet connections to `:6443` with a Scaleway TCP RST during the TLS handshake.
- **Universal `protect=True`**: `kapsule_acl` sets `protect=True` on **all** environments (including `staging` and `sandbox`) so that an accidental `pulumi destroy` or refactor cannot delete the ACL resource and silently reopen `:6443` to `0.0.0.0/0`.
- **Fail-closed break-glass CIDR validation**: Optional operator IPs (`cluster:k8s_api_allowed_cidrs`) are validated via `lib/infra_lib/cidr.py` (`validate_public_ipv4_cidrs`), rejecting `0.0.0.0/0`, `< /16`, RFC 1918, CGNAT, loopback, link-local, multicast/reserved, host bits, and IPv6. Unit tests assert that no `Pulumi.<env>.yaml` in Git contains `cluster:k8s_api_allowed_cidrs`.
- **Canonical `apiserver_url` validation**: Both Layer 3A (`stacks/cluster`) and Layer 3B (`stacks/cluster_addons/arc.py`) share `lib/infra_lib/kapsule.py` (`validate_kapsule_apiserver_url` / `extract_kapsule_apiserver_hostname`) enforcing strict `https://<rfc1123-fqdn>:6443` (rejecting HTTP, non-6443 ports, credentials, paths/queries, wildcards, and literal IP addresses).

### 2.3 Scaleway CCM Load Balancer Binding, Proxy Protocol v2 & `cert-manager` HTTP-01 (`stacks/cluster_addons`)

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

### 2.4 PodSecurityAdmission (`restricted`) & System Namespace NetworkPolicies (`SEC-09`)

To enforce defense-in-depth at both the Kubernetes API admission boundary and the Cilium dataplane, Layer 3B (`stacks/cluster_addons/network_policies.py`, `stacks/cluster_addons/arc.py`, and shared `PSA_RESTRICTED_LABELS` in `lib/infra_lib/k8s.py`) applies two hardening layers:

1. **PodSecurityAdmission (`restricted`)**: `pod-security.kubernetes.io/{enforce,audit,warn}: restricted` is enforced on `docia-<env>`, `arc-runners`, and `arc-systems` (as well as `docia-evals`, `docia-dbt`, and `docia-metabase` in Layer 4). The Kubernetes API server rejects any non-compliant pod (`privileged`, `hostNetwork`, `hostPath`, root user, missing `seccompProfile: RuntimeDefault`, or missing `capabilities.drop: ["ALL"]`). *(Note: `monitoring` intentionally omits PSA `restricted` because the third-party `grafana/k8s-monitoring` / `alloy-operator` chart is not guaranteed to satisfy every `restricted` pod security requirement across upgrades; it remains confined by its 4 `default-deny` NetworkPolicies/CNP below.)*
2. **Default-Deny + Least-Privilege Policies on All 5 System Namespaces** (`traefik`, `cert-manager`, `keda`, `monitoring`, `arc-systems`):
   - **Zero Helm namespace recreation**: `traefik`, `cert-manager`, and `keda` namespaces remain created by Helm (`create_namespace=True`), with NetworkPolicies attached via `depends_on=[<helm_release>]`. `monitoring` and `arc-systems` namespaces are managed by Pulumi, and their NetworkPolicies are placed in `depends_on` of `k8s_monitoring_release` and `controller_release` so no pod starts unfiltered.
   - **Cilium entity-based control-plane rules (`cilium.io/v2`)**: Outbound Kubernetes API server access uses `toEntities: ["kube-apiserver"]` (`TCP/443`, `TCP/6443`) instead of `0.0.0.0/0:6443`; inbound webhook/metrics traffic from the managed Kapsule control plane (`cert-manager:10250`, `keda:6443,9443`) uses `fromEntities: ["kube-apiserver", "host", "remote-node"]` to remain compatible with `konnectivity-agent` across nodes.
   - **Anti-SSRF public HTTPS**: All public `TCP/443` egress rules exclude RFC 1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), CGNAT (`100.64.0.0/10`), and Link-Local/Metadata (`169.254.0.0/16`).

```mermaid
flowchart LR
    LB["Scaleway LB (PPv2)"] -->|":8000 / :8443"| TR["ns: traefik"]
    KAPI["Kapsule kube-apiserver / konnectivity"]

    TR -->|":8000, :8089"| APP["ns: docia-&lt;env&gt;"]
    TR -->|":8501, :8089"| EVALS["ns: docia-evals"]
    TR -->|":3000, :4180, :8089"| MB["ns: docia-metabase"]
    TR -->|":443 / :6443 (CNP)"| KAPI

    KAPI -->|":10250 (CNP)"| CM["ns: cert-manager"]
    CM -->|":443 / :6443 (CNP)"| KAPI
    CM -->|":443 public (ACME)"| LE["Let's Encrypt"]
    CM -->|":80 (lb_public_ip/32)"| LB

    KAPI -->|":6443, :9443 (CNP)"| KEDA["ns: keda"]
    KEDA -->|":443 / :6443 (CNP)"| KAPI
    KEDA -->|":6379 (private_subnet_cidr)"| REDIS["Managed Redis TLS"]

    MON["ns: monitoring (Alloy / KSM)"] -->|":443 / :6443 (CNP)"| KAPI
    MON -->|":10250 (host/remote-node)"| NODES["Kapsule Nodes (kubelet/cAdvisor)"]
    MON -->|":443 public"| COCKPIT["Scaleway Cockpit Metrics"]

    ARC["ns: arc-systems (controller/listener)"] -->|":443 / :6443 (CNP)"| KAPI
    ARC -->|":443 public"| GH["GitHub API / Pipelines"]
```

| System Namespace | Policies Deployed | Allowed Ingress | Allowed Egress | Explicitly Blocked |
|---|---|---|---|---|
| **`traefik`** | `default-deny-all`, `allow-coredns-egress`, `netpol-traefik`, `cnp-traefik-kube-apiserver` | `TCP/8000`, `TCP/8443` (Scaleway LB + healthchecks) | CoreDNS (`:53`), `kube-apiserver` (`:443`, `:6443`), `docia-<target_env>` (`:8000`, `:8089`), `docia-evals` (`:8501`, `:8089`), `docia-metabase` (`:3000`, `:4180`, `:8089`) | PG `:5432`, Redis `:6379`, public Internet `:443`, metadata `169.254.0.0/16` |
| **`cert-manager`** | `default-deny-all`, `allow-coredns-egress`, `netpol-cert-manager`, `cnp-cert-manager-kube-apiserver` | Intra-namespace `TCP/10250`, CNP `fromEntities: ["kube-apiserver", "host", "remote-node"]` → `TCP/10250` | CoreDNS (`:53`), intra-namespace `TCP/10250`, `kube-apiserver` (`:443`, `:6443`), public `TCP/443` (anti-SSRF, Let's Encrypt), `lb_public_ip/32:80` (HTTP-01 self-check) | PG `:5432`, Redis `:6379`, Private Network, generic HTTP `:80`, metadata |
| **`keda`** | `default-deny-all`, `allow-coredns-egress`, `netpol-keda`, `cnp-keda-kube-apiserver` | Intra-namespace (gRPC `:9666`, metrics `:8080`), CNP `fromEntities: ["kube-apiserver", "host", "remote-node"]` → `TCP/6443`, `TCP/9443` | CoreDNS (`:53`), intra-namespace, `kube-apiserver` (`:443`, `:6443`), `private_subnet_cidr:6379` (Managed Redis TLS) | PG `:5432`, public Internet `:443`/`:80`, metadata, other namespaces |
| **`monitoring`** *(when `metrics_enabled=true`)* | `default-deny-all`, `allow-coredns-egress`, `netpol-monitoring`, `cnp-monitoring-k8s` | Intra-namespace (Alloy clustering `:12345`, `kube-state-metrics` `:8080`/`:8081`) | CoreDNS (`:53`), intra-namespace, `kube-apiserver` (`:443`, `:6443`), CNP `toEntities: ["host", "remote-node"]` `TCP/10250` (kubelet/cAdvisor), public `TCP/443` (anti-SSRF, Cockpit Metrics) | PG `:5432`, Redis `:6379`, metadata, application pods |
| **`arc-systems`** *(when `arc_enabled=true`)* | `default-deny-all`, `allow-coredns-egress`, `netpol-arc-systems`, `cnp-arc-systems-kube-apiserver` | None (`ingress: []`) | CoreDNS (`:53`), `kube-apiserver` (`:443`, `:6443`), public `TCP/443` (anti-SSRF, GitHub API / Pipelines) | PG `:5432`, Redis `:6379`, Private Network, metadata, other namespaces |

### 2.5 Plan-Time Fail-Closed Guardrails

- **Layer 3A (`validate_cluster_config` in `stacks/cluster/__main__.py`)**:
  - Rejects `env == "shared"` and invalid boundary slugs.
  - Enforces pinned Kubernetes minor version `kapsule_version` (`X.Y`, `>= 1.30`, never `latest` and never patch-pinned `X.Y.Z`, required for drift-free `auto_upgrade=True` on Scaleway Kapsule).
  - Enforces `pool_zone` syntax (`<cc>-<city>-<n>`) and regional prefix match against `ctx.region`.
  - Enforces `api_system_size >= 2` in `prod` and `1 <= workers_min_size <= workers_size <= workers_max_size`.
  - Validates `k8s_api_allowed_cidrs` via `validate_public_ipv4_cidrs` (strict public IPv4 `>= /16`).
  - Validates `apiserver_url` via `validate_kapsule_apiserver_url` and asserts `"kubeconfig" not in stack_data`.
- **Layer 3B (`validate_cluster_addons_config` in `stacks/cluster_addons/__main__.py` + `validate_arc_config` in `stacks/cluster_addons/arc.py`)**:
  - Rejects `env == "shared"`, invalid `cluster_env`/`network_env`, and invalid `target_envs`.
  - Enforces `traefik_replicas >= 2` and forbids `LB-S` in `prod`.
  - Enforces pinned SemVer Helm chart versions for `traefik`, `cert-manager`, `keda`, `k8s-monitoring`, and ARC charts (never `latest` or empty).
  - Validates `acme_email` format and rejects placeholder domains (`example.com`, `localhost`, `test`, etc.).
  - Validates `lb_reserved_ip_id` (strict RFC 4122 non-nil UUID, optional `<zone>/` prefix), `private_subnet_cidr` (strict RFC 1918 IPv4 CIDR), and `cockpit_metrics_url` (strict Scaleway Cockpit HTTPS allowlist anti-SSRF).
  - Enforces ARC static guardrails even when `arc_enabled=false` and requires valid GitHub App credentials + PEM private key when `arc_enabled=true`.
  - Enforces runtime contract checks on `stack_data`, explicitly asserting `"kubeconfig" not in stack_data`.

### 2.6 Environment Sizing & Protection Matrix

#### Layer 3A (`stacks/cluster`, namespace `cluster:*`)

| Parameter (`cluster:*`) | `staging` | `sandbox` | `prod` |
|---|---|---|---|
| `network_env` | `"staging"` | `"sandbox"` | `"prod"` |
| `kapsule_version` | `"1.37"` *(minor branch)* | `"1.37"` *(minor branch)* | `"1.37"` *(minor branch)* |
| `auto_upgrade` / `upgrade_pools` | Enabled (`saturday` `03:00` UTC) / `True` | Enabled (`saturday` `03:00` UTC) / `True` | Enabled (**`sunday` `03:00` UTC**) / `True` |
| `pool_zone` | `"fr-par-1"` | `"fr-par-1"` | **`"fr-par-2"`** |
| `api_system_node_type` / `size` | `DEV1-M` / `1` | `DEV1-M` / `1` | **`PRO2-XXS` / `2`** |
| `workers_node_type` / `min..max` | `DEV1-M` / `1..3` | `DEV1-M` / `1..3` | **`PRO2-XXS` / `1..5`** |
| `k8s_api_allowed_cidrs` | Absent *(ephemeral break-glass only)* | Absent *(ephemeral break-glass only)* | Absent *(ephemeral break-glass only)* |
| Pulumi `protect` (Cluster & Node Pools) | `false` | `false` | **`true`** |
| Pulumi `protect` (`scaleway.kubernetes.Acl`) | **`true`** | **`true`** | **`true`** |

#### Layer 3B (`stacks/cluster_addons`, namespace `cluster_addons:*`)

| Parameter (`cluster_addons:*`) | `staging` | `sandbox` | `prod` |
|---|---|---|---|
| `cluster_env` / `network_env` | `"staging"` / `"staging"` | `"sandbox"` / `"sandbox"` | `"prod"` / `"prod"` |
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
| Pulumi `protect` (Namespaces, Operators, System NetPols/CNPs, ARC, `letsencrypt-prod`) | `false` | `false` | **`true`** *(Secrets: `false`)* |

---

## 3. Typed Cross-Stack Contracts

### 3.1 Layer 3A (`stacks/cluster/outputs.py`)

- **`stack_data` (`ClusterStackOutput` — 6 non-sensitive keys, zero kubeconfig)**:
  - `boundary`, `kapsule_cluster_id`, `kapsule_version`, `apiserver_url` (`https://<fqdn>:6443`), `api_system_pool_id`, `workers_pool_id`.
- **`stack_secrets` (`ClusterStackSecrets` — encrypted in Pulumi S3 state)**:
  - `kubeconfig` (cluster admin kubeconfig consumed by `stacks/cluster_addons`, `stacks/apps`, `stacks/evals`, `stacks/dbt`, `stacks/metabase`, and `scripts/kubeconfig.sh`).
- **Helpers**: `get_cluster_stack_output(boundary)` and `get_cluster_stack_secrets(boundary)`.

### 3.2 Layer 3B (`stacks/cluster_addons/outputs.py`)

- **`stack_data` (`ClusterAddonsStackOutput` — 6 non-sensitive keys, zero kubeconfig / zero ARC secrets)**:
  - `boundary`, `ingress_class_name` (`"traefik"`), `cert_manager_issuer_name` (`"letsencrypt-prod"`), `load_balancer_ip`, `namespaces` (`{env: f"docia-{env}"}`), `arc_runner_scale_set_name` (`f"docia-arc-{env}"` when `arc_enabled=true`, `None` otherwise).
- **Helper**: `get_cluster_addons_stack_output(boundary)`.

---

## 4. Kubernetes Metrics Collection (`grafana/k8s-monitoring` → Scaleway Cockpit Metrics)

When `cluster_addons:metrics_enabled` is `true` (default across all environments), `stacks/cluster_addons` deploys a lightweight metrics-only collector into a dedicated `monitoring` namespace:
- **Kubernetes Secret (`cockpit-metrics-push-secret`)**: stores `NetworkStackSecrets.cockpit_metrics_token` (`write_metrics=True` only) under key `bearerToken` (`pulumi.Output.secret`), referenced by the chart via `secret.create=false` so **zero token ever appears in Helm values**.
- **Helm Release (`grafana/k8s-monitoring`, pinned to `4.6.2`)**: uses the v4.x schema with `clusterMetrics.enabled=true` (`collector="alloy-metrics"`), `collectors.alloy-metrics` (`presets=["clustered", "statefulset"]`), `telemetryServices.kube-state-metrics` (`deploy=true`), and `alloy-operator` (+ `waitForAlloyRemoval`) all pinned exclusively to the `api-system` pool (`nodeSelector: {"workload": "api-system"}`), while `telemetryServices.{node-exporter,windows-exporter,opencost,kepler}.deploy=false` and `hostMetrics`, `costMetrics`, `podLogsVia*`, `clusterEvents`, `applicationObservability`, `autoInstrumentation` are disabled (**zero DaemonSet on `workers`**).
- **Multi-Cluster Labeling**: attaches `cluster.name="docia-<env>"` and `extraLabels: {"env": "<env>"}` on all remote-written series so Cockpit Grafana dashboards can filter across `staging`, `sandbox`, `prod`, and `docia-dbt` (`shared`).

---

## 5. GitHub Actions Runner Controller (ARC) — Ephemeral Private CI/CD Runners (`stacks/cluster_addons/arc.py`)

When `cluster_addons:arc_enabled` is `true` (enabled across `staging`, `sandbox`, and `prod`; `false` by default in code if omitted), `stacks/cluster_addons` deploys **GitHub Actions Runner Controller (ARC)** in **scale-to-zero ephemeral mode** (`minRunners: 0`, `maxRunners: 2`).

### 5.1 Purpose & DAG Preservation

- **Scope**: ARC runners in Kapsule execute both private PostgreSQL Pulumi stacks (`stacks/postgres_main` with `MAIN_DB_DIRECT_CONNECT=1` on `staging`/`sandbox`/`prod`, and `stacks/postgres_analytics` with `ANALYTICS_DIRECT_CONNECT=1` on `prod` only) **and** Kubernetes Pulumi stacks locked behind `scaleway.kubernetes.Acl` (`stacks/cluster_addons`, `stacks/apps`, `stacks/evals`, `stacks/dbt`, `stacks/metabase`). External PR jobs are never routed to these runners.
- **Zero extra stack dependency (`data ∥ (cluster → cluster_addons)` preserved)**: `stacks/cluster_addons` depends only on `stacks/cluster` and `stacks/network`. SQL egress uses `NetworkStackOutput.private_subnet_cidr` (`TCP/5432`) for `pg-main`, and an optional explicit CIDR `cluster_addons:arc_analytics_subnet_cidr` (`172.16.0.0/24` in `prod` only; rejected fail-closed outside `prod`, including `staging` and `sandbox`) for `pg-analytics`.
- **Zero inbound public exposure**: ARC uses outbound HTTPS (`TCP/443`) long-polling to GitHub via the environment's Scaleway Public Gateway NAT IP. Zero `Ingress` or `LoadBalancer` is created.

```mermaid
flowchart TB
    subgraph KAPSULE["Cluster Kapsule (staging | sandbox | prod)"]
        subgraph NS_SYS["Namespace: arc-systems (PSA: restricted · nodeSelector: workload=api-system)"]
            CTRL["gha-runner-scale-set-controller 0.15.1<br/>SA: arc-controller · watchSingleNamespace=arc-runners<br/>zero ClusterRole · non-root + readOnlyRootFilesystem"]
            LIST["AutoscalingListener pod<br/>nodeSelector: workload=api-system<br/>25m/32Mi..100m/128Mi"]
            NP_SYS["Cilium NetworkPolicies (4 policies — SEC-09)<br/>1. default-deny-all (Ingress+Egress)<br/>2. allow-coredns-egress (:53)<br/>3. netpol-arc-systems (:443 public anti-SSRF)<br/>4. cnp-arc-systems-kube-apiserver (toEntities: kube-apiserver)"]
        end

        subgraph NS_RUN["Namespace: arc-runners (PSA: restricted · nodeSelector: workload=worker + toleration)"]
            SEC["Secret: arc-github-app-secret<br/>(github_app_id, installation_id, private_key)<br/>pulumi.Output.secret · protect=False"]
            POD["Ephemeral Runner Pod (min=0, max=2)<br/>actions-runner:2.338.2@sha256:6d0b...<br/>automountServiceAccountToken: false"]
            NP["Cilium NetworkPolicies (5 policies — SEC-13)<br/>1. default-deny-all (Ingress+Egress)<br/>2. allow-coredns-egress (:53)<br/>3. netpol-arc-runners (:5432 private only)<br/>4. cnp-arc-runners-k8s-apiserver (exact FQDN :6443)<br/>5. cnp-arc-https-egress (strict toFQDNs :443)"]
        end
    end

    PGW["Public Gateway (NAT Egress)"]
    GH["GitHub API / Scaleway API & S3 / PyPI / Pulumi<br/>(HTTPS :443 public only)"]
    API["Kapsule API Server<br/>(exact apiserver_url FQDN :6443 only)"]
    PG_MAIN[("PG Main (private_subnet_cidr:5432)")]
    PG_ANA[("PG Analytics (arc_analytics_subnet_cidr:5432)<br/>prod only")]

    CTRL -->|"manages"| LIST
    CTRL -. "creates/destroys 1 pod per job" .-> POD
    LIST -->|"HTTPS :443"| PGW
    POD -->|"HTTPS :443 (FQDN CNP)"| PGW --> GH
    POD -->|"TCP :6443 (FQDN CNP)"| PGW --> API
    POD -->|"TCP :5432"| PG_MAIN
    POD -. "TCP :5432 (prod)" .-> PG_ANA
```

### 5.2 Security & Isolation Invariants

- **Single-namespace RBAC least-privilege (zero `ClusterRole`)**: the controller sets `flags.watchSingleNamespace="arc-runners"` (with `depends_on=[systems_namespace, runners_namespace]`), so the Helm chart creates only namespace-scoped `Role`s in `arc-systems` and `arc-runners` and eliminates the cluster-wide `ClusterRole`.
- **GitHub App authentication only (never personal PATs)**: credentials (`github_app_id`, `github_app_installation_id`, `github_app_private_key`) are stored in a dedicated Kubernetes `Secret` (`arc-github-app-secret` in `arc-runners`, `pulumi.Output.secret(...)`, `protect=False` for rotation) and referenced by name (`githubConfigSecret: "arc-github-app-secret"`). Zero private key ever appears in Helm `values`, exception messages, or `stack_data`.
- **Hardened ephemeral pods (zero DinD, zero root, zero in-cluster ServiceAccount token)**:
  - No `containerMode: dind` or `containerMode: kubernetes`.
  - `automountServiceAccountToken: false`, `runAsNonRoot: true`, `runAsUser: 1001`, `runAsGroup: 1001`, `fsGroup: 1001`, `seccompProfile.type: RuntimeDefault`, `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]`.
  - Scheduled strictly on the tainted `workers` pool (`nodeSelector: {"workload": "worker"}` + toleration `workload=worker:NoSchedule`).
  - Controller and `AutoscalingListener` are pinned to `api-system` (`nodeSelector: {"workload": "api-system"}`) with bounded CPU/RAM and hardened `securityContext`.
- **Supply-chain pinning**: OCI charts (`oci://ghcr.io/actions/actions-runner-controller-charts/*`) are pinned to SemVer `0.15.1` (never `latest`), and the official runner image is strictly pinned by SHA-256 digest (`ghcr.io/actions/actions-runner:2.338.2@sha256:6d0b2d80d80f143f77dcb676e50920100bbb547e39e883454d57f45ab8c31300`).
- **PodSecurityAdmission (`restricted`, `SEC-09`) on `arc-systems` and `arc-runners`**: both namespaces carry `pod-security.kubernetes.io/{enforce,audit,warn}: restricted` via shared `PSA_RESTRICTED_LABELS` (`lib/infra_lib/k8s.py`).
- **Strict FQDN HTTPS Egress on `arc-runners` (`SEC-13`)**: `netpol-arc-runners` allows only private PostgreSQL `:5432` egress; outbound HTTPS `:443` is controlled exclusively by `cnp-arc-https-egress` (`CiliumNetworkPolicy` `toFQDNs` with `kube-dns` proxy interception) limited to the required GitHub/Actions, Scaleway (API/S3/Cockpit/Registry), PyPI/uv, Pulumi, and `cluster_addons` Helm chart domains, extensible via optional Pulumi config `cluster_addons:arc_extra_egress_fqdns` (strictly validated FQDNs, default empty).
- **4-policy Cilium network confinement in `arc-systems` (`controller_release` depends on all 4, `SEC-09`)**:
  1. `default-deny-all`: blocks all Ingress and Egress by default.
  2. `allow-coredns-egress`: allows UDP/TCP `:53` to `kube-system` / `k8s-app=kube-dns`.
  3. `netpol-arc-systems`: `ingress: []`; egress limited to public `TCP/443` (`0.0.0.0/0` excluding RFC 1918, CGNAT `100.64.0.0/10`, and Link-Local/Metadata `169.254.0.0/16`) for GitHub API / Pipelines.
  4. `cnp-arc-systems-kube-apiserver` (`CiliumNetworkPolicy`, `cilium.io/v2`): allows `TCP/443` and `TCP/6443` egress exclusively via `toEntities: ["kube-apiserver"]`.
- **5-policy Cilium network confinement in `arc-runners` (`scale_set_release` depends on all 5)**:
  1. `default-deny-all`: blocks all Ingress and Egress by default.
  2. `allow-coredns-egress`: allows UDP/TCP `:53` to `kube-system` / `k8s-app=kube-dns`.
  3. `netpol-arc-runners`: `ingress: []`; egress limited strictly to private PostgreSQL `TCP/5432` (`private_subnet_cidr:5432`, and on `prod` only `arc_analytics_subnet_cidr:5432`) — broad `0.0.0.0/0:443` egress is disabled (`SEC-13`).
  4. **`cnp-arc-runners-k8s-apiserver` (`CiliumNetworkPolicy`, `cilium.io/v2`)**: allows `TCP/6443` **exclusively to the exact hostname** extracted from `ClusterStackOutput.apiserver_url` (with the `kube-dns` DNS proxy rule required by Cilium to populate its FQDN cache), preventing cross-environment lateral access (`staging` → `prod:6443`) even with `scaleway_ranges=True`.
  5. **`cnp-arc-https-egress` (`CiliumNetworkPolicy`, `cilium.io/v2`, `SEC-13`)**: allows outbound HTTPS `TCP/443` **exclusively via `toFQDNs`** (paired with the `kube-dns` DNS proxy interception rule) to the required GitHub/Actions, Scaleway (API/S3/Cockpit/Registry), PyPI/uv, Pulumi, and `cluster_addons` Helm chart domains, plus any optional strictly validated FQDNs configured via `cluster_addons:arc_extra_egress_fqdns`.
- **Fail-closed plan-time validation**: static parameters (chart versions, image digest, GitHub HTTPS repo URL, runner bounds `0 <= min <= max <= 5`, RFC 1918 `arc_analytics_subnet_cidr` allowed in `prod` only, DNS RFC 1123 scale set name, and strict RFC 1123 FQDNs in `arc_extra_egress_fqdns` rejecting wildcards and IP literals) are validated even when `arc_enabled=false`; GitHub App IDs and PEM private key (PKCS#1 or PKCS#8 with matching header/footer) are enforced when `arc_enabled=true`.

### 5.3 Configuration Reference (`cluster_addons:arc_*`)

| Key (`cluster_addons:*`) | Default | Validation / Notes |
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
| `arc_extra_egress_fqdns` | `[]` (`()`) | Optional list of additional HTTPS (`:443`) egress FQDNs appended to `cnp-arc-https-egress` (`SEC-13`). Validated fail-closed at plan-time (strict RFC 1123 FQDNs; wildcards `*` and IPv4/IPv6 literals rejected). |
| `arc_github_app_id` | `None` | Required when `arc_enabled=true` (strict numeric ID). |
| `arc_github_app_installation_id` | `None` | Required when `arc_enabled=true` (strict numeric ID). |
| `arc_github_app_private_key` *(secret)* | `None` | Required when `arc_enabled=true`; loaded via `config.get_secret(...)`, validated PEM PKCS#1/PKCS#8 without leaking content. |

---

## 6. Operational Runbooks & Stage Gate Verification

### 6.1 Prerequisites

1. Layer 0 (`stacks/base env=shared`), Layer 1A (`stacks/network env=<env>`), and Layer 1B-1 (`stacks/analytics env=shared` — **mandatory for VPC Network ACLs**) are deployed.
2. Enter the Nix DevShell (`nix develop`) and verify static checks:
   ```bash
   make check && make gitleaks
   ```

### 6.2 GitHub App Setup & Day-0 Bootstrap (`staging` → `sandbox` → `prod`)

1. **Create a dedicated GitHub App** (e.g. `document-ia-infra-arc`) under the `etalab-ia` organization, installed **only** on `etalab-ia/document-ia-infra`, with minimal repository permissions:
   - **Administration**: `Read and write`
   - **Metadata**: `Read-only`
2. **Configure encrypted Pulumi stack secrets on `stacks/cluster_addons`** per environment (never commit plaintext keys and never copy-paste `secure: v1:...` ciphertexts across stack files, as each stack uses its own `encryptionsalt`; see [docs/CICD_DEPLOYMENT.md](CICD_DEPLOYMENT.md#arc-runner-isolation--accepted-residual-risk-sec-02)):
   ```bash
   pulumi -C stacks/cluster_addons config set --stack staging arc_enabled true
   pulumi -C stacks/cluster_addons config set --stack staging arc_github_app_id "<APP_ID>"
   pulumi -C stacks/cluster_addons config set --stack staging arc_github_app_installation_id "<INSTALLATION_ID>"
   pulumi -C stacks/cluster_addons config set --stack staging --secret arc_github_app_private_key < private-key.pem
   # For prod only (required for postgres_analytics direct VPC egress):
   pulumi -C stacks/cluster_addons config set --stack prod arc_analytics_subnet_cidr "172.16.0.0/24"
   ```
3. **Deploy Layer 3A then Layer 3B** (with temporary break-glass IP during day-0 local bootstrap, then revoke immediately; note that `prod` Layer 3A + 3B **must** be bootstrapped manually once before the first `deploy-prod.yml` release so `docia-arc-prod` is registered):
   ```bash
   # Layer 3A (Scaleway Control API :443, temporary break-glass IP for day-0)
   MY_IP="$(curl -4 -fsS https://ifconfig.me)" && \
     pulumi -C stacks/cluster config set --stack staging --path 'cluster:k8s_api_allowed_cidrs[0]' "${MY_IP}/32" && \
     make preview stack=cluster env=staging && \
     make up stack=cluster env=staging

   # Layer 3B (Kubernetes API :6443 — Traefik, cert-manager, KEDA, Alloy, ARC + CNP :6443)
   make preview stack=cluster_addons env=staging
   make up stack=cluster_addons env=staging

   # Revoke break-glass IP immediately after bootstrap
   pulumi -C stacks/cluster config rm --stack staging cluster:k8s_api_allowed_cidrs && \
     make up stack=cluster env=staging
   git diff stacks/cluster/Pulumi.staging.yaml
   ```

### 6.3 Local Break-Glass Procedure & `Makefile` Preflight (`scripts/with_k8s_access.sh`)

All local `make preview|up|refresh|destroy` targets for Kubernetes stacks (`cluster_addons`, `apps`, `evals`, `dbt`, `metabase`) execute `scripts/with_k8s_access.sh` (bypassable with `K8S_DIRECT_CONNECT=1`), which performs a 3-second TLS probe to `<apiserver_host>:6443` to detect a Scaleway ACL `TCP RST` and fails fast with copy-paste break-glass instructions:

```bash
# 1. Temporarily allow your public IPv4 (/32) on the Kapsule API Server (~5s, zero k8s_provider):
MY_IP="$(curl -4 -fsS https://ifconfig.me)" && \
  pulumi -C stacks/cluster config set --stack <env> --path 'cluster:k8s_api_allowed_cidrs[0]' "${MY_IP}/32" && \
  make up stack=cluster env=<env>

# 2. Run kubectl or local make preview/up on cluster_addons / apps / evals / dbt / metabase

# 3. Immediately revoke your IPv4 (/32) and verify a clean git diff:
pulumi -C stacks/cluster config rm --stack <env> cluster:k8s_api_allowed_cidrs && \
  make up stack=cluster env=<env>
git diff stacks/cluster/Pulumi.<env>.yaml
```

### 6.4 Secure `kubeconfig` Extraction (`scripts/kubeconfig.sh`)

Never write kubeconfig files inside the Git repository or print them to terminal logs. Use the hardened helper script:

```bash
./scripts/kubeconfig.sh staging
export KUBECONFIG="${TMPDIR:-/tmp}/docia-kubeconfig-staging.yaml"
```

`scripts/kubeconfig.sh` validates `<env>`, refuses any destination path inside the Git repository (as well as symlinks, directories, or dash-prefixed filenames), writes atomically via `mktemp` with `umask 077` / `chmod 600`, prints the `SEC-04` break-glass commands, and cleans up temporary files on error or signal.

### 6.5 Live Stage Gate Verification (Before Layer 4 `stacks/apps`)

```bash
# 1. All nodes Ready with ZERO public IP (EXTERNAL-IP = <none>)
kubectl get nodes -o wide --show-labels

# 2. Platform operators & ARC controller/listener all Running & Ready on api-system nodes
kubectl get pods -A -o wide
kubectl -n arc-systems get pods -o wide
kubectl -n arc-runners get pods,networkpolicy,ciliumnetworkpolicy

# 2bis. PSA restricted labels & system namespace NetworkPolicies / CiliumNetworkPolicies (SEC-09)
kubectl get ns docia-staging arc-systems arc-runners --show-labels
for ns in traefik cert-manager keda monitoring arc-systems; do
  kubectl -n "$ns" get networkpolicy,ciliumnetworkpolicy
done

# 3. Single Scaleway Load Balancer attached to lb_public_ip (zero extra IP created)
kubectl -n traefik get svc traefik
scw lb ip list zone=fr-par-1

# 4. cert-manager ClusterIssuer Ready & CRDs installed
kubectl get clusterissuer letsencrypt-prod
kubectl get crd | grep -E 'keda|cert-manager'

# 5. Ephemeral pod network check inside docia-staging (PSA restricted compliant):
#    - Outbound NAT egress == pgw_public_ip
#    - Private TCP reachability to pg-main:5432, redis:6379, <analytics_db_private_host>:5432
kubectl -n docia-staging run netcheck --rm -it --restart=Never \
  --image=curlimages/curl:8.12.1 \
  --overrides='{"spec":{"securityContext":{"runAsNonRoot":true,"runAsUser":100,"seccompProfile":{"type":"RuntimeDefault"}},"containers":[{"name":"netcheck","image":"curlimages/curl:8.12.1","securityContext":{"allowPrivilegeEscalation":false,"capabilities":{"drop":["ALL"]}}}]}}' \
  -- sh -c '
    echo "NAT IP: $(curl -s https://ifconfig.me)"
    nc -zv -w 3 <pg_main_private_host> 5432
    nc -zv -w 3 <redis_private_host> 6379
    nc -zv -w 3 <analytics_db_private_host> 5432
  '

# 6. Kapsule auto_upgrade & idempotency check (SEC-11: enabled=true, Sat non-prod / Sun prod 03:00 UTC, 0 diff)
scw k8s cluster get <kapsule_cluster_id> region=fr-par
make preview stack=cluster env=staging
make preview stack=cluster_addons env=staging
```

Remove the ephemeral kubeconfig file after finishing operations:
```bash
rm -f "${KUBECONFIG}"
```

### 6.6 One-Shot Zero-Downtime State Migration for Existing `staging` Cluster

Because `sandbox` and `prod` start fresh on Layer 3A → Layer 3B, only an existing pre-split `staging` cluster requires a one-shot `pulumi state move` before applying `SEC-04`:

```bash
# 1. Initialize stacks/cluster_addons (staging)
pulumi -C stacks/cluster_addons stack select staging --create

# 2. Move all kubernetes:* resources from stacks/cluster to stacks/cluster_addons
#    (list URNs with: pulumi -C stacks/cluster stack --stack staging --show-urns)
pulumi state move --source organization/cluster/staging --dest organization/cluster_addons/staging <kubernetes-urns...>

# 3. Verify 0 destroy/replace and deploy Layer 3B first (adds CNP :6443 before closing ACL), then Layer 3A:
make preview stack=cluster_addons env=staging
make up stack=cluster_addons env=staging
make preview stack=cluster env=staging
make up stack=cluster env=staging
```
