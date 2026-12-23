# Layer 4D — `stacks/metabase` (`env=shared`) Technical Reference

This document specifies the architecture, singleton design, **Traefik v3 `ForwardAuth` + `oauth2-proxy` (ProConnect OIDC)** authentication flow, public dashboard routing (immune to CVE-2025-54576), least-privilege Kubernetes Secrets, Cilium and Kubernetes `NetworkPolicy` isolation, Pod hardening, OCI image mirroring, and operational runbooks for **`stacks/metabase`**, the **Layer 4D** singleton BI stack of **Document IA** on Scaleway Kapsule.

---

## 1. Scope, Singleton Design & Position in the Stack DAG

`stacks/metabase` is a **strictly singleton stack (`env="shared"` enforced fail-closed at plan-time)** deployed on the production Kapsule cluster (`cluster_env="prod"`, `network_env="prod"`), following the exact same architectural pattern as Layer 4B `stacks/dbt` and Layer 4C `stacks/evals`.

It replaces the legacy Scaleway Serverless Container previously hosted in `stacks/postgres_analytics` (which is now dedicated strictly to PostgreSQL 16 analytics schemas and RBAC).

### Why Kubernetes Kapsule + Traefik `ForwardAuth` + `oauth2-proxy`?
1. **Perimeter ProConnect OIDC Authentication**: Metabase Open Source (OSS) does not support native OIDC/SAML/JWT SSO. Running `oauth2-proxy` (`v7.15.5`, matching the `betagouv/oauth2-deploy-demo` pattern) behind Traefik's native `ForwardAuth` middleware enforces ProConnect authentication (`beta.gouv.fr`, `ext.beta.gouv.fr`, `numerique.gouv.fr`) with **PKCE (`S256`)** and bounded session cookies (`OAUTH2_PROXY_COOKIE_EXPIRE=8h`, `OAUTH2_PROXY_COOKIE_REFRESH=0`, as ProConnect does not issue a `refresh_token` on `openid email profile`) on the entire Metabase UI and `/api/*` surface before reaching Metabase's native login screen.
2. **Safe Public Dashboards (Immune to CVE-2025-54576)**: Instead of relying on `OAUTH2_PROXY_SKIP_AUTH_ROUTES` wildcard regexes (`.*`), Traefik exposes Metabase's public sharing routes (`/public`, `/api/public`) and strict static frontend asset prefixes (`/app/assets`, `/app/dist`, `/app/locales`, `/app/img`, `/app/fonts`, `/favicon.ico`) through a dedicated `Ingress` without `ForwardAuth`.
3. **Zero Third-Party Traefik Plugins & No `401` Interception**: Uses Traefik v3's built-in `ForwardAuth` CRD targeting `oauth2-proxy` directly at `/` with `OAUTH2_PROXY_UPSTREAMS=static://202` and `OAUTH2_PROXY_SKIP_PROVIDER_BUTTON=true` — zero interpreted Yaegi plugins inside the shared Traefik ingress controller serving `api.*` and `console.*`, and **no `Errors(401)` middleware**, ensuring Metabase's own legitimate `401 Unauthorized` responses (e.g., `GET /api/user/current` during `/setup` or `/auth/login`) are never intercepted and never invalidate the `_oauth2_proxy` session cookie.
4. **Strict Zero-Egress Isolation for Metabase**: Thanks to Cilium `NetworkPolicy`, the `metabase` pod has **zero Internet egress** (only `<analytics_db_private_host>/32:5432` and `kube-dns`), while `oauth2-proxy` egress is strictly confined by `CiliumNetworkPolicy` (`cnp-oauth2-proxy-egress`, `SEC-13`) via `toFQDNs` on HTTPS `:443` exclusively to the exact ProConnect hostname extracted from `proconnect_issuer_url` (zero broad `0.0.0.0/0` egress).
5. **Cost & Infrastructure Reuse**: Runs on the existing `prod` `api-system` Node Pool (`2 × PRO2-XXS`, isolated from the tainted `workers` pool), reuses the existing `prod` Load Balancer / Traefik / `cert-manager` stack, and eliminates the always-on Serverless Container cost.

### Upstream Stack Dependencies & Intra-Stack DAG

```mermaid
flowchart TB
    subgraph UP["Upstream Stacks (Read-Only StackReferences)"]
        BASE["stacks/base (shared)<br/>registry_endpoint"]
        PG["stacks/postgres_analytics (shared)<br/>analytics_db_private_host/port/name, metabase_db_user<br/>secret: metabase_db_password"]
        CLU["stacks/cluster (prod)<br/>secret: kubeconfig"]
        CLU_ADD["stacks/cluster_addons (prod)<br/>ingress_class_name, cert_manager_issuer_name"]
        CFG["stacks/metabase/Pulumi.shared.yaml<br/>metabase_hostname, metabase_version/digest,<br/>oauth2_proxy_version/digest, proconnect_issuer_url,<br/>proconnect_email_domains, public_dashboards_enabled<br/>secrets: proconnect_client_id/secret, oauth2_proxy_cookie_secret, registry_pull_password"]
    end

    KPROV["k8s.Provider<br/>(secret kubeconfig from prod Kapsule)"]

    subgraph NS["Dedicated Namespace: docia-metabase (PSA: restricted via PSA_RESTRICTED_LABELS — SEC-09)"]
        SECS["3 Least-Privilege Secrets<br/>docia-metabase-registry-pull (.dockerconfigjson)<br/>docia-metabase-secret (MB_DB_PASS, MB_ENCRYPTION_SECRET_KEY, MB_SESSION_SECRET_KEY)<br/>docia-oauth2-proxy-secret (ProConnect & cookie secret)"]
        NP["6 Cilium / K8s NetworkPolicies<br/>default-deny-all · allow-coredns-egress<br/>allow-cert-manager-http01-solver<br/>netpol-metabase (Traefik :3000 / PG Analytics /32:5432)<br/>netpol-oauth2-proxy (Ingress Traefik :4180 only)<br/>cnp-oauth2-proxy-egress (toFQDNs :443 ProConnect, SEC-13)"]
        MB["Deployment + Service: metabase (:3000)<br/>1 replica (Recreate) · UID 2000 · RO rootfs · /tmp emptyDir<br/>1-2 GiB RAM (-XX:MaxRAMPercentage=65.0) · Probes: /api/health"]
        O2P["Deployment + Service: oauth2-proxy (:4180)<br/>1 replica · UID 2000 · RO rootfs · static://202<br/>64-128 MiB RAM · Probes: /ping"]
        ING["Traefik v3 Option 1B<br/>TLSOption (ANSSI) · SecurityHeaders · StripAuthHeaders · ForwardAuth (direct /)<br/>Ingress / (protected) · Ingress /oauth2 · Ingress /public/* (optional)"]
    end

    OUT[["Export stack_data: MetabaseStackOutput<br/>(env, cluster_boundary, namespace, metabase_url,<br/>metabase_image, oauth2_proxy_image, public_dashboards_enabled)"]]

    UP --> KPROV
    KPROV --> SECS & NP
    SECS & NP --> MB & O2P
    MB & O2P --> ING
    ING --> OUT
```

---

## 2. Authentication Flow (`ForwardAuth` + `oauth2-proxy` + ProConnect)

```mermaid
sequenceDiagram
    actor User as Browser
    participant Traefik as Traefik v3
    participant O2P as oauth2-proxy (:4180)
    participant PC as ProConnect OIDC
    participant MB as Metabase (:3000)

    alt Public Dashboard Request (/public/*, /api/public/*, static /app/*)
        User->>Traefik: GET /public/dashboard/<uuid>
        Traefik->>MB: Direct proxy (no ForwardAuth middleware)
        MB-->>User: 200 OK (Public Dashboard)
    else Protected Metabase Request (/, /api/*, /admin/*)
        User->>Traefik: GET https://metabase.document-ia.beta.gouv.fr/
        Traefik->>O2P: ForwardAuth GET /
        alt Missing or expired session cookie
            O2P-->>Traefik: 302 Found -> ProConnect (OAUTH2_PROXY_SKIP_PROVIDER_BUTTON=true)
            Traefik-->>User: 302 Found -> ProConnect
            User->>PC: Authenticate via ProConnect
            PC-->>User: 302 /oauth2/callback?code=...
            User->>Traefik: GET /oauth2/callback (oauth2 Ingress, no ForwardAuth)
            Traefik->>O2P: Proxy /oauth2/callback
            O2P->>PC: Exchange code -> ID Token & email domain check
            O2P-->>User: Set-Cookie _oauth2_proxy (HttpOnly, Secure, SameSite=Lax, 8h / refresh disabled) + 302 /
        else Authenticated user with disallowed email domain
            O2P-->>Traefik: 403 Forbidden
            Traefik-->>User: 403 Forbidden (no redirect loop)
        else Valid session cookie & allowed email domain
            O2P-->>Traefik: 202 Accepted (X-Auth-Request-User/Email)
            Traefik->>MB: Proxy GET /
            MB-->>User: 200 OK (or native Metabase 401 on /api/user/current, untouched)
        end
    end
```

### Traefik Resources (`stacks/metabase/ingress.py`)

| Resource | Kind | Purpose |
|---|---|---|
| `docia-tls-options` | `TLSOption` | TLS 1.2+/1.3 ANSSI cipher suites + `sniStrict: true` |
| `docia-security-headers` | `Middleware` | HSTS (1 year, subdomains), `nosniff`, `SAMEORIGIN`, `frame-ancestors 'self'`, strict `Permissions-Policy` & `Referrer-Policy` |
| `docia-strip-auth-headers` | `Middleware` | Defense-in-depth anti-spoofing `Headers` middleware stripping `X-Auth-Request-User`, `X-Auth-Request-Email`, `X-Forwarded-User`, and `X-Forwarded-Email` (`customRequestHeaders` set to `""`) on `docia-metabase-public-ingress` |
| `docia-oauth2-forwardauth` | `Middleware` | Calls `http://oauth2-proxy.docia-metabase.svc.cluster.local:4180/` directly with `trustForwardHeader: true` and forwards `X-Auth-Request-User`, `X-Auth-Request-Email`, `Set-Cookie`. With `OAUTH2_PROXY_UPSTREAMS=static://202` and `OAUTH2_PROXY_SKIP_PROVIDER_BUTTON=true`, returns `202` on a valid session or `302` directly to ProConnect when unauthenticated — native Metabase `401` responses (e.g., `GET /api/user/current` during `/setup` or `/auth/login`) are never intercepted |
| `docia-metabase-ingress` | `Ingress` | Path `/` (`Prefix`) → `metabase:3000`. Applies `security-headers,oauth2-forwardauth`. Carries `cert-manager.io/cluster-issuer` managing TLS secret `docia-shared-metabase-tls` |
| `docia-metabase-oauth2-ingress` | `Ingress` | Path `/oauth2` (`Prefix`) → `oauth2-proxy:4180`. Applies `security-headers` only (no `ForwardAuth`) |
| `docia-metabase-public-ingress` | `Ingress` *(optional)* | Created when `public_dashboards_enabled=true`. Exact `Prefix` routes `/public`, `/api/public`, `/app/assets`, `/app/dist`, `/app/locales`, `/app/img`, `/app/fonts`, `/favicon.ico` → `metabase:3000` with `security-headers,strip-auth-headers` |

> [!NOTE]
> - **Deep-link trade-off (no `Errors(401)` middleware)**: Because Traefik calls `oauth2-proxy` directly at `/` without `Errors(401)` interception, unauthenticated requests to deep links (e.g., `/question/42`) are redirected to `/` after ProConnect sign-in. This trade-off is deliberate to guarantee Metabase's native `401 Unauthorized` responses (e.g., `GET /api/user/current` during `/setup` or `/auth/login`) are never intercepted.
> - **Manual logout & ProConnect `/session/end` limitation**: Operators can sign out manually via `https://metabase.document-ia.beta.gouv.fr/oauth2/sign_out`. Note that `oauth2-proxy` does not inject a dynamic `id_token_hint` into the static `OAUTH2_PROXY_FOOTER` redirect toward ProConnect's `/api/v2/session/end` endpoint (`<proconnect_issuer_url>/session/end`), so ProConnect SSO single-logout may still require confirming sign-out on ProConnect depending on session state.

---

## 3. Least-Privilege Kubernetes Secrets Matrix (`stacks/metabase/secrets.py`)

All secrets are wrapped in `pulumi.Output.secret(...)`, validated fail-closed against cross-workload forbidden key sets, mounted exclusively via `envFrom: secretRef`, and hashed into a non-sensitive SHA-256 annotation (`docia.beta.gouv.fr/secret-checksum`) for deterministic pod rollouts.

| Kubernetes `core.v1.Secret` | Mounted Exclusively By | Allowed Keys | Explicitly Excluded |
|---|---|---|---|
| `docia-metabase-secret` | `metabase` Deployment | `MB_DB_PASS` (from `stacks/postgres_analytics`), `MB_ENCRYPTION_SECRET_KEY` (32-char `random.RandomPassword`, `protect=True`), `MB_SESSION_SECRET_KEY` (32-char `random.RandomPassword`, `protect=True`) | `OAUTH2_PROXY_*` (including `OAUTH2_PROXY_FOOTER`), `PROCONNECT_*`, `DBT_PASSWORD`, `REDIS_URL`, `OPENAI_API_KEY`, `S3_*` |
| `docia-oauth2-proxy-secret` | `oauth2-proxy` Deployment | `OAUTH2_PROXY_CLIENT_ID`, `OAUTH2_PROXY_CLIENT_SECRET`, `OAUTH2_PROXY_COOKIE_SECRET`, `OAUTH2_PROXY_FOOTER` (SSO logout link to `<proconnect_issuer_url>/session/end`) | `MB_DB_PASS`, `MB_ENCRYPTION_SECRET_KEY`, `MB_SESSION_SECRET_KEY`, `DBT_PASSWORD`, `POSTGRESQL_URL` |
| `docia-metabase-registry-pull` | `imagePullSecrets` on both Deployments | `.dockerconfigjson` targeting `BaseStackOutput.registry_endpoint` | N/A |

### Required Pulumi Secrets (`stacks/metabase/Pulumi.shared.yaml`)

> [!CAUTION]
> **Never commit plaintext secrets to Git.** Initialize all 4 secrets using `pulumi config set --secret` inside `nix develop`.

```bash
# Run from document-ia-infra root inside `nix develop`:
pulumi -C stacks/metabase config set metabase:proconnect_client_id "<PROCONNECT_CLIENT_ID>" --stack shared --secret
pulumi -C stacks/metabase config set metabase:proconnect_client_secret "<PROCONNECT_CLIENT_SECRET>" --stack shared --secret
pulumi -C stacks/metabase config set metabase:oauth2_proxy_cookie_secret "$(python3 -c 'import os, base64; print(base64.urlsafe_b64encode(os.urandom(32)).decode())')" --stack shared --secret
pulumi -C stacks/metabase config set metabase:registry_pull_password "<SCW_REGISTRY_SECRET_KEY>" --stack shared --secret
```

---

## 4. PodSecurityAdmission (`SEC-09`) & Network Isolation (`stacks/metabase/network_policies.py`)

- **Namespace PodSecurityAdmission (`SEC-09`)**: `docia-metabase` enforces `pod-security.kubernetes.io/{enforce,audit,warn}: restricted` via shared `PSA_RESTRICTED_LABELS` (`lib/infra_lib/k8s.py`).

| Policy Name | Target Pods | Ingress | Egress |
|---|---|---|---|
| `default-deny-all` | All pods in `docia-metabase` | Deny all | Deny all |
| `allow-coredns-egress` | All pods in `docia-metabase` | — | UDP/TCP `:53` → `kube-system` / `kube-dns` |
| `allow-cert-manager-http01-solver` | `acme.cert-manager.io/http01-solver: "true"` | TCP `:8089` ← `traefik` | — |
| `netpol-metabase` | `app.kubernetes.io/name: metabase` | TCP `:3000` ← `traefik` | **ONLY** `<analytics_db_private_host>/32` TCP `:5432` (**zero Internet egress**) |
| `netpol-oauth2-proxy` | `app.kubernetes.io/name: oauth2-proxy` | TCP `:4180` ← `traefik` | `[]` (delegated to `cnp-oauth2-proxy-egress`) |
| `cnp-oauth2-proxy-egress` (`CiliumNetworkPolicy`, `SEC-13`) | `app.kubernetes.io/name: oauth2-proxy` | — | DNS proxy `kube-dns:53` + TCP `:443` `toFQDNs` strictly to the hostname extracted from `proconnect_issuer_url` (e.g. `auth.agentconnect.gouv.fr`) |

---

## 5. Operational Runbooks

### 5.1. Mirroring OCI Images to `registry-documentia-shared`

Both `metabase` and `oauth2-proxy` images are pinned by immutable `@sha256:` digest in `registry-documentia-shared` (`make preview` / `make up` fail closed if a digest is unset or matches the all-zeros placeholder).

```bash
# 1. Mirror Metabase (linux/amd64) and update stacks/metabase/Pulumi.shared.yaml
make mirror-metabase version=v0.65.7

# 2. Mirror oauth2-proxy (linux/amd64) and update stacks/metabase/Pulumi.shared.yaml
make mirror-oauth2-proxy version=v7.15.5
```

### 5.2. ProConnect Application Configuration

Register the following URLs on the ProConnect partner portal (`https://partenaires.proconnect.gouv.fr/apps`):
- **Redirect URI**: `https://metabase.document-ia.beta.gouv.fr/oauth2/callback`
- **Post-logout Redirect URI**: `https://metabase.document-ia.beta.gouv.fr/oauth2/sign_out`
- **Scopes**: `openid email profile`

### 5.3. OVH DNS Cutover

Point `metabase.document-ia.beta.gouv.fr` to the production Kapsule Load Balancer IP (replacing any previous Serverless Container `CNAME`):
- **Record Type**: `A`
- **Host**: `metabase.document-ia.beta.gouv.fr`
- **Target**: `lb_public_ip` from `make output stack=network env=prod`

### 5.4. Deployment Sequence

> [!WARNING]
> **`MB_ENCRYPTION_SECRET_KEY` continuity on existing Metabase databases**: `stacks/metabase` provisions a new `random.RandomPassword` for `MB_ENCRYPTION_SECRET_KEY`.
> - **Fresh / unused `docia_analytics` database**: no migration needed — Metabase initializes a clean schema with the new key.
> - **Existing Metabase state in `docia_analytics`**: starting the new Metabase pod with a different encryption key will fail decryption on startup (`CrashLoopBackOff`). Before removing the legacy `metabase-encryption-key` resource from `stacks/postgres_analytics`, either retrieve/migrate the existing key (via `pulumi state`), run Metabase's `rotate-encryption-key` command, or reset the Metabase application tables in `public`.

```bash
# 1. Mirror oauth2-proxy image (and metabase if upgrading)
make mirror-oauth2-proxy version=v7.15.5

# 2. Initialize Pulumi secrets (once, see Section 3)
# 3. Preview & deploy stacks/metabase first (Layer 4D, zero SSH) and cut over DNS (Section 5.3)
#    for zero-downtime migration if a legacy Serverless Container previously existed
make preview stack=metabase env=shared
make up stack=metabase env=shared

# 4. Once traffic is served by stacks/metabase, remove legacy Serverless Container from postgres_analytics (if previously deployed)
#    Note: the legacy `metabase-encryption-key` RandomPassword had `protect=True` — unprotect it first:
#    pulumi -C stacks/postgres_analytics state unprotect --stack shared '<URN_of_metabase-encryption-key>'
make up stack=postgres_analytics env=shared
```
