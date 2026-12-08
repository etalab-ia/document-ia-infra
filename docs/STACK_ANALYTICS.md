# Layer 1B — `stacks/analytics` & `stacks/postgres_analytics` (`env=shared`) Technical Reference

This document specifies the architecture, two-stack separation, resource naming convention, security invariants (100% private PostgreSQL 16 with IPAM, dual-stack VPC Network ACLs `/32`, PostgreSQL 16 least-privilege RBAC for `docia_*_analytics`, `dbt`, and `metabase`), Metabase container image mirroring (`skopeo` + `@sha256:`), typed cross-stack contracts, and operational runbooks for **Layer 1B** of **Document IA** on Scaleway.

---

## 1. Two-Stack Architecture & Position in the Stack DAG

Layer 1B is intentionally split into **two singleton stacks** (`env="shared"` strictly enforced on both) to eliminate two-phase `--target` bootstrap hacks, preserve clean `preview`/`up`/`refresh`/`destroy` lifecycles, and minimize blast radius:

1. **`stacks/analytics` (`env=shared`, 100% Scaleway cloud-native, zero SSH)**:
   - Private Network `pn-analytics-documentia-shared` (`172.16.0.0/24`) inside `vpc-documentia-shared`.
   - Managed PostgreSQL 16 `pg-analytics-documentia-shared` (`enable_ipam=True`, zero public IP / zero Load Balancer endpoint, Scaleway Block Storage `sbs_5k` with `encryption_at_rest=True`, 30-day same-region backups in `fr-par`, `protect=True`).
   - Authoritative empty public ACL (`scaleway.databases.Acl(acl_rules=[])`).
   - Dual-stack **VPC Network ACLs** (`scaleway.network.Acl`, `default_policy="drop"`, `protect=True`) on `vpc-documentia-shared`:
     - **IPv4** (`vpc-acl-documentia-shared`): dynamically pinned to the IPAM-allocated `/32` private IP of `pg-analytics-documentia-shared`, with 6 stateless rules (forward `:5432` + return Linux ephemeral ports `32768–65535`) for `staging`, `sandbox`, and `prod` (each boundary CIDR validated as RFC 1918).
     - **IPv6** (`vpc-acl-ipv6-documentia-shared`): `default_policy="drop"`, `rules=[]`.
   - **Security invariant (ADR-009)**: `stacks/analytics` **MUST** be deployed before `stacks/data`, `stacks/cluster`, and `stacks/apps`.

2. **`stacks/postgres_analytics` (`env=shared`, executed through `scripts/with_analytics_tunnel.sh`)**:
   - Connects to Scaleway RDB's default maintenance database `rdb` over TLS (`sslmode="require"`, `superuser=False`) via the `staging` Public Gateway SSH Bastion (`127.0.0.1:15432 -> <analytics_db_ip>:5432`) or directly in intra-VPC CI (`ANALYTICS_DIRECT_CONNECT=1`).
   - Provisions database `docia_analytics` via `postgresql.Database(owner="docia_analytics_admin", protect=True)` so `docia_analytics_admin` is the true `pg_database_owner` (on Scaleway Managed RDB, `scaleway.databases.Database` assigns `_rdb_superadmin` as owner, which silently blocks `GRANT`/`REVOKE` on `docia_analytics` and schema `public`).
   - Explicitly revokes default `PUBLIC` pseudo-role privileges (`privileges=[]`) on both database `docia_analytics` and schema `public`.
   - Provisions 5 isolated schemas (`data_staging`, `data_sandbox`, `data_prod`, `dbt_dev`, `dbt_prod`, `protect=True`) alongside built-in `public`.
   - Provisions 5 least-privilege login roles (`docia_staging_analytics`, `docia_sandbox_analytics`, `docia_prod_analytics`, `dbt`, `metabase`), PostgreSQL 16 `GrantRole` memberships for `ALTER DEFAULT PRIVILEGES`, and strict explicit `Grant` / `DefaultPrivileges`.
   - Verifies that the configured Metabase version tag (in `"ready"` status) and immutable `@sha256:` digest exist in `registry-documentia-shared` (`scaleway.registry.get_image_output` + `get_image_tag_output`), then deploys **Metabase BI** as a Scaleway Serverless Container (`image`, `min_scale=1`, `max_scale=1`, `memory_limit_bytes`, attached to `pn-analytics-documentia-shared`, `https_connections_only=True`, `MB_DB_CONNECTION_URI` enforcing `sslmode=require`) with optional custom domain (`scaleway.containers.Domain`).

```mermaid
flowchart TD
    BASE[["StackReference: organization/base/shared<br/>vpc_id, analytics_subnet_cidr, boundary_subnet_cidrs,<br/>registry_namespace_id, registry_endpoint"]]
    NET_STG[["stacks/network (staging)<br/>pgw_public_ip:61000 (SSH Bastion)"]]

    subgraph S1["Stack 1: stacks/analytics (env=shared — 0 SSH)"]
        PN["PrivateNetwork<br/>pn-analytics-documentia-shared<br/>172.16.0.0/24"]
        PG["PostgreSQL 16 (RDB)<br/>pg-analytics-documentia-shared<br/>enable_ipam=True, sbs_5k, encryption_at_rest=True<br/>backup 30d fr-par, protect=True"]
        PG_ACL["databases.Acl<br/>acl_rules=[]"]
        VPC4["network.Acl IPv4 (drop, protect=True)<br/>6 rules pinned to &lt;db_ip&gt;/32<br/>fwd :5432 / ret 32768-65535"]
        VPC6["network.Acl IPv6 (drop, rules=[], protect=True)"]
        PN --> PG
        PG --> PG_ACL
        PG -. "&lt;analytics_db_ip&gt;/32" .-> VPC4
    end

    BASE --> PN
    BASE --> VPC4
    BASE --> VPC6

    subgraph S2["Stack 2: stacks/postgres_analytics (env=shared — SSH Tunnel)"]
        PG_PROV["postgresql.Provider (database=rdb)<br/>127.0.0.1:15432 / direct<br/>sslmode=require, superuser=False"]
        PG_DB["postgresql.Database<br/>docia_analytics (owner=docia_analytics_admin, protect=True)"]
        SCHEMAS["Schemas (protect=True)<br/>data_staging, data_sandbox, data_prod<br/>dbt_dev, dbt_prod"]
        RBAC["PUBLIC revocations + Roles + GrantRole + Grants + DefaultPrivileges<br/>docia_&lt;env&gt;_analytics | dbt | metabase"]
        REG["Verify Registry Image + Ready Tag + Digest<br/>registry-documentia-shared/metabase@sha256:..."]
        MB["Serverless Container<br/>metabase-documentia-shared<br/>min=1, max=1, port=3000, https_connections_only=True, TLS JDBC"]
        DOM["containers.Domain (optional)<br/>if metabase_custom_domain is set"]
        PG_PROV --> PG_DB
        PG_DB --> SCHEMAS
        PG_DB --> RBAC
        REG --> MB
        RBAC --> MB
        MB -. "optional" .-> DOM
    end

    S1 --> S2
    NET_STG -. "SSH ControlSocket<br/>127.0.0.1:15432 -> &lt;db_ip&gt;:5432" .-> PG_PROV
```

### Resource Naming Convention (`<service>-documentia-<env>`)

| Stack | Pulumi Resource | Logical / Scaleway Name | `protect` |
|---|---|---|---|
| `analytics` | `scaleway.network.PrivateNetwork` | `pn-analytics-documentia-shared` | `True` |
| `analytics` | `random.RandomPassword` | `pg-analytics-admin-pwd-documentia-shared` | `True` |
| `analytics` | `scaleway.databases.Instance` | `pg-analytics-documentia-shared` | `True` |
| `analytics` | `scaleway.databases.Acl` | `pg-analytics-acl-documentia-shared` | `False` |
| `analytics` | `scaleway.network.Acl` (IPv4) | `vpc-acl-documentia-shared` | `True` |
| `analytics` | `scaleway.network.Acl` (IPv6) | `vpc-acl-ipv6-documentia-shared` | `True` |
| `postgres_analytics` | `postgresql.Database` | `pg-analytics-db-documentia-shared` (`docia_analytics`) | `True` |
| `postgres_analytics` | `postgresql.Schema` (x5) | `pg-schema-<schema>-documentia-shared` | `True` |
| `postgres_analytics` | `postgresql.Role` (x5) | `pg-role-<role>-documentia-shared` | `False` |
| `postgres_analytics` | `scaleway.containers.Namespace` | `metabase-ns-documentia-shared` | `False` |
| `postgres_analytics` | `scaleway.containers.Container` | `metabase-documentia-shared` | `False` |
| `postgres_analytics` | `scaleway.containers.Domain` (optional) | `metabase-domain-documentia-shared` | `False` |

---

## 2. Security Architecture

### 2.1 100% Private PostgreSQL 16 (`enable_ipam=True`)
- **Zero public endpoint**: `scaleway.databases.Instance` is configured exclusively with `private_network=InstancePrivateNetworkArgs(pn_id=..., enable_ipam=True)` and **no `load_balancer` block** (and never a static `ip_net`). Scaleway IPAM allocates a private IP in `172.16.0.0/24`, registers VPC cross-PN routing, and publishes `.internal` DNS.
- **Defense-in-depth empty ACL**: `scaleway.databases.Acl(acl_rules=[])` ensures zero public IP allowlist entries exist on the instance.
- **Data protection**: `volume_type="sbs_5k"` (recommended default; `bssd`, `lssd`, `sbs_15k` also supported), `encryption_at_rest=True` (LUKS volume encryption enabled at creation time), `disable_backup=False`, `backup_same_region=True` (`fr-par`), `backup_schedule_frequency=24`, `backup_schedule_retention=30` (minimum 30 days enforced at plan-time), and `protect=True`.

### 2.2 Dual-Stack VPC Network ACLs (`default_policy="drop"`, `/32` Pinning)
- **IPv4 ACL (`vpc-acl-documentia-shared`, `is_ipv6=False`, `default_policy="drop"`)**:
  - For each boundary CIDR in `base.boundary_subnet_cidrs` (`staging`, `sandbox`, `prod`, each validated as strict RFC 1918), generates one stateless forward/return rule pair pinned dynamically to `<analytics_db_ip>/32`:
    - **Forward**: `source=<boundary_cidr>` → `destination=<analytics_db_ip>/32`, `TCP`, `dst_port=5432`, `action="accept"`.
    - **Return**: `source=<analytics_db_ip>/32`, `src_port=5432` → `destination=<boundary_cidr>`, `TCP`, `dst_port=32768-65535`, `action="accept"`.
  - **Threat model (ADR-009)**: Never opens the full `172.16.0.0/24` subnet in return rules. Pinning to `<analytics_db_ip>/32` prevents a compromised Metabase container in `pn-analytics` from spoofing source port `5432` toward `pn-staging`, `pn-sandbox`, or `pn-prod`. Restricting return destination ports to Linux ephemeral range `32768–65535` excludes PostgreSQL (`5432`), Redis (`6379`), Kubelet (`10250`), and Kubernetes NodePorts (`30000–32767`).
- **IPv6 ACL (`vpc-acl-ipv6-documentia-shared`, `is_ipv6=True`, `default_policy="drop"`, `rules=[]`)**:
  - Blocks 100% of inter-Private-Network IPv6 traffic, closing the Scaleway VPC auto-assigned `/64` IPv6 bypass vector.

### 2.3 Strict PostgreSQL 16 Least-Privilege RBAC (`docia_analytics`)

Two explicit `postgresql.Grant` resources revoke all default privileges of the `PUBLIC` pseudo-role (`privileges=[]`) on database `docia_analytics` and schema `public`, preventing implicit `CONNECT`/`TEMPORARY` or `USAGE` inheritance across roles. Table and sequence RW grants use explicit privilege lists (`SELECT, INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER` for tables; `USAGE, SELECT, UPDATE` for sequences) instead of `ALL` to guarantee 0-diff idempotent previews in `pulumi-postgresql`.

| Role | Database | `public` | `data_staging` | `data_sandbox` | `data_prod` | `dbt_dev` | `dbt_prod` |
|---|---|---|---|---|---|---|---|
| `PUBLIC` | **Revoked** (`[]`) | **Revoked** (`[]`) | **None** | **None** | **None** | **None** | **None** |
| `docia_analytics_admin` | Owner (`superuser=False`) | Owner + member of `metabase` | Owner + member of `docia_staging_analytics` | Owner + member of `docia_sandbox_analytics` | Owner + member of `docia_prod_analytics` | Owner + member of `dbt` | Owner + member of `dbt` |
| `docia_staging_analytics` | `CONNECT` | **None** | **RW** (`USAGE, CREATE`, explicit RW tables/seq, `search_path=data_staging`) | **None** | **None** | **None** | **None** |
| `docia_sandbox_analytics` | `CONNECT` | **None** | **None** | **RW** (`USAGE, CREATE`, explicit RW tables/seq, `search_path=data_sandbox`) | **None** | **None** | **None** |
| `docia_prod_analytics` | `CONNECT` | **None** | **None** | **None** | **RW** (`USAGE, CREATE`, explicit RW tables/seq, `search_path=data_prod`) | **None** | **None** |
| `dbt` | `CONNECT, TEMPORARY` | **None** | **RO** (`USAGE`, `SELECT` + `DefaultPrivileges`) | **RO** (`USAGE`, `SELECT` + `DefaultPrivileges`) | **RO** (`USAGE`, `SELECT` + `DefaultPrivileges`) | **RW** (`USAGE, CREATE`, explicit RW tables/seq) | **RW** (`USAGE, CREATE`, explicit RW tables/seq) |
| `metabase` | `CONNECT, TEMPORARY` | **RW** (`USAGE, CREATE`, explicit RW tables/seq) | **None** | **None** | **None** | **None** | **RO** (`USAGE`, `SELECT` + `DefaultPrivileges` owner `dbt`) |

> **PostgreSQL 16 + Managed RDB (`superuser=False`)**: On Scaleway Managed PostgreSQL 16, `scaleway.databases.Database` creates databases owned by `_rdb_superadmin`, which prevents `docia_analytics_admin` (a non-superuser role with `CREATEDB`/`CREATEROLE`) from executing `GRANT`/`REVOKE` on `docia_analytics` and schema `public`. Therefore, `stacks/postgres_analytics` connects to Scaleway's default maintenance database `rdb` and provisions `docia_analytics` via `postgresql.Database(owner="docia_analytics_admin", protect=True)` so `docia_analytics_admin` is the true `pg_database_owner`. It also explicitly provisions `postgresql.GrantRole(role="docia_analytics_admin", grant_role=<owner_role>)` for each `docia_<env>_analytics` role, `dbt`, and `metabase` so `ALTER DEFAULT PRIVILEGES FOR ROLE <owner_role>` and idempotent `REVOKE`/`GRANT` operations on objects created by those roles (such as Metabase/Liquibase tables and sequences in `public`) succeed without superuser privileges.

### 2.4 Dedicated Bastion SSH Key & ControlSocket Tunnel (`scripts/load_env.sh` & `scripts/with_analytics_tunnel.sh`)
- **Isolated project SSH key auto-managed by `nix develop` (`scripts/load_env.sh`)**:
  - On first interactive `nix develop` (when `INFRA_SKIP_VAULT != 1`), `scripts/load_env.sh` offers to generate a dedicated Ed25519 keypair in `.ssh/id_ed25519_docia_bastion` (gitignored via `.ssh/`, auto-enforced `chmod 700`/`600`, completely isolated from the host `~/.ssh`).
  - Immediately after key creation, the shell prints the public key (`.ssh/id_ed25519_docia_bastion.pub`) along with step-by-step instructions to register it in the Scaleway **`DocumentIA`** project (Console: *IAM & API Keys → SSH Keys → Add SSH Key*, or `scw iam ssh-key create`).
  - Exports `DOCIA_BASTION_SSH_KEY="$PROJECT_ROOT/.ssh/id_ed25519_docia_bastion"`. If the key is passphrase-protected and an `ssh-agent` is active (`SSH_AUTH_SOCK`), `load_env.sh` checks its fingerprint (`ssh-keygen -lf` vs `ssh-add -l`) and loads it automatically into the agent (using `--apple-use-keychain` on macOS when available). Keys without a passphrase work directly in `BatchMode=yes` without requiring `ssh-agent`.
- **Automatic tunnel wrapper (`scripts/with_analytics_tunnel.sh`)**:
  - Automatically invoked by `Makefile` for `preview`, `up`, `refresh`, and `destroy` when `stack=postgres_analytics`.
  - Resolves the Bastion SSH key in strict priority order: `ANALYTICS_SSH_KEY_FILE` → `DOCIA_BASTION_SSH_KEY` → `${PROJECT_ROOT}/.ssh/id_ed25519_docia_bastion` (rejecting symlinks or non-regular files) and passes `-i <key> -o IdentitiesOnly=yes` to `ssh`. On tunnel failure, prints a concise hint referencing `${SSH_KEY_FILE}.pub` and Scaleway Console (*IAM & API Keys → SSH Keys*).
  - Dynamically reads `pgw_public_ip` and `pgw_bastion_host_key` from `stacks/network` (`${ANALYTICS_BASTION_ENV:-staging}`) and `analytics_db_private_host` / `analytics_db_port` from `stacks/analytics` (`${ANALYTICS_ENV:-shared}`), strictly validating IPv4 format, RFC 1918 private range for `analytics_db_private_host`, SSH host key format (`<algo> <base64>`), and TCP port ranges before invoking `ssh`.
  - Creates an ephemeral `chmod 700` socket directory under `umask 077` (`/tmp/docia-tun.XXXXXX/s`, 25 bytes — safely below macOS `UNIX_PATH_MAX = 104`), enforces **fail-closed `StrictHostKeyChecking=yes`** (zero `accept-new` / zero TOFU) using an ephemeral `chmod 600` `${SOCK_DIR}/ssh_known_hosts` auto-pinned in Pulumi S3 state by `BastionHostKey` (`pgw_bastion_host_key`, overridable via `ANALYTICS_BASTION_HOST_KEY`) or an existing non-empty `ANALYTICS_SSH_KNOWN_HOSTS_FILE` (symlinks rejected, never modifying `~/.ssh/known_hosts`), binds explicitly to `127.0.0.1:${ANALYTICS_TUNNEL_PORT:-15432}` with `-o ExitOnForwardFailure=yes -o BatchMode=yes -o ControlPersist=no -o StrictHostKeyChecking=yes -o UserKnownHostsFile=... -- bastion@<ip>`, and guarantees teardown via `trap cleanup EXIT` + `INT`/`TERM` signal traps.
  - Set `ANALYTICS_DIRECT_CONNECT=1` on intra-VPC CI runners to bypass the SSH tunnel and connect directly to `<analytics_db_ip>:5432`.
- **Interactive IDE / `psql` tunnel helper (`scripts/dbAnalyticsConnection.sh`)**:
  - Usage: `scripts/dbAnalyticsConnection.sh [admin|dbt|metabase|staging|sandbox|prod]` (defaults to `admin`).
  - Shares the same SSH key, IPv4/RFC 1918, port, and `known_hosts` validation helpers (`scripts/lib/analytics_ssh_common.sh`) as `scripts/with_analytics_tunnel.sh`.
  - Opens a foreground SSH tunnel on `127.0.0.1:${ANALYTICS_TUNNEL_PORT:-15432}` (`sslmode=require`), prints connection metadata (`Host`, `Port`, `Database`, `User`, `SSL Mode`), and copies the role password to the local clipboard (`pbcopy`/`wl-copy`/`xclip`) via `stdin` without ever printing it to `stdout`/`stderr` (set `NO_CLIPBOARD=1` to skip clipboard copy).

### 2.5 Metabase Serverless Container Hardening
- Uses non-deprecated Scaleway Container attributes: `image` (immutable `@sha256:` reference), `memory_limit_bytes` (`metabase_memory_limit * 1_000_000` in decimal MB to match the Scaleway API and avoid state drift, configurable in `{2048, 3072, 4096, 8192}` MB), `cpu_limit` (`metabase_memory_limit // 2`, enforcing a 1:2 mvCPU/MB ratio within Scaleway's `[cpu, 4 * cpu]` constraint), `https_connections_only=True`, and `public_endpoint` (no `deploy`, `registry_image`, `memory_limit`, `http_option`, or `domain_name`).
- Attached exclusively to `pn-analytics-documentia-shared` (`private_network_id`), `min_scale=1`, `max_scale=1`, `port=3000`, `privacy="public"`.
- **Mandatory TLS to PostgreSQL**: configured via `MB_DB_CONNECTION_URI=jdbc:postgresql://<analytics_db_ip>:<port>/<db>?sslmode=require` with `MB_DB_USER=metabase` in `environment_variables`, while `MB_DB_PASS` and `MB_ENCRYPTION_SECRET_KEY` are passed exclusively via `secret_environment_variables` and never exported in `stack_data`.
- Hardened non-secret env vars: `MB_ANON_TRACKING_ENABLED=false`, `MB_PASSWORD_COMPLEXITY=strong`, `MB_PASSWORD_LENGTH=12`.
- **Immutable image verification**: `stacks/postgres_analytics` rejects uninitialized placeholder digests (`sha256:000...000`) up-front, queries `scaleway.registry.get_image_output` and `scaleway.registry.get_image_tag_output` against `registry-documentia-shared`, and rejects missing images, non-`"ready"` tags, mutable tags (`:latest`), non-Scaleway registries (`^rg\.[a-z0-9-]+\.scw\.cloud/...`), or digest mismatches.

---

## 3. Configuration & Mirroring Metabase Image

### 3.1 Configuration Matrices

**`stacks/analytics/Pulumi.shared.yaml`**:

| Key (`analytics:*`) | Default | Constraints |
|---|---|---|
| `base_env` | `"shared"` | Valid slug |
| `node_type` | `"DB-DEV-M"` | `^DB-(DEV\|PRO2\|GP\|PLAY2)-[A-Z0-9]+$` |
| `is_ha_cluster` | `"false"` | Boolean |
| `volume_type` | `"sbs_5k"` | `sbs_5k` (recommended default), `sbs_15k`, `lssd`, `bssd` (legacy compat) |
| `volume_size_in_gb` | `"20"` | Integer `5..10000` |
| `encryption_at_rest` | `"true"` | Boolean (immutable after creation without migration) |
| `backup_schedule_retention` | `"30"` | Integer `>= 30` (days) |

**`stacks/postgres_analytics/Pulumi.shared.yaml`**:

| Key (`postgres_analytics:*`) | Default | Constraints |
|---|---|---|
| `base_env` | `"shared"` | Valid slug |
| `analytics_env` | `"shared"` | Valid slug |
| `metabase_version` | `"v0.65.7"` | Semantic version tag (no `:latest`) |
| `metabase_image_digest` | *(placeholder until `make mirror-metabase`)* | Strict `^sha256:[0-9a-f]{64}$` (non-zero) matching ready registry tag |
| `metabase_memory_limit` | `"2048"` | Allowed values: `2048`, `3072`, `4096`, `8192` (decimal MB, converted to `memory_limit_bytes = metabase_memory_limit * 1_000_000` and `cpu_limit = metabase_memory_limit // 2`) |
| `metabase_custom_domain` | *(omitted — uses native Scaleway `public_endpoint`)* | Optional strict FQDN (e.g. `metabase.docia.beta.gouv.fr`) |

### 3.2 Mirroring Metabase Image {#mirroring-metabase-image}

Scaleway Serverless Containers run on **`linux/amd64`** and pull Metabase from the private registry `registry-documentia-shared` using an immutable `@sha256:` digest. Mirroring requires **no local Docker daemon** (`skopeo` is provided by `nix develop`):

```bash
# Inside `nix develop`, mirror the desired Metabase release (linux/amd64) into registry-documentia-shared
# and automatically update metabase_version + metabase_image_digest in stacks/postgres_analytics/Pulumi.shared.yaml:
make mirror-metabase version=v0.65.7
```

`scripts/mirror_metabase.sh`:
1. Validates the version format (rejecting `:latest` or malformed tags).
2. Reads `registry_endpoint` dynamically from `stacks/base` (`shared`) and enforces strict Scaleway registry hostname validation (`^rg\.[a-z0-9-]+\.scw\.cloud/[a-z0-9][a-z0-9._-]*$`).
3. Writes an ephemeral `chmod 600` OCI `auth.json` under `umask 077` from `env.SCW_SECRET_KEY` (never exposing the secret in process arguments / `ps`), cleaned up via `trap cleanup EXIT` with `INT`/`TERM` exit-code preservation.
4. Runs `skopeo copy --override-os linux --override-arch amd64 --dest-authfile ... --digestfile ...` from `docker://docker.io/metabase/metabase:<version>` to `docker://<registry_endpoint>/metabase:<version>`.
5. Selects/creates the `shared` stack (`pulumi stack select shared --create`) and updates `postgres_analytics:metabase_version` and `postgres_analytics:metabase_image_digest` in `stacks/postgres_analytics/Pulumi.shared.yaml` (commit the updated YAML to Git to pin the digest).

### 3.3 Custom Domain Activation (Optional)

By default, `postgres_analytics:metabase_custom_domain` is omitted and Metabase is served over Scaleway's native managed HTTPS `public_endpoint` (`https://<metabase_cname_target>`). To bind a custom domain once the OVH `CNAME` record pointing to `metabase_cname_target` is live:

```bash
pulumi -C stacks/postgres_analytics config set --stack shared \
  postgres_analytics:metabase_custom_domain metabase.example.gouv.fr
make up stack=postgres_analytics env=shared
```

---

## 4. Typed Cross-Stack Contracts

- **`stacks/analytics/outputs.py`**:
  - `get_analytics_stack_output(env="shared") -> pulumi.Output[AnalyticsStackOutput]` (`analytics_private_network_id`, `analytics_subnet_cidr`, `analytics_instance_id`, `analytics_db_private_host`, `analytics_db_port`, `analytics_db_name`, `analytics_db_admin_user`).
  - `get_analytics_stack_secrets(env="shared") -> pulumi.Output[AnalyticsStackSecrets]` (`analytics_db_admin_password`).
- **`stacks/postgres_analytics/outputs.py`**:
  - `get_postgres_analytics_stack_output(env="shared") -> pulumi.Output[PostgresAnalyticsStackOutput]` (`analytics_db_private_host`, `analytics_db_port`, `analytics_db_name`, `metabase_cname_target`, `metabase_url`, `metabase_db_user`, `dbt_db_user`, `dbt_schemas`, `env_schemas`).
  - `get_postgres_analytics_stack_secrets(env="shared") -> pulumi.Output[PostgresAnalyticsStackSecrets]` (`metabase_db_password`, `dbt_db_password`, `env_db_passwords`).

---

## 5. Deployment & Live Stage Gate Smoke-Test Runbook

```bash
# 1. Offline checks & secret scanning
make check
make gitleaks

# 2. Deploy Stack 1 (Scaleway infra + VPC ACLs — zero SSH)
make preview stack=analytics env=shared
make up stack=analytics env=shared

# 3. Mirror Metabase linux/amd64 image & pin digest in Pulumi.shared.yaml
make mirror-metabase version=v0.65.7

# 4. Deploy Stack 2 (SQL schemas/RBAC + Metabase — automatic SSH tunnel)
make preview stack=postgres_analytics env=shared
make up stack=postgres_analytics env=shared
```

Verify each Stage Gate criterion before deploying Layer 2 (`stacks/data`) / Layer 3 (`stacks/cluster`):

1. **Private PostgreSQL 16**: `scw rdb instance get <analytics_instance_id> region=fr-par` confirms **zero public IP / zero load balancer endpoint** and an IPAM private IP in `172.16.0.0/24` matching `analytics_db_private_host`.
2. **VPC Network ACLs**: Confirm IPv4 ACL (`default_policy=drop`, 6 rules pinned to `<analytics_db_ip>/32`, return ports `32768–65535`) and IPv6 ACL (`default_policy=drop`, 0 rules).
3. **RBAC Isolation via Bastion (`psql`)**:
   - `docia_staging_analytics`: `CREATE TABLE data_staging._smoke(id int); DROP TABLE data_staging._smoke;` → **OK**; `CREATE TABLE data_prod._smoke(id int);` → **`permission denied`**; `CREATE TABLE dbt_prod._smoke(id int);` → **`permission denied`**; `SELECT` / `CREATE` in `public` → **`permission denied`**.
   - `dbt`: `CREATE TABLE dbt_dev._smoke(id int); DROP TABLE dbt_dev._smoke;` → **OK**; `CREATE TABLE dbt_prod._smoke(id int); DROP TABLE dbt_prod._smoke;` → **OK**; `CREATE TEMP TABLE _t(id int);` → **OK**; `SELECT` on `data_staging` → **OK**; `CREATE TABLE data_staging._smoke(id int);` → **`permission denied`**.
   - `metabase`: `CREATE TABLE public._smoke(id int); DROP TABLE public._smoke;` → **OK**; `SELECT` on `dbt_prod` → **OK**; `CREATE TABLE dbt_prod._smoke(id int);` → **`permission denied`**; `SELECT` on `dbt_dev` or `data_staging` → **`permission denied`**.
4. **Metabase Health**: `curl -fsS "$(pulumi -C stacks/postgres_analytics stack output stack_data --stack shared --json | jq -r '.metabase_url')/api/health"` → `{"status":"ok"}`.
5. **Zero Orphan SSH Process / Socket**: Confirm `pgrep -f docia-tun` is empty and no `/tmp/docia-tun.*` directory remains.
6. **Idempotence (0 diff)**: Re-run `make preview stack=analytics env=shared` and `make preview stack=postgres_analytics env=shared` → **0 diff**.
