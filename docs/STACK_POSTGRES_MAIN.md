# Layer 2B — `stacks/postgres_main` (`staging`, `sandbox`, `prod`) Technical Reference

This document specifies the architecture, PostgreSQL 16 RBAC design, SSH Bastion tunneling mechanics, typed cross-stack contract, and operational runbooks for **`stacks/postgres_main`**, the **Layer 2B** per-environment Main PostgreSQL RBAC Pulumi stack of **Document IA**.

---

## 1. Purpose & Position in the Stack DAG

`stacks/postgres_main` mirrors the Layer 1B split (`stacks/analytics` + `stacks/postgres_analytics`) for the per-environment Main PostgreSQL 16 database (`document_ia`, provisioned by Layer 2 `stacks/data`):

- **Why a separate Layer 2B stack?**
  1. **Zero `--target` bootstrap**: `stacks/data` stays 100 % Scaleway API (zero SSH dependency) so `pg-main-documentia-<env>` is provisioned cleanly and exports `pg_main_private_host`.
  2. **Universal break-glass Bastion preservation (`SEC-03`)**: Across all environments (`staging`, `sandbox`, `prod`), `bastion_enabled=False` by default. Keeping SQL RBAC isolated in `stacks/postgres_main` means routine `stacks/data` updates (S3, Redis, RDB sizing) never require opening any Bastion. `stacks/postgres_main` only needs to run **once per environment** (plus any future schema RBAC changes).
  3. **PostgreSQL 16 table-ownership boundary & `SEC-05` least privilege**: Both `docia_<env>_api` (`permission="all"`) and `docia_<env>_worker` (`permission="readwrite"`) run with `is_admin=False` on Scaleway Managed PostgreSQL 16 (zero `rdb` admin privileges), and `scaleway.databases.Privilege` applies only to objects existing at provisioning time. When `document-ia-api` creates tables via Alembic (`event_store`, `organization`, `api_key`, `webhook`) as `docia_<env>_api`, `docia_<env>_worker` (used by `document-ia-worker`, `remove-ppi`, and `replicate-analytics`) would receive `permission denied for table ...` unless explicit `GRANT` (tightening to strict DML without `TRUNCATE`) and `ALTER DEFAULT PRIVILEGES FOR ROLE docia_<env>_api` are applied by `stacks/postgres_main`.

```mermaid
flowchart LR
    DATA[["StackReference: stacks/data (&lt;env&gt;)<br/>pg_main_private_host, pg_main_port, pg_main_db_name,<br/>pg_main_api_user, pg_main_worker_user<br/>secret: pg_main_api_password"]]
    TUN["scripts/with_main_db_tunnel.sh<br/>SSH ControlSocket via Bastion<br/>127.0.0.1:15433 -> pg_main_private_host:5432<br/>(or MAIN_DB_DIRECT_CONNECT=1 in-VPC)"]
    PROV["postgresql.Provider<br/>user=docia_&lt;env&gt;_api · sslmode=require<br/>superuser=False · max_connections=1 · PG 16"]

    subgraph RBAC["Declarative SQL RBAC (serialized via depends_on)"]
        DP_T["DefaultPrivileges (tables)<br/>owner=api -> worker: SELECT, INSERT, UPDATE, DELETE"]
        DP_S["DefaultPrivileges (sequences)<br/>owner=api -> worker: USAGE, SELECT, UPDATE"]
        GR_T["Grant (existing tables)<br/>worker: SELECT, INSERT, UPDATE, DELETE"]
        GR_S["Grant (existing sequences)<br/>worker: USAGE, SELECT, UPDATE"]
        DP_T --> DP_S --> GR_T --> GR_S
    end

    OUT[["Export stack_data: PostgresMainStackOutput<br/>(env, database_name, schema_name, api_role, worker_role)"]]

    DATA --> TUN --> PROV --> DP_T
    GR_S --> OUT
```

### Deployment Order (Updated Stack DAG)
1. **Layer 0** : `stacks/base` (`shared`)
2. **Layer 1A** : `stacks/network` (`staging` | `sandbox` | `prod`)
3. **Layer 1B-1** : `stacks/analytics` (`shared`, 0 SSH)
4. **Layer 1B-2** : `stacks/postgres_analytics` (`shared`, SSH via Bastion)
5. **Layer 1C** : `stacks/observability` (`shared`, 0 SSH)
6. **Layer 2** : `stacks/data` (`staging` | `sandbox` | `prod`, 0 SSH)
7. **Layer 2B** : **`stacks/postgres_main`** (`staging` | `sandbox` | `prod`, SSH via Bastion) ← *this stack*
8. **Layer 3A** : `stacks/cluster` (`staging` | `sandbox` | `prod`, Scaleway API `:443` + ACL `SEC-04`)
9. **Layer 3B** : `stacks/cluster_addons` (`staging` | `sandbox` | `prod`, K8s API `:6443` / ARC CI)
10. **Layer 4** : `stacks/apps` (`staging` | `sandbox` | `prod`, K8s API `:6443` / ARC CI)

> [!NOTE]
> `stacks/postgres_main` can be executed **before** `stacks/apps` (so `DefaultPrivileges` are already active before the very first Alembic migration runs) **and** is safely re-runnable **after** `stacks/apps` (so `postgresql.Grant` also covers any pre-existing tables created earlier).
>
> **Initial benign diff before the first Alembic migration:** If `stacks/postgres_main` is deployed when `0` tables exist in `public`, subsequent `make refresh` / `make preview` runs may report a benign diff on `postgresql.Grant` (`[] -> [SELECT, INSERT, UPDATE, DELETE]`) until the first table is created (native `terraform-provider-postgresql` behavior when scanning an empty schema). Once Alembic creates the first tables, the stack converges permanently to `0` diff.

---

## 2. Security Invariants & Plan-Time Guardrails

- **Connects as table owner (`docia_<env>_api`)**: Uses `DataStackSecrets.pg_main_api_password` over `sslmode="require"` with `superuser=False` and `max_connections=1`, directly owning Alembic objects without needing `SUPERUSER` or `GrantRole`.
- **Serialized DDL execution**: All SQL resources are chained sequentially via `depends_on` (`[grant_schema ->] default_privileges_tables -> default_privileges_sequences -> grant_tables -> grant_sequences`) on a single-connection provider (`max_connections=1`), eliminating PostgreSQL 16 `pq: tuple concurrently updated` catalog contention (`pg_default_acl` / `pg_class`).
- **Fail-closed validation**:
  - Rejects `env == "shared"` and invalid DNS-1123 slugs (max 19 characters so all resource names stay `<= 63` characters).
  - Validates `schema_name`, `pg_main_db_name`, `pg_main_api_user`, and `pg_main_worker_user` as safe SQL identifiers (`^[a-z][a-z0-9_]{0,62}$`), and enforces `pg_main_api_user != pg_main_worker_user`.
  - Validates `pg_main_private_host` (strict RFC 1918 IPv4), `pg_main_port` (`1..65535`, accepting Protobuf integral `float` from `StackReference`), and non-empty masked `pg_main_api_password` (preserving exact whitespace without `.strip()`).
- **Least-privilege worker grants & custom schema `USAGE`**:
  - Grants strictly DML (`SELECT`, `INSERT`, `UPDATE`, `DELETE`) on tables and `USAGE`, `SELECT`, `UPDATE` on sequences — zero DDL (`CREATE`, `DROP`, `TRUNCATE`, `ALTER`).
  - When a custom schema (`postgres_main:schema_name != "public"`) is configured, the stack also creates a `postgresql.Grant(object_type="schema", privileges=["USAGE"])` for `docia_<env>_worker` at the head of the `depends_on` chain (since PostgreSQL 16 does not grant `USAGE` to `PUBLIC` on custom schemas). For `"public"`, this schema-level grant is intentionally **not** created because `docia_<env>_api` does not own `public` on Scaleway Managed RDB and `PUBLIC` already has `USAGE` by default.
- **Hardened fail-closed SSH tunnel (`scripts/with_main_db_tunnel.sh`)**: Identical security model to `scripts/with_analytics_tunnel.sh` (`umask 077`, `chmod 700` ControlSocket dir, `trap EXIT INT TERM`, `.ssh/id_ed25519_docia_bastion`, RFC 1918 validation). Enforces **`StrictHostKeyChecking=yes`** (zero `accept-new` / zero TOFU) using stateless host key pinning auto-captured in Pulumi S3 state by `stacks/network` (`BastionHostKey` → `stack_data.pgw_bastion_host_key`, overridable via `MAIN_DB_BASTION_HOST_KEY`) or an existing non-empty `MAIN_DB_SSH_KNOWN_HOSTS_FILE` (strictly decoupled from `ANALYTICS_SSH_KNOWN_HOSTS_FILE`, symlinks rejected). Supports `MAIN_DB_DIRECT_CONNECT=1` for private in-VPC CI runners.

---

## 3. Typed Output Contract (`stacks/postgres_main/outputs.py`)

Exports strictly non-sensitive `stack_data` (zero `stack_secrets`):

```python
class PostgresMainStackOutput(TypedDict):
    env: str            # "staging" | "sandbox" | "prod"
    database_name: str  # "document_ia"
    schema_name: str    # "public"
    api_role: str       # "docia_<env>_api"
    worker_role: str    # "docia_<env>_worker"
```

---

## 4. Operational Runbooks

> [!IMPORTANT]
> **Re-syncing after `scaleway.databases.Privilege` changes on an already deployed environment:**
> Whenever `scaleway.databases.Privilege` is modified in `stacks/data` on an existing environment (for example, migrating `docia_<env>_worker` to `permission="readwrite"`), the Scaleway `readwrite` preset can re-introduce the `TRUNCATE` privilege out-of-band on existing tables. Always run:
> ```bash
> make refresh stack=postgres_main env=<env> && make up stack=postgres_main env=<env>
> ```
> so Pulumi detects the out-of-band drift and revokes `TRUNCATE` immediately.

### 4.1 Automated CI/CD Deployment (Recommended — Zero Bastion)
In CI/CD, `stacks/postgres_main` executes on the environment's private in-VPC ARC runner (`docia-arc-<env>`) with `MAIN_DB_DIRECT_CONNECT=1`, bypassing SSH completely without ever enabling any Bastion.

### 4.2 Local Operator Break-Glass Deployment (`staging` / `sandbox` / `prod` — SEC-03)
Across **all environments** (`staging`, `sandbox`, `prod`), the Public Gateway SSH Bastion is disabled by default (`bastion_enabled=false`). If you run `make up stack=postgres_main env=<env>` while the Bastion is closed, `scripts/with_main_db_tunnel.sh` fails fast and prints the exact copy-paste commands:
1. Temporarily enable the `<env>` Bastion restricted to your public IPv4 `/32` in `stacks/network`:
   ```bash
   MY_IP="$(curl -4 -fsS https://ifconfig.me)" && \
     pulumi -C stacks/network config set --stack <env> network:bastion_enabled true && \
     pulumi -C stacks/network config set --stack <env> --path 'network:bastion_allowed_ips[0]' "${MY_IP}/32" && \
     make up stack=network env=<env>
   ```
2. Apply `stacks/postgres_main` on `<env>`:
   ```bash
   make up stack=postgres_main env=<env>
   ```
3. Immediately disable the `<env>` Bastion and clean local config (never commit `Pulumi.<env>.yaml`):
   ```bash
   pulumi -C stacks/network config set --stack <env> network:bastion_enabled false && \
     pulumi -C stacks/network config rm --stack <env> network:bastion_allowed_ips && \
     make up stack=network env=<env>
   ```
