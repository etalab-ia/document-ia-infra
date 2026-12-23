# Layer 2 — `stacks/data` (`staging`, `sandbox`, `prod`) Technical Reference

This document specifies the architecture, security invariants, GDPR retention controls, typed cross-stack contracts, and operational runbooks for **`stacks/data`**, the **Layer 2** per-environment data services Pulumi stack of **Document IA** on Scaleway.

---

## 1. Scope, Topology Support & Position in the Stack DAG

`stacks/data` is **always instantiated per environment** (`staging`, `sandbox`, `prod`) in both **Topology A** (3 symmetric clusters) and **Topology B** (shared `non-prod` + dedicated `prod`), strictly rejecting `env="shared"`.

It provisions **100% isolated data services per environment** inside the single Scaleway Project (`DocumentIA`, region `fr-par`, zone `fr-par-1`):

1. **Private S3 Documents Bucket** (`documents-documentia-<env>`): `scaleway.object.Bucket` + `scaleway.object.BucketAcl` (`acl="private"`) + `S3BucketServerSideEncryption` (`lib/infra_lib/s3_sse.py`, SigV4 `PutBucketEncryption` **`SSE-ONE` / `SSE-S3` `AES256`** default server-side encryption at rest, bypassing the `aws-sdk-go-v2` checksum `SignatureDoesNotMatch` bug in `pulumiverse-scaleway@1.62.1`) with **7-day GDPR object expiration** and **1-day incomplete multipart upload abort**, protected by a strict per-bucket **`scaleway.object.BucketPolicy`** evaluated in intersection (**IAM Policy ∩ BucketPolicy**) with a DINUM org-managed IAM Application (`s3-app-documentia-<env>`) holding a minimal object-level IAM Policy on `DocumentIA` (never `ObjectStorageFullAccess`). **Zero `scaleway.iam.*` resources** are created by Pulumi.
2. **100% Private Main PostgreSQL 16** (`pg-main-documentia-<env>`): attached exclusively to the environment's `PrivateNetwork` (`enable_ipam=True`), empty public ACL (`acl_rules=[]`), `sbs_5k` storage with `encryption_at_rest=True`, same-region backups (`fr-par`) capped at **7 days** (GDPR-aligned with `EVENT_STORE_PPI_RETENTION_DAYS=7`), HA 2-node cluster + `protect=True` in `prod`, **2 databases** (`document_ia` and `document_ia_evals`), and **4 distinct roles** (`docia_<env>_admin` kept internal to encrypted state; and the 3 `is_admin=False` application roles `docia_<env>_api`, `docia_<env>_worker`, and `docia_<env>_evals` exported in encrypted `stack_secrets` for Kubernetes pods).
3. **100% Private Managed Redis 8.6.6 (`>= 7.0`)** (`redis-documentia-<env>`): attached exclusively to the environment's `PrivateNetwork` (zero public endpoint, zero public ACLs), **`tls_enabled=True`** (CA certificate PEM exported in `stack_secrets` for apps and KEDA), **`maxmemory-policy=noeviction`** enforced at plan-time, Standalone (`cluster_size=1`) in `staging`/`sandbox` and **HA Primary+Standby (`cluster_size=2`)** in `prod`.

- **Upstream dependencies**:
  - `stacks/network` (`network_env`, defaults to `ctx.env` in Topology A or `"non-prod"` in Topology B) $\rightarrow$ `private_network_id`.
  - `stacks/postgres_analytics` (`postgres_analytics_env="shared"`) $\rightarrow$ `analytics_db_private_host`, `analytics_db_port`, `analytics_db_name`, `env_schemas[ctx.env]` (`schema_name`, `db_user`).
- **Downstream consumers**: `stacks/apps` (`staging`, `sandbox`, `prod`).

```mermaid
flowchart LR
    REF_NET[["StackReference: stacks/network (network_env)<br/>-> private_network_id"]]
    REF_ANA[["StackReference: stacks/postgres_analytics (shared)<br/>-> analytics_db_*, env_schemas[env]"]]
    CFG[["Pulumi.&lt;env&gt;.yaml (Encrypted Secrets)<br/>s3_iam_application_id, s3_access_key, s3_secret_key"]]

    subgraph S3["1. S3 Documents (Zero scaleway.iam.* · SSE-S3 · RGPD 7d)"]
        BKT["scaleway.object.Bucket<br/>documents-documentia-&lt;env&gt;<br/>expiration=7d, multipart=1d, protect=prod"]
        ACL["scaleway.object.BucketAcl<br/>acl='private', protect=True (ALL envs)"]
        SSE["S3BucketServerSideEncryption (lib/infra_lib/s3_sse.py)<br/>SSE-ONE / SSE-S3 (AES256), protect=True (ALL envs)"]
        POL["scaleway.object.BucketPolicy<br/>Version 2023-04-17 · Principal SCW application_id<br/>5 S3 actions · protect=True (ALL envs)"]
        BKT --> ACL & SSE
        ACL & SSE --> POL
        CFG --> POL
    end

    subgraph PG["2. Main PostgreSQL 16 (100% Private · RGPD 7d)"]
        PG_PWD["4x RandomPassword (32c URL-safe)<br/>admin (state only), api, worker, evals"]
        PG_INST["scaleway.databases.Instance<br/>pg-main-documentia-&lt;env&gt; (enable_ipam=True, sbs_5k)<br/>encryption_at_rest=True, retention=7d, HA+protect=prod"]
        PG_ACL["scaleway.databases.Acl<br/>acl_rules=[] (Zero Public IP, protect=True ALL envs)"]
        PG_DB["2x scaleway.databases.Database<br/>document_ia · document_ia_evals (protect=prod)"]
        PG_USRS["3x databases.User (is_admin=False) + 3x databases.Privilege<br/>api: all (document_ia) · worker: readwrite · evals: all (document_ia_evals)"]
        REF_NET & PG_PWD --> PG_INST
        PG_INST --> PG_ACL & PG_DB & PG_USRS
        PG_DB --> PG_USRS
    end

    subgraph REDIS["3. Managed Redis 8.6.6 (100% Private · TLS · noeviction)"]
        R_PWD["RandomPassword (32c URL-safe)<br/>protect=prod"]
        R_CL["scaleway.redis.Cluster<br/>redis-documentia-&lt;env&gt; (v8.6.6, TLS=True)<br/>maxmemory-policy=noeviction · size=1 / 2 (HA prod)"]
        REF_NET & R_PWD --> R_CL
    end

    ACL & SSE & POL & PG_ACL & PG_USRS & R_CL & REF_ANA --> OUT[["Export: DataStackOutput<br/>(stack_data — 22 non-sensitive keys)"]]
    CFG & PG_PWD & PG_INST & R_PWD & R_CL --> OUT_SEC[["Export: DataStackSecrets<br/>(stack_secrets — 10 encrypted keys)"]]
```

---

## 2. Security Architecture & Plan-Time Guardrails

### 2.1 S3 Per-Bucket Isolation (`IAM Policy ∩ BucketPolicy`, DINUM Governance)

All environments (`staging`, `sandbox`, `prod`) and the Pulumi S3 state bucket coexist inside the single Scaleway project **`DocumentIA`**. On Scaleway Object Storage (verified live), access authorization is evaluated as the **intersection of IAM Policy and BucketPolicy (`IAM Policy ∩ BucketPolicy`)**: a request targeting a bucket with an attached `BucketPolicy` succeeds only when **both** the caller's IAM Policy **and** the bucket's `BucketPolicy` authorize the action.

`stacks/data` enforces per-bucket cross-environment isolation through three complementary invariants:

1. **Zero `scaleway.iam.*` resources in Pulumi (Pre-created DINUM IAM Applications + Minimal Object-Level IAM Policy)**: Under DINUM Organization governance, Pulumi operators do not hold organization-level `IAMManager` rights. The DINUM organization administrator pre-creates one IAM Application per environment (`s3-app-documentia-{staging,sandbox,prod}`) with an API key configured with **Preferred Project for Object Storage = `DocumentIA`** and a **minimal object-level IAM Policy** scoped to project `DocumentIA`:
   - **Granted permission sets**: **`ObjectStorageObjectsRead`**, **`ObjectStorageObjectsWrite`**, **`ObjectStorageObjectsDelete`** (plus **`ObjectStorageBucketsRead`** if required for `ListBucket`).
   - **Strictly prohibited**: **`ObjectStorageFullAccess`** must **never** be attached (it would grant bucket administration actions such as `PutBucketPolicy`, `DeleteBucketPolicy`, `CreateBucket`, and `DeleteBucket`, allowing a compromised workload to remove or rewrite bucket policies).
   - All other Scaleway services (RDB, Redis, Kapsule, Secret Manager, Registry) remain denied by default.
2. **Explicit per-bucket `scaleway.object.BucketPolicy`** on `documents-documentia-<env>` (cross-environment isolation):
   - Uses Scaleway's native bucket policy format (`Version: "2023-04-17"`, `Principal: {"SCW": ["application_id:<uuid>"]}`, bare bucket resource names `["<bucket>", "<bucket>/*"]` without `arn:`, plus a conditioned `DenyInsecureTransport` statement denying requests where `aws:SecureTransport == "false"` (`SEC-13`), zero unconditioned `Deny`).
   - Grants **strictly 5 S3 actions**: `s3:ListBucket`, `s3:GetObject`, `s3:PutObject`, `s3:DeleteObject`, `s3:AbortMultipartUpload`.
   - **Cross-environment isolation (`staging` / `sandbox` / `prod`)**: Because every `documents-documentia-<env>` bucket attaches its own `BucketPolicy` matching exclusively its environment's `application_id:<uuid>`, Scaleway's `IAM Policy ∩ BucketPolicy` evaluation strictly blocks any cross-environment access (`403 AccessDenied`).
   - **Deliberate operator read-lock (PII protection)**: Under Scaleway Object Storage's native policy model (`Version: "2023-04-17"`), attaching a single `Allow` statement targeting `application_id:<uuid>` (with no second human/operator `Allow` statement, complemented only by `DenyInsecureTransport`) **deliberately locks out bucket content reads even for human operators in the Scaleway Console** — protecting uploaded citizen documents (PII) — while operators retain only break-glass administrative capability to manage the policy itself (`DeleteBucketPolicy` / `PutBucketPolicy`).
   - All three DINUM S3 config values (`s3_iam_application_id`, `s3_access_key`, `s3_secret_key`) are stored **encrypted via `pulumi config set --secret`** in `stacks/data/Pulumi.<env>.yaml` (zero plaintext DINUM UUIDs or keys in public Git) and validated at plan-time with redacted error messages (never echoing secret values).
   - `scaleway.object.BucketAcl(acl="private", project_id=project_id)` is used instead of the deprecated `Bucket.acl` attribute, `S3BucketServerSideEncryption` (`lib/infra_lib/s3_sse.py`, autonomous Python stdlib dynamic provider using AWS SigV4 `PutBucketEncryption` without CRC32 checksum headers to work around the `aws-sdk-go-v2` `SignatureDoesNotMatch` bug in `pulumiverse-scaleway@1.62.1`) enforces default server-side encryption at rest (**`SSE-ONE` / `SSE-S3` `AES256`**), and `project_id` is passed explicitly to `Bucket`, `BucketAcl`, and `BucketPolicy`. All three S3 security guardrails (`BucketAcl`, `S3BucketServerSideEncryption`, and `BucketPolicy`) enforce **`protect=True` on all environments (`SEC-11`)** so an accidental destroy or refactor cannot strip bucket isolation or encryption.
3. **Pulumi State Bucket Isolation (`$PULUMI_STATE_BUCKET` — Closed via Issue #48 / `SEC-01`)**:
   - Because each `s3-app-documentia-<env>` identity carries object-level IAM permissions on project `DocumentIA`, `$PULUMI_STATE_BUCKET` is explicitly hardened in **`stacks/base` (`env=shared`)** (see [docs/STACK_BASE.md](STACK_BASE.md#35-pulumi-s3-state-bucket-hardening-sec-01)) with:
     - `scaleway.object.BucketAcl(acl="private", protect=True)`,
     - `S3BucketServerSideEncryption(sse_algorithm="AES256", protect=True)` (`lib/infra_lib/s3_sse.py`), and
     - a strict **Allowlist `scaleway.object.BucketPolicy`** (`Version: "2023-04-17"`, `Effect: "Allow"` + conditioned `DenyInsecureTransport` on `aws:SecureTransport == "false"` — `SEC-13`, `protect=True`) evaluated in intersection (`IAM Policy ∩ BucketPolicy`) authorizing exclusively the encrypted operator/CI principals (`document-ia` and `document-ia-ci`).
   - All three `s3-app-documentia-{staging,sandbox,prod}` identities — and any future IAM Application created in project `DocumentIA` — are **denied by default (`403 AccessDenied`)** on `$PULUMI_STATE_BUCKET`.

```mermaid
sequenceDiagram
    participant Pod as API / Worker Pod (env=staging)
    participant S3 as Scaleway Object Storage (fr-par)
    participant StgBkt as documents-documentia-staging
    participant ProdBkt as documents-documentia-prod
    participant StateBkt as $PULUMI_STATE_BUCKET

    Note over Pod: IAM Identity: s3-app-documentia-staging<br/>Minimal IAM Policy (ObjectsRead/Write/Delete, NO FullAccess)
    Pod->>S3: PutObject / GetObject / DeleteObject -> documents-documentia-staging
    S3->>StgBkt: IAM Policy ∩ BucketPolicy (Principal SCW: application_id:<stg_uuid>)
    StgBkt-->>Pod: 200 OK (Allowed by both IAM Policy and BucketPolicy)

    Pod->>S3: ListBucket / GetObject -> documents-documentia-prod
    S3->>ProdBkt: IAM Policy ∩ BucketPolicy (only prod application_id allowed)
    ProdBkt-->>Pod: 403 AccessDenied (Blocked by BucketPolicy)

    Pod->>S3: ListBucket / GetObject -> $PULUMI_STATE_BUCKET
    S3->>StateBkt: IAM Policy ∩ BucketPolicy (Allowlist in stacks/base: document-ia & document-ia-ci only)
    StateBkt-->>Pod: 403 AccessDenied (Default-deny; not in state bucket allowlist)
```

#### Enforcing TLS-Only S3 Access (`aws:SecureTransport=false` — `SEC-13`)

Every per-environment `BucketPolicy` (`Version: "2023-04-17"`) includes an explicit `DenyInsecureTransport` statement alongside `AllowEnvAppBucketAccess`:

```json
{
  "Sid": "DenyInsecureTransport",
  "Effect": "Deny",
  "Principal": "*",
  "Action": "s3:*",
  "Resource": ["documents-documentia-<env>", "documents-documentia-<env>/*"],
  "Condition": {"Bool": {"aws:SecureTransport": "false"}}
}
```

Any client accidentally configured with plain `http://s3.fr-par.scw.cloud` receives `403 AccessDenied`, while authorized HTTPS traffic continues to be evaluated by `IAM Policy ∩ AllowEnvAppBucketAccess`. The same `DenyInsecureTransport` statement is enforced on `$PULUMI_STATE_BUCKET` in `stacks/base` (`env=shared`).

#### Why a Custom Dynamic Provider for S3 SSE-ONE (`AES256`) Instead of `scaleway.object.BucketServerSideEncryptionConfiguration`?

1. **Root cause (`pulumiverse-scaleway@1.62.1`)**: The native `scaleway.object.BucketServerSideEncryptionConfiguration` resource systematically fails during `pulumi up` with `403 SignatureDoesNotMatch` on `PutBucketEncryption` because `aws-sdk-go-v2` injects default CRC32 checksum headers that Scaleway Object Storage rejects during signature verification (the exact same SDK incompatibility that requires `request_checksum_calculation="when_required"` in `document-ia` and `AWS_REQUEST_CHECKSUM_CALCULATION=when_required` with AWS CLI v2).
2. **How `S3BucketServerSideEncryption` (`lib/infra_lib/s3_sse.py`) works**: It is a self-contained **100% Python stdlib** Pulumi dynamic provider (zero additional dependencies) that signs `PUT /{bucket}?encryption=` directly with AWS SigV4 using `Content-MD5` and `x-amz-content-sha256` with **zero CRC32 checksum headers** and HTTP redirects disabled (`_NoRedirectHandler`). **Zero credentials are stored in the Pulumi state**: `SCW_ACCESS_KEY` and `SCW_SECRET_KEY` are read exclusively from the runtime environment and redacted from any error message. The provider implements `create`, `diff`, `update`, and `delete` — **`read()` is intentionally not implemented** because Scaleway's `BucketPolicy` locking operator access on `documents-documentia-<env>` also blocks `GetBucketEncryption` (`403 AccessDenied`), which would cause `make refresh` to fail.
3. **Ordering invariant (`depends_on=[s3_bucket_acl, s3_bucket_sse]`) & break-glass recovery/migration**: Because Scaleway's `BucketPolicy` immediately restricts operator access to the bucket as soon as it is applied, `s3_bucket_policy` explicitly declares `depends_on=[s3_bucket_acl, s3_bucket_sse]`. This guarantees that both the private ACL (`acl="private"`) and default `AES256` encryption (`PutBucketEncryption`) are always applied **before** the bucket policy locks operator access. If `s3_bucket_sse` ever needs to be applied, re-applied, or migrated on an existing bucket that already has its `BucketPolicy` attached, follow the complete break-glass recovery sequence (note that `make up` does **not** pass `--refresh`, so an out-of-band policy deletion would otherwise go undetected and leave the bucket unprotected):
   1. Remove the `BucketPolicy` out-of-band:
      `aws s3api delete-bucket-policy --bucket documents-documentia-<env> --endpoint-url https://s3.fr-par.scw.cloud`
   2. Refresh Pulumi state so the out-of-band deletion of `s3_bucket_policy` is detected (`s3_bucket_sse` has no `read()` hook, so refresh succeeds cleanly):
      `make refresh stack=data env=<env>`
   3. Re-apply SSE and immediately restore `s3_bucket_policy`:
      - **First-time migration** (`s3_bucket_sse` not yet in state): `make up stack=data env=<env>` (or `pulumi -C stacks/data up --stack <env> --refresh` to combine steps 2 and 3).
      - **Re-applying an existing `s3_bucket_sse` already in state**: because `s3_bucket_sse` carries `protect=True` on all environments (`SEC-11`), retrieve its URN via `pulumi -C stacks/data stack --stack <env> --show-urns | grep documents-sse`, temporarily unprotect it with `pulumi -C stacks/data state unprotect --stack <env> "<s3_bucket_sse_urn>"`, and then run `pulumi -C stacks/data up --stack <env> --refresh --replace "<s3_bucket_sse_urn>"` (Pulumi automatically re-applies `protect=True` during the `up`).
   4. **Mandatory post-recovery verification** before closing the break-glass window: confirm that `BucketPolicy` is restored (`aws s3api get-bucket-policy --bucket documents-documentia-<env> --endpoint-url https://s3.fr-par.scw.cloud` returns the expected `Principal.SCW` policy, or cross-environment access returns `403 AccessDenied`).
4. **Criterion for returning to the native resource**: As soon as a future release of `pulumiverse-scaleway` fixes `PutBucketEncryption` request signing against Scaleway Object Storage, `S3BucketServerSideEncryption` can be replaced cleanly by `scaleway.object.BucketServerSideEncryptionConfiguration`.

### 2.2 Main PostgreSQL 16 (100% Private, GDPR 7-Day Retention & User Separation)

- **Zero public IP exposure**: Attached exclusively to `private_network_id` (`enable_ipam=True`) with an empty public `scaleway.databases.Acl` (`acl_rules=[]`, protected with `protect=True` on **all** environments — `SEC-11`). The IPAM-assigned IPv4 address is validated to be strictly RFC 1918.
- **GDPR-aligned backups (`EVENT_STORE_PPI_RETENTION_DAYS=7`)**: `disable_backup=False`, `backup_same_region=True` (`fr-par`), `backup_schedule_retention=7` (any value `> 7` or `< 1` is rejected at plan-time), and `backup_schedule_frequency=6` hours in `prod` (`<= 12` enforced in `prod`) / `24` hours in non-prod.
- **Storage, Encryption & TLS CA Export (`SEC-06`)**: `volume_type="sbs_5k"` and `encryption_at_rest=True` (enforced at plan-time). *(Platform note verified live against `GET /rdb/v1/regions/fr-par/database-engines` for `PostgreSQL-16`: Scaleway Managed RDB does not expose `log_connections` or `log_disconnections` in `available_settings`, so `settings` is intentionally left at Scaleway defaults; if DDL/role audit logging is needed later, evaluate `rdb.enable_pgaudit` + `pgaudit.log`, noting `hot_configurable=false` requires an instance restart.)* The per-instance Scaleway RDB CA certificate (`pg_instance.certificate`, validated as a non-empty PEM `-----BEGIN CERTIFICATE-----` block) is exported strictly inside encrypted `DataStackSecrets.pg_ca_certificate` and consumed by `stacks/apps` (`docia-pg-main-ca-secret`, mounted read-only at `/etc/ssl/postgres/main/ca.crt`) for `POSTGRES_SSL_MODE=verify-ca` enforcement ([#53](https://github.com/etalab-ia/document-ia-infra/issues/53), [#71](https://github.com/etalab-ia/document-ia-infra/issues/71)).
- **Distinct `admin`, `api`, `worker`, and `evals` accounts (Option 5B — Zero SSH Tunnel)**:
  - `docia_<env>_admin`: initial RDB instance admin user; its generated 32-character URL-safe password remains strictly in the encrypted Pulumi state and is **never exported** in `DataStackSecrets`.
  - **Strict Least-Privilege Application Roles (`SEC-05` — All `is_admin=False`)**: None of the application roles (`docia_<env>_api`, `docia_<env>_worker`, `docia_<env>_evals`) are members of the Scaleway managed `rdb` admin group (`is_admin=False`, zero `CREATEROLE` / `CREATEDB` / cross-database admin capabilities; all protected with `protect=True` in `prod`):
    - `docia_<env>_api` (`is_admin=False`, `scaleway.databases.Privilege(permission="all")` on `document_ia` only): owns Alembic-created tables/sequences and manages worker grants in Layer 2B [`stacks/postgres_main`](STACK_POSTGRES_MAIN.md). *(Note: if a future RAG feature requires a non-trusted PostgreSQL 16 extension such as `pgvector` / `CREATE EXTENSION vector`, pre-install the extension once via `docia_<env>_admin` at the infra layer rather than re-enabling `is_admin=True` on `docia_<env>_api`.)*
    - `docia_<env>_worker` (`is_admin=False`, `scaleway.databases.Privilege(permission="readwrite")` on `document_ia` only): revokes DDL (`CREATE` on database/`public`) while preserving `CONNECT` with zero downtime between `stacks/data` and `stacks/postgres_main`. Layer 2B [`stacks/postgres_main`](STACK_POSTGRES_MAIN.md) then tightens existing and future table/sequence grants (`ALTER DEFAULT PRIVILEGES FOR ROLE docia_<env>_api`) strictly to DML (`SELECT`, `INSERT`, `UPDATE`, `DELETE` — no `TRUNCATE`) and sequence usage (`USAGE`, `SELECT`, `UPDATE`).
    - `docia_<env>_evals` (`is_admin=False`, `scaleway.databases.Privilege(permission="all")` exclusively on `document_ia_evals`, zero privileges on `document_ia`): consumed by Layer 4C [`stacks/evals`](STACK_EVALS.md) to avoid any `alembic_version` collision. Its generated password uses RFC 3986 unreserved special characters (`-_.`) so `POSTGRESQL_URL` never contains `%XX` percent-encoding (guaranteeing compatibility with Alembic `configparser`).

### 2.3 Managed Redis 8.6.6 (`>= 7.0`, 100% Private, TLS & `noeviction`)

- **Version & Eviction Guardrails**: `redis_version` is parsed as SemVer and rejected if `< 7.0` (required for `XINFO GROUPS` lag in Document IA's Lua admission scripts and KEDA). `settings={"maxmemory-policy": "noeviction"}` and `tls_enabled=True` are strictly enforced at plan-time.
- **HA Mode vs. Sharded Cluster Guardrail**: `redis_cluster_size` is restricted to **`1` (Standalone)** in non-prod and **`2` (HA Primary + Standby)** in `prod` (enforced in `prod`). Values `>= 3` are **rejected at plan-time** because Scaleway Redis Cluster mode (`>= 3` nodes) enables hash-slot sharding, which breaks multi-key Lua scripts (`CROSSSLOT`/`MOVED`) and permanently locks the Private Network configuration.
- **TLS CA Export**: The per-cluster Scaleway CA certificate (`cluster.certificate`, validated as PEM `-----BEGIN CERTIFICATE-----`) is exported strictly inside encrypted `DataStackSecrets.redis_ca_cert` for consumption by `document-ia-api`, `document-ia-worker`, and KEDA `TriggerAuthentication`.

### 2.4 Environment Sizing & Protection Matrix

| Parameter | `staging` | `sandbox` | `prod` |
|---|---|---|---|
| **S3 Bucket** (`force_destroy=False`) | `documents-documentia-staging` | `documents-documentia-sandbox` | `documents-documentia-prod` (`protect=True`) |
| **S3 Lifecycle** | Expire `7d` / Multipart `1d` | Expire `7d` / Multipart `1d` | Expire `7d` / Multipart `1d` |
| **PG Main `engine` / `node_type`** | `PostgreSQL-16` / `DB-DEV-S` | `PostgreSQL-16` / `DB-DEV-S` | `PostgreSQL-16` / **`RDB-DEDICATED3-2C-8G`** |
| **PG Main HA & Storage** | 1 node, `sbs_5k` 20 Go | 1 node, `sbs_5k` 20 Go | **HA 2 nodes**, `sbs_5k` **50 Go** |
| **PG Main Backups (RGPD)** | `fr-par`, `24h`, **`7d`** | `fr-par`, `24h`, **`7d`** | `fr-par`, **`6h`**, **`7d`** |
| **Redis `version` / `node_type`** | `8.6.6` / `RED1-micro` (2 Go) | `8.6.6` / `RED1-micro` (2 Go) | `8.6.6` / **`RED1-2XS` (4 Go)** |
| **Redis `cluster_size` / TLS** | `1` (Standalone) / `TLS=True` | `1` (Standalone) / `TLS=True` | **`2` (HA)** / `TLS=True` |
| **Pulumi `protect=True` (Security Guardrails — `SEC-11`)** | **`True`** (`BucketAcl`, `BucketSSE`, `BucketPolicy`, `PG Acl`) | **`True`** (`BucketAcl`, `BucketSSE`, `BucketPolicy`, `PG Acl`) | **`True`** (`BucketAcl`, `BucketSSE`, `BucketPolicy`, `PG Acl`) |
| **Pulumi `protect=True` (Stateful Resources)** | `False` | `False` | **`True`** (`Bucket`, `PG Instance`, `Database`, `PG Users`, `RandomPassword`, `Redis Cluster`) |

> [!NOTE]
> **Non-prod teardown (`SEC-11`)**: Because `s3_bucket_acl`, `s3_bucket_sse`, `s3_bucket_policy`, and `pg_acl` enforce `protect=True` on **all** environments, an intentional `make destroy stack=data env=<staging|sandbox>` requires explicitly unprotecting those 4 URNs first via `pulumi -C stacks/data state unprotect --stack <env> '<urn>'`.

---

## 3. Typed Cross-Stack Contracts (`stacks/data/outputs.py`)

Downstream stacks (`stacks/apps`) consume Layer 2 outputs via `get_data_stack_output(env)` and `get_data_stack_secrets(env)`:

```python
class DataStackOutput(TypedDict):
    """22 strictly non-sensitive keys exported under `stack_data`."""
    env: str
    network_boundary: str
    s3_bucket_name: str
    s3_endpoint_url: str              # https://s3.fr-par.scw.cloud
    s3_region: str                    # fr-par
    pg_main_instance_id: str
    pg_main_private_host: str         # RFC 1918 IPAM IP
    pg_main_port: int                 # 5432
    pg_main_db_name: str              # document_ia
    pg_main_api_user: str             # docia_<env>_api
    pg_main_worker_user: str          # docia_<env>_worker
    pg_main_evals_db_name: str        # document_ia_evals
    pg_main_evals_user: str           # docia_<env>_evals
    redis_cluster_id: str
    redis_private_host: str           # RFC 1918 IPAM IP
    redis_port: int                   # 6379
    redis_tls_enabled: bool           # True
    analytics_db_private_host: str    # Forwarded from stacks/postgres_analytics
    analytics_db_port: int
    analytics_db_name: str
    analytics_db_schema: str          # data_<env>
    analytics_db_user: str            # docia_<env>_analytics


class DataStackSecrets(TypedDict):
    """10 encrypted keys exported under `stack_secrets` (`pulumi.Output.secret`)."""
    s3_iam_application_id: str        # DINUM IAM Application UUID (encrypted)
    s3_access_key: str
    s3_secret_key: str
    pg_main_api_password: str
    pg_main_worker_password: str
    pg_main_evals_password: str
    pg_ca_certificate: str            # Scaleway Managed PostgreSQL RDB TLS CA PEM (SEC-06)
    redis_username: str               # docia_<env>_redis
    redis_password: str
    redis_ca_cert: str                # Scaleway Managed Redis TLS CA PEM
```

---

## 4. Operator Runbooks

### 4.1 Prerequisite: DINUM Organization-Managed S3 IAM Applications

Before deploying `stacks/data` for an environment `<env>` (`staging`, `sandbox`, `prod`), the DINUM organization administrator must provision in the Scaleway Console:

1. **Create IAM Application**: `s3-app-documentia-<env>` and attach a **minimal object-level IAM Policy** scoped strictly to project `DocumentIA`:
   - Permission sets: **`ObjectStorageObjectsRead`**, **`ObjectStorageObjectsWrite`**, **`ObjectStorageObjectsDelete`** (plus **`ObjectStorageBucketsRead`** if required for `ListBucket`).
   - **Never attach `ObjectStorageFullAccess`** (which would grant `PutBucketPolicy` / `DeleteBucketPolicy` / `CreateBucket` / `DeleteBucket`).
2. **Generate API Key** on `s3-app-documentia-<env>` with **Preferred Project for Object Storage = `DocumentIA`**.
3. **Store all 3 values encrypted** in Pulumi stack config (never commit plaintext keys or UUIDs):

```bash
pulumi -C stacks/data stack select <env> --create
pulumi -C stacks/data config set --stack <env> --secret data:s3_iam_application_id "<IAM_APPLICATION_UUID>"
pulumi -C stacks/data config set --stack <env> --secret data:s3_access_key "<SCW_ACCESS_KEY>"
pulumi -C stacks/data config set --stack <env> --secret data:s3_secret_key "<SCW_SECRET_KEY_UUID>"
```

4. **Pulumi State Bucket Hardening (`$PULUMI_STATE_BUCKET`, Issue #48 / `SEC-01`)**: Managed declaratively in `stacks/base` (`env=shared`) via an Allowlist `BucketPolicy` (`IAM Policy ∩ BucketPolicy`, default-deny for all `s3-app-documentia-*` workloads), `BucketAcl(private)`, and `S3BucketServerSideEncryption(AES256)` with `protect=True`. See [docs/SECURITY_AND_SECRETS.md](SECURITY_AND_SECRETS.md#managing-the-pulumi-state-bucket-allowlist-sec-01) for allowlist management and break-glass recovery.

### 4.2 Deployment & Live Smoke-Test Checklist (`staging`, `sandbox`, `prod`)

```bash
# 1. Offline static checks, unit tests & secret scanning
make check
make gitleaks

# 2. Plan & apply Layer 2
make preview stack=data env=staging
make up stack=data env=staging
make output stack=data env=staging
```

> [!IMPORTANT]
> On an already deployed environment, after any modification to `pg-main` privileges (`scaleway.databases.Privilege`), run `make refresh stack=postgres_main env=<env> && make up stack=postgres_main env=<env>` so Layer 2B [`stacks/postgres_main`](STACK_POSTGRES_MAIN.md#4-operational-runbooks) detects and revokes any `TRUNCATE` privilege re-introduced out-of-band by Scaleway's `readwrite` preset.

#### Foreground SSH Bastion Tunnel Helpers (`dbMainConnection.sh` & `redisConnection.sh`)

Two hardened foreground SSH tunnel scripts are provided for IDE/CLI access and live smoke tests without ever printing passwords to stdout/stderr (passwords are copied directly to the clipboard unless `NO_CLIPBOARD=1` is set). Because SSH Bastions are disabled by default across all environments (break-glass mode, SEC-03), both scripts check `stack_data.pgw_bastion_enabled` **before** reading secrets or touching the clipboard, and immediately display the exact IPv4 (`/32`) open/close commands when the target Bastion is closed:

```bash
# PostgreSQL Main tunnel (default: staging, role=api, local port 15433)
# Separate from Analytics port 15432 so both tunnels can run simultaneously.
scripts/dbMainConnection.sh [staging|sandbox|prod] [api|worker]

# Managed Redis TLS tunnel (default: staging, local port 16379)
# Writes an ephemeral 0600 CA PEM file cleaned up automatically on Ctrl+C / exit.
scripts/redisConnection.sh [staging|sandbox|prod]
```

Optional environment variable overrides:
- `DATA_BASTION_ENV`: override the `stacks/network` stack name (defaults to `stack_data.network_boundary`, fallback `<env>`).
- `DATA_BASTION_PORT`: override the Bastion SSH port (default `61000`).
- `DATA_PG_TUNNEL_PORT`: override the local PostgreSQL Main port (default `15433`).
- `DATA_REDIS_TUNNEL_PORT`: override the local Redis TLS port (default `16379`).
- `DATA_SSH_KEY_FILE` / `DOCIA_BASTION_SSH_KEY`: explicit regular (non-symlink) Bastion SSH private key path (defaults to `.ssh/id_ed25519_docia_bastion`).
- `NO_CLIPBOARD=1`: disable copying the password to the system clipboard.

Verify every Stage Gate criterion before proceeding to Layer 4 (`stacks/apps`):

1. **S3 Positive Test (isolated app credentials)**:
   Using the `s3_access_key` / `s3_secret_key` of `s3-app-documentia-staging` against `https://s3.fr-par.scw.cloud`:
   - `PutObject`, `GetObject`, and `DeleteObject` on `documents-documentia-staging` $\rightarrow$ **200 OK**.
2. **S3 Negative Test (CRITICAL — Cross-Environment & State Bucket Isolation)**:
   Using the **exact same credentials** (`s3-app-documentia-staging`):
   - `aws s3 ls s3://documents-documentia-prod --endpoint-url https://s3.fr-par.scw.cloud` $\rightarrow$ **`403 AccessDenied`** (enforced by `documents-documentia-prod`'s `BucketPolicy`).
   - `aws s3 ls s3://$PULUMI_STATE_BUCKET --endpoint-url https://s3.fr-par.scw.cloud` $\rightarrow$ **`403 AccessDenied`** (enforced by `$PULUMI_STATE_BUCKET`'s Allowlist `BucketPolicy` managed in `stacks/base` `env=shared`).
3. **S3 Lifecycle, Encryption (`SSE-S3`) & ACL**:
   - Confirm `BucketPolicy` lock against operator credentials: `aws s3api get-bucket-lifecycle-configuration` and `aws s3api get-bucket-encryption` are expected to return **`403 AccessDenied`** once the per-bucket `BucketPolicy` is applied (verify `expiration.days = 7` and `abortIncompleteMultipartUploadDays = 1` in `pulumi -C stacks/data stack export --stack <env>`).
   - Confirm **`"ServerSideEncryption": "AES256"`** directly in the response of `PutObject` / `HeadObject` executed with the isolated `s3-app-documentia-staging` credentials from step 1.
4. **Main PostgreSQL 16 (100% private + Alembic DDL check via Bastion)**:
   - `scw rdb instance get <pg_main_instance_uuid> region=fr-par` (UUID stripped of the `fr-par/` prefix) confirms **zero public endpoint / IP**, `backup_same_region: true`, `backup_schedule_retention: 7`.
   - Open a foreground tunnel with `scripts/dbMainConnection.sh staging api`, run the printed `psql` command to connect as `docia_staging_api` to `document_ia`, run `SELECT version();` (PostgreSQL 16), verify `CREATE TABLE _smoke_test (id int); DROP TABLE _smoke_test;` succeeds, and confirm negative least-privilege checks fail (`CREATE ROLE _sec05_test;` and `CREATE DATABASE _sec05_test;` $\rightarrow$ `permission denied`). Then switch to `scripts/dbMainConnection.sh staging worker`, confirm `SELECT 1;` succeeds, and verify negative checks fail (`CREATE TABLE _sec05_test (id int);`, `CREATE ROLE _sec05_test;`, and reading `document_ia_evals` tables $\rightarrow$ `permission denied`).
5. **Managed Redis 8.6.6 TLS & `noeviction` via Bastion**:
   - Open a foreground tunnel with `scripts/redisConnection.sh staging` (which writes the ephemeral `0600` CA certificate and copies the Redis password to the clipboard), then run the printed `redis-cli` command to verify:
     - `redis-cli --tls --cacert <ca_file> -h 127.0.0.1 -p 16379 --user docia_staging_redis --askpass PING` $\rightarrow$ `PONG` (verified live over SSH tunnel to `127.0.0.1` without requiring `--sni`).
     - `INFO server` confirms version `>= 7.0` (`8.6.6`).
     - `INFO memory` confirms `maxmemory_policy:noeviction` (`CONFIG` commands are restricted on Scaleway Managed Redis).
6. **Idempotence (0 diff)**:
   - Re-run `make preview stack=data env=<env>` $\rightarrow$ **0 resources to create/update/replace/delete**.

### 4.3 S3 API Key Rotation Procedure

1. Request a new API key (Preferred Project = `DocumentIA`) on `s3-app-documentia-<env>` from the DINUM organization administrator.
2. Update `data:s3_access_key` and `data:s3_secret_key` via `pulumi -C stacks/data config set --stack <env> --secret ...`.
3. Run `make up stack=data env=<env>` (updates encrypted `stack_secrets` with zero bucket or `BucketPolicy` disruption), then roll out `stacks/apps` to refresh Kubernetes secrets.
4. Revoke the old API key in the Scaleway Console.
