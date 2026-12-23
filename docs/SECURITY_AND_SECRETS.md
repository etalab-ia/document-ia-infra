# Security Model, Host Isolation & Secrets Management

This document defines the security boundaries, secret lifecycle, host isolation guarantees, and Scaleway IAM requirements for **`document-ia-infra`**.

---

## 1. Security Principles

1. **Zero secrets and zero internal identifiers in Git**: Neither credentials, nor the DINUM Scaleway Project UUID (`SCW_DEFAULT_PROJECT_ID`), nor the Pulumi state bucket name (`PULUMI_STATE_BUCKET`) are stored in version control. The repository is safe to host publicly (e.g., under `etalab-ia`).
2. **No host configuration pollution**: Developer machines often hold personal or multi-project `~/.pulumi`, `~/.config/scw`, `~/.aws`, `~/.kube`, `~/.config/helm`, `~/.pgpass`, `~/.psql_history`, `~/.rediscli_history`, and `~/.ssh` files. All CLI state, caches, credentials, and Bastion SSH keys are strictly confined to the project or an ephemeral `0700` runtime directory, and interactive database/Redis histories are redirected to `/dev/null`.
3. **No shared human credentials**: Every developer uses their own Scaleway IAM API key to preserve per-user attribution in Scaleway Audit Trail and Cockpit (Grafana) logs.
4. **No secret leakage via process arguments or stdout**:
   * `PULUMI_CONFIG_PASSPHRASE` is never exported as a plain environment variable once loaded; it is written to a `chmod 600` ephemeral file and referenced via `PULUMI_CONFIG_PASSPHRASE_FILE`.
   * During `scripts/bootstrap.sh`, the generated passphrase is written to a `0700`/`0600` temporary JSON file (cleaned via `trap EXIT`) and uploaded using `scw secret version create ... data=@<file>` so it never appears in `ps` output or terminal logs.
   * `scripts/load_env.sh` logs only **key names** loaded from Secret Manager, never values.
   * Secret Manager key/value parsing avoids `eval`, validates environment variable names against `^[A-Z_][A-Z0-9_]*$`, and passes pairs NUL-delimited from Python.
   * `scripts/resolve_app_digests.sh` and `scripts/mirror_metabase.sh` generate an ephemeral `chmod 600` `auth.json` inside a `0700` temporary directory via `jq` + `env.SCW_SECRET_KEY` (cleaned up on `EXIT`/`INT`/`TERM`) so `SCW_SECRET_KEY` is never exposed in `ps` process arguments.
   * `scripts/with_observability_auth.sh` (local `Makefile` wrapper for `stack=observability`) and `scripts/ci_pulumi_deploy.sh` (CI/CD, with GitHub Actions `::add-mask::`) serialize `SCW_SECRET_KEY` from the process environment into `GRAFANA_HTTP_HEADERS` JSON (never passed in `argv`/`ps`), while `grafana.Provider` omits `http_headers` so `SCW_SECRET_KEY` is never persisted in the shared Pulumi S3 state (`SEC-08`).
5. **Strict cross-stack separation (`stack_data` vs. `stack_secrets`)**:
   * Non-sensitive network and resource coordinates are exported under `STACK_DATA_KEY` (`"stack_data"`) via `infra_lib.export_stack_data(...)` and consumed via `infra_lib.get_stack_data(project_name, env)`.
   * Infra-generated credentials (database/Redis passwords, S3 IAM keys, Cockpit tokens, kubeconfig) are strictly exported under `STACK_SECRETS_KEY` (`"stack_secrets"`) via `infra_lib.export_stack_secrets(...)`, which unconditionally wraps the payload in `pulumi.Output.secret(...)` so values are encrypted in the S3 state backend and masked as `[secret]` in `pulumi preview` / `pulumi stack output`.
   * As defense-in-depth, `infra_lib.get_stack_secrets(project_name, env)` re-wraps the referenced output in `pulumi.Output.secret(...)` on the consumer side.
   * Critical stateful production resources use `InfraContext.protect_options()` (`protect=True` by default in `prod`, explicitly overridable for shared resources such as `pg-analytics`), while security guardrails (`SEC-01` S3 state bucket ACL/SSE/Policy, `SEC-04` Kapsule API Server ACL, `SEC-11` S3 documents ACL/SSE/Policy and PostgreSQL empty ACLs) enforce `protect=True` universally across **all** environments (`staging`, `sandbox`, `prod`, `shared`) to guard against accidental deletion.

---

## 2. Data Classification Matrix

| Location | Contents | Tracked in Git | Permissions / Protection |
|---|---|---|---|
| `infra.env` | `SCW_DEFAULT_REGION`, `SCW_DEFAULT_ZONE`, `SCW_VAULT_SECRET_PATH`, `SCW_VAULT_SECRET_NAME` | Yes | Public / non-sensitive |
| `.env.local` | `SCW_ACCESS_KEY`, `SCW_SECRET_KEY`, `SCW_DEFAULT_PROJECT_ID` | **No** (`.gitignore`) | Auto-enforced `chmod 600` |
| `.ssh/` | Project-dedicated Bastion Ed25519 keypair (`id_ed25519_docia_bastion`, `.pub`) | **No** (`.gitignore`) | Auto-enforced `chmod 700` (dir) / `chmod 600` (private key), isolated from `~/.ssh`, symlinks rejected |
| Scaleway Secret Manager (`/pulumi/config`) | `PULUMI_CONFIG_PASSPHRASE` (256-bit random), `PULUMI_STATE_BUCKET` | **No** | `type=key_value`, `protected=true`, IAM-gated |
| Ephemeral runtime dir (`$DOCIA_INFRA_RUNTIME_DIR`) | `scw-config.yaml`, `aws-credentials`, `aws-config`, `pulumi-passphrase`, `kubeconfig`, `kube/cache`, `helm/{cache,config,data}`, `pgpass` | **No** (outside repo) | Dirs `chmod 700`, files `chmod 600` (symlink-checked for `kubeconfig`) |
| `.pulumi/` | Pulumi CLI plugin cache & workspace metadata | **No** (`.gitignore`) | Local to repository |
| `stacks/*/Pulumi.<env>.yaml` | Stack configs & `secure:` encrypted secrets | Yes | Encrypted via `PULUMI_CONFIG_PASSPHRASE` |

### Ephemeral Runtime Directory Locations

| OS | Path | Mode |
|---|---|---|
| macOS (`Darwin`) | `~/Library/Caches/TemporaryItems/document-ia-infra` | `0700` (files `0600`) |
| Linux | `${XDG_RUNTIME_DIR:-/tmp}/document-ia-infra-${USER}` | `0700` (files `0600`) |

---

## 3. Host Configuration Isolation Matrix

| Tool / Subsystem | Environment Override Set by `scripts/load_env.sh` | Host Config Protected |
|---|---|---|
| **Pulumi CLI** | `PULUMI_HOME="$PROJECT_ROOT/.pulumi"` | `~/.pulumi` untouched |
| **Scaleway CLI (`scw`)** | `SCW_CONFIG_PATH="$RUNTIME_DIR/scw-config.yaml"` (empty `0600` file) | `~/.config/scw/config.yaml` untouched (no `0600 /dev/null` warning) |
| **AWS SDK / S3 Backend** | `unset AWS_PROFILE AWS_DEFAULT_PROFILE AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN`<br>`AWS_SHARED_CREDENTIALS_FILE="$RUNTIME_DIR/aws-credentials"`<br>`AWS_CONFIG_FILE="$RUNTIME_DIR/aws-config"` | `~/.aws/credentials` and `~/.aws/config` ignored |
| **AWS SDK Checksums** | `AWS_REQUEST_CHECKSUM_CALCULATION=when_required`<br>`AWS_RESPONSE_CHECKSUM_VALIDATION=when_required` | Prevents Scaleway S3 `InvalidDigest` errors |
| **Kubernetes CLI (`kubectl`)** | `KUBECONFIG="$RUNTIME_DIR/kubeconfig"`<br>`KUBECACHEDIR="$RUNTIME_DIR/kube/cache"` | `~/.kube/config` and `~/.kube/cache` untouched (prevents accidental commands on unrelated clusters) |
| **Helm CLI (`helm`)** | `unset HELM_KUBECONTEXT HELM_NAMESPACE HELM_KUBEAPISERVER HELM_KUBETOKEN HELM_REPOSITORY_CONFIG HELM_REPOSITORY_CACHE HELM_PLUGINS HELM_DRIVER`<br>`HELM_CACHE_HOME="$RUNTIME_DIR/helm/cache"`<br>`HELM_CONFIG_HOME="$RUNTIME_DIR/helm/config"`<br>`HELM_DATA_HOME="$RUNTIME_DIR/helm/data"` | Inherited Helm overrides cleared; `~/.cache/helm`, `~/.config/helm`, and `~/.local/share/helm` untouched |
| **PostgreSQL CLI (`psql`)** | `unset PGHOST PGPORT PGDATABASE PGUSER PGPASSWORD PGSERVICE PGSERVICEFILE PGREALM`<br>`PGPASSFILE="$RUNTIME_DIR/pgpass"`<br>`PSQL_HISTORY="/dev/null"` | Inherited `PG*` vars cleared; `~/.pgpass` ignored and `~/.psql_history` never written |
| **Redis CLI (`redis-cli`)** | `unset REDISCLI_AUTH`<br>`REDISCLI_HISTFILE="/dev/null"` | Inherited Redis auth cleared; `~/.rediscli_history` never written (prevents plaintext `AUTH` leakage) |
| **SSH Bastion (`ssh`)** | `DOCIA_BASTION_SSH_KEY="$PROJECT_ROOT/.ssh/id_ed25519_docia_bastion"`<br>`-i "$DOCIA_BASTION_SSH_KEY" -o IdentitiesOnly=yes`<br>`-o StrictHostKeyChecking=yes` + ephemeral `0600` `known_hosts` auto-pinned in S3 state by `stacks/network` (`BastionHostKey` → `pgw_bastion_host_key`) | `~/.ssh/id_*` and `~/.ssh/known_hosts` untouched (zero TOFU / zero `accept-new`) |
| **Grafana Provider (`pulumiverse-grafana`)** | `unset GRAFANA_HTTP_HEADERS GRAFANA_AUTH GRAFANA_URL` (`GRAFANA_HTTP_HEADERS` injected strictly at runtime by `scripts/with_observability_auth.sh` / `scripts/ci_pulumi_deploy.sh`, `SEC-08`) | Inherited host Grafana credentials cleared; zero `SCW_SECRET_KEY` persisted in S3 state |
| **Python / `uv`** | `UV_PYTHON="<nix-store>/bin/python3.14"`<br>`UV_PYTHON_DOWNLOADS=never` | System/pyenv/Homebrew Python untouched |

---

## 4. Scaleway IAM Requirements

### Mandatory Constraint: API Key "Preferred Project for Object Storage"

Standard S3 requests (`ListBuckets`, `CreateBucket`, `GetObject`, `PutObject`) do not carry a Scaleway `project_id` header. Scaleway routes every S3 request to the **`default_project_id` ("Preferred Project for Object Storage")** attached to the caller's IAM API key.

> [!IMPORTANT]
> If a developer's IAM API key has a *Preferred Project* set to another project (e.g., the DINUM organization's `default` project), S3 calls to `DocumentIA` buckets will fail with `403 AccessDenied` — **even if the developer can create buckets in the Scaleway web console** (because the console signs requests for the active project directly).

### Recommended IAM Permission Sets

| Role / Principal | Scope | Required Scaleway Permission Sets | Notes |
|---|---|---|---|
| **Organization-level (Developers)** | Organization (DINUM) | Permission to manage own API keys & set `default_project_id` to `DocumentIA` (or admin-assigned `Preferred Project` on each developer key) | Required once per API key for S3 state access |
| **Bootstrap Admin** (one-time) | Project `DocumentIA` | `ObjectStorageFullAccess`, `SecretManagerFullAccess` | Runs `make bootstrap` once |
| **Developer (daily IaC)** | Project `DocumentIA` | `ObjectStorageFullAccess` (or bucket R/W on state bucket), `SecretManagerReadOnly`, `SecretManagerSecretAccess`, plus permission sets for managed resources (e.g., `KubernetesFullAccess`, `RelationalDatabasesFullAccess`, `VPCFullAccess`) | Uses personal IAM API key |
| **CI/CD (`document-ia-ci`)** | Project `DocumentIA` | Dedicated **IAM Application** (`document-ia-ci`) with `Preferred Project = DocumentIA`, `ObjectStorageFullAccess` (Pulumi S3 state & document buckets), `SecretManagerReadOnly`, `SecretManagerSecretAccess` (to read `/pulumi/config` metadata and payload), `VPCFullAccess`, `PrivateNetworksFullAccess`, `VPCGatewayFullAccess`, `IPAMFullAccess`, `KubernetesFullAccess`, `RelationalDatabasesFullAccess`, `RedisFullAccess`, `ContainersFullAccess`, `ContainerRegistryFullAccess`, `LoadBalancersFullAccess`, `ObservabilityFullAccess` | Separates automated CD actions from human actions in Scaleway Audit Trail; credentials stored in protected GitHub Environments (`staging`, `sandbox`, `production`) — see [docs/CICD_DEPLOYMENT.md](CICD_DEPLOYMENT.md) |

---

## 5. Operational Security Procedures

### Rotating a Developer's API Key
1. Generate a new personal API key in the Scaleway Console with **Preferred Project = `DocumentIA`**.
2. Update `SCW_ACCESS_KEY` and `SCW_SECRET_KEY` in `.env.local` (ensure `chmod 600`).
3. Run `infra-reload` in your Nix shell and verify with `make preview stack=test env=dev`.
4. Revoke the old API key in the Scaleway Console.

### Offboarding a Developer
1. Remove the user from the `DocumentIA` IAM group or revoke their personal API keys in the Scaleway Console.
2. Because no shared S3 key is stored in the vault, S3 state access is revoked immediately.
3. If the developer had access to `PULUMI_CONFIG_PASSPHRASE` and prod secrets, consider rotating the passphrase (`pulumi stack change-secrets-provider passphrase` per stack) and updating `/pulumi/config` in Scaleway Secret Manager.

### Protecting Pulumi State
* **`scripts/bootstrap.sh` (idempotent baseline)**: Enables **Object Versioning**, applies **`acl="private"`**, and enables default **`SSE-S3` (`AES256`)** server-side encryption at rest on `$PULUMI_STATE_BUCKET`.
* **`stacks/base` (`env=shared`, Issue #48 / `SEC-01`)**: Enforces `scaleway.object.BucketAcl(acl="private")`, `S3BucketServerSideEncryption(sse_algorithm="AES256")`, and a strict **Allowlist `scaleway.object.BucketPolicy`** (`Version: "2023-04-17"`, `Effect: "Allow"`, `protect=True`) evaluated in intersection (`IAM Policy ∩ BucketPolicy`).
  * **Authorized principals**: exclusively the local IAM Application (`document-ia`) and the CI/CD IAM Application (`document-ia-ci`), stored encrypted via `pulumi config set --secret` in `stacks/base/Pulumi.shared.yaml` (zero plaintext UUIDs or bucket names in Git).
  * **Blocked by default (`403 AccessDenied`)**: `s3-app-documentia-{staging,sandbox,prod}` and any other IAM identity in project `DocumentIA` not explicitly listed in `base:state_bucket_allowed_principals`.
  * **History protection**: `s3:DeleteObjectVersion` is intentionally omitted from the allowlist so versioned state history cannot be purged through normal backend credentials.
* The `/pulumi/config` secret is created with **`protected=true`** in Scaleway Secret Manager to prevent accidental deletion.

### Managing the Pulumi State Bucket Allowlist (`SEC-01`)
1. **Retrieve target Scaleway IAM Application UUIDs** (never commit plaintext UUIDs to Git):
   ```bash
   scw iam application list
   ```
2. **Update the encrypted allowlist in `stacks/base/Pulumi.shared.yaml`** (single encrypted JSON array — Option A):
   ```bash
   pulumi -C stacks/base config set --stack shared --secret \
     base:state_bucket_name "$PULUMI_STATE_BUCKET"
   pulumi -C stacks/base config set --stack shared --secret \
     base:state_bucket_allowed_principals '["application_id:<UUID_DOCUMENT_IA>","application_id:<UUID_DOCUMENT_IA_CI>"]'
   ```
3. **Anti-lockout rule when removing or rotating an identity**:
   * **Never remove the currently executing principal** in the same `pulumi up` run: `PutBucketPolicy` takes effect immediately before Pulumi writes the updated state checkpoint (`PutObject`) and releases `.pulumi/locks/...` (`DeleteObject`).
   * Always **add** the replacement identity first (`make up stack=base env=shared`), switch execution to an identity already present in the allowlist, and only then remove the old identity.
4. **Preview, apply & verify**:
   ```bash
   make preview stack=base env=shared   # Confirm in-place ~ update on state-bucket-policy (0 replace/delete)
   make up stack=base env=shared
   make refresh stack=base env=shared   # Confirms GetBucketAcl + GetBucketPolicy + backend R/W
   ```

### Break-Glass Recovery (`DeleteBucketPolicy` on `$PULUMI_STATE_BUCKET`)
If an allowlist misconfiguration ever blocks S3 state backend operations (requires a Scaleway admin / operator with `ObjectStorageFullAccess` on project `DocumentIA`):
1. **Remove the `BucketPolicy` out-of-band**:
   ```bash
   aws --profile scw-pulumi-backend \
     --endpoint-url "https://s3.${SCW_DEFAULT_REGION}.scw.cloud" \
     --region "${SCW_DEFAULT_REGION}" \
     s3api delete-bucket-policy --bucket "${PULUMI_STATE_BUCKET}"
   ```
2. **Inspect and clear any orphaned Pulumi state lock** (if lockout occurred mid-`up`):
   ```bash
   aws --profile scw-pulumi-backend \
     --endpoint-url "https://s3.${SCW_DEFAULT_REGION}.scw.cloud" \
     --region "${SCW_DEFAULT_REGION}" \
     s3 ls "s3://${PULUMI_STATE_BUCKET}/.pulumi/locks/" --recursive
   # If a stale lock remains:
   pulumi -C stacks/base cancel --stack shared
   ```
3. **Fix `base:state_bucket_allowed_principals`**, resync state (`make refresh stack=base env=shared`), and **immediately re-apply** the allowlist (`make up stack=base env=shared`).
4. **Mandatory post-recovery verification** before closing the break-glass window: confirm `aws s3api get-bucket-policy` returns the restored allowlist and that `s3-app-documentia-staging` receives `403 AccessDenied` on `$PULUMI_STATE_BUCKET`.

---

## 6. Automated CI/CD & Local Security Controls

To enforce the zero-secrets guarantee on this public repository, automated controls run both locally (via Nix-provided `gitleaks` and `pre-commit`) and in GitHub Actions:

* **Secret scanning (Gitleaks)**: Full Git history scan (`fetch-depth: 0`) against [`.gitleaks.toml`](../.gitleaks.toml) with custom `scaleway-access-key` and `document-ia-token` rules, scoped placeholder allowlisting for `.env.local.example` (`[[allowlists]]` with `condition = "AND"`), zero historical baseline, and active synthetic probes ([`scripts/verify_gitleaks_synthetic.sh`](../scripts/verify_gitleaks_synthetic.sh)).
* **Dependency vulnerability gate (OSV-Scanner + Policy D7)**: Blocking recursive scan of `uv.lock` (and any supported lockfiles discovered via `--recursive ./`), 30-day maximum exception cap in [`.osv-scanner.toml`](../.osv-scanner.toml), and SARIF upload to GitHub Code Scanning.
* **Automated updates (Dependabot)**: Weekly grouped updates for `uv` and `github-actions` with a 7-day cooldown ([`.github/dependabot.yml`](../.github/dependabot.yml)).
* **PR review workflow isolation (`SEC-12`)**: [`.github/workflows/robin.yml`](../.github/workflows/robin.yml) is triggered manually only via `/robin` comments from maintainers (`OWNER`/`MEMBER`/`COLLABORATOR`) and enforces a fail-closed `pr_origin` GitHub API check (`head.repo.full_name == github.repository`, zero `actions/checkout`, zero `${{ ... }}` shell interpolation) so fork PRs never consume `secrets.LLM_API_KEY` or run with `pull-requests: write` — see [docs/CICD_DEPLOYMENT.md](CICD_DEPLOYMENT.md).
* **GitHub Actions security auditing (`zizmor` — `SEC-13`)**: The `zizmor` job in [`.github/workflows/document-ia-infra-ci.yml`](../.github/workflows/document-ia-infra-ci.yml) installs a SHA-256 verified `zizmor` binary via [`.github/actions/install-zizmor/action.yml`](../.github/actions/install-zizmor/action.yml) and runs `zizmor --offline --persona regular --min-severity medium .github/` (with scoped justifications in [`.github/zizmor.yml`](../.github/zizmor.yml)), complemented by `tests/test_ci_hygiene.py` enforcing uniform 40-character SHA pinning across all `.github/` workflows and composite actions.

See [docs/VULNERABILITY_MANAGEMENT_POLICY.md](VULNERABILITY_MANAGEMENT_POLICY.md) for the complete policy specification, Mermaid diagrams, exception governance rules, and required GitHub Branch Protection checks.
