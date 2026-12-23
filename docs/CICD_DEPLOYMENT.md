# Automated Multi-Environment CI/CD Deployment (Pulumi & ARC)

This document describes the automated continuous deployment (CD) architecture for **`document-ia-infra`**, covering GitHub Actions workflows, hybrid runner topology (`ubuntu-latest` + ephemeral Scaleway Kapsule ARC runners), release tag verification, and security hardening (Policy D7).

---

## 1. Security & Design Principles

1. **Zero Scaleway secrets and zero self-hosted runners on Pull Requests**:
   - Because `etalab-ia/document-ia-infra` is a **public repository**, Pull Requests only trigger static verification workflows (`document-ia-infra-ci.yml`, `osv-scanner.yml`) on GitHub-hosted `ubuntu-latest` runners (`robin.yml` is triggered manually only via `/robin` PR comments from maintainers).
   - **Anti-fork PR origin guard on `robin.yml` (`SEC-12`)**: Before invoking the third-party LLM action `antongulin/robin` (which uses `secrets.LLM_API_KEY` and `pull-requests: write`), the `pr_origin` step queries the GitHub API (`repos/${REPOSITORY}/pulls/${PR_NUMBER}`) via `env:` variables (zero `${{ ... }}` shell interpolation) and verifies `head.repo.full_name == github.repository` (fail-closed on forks, deleted forks where `head.repo == null`, or API errors). Fork PRs skip the `Robin` step cleanly so `secrets.LLM_API_KEY` is never consumed.
   - No Scaleway credentials and no private VPC ARC runners are ever reachable from external PRs or forks.
2. **Strict Scaleway API vs. Private VPC / Kubernetes API runner separation (`SEC-04`)**:
   - **6 out of 13 stacks** (`base`, `network`, `analytics`, `observability`, `data`, `cluster`) communicate exclusively with the public Scaleway Control API (`TCP/443`) and execute on GitHub-hosted **`ubuntu-latest`** runners. Keeping Layer 3A `stacks/cluster` on `ubuntu-latest` ensures Kapsule control plane, node pool, and `scaleway.kubernetes.Acl` management remains available even during day-0 bootstrap or ARC recovery.
   - **7 stacks** require either private `TCP/5432` VPC access (`postgres_main`, `postgres_analytics`) or Kubernetes API Server `TCP/6443` access locked behind `scaleway.kubernetes.Acl` (`cluster_addons`, `apps`, `evals`, `dbt`, `metabase`), and execute exclusively on **ephemeral scale-to-zero ARC runners** (`docia-arc-staging`, `docia-arc-sandbox`, `docia-arc-prod`) covered by `scaleway_ranges=True` and confined via `CiliumNetworkPolicy` both on egress `TCP/6443` to their own cluster's exact `apiserver_url` FQDN (`cnp-arc-runners-k8s-apiserver`) and on outbound HTTPS `TCP/443` to an explicit `toFQDNs` allowlist (`cnp-arc-https-egress`, `SEC-13`).
3. **Strict GitHub Actions hardening (Policy D7 & OWASP)**:
   - `permissions: {}` at workflow scope; minimal `contents: read` at job scope.
   - `secrets: inherit` is strictly restricted to local reusable workflows (`./.github/workflows/_reusable-*.yml`), where GitHub Actions requires it to resolve GitHub Environment secrets declared on called jobs (never used for external workflows).
   - `GITHUB_TOKEN` (`${{ github.token }}`, scoped to `contents: read`) is passed to `pulumi up` steps to prevent GitHub API rate-limiting when downloading Pulumi resource plugins.
   - Full 40-character commit SHA pinning for all third-party actions (uniformity enforced by `tests/test_ci_hygiene.py`), static GitHub Actions security auditing via `zizmor` (`SEC-13`), and SHA-256 verification for downloaded binaries (`pulumi v3.280.0`, `scw v2.68.0`, `zizmor v1.33.1`).
   - `persist-credentials: false` on every `actions/checkout`.
   - Zero `sudo` in `.github/actions/setup-pulumi-env/action.yml` (full compatibility with hardened non-root ARC pods: `runAsNonRoot: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]`), with automatic detection of the embedded runner Node.js binary (`${HOME}/externals/node*/bin` / `/home/runner/externals/node*/bin`, preferring `node24` before `node20`) for Pulumi's `pyright` typechecker.
   - Zero `${{ ... }}` expression interpolation inside `run:` blocks (all dynamic values are passed through `env:`).
   - Strict `concurrency` with **`cancel-in-progress: false`** per environment to prevent orphaned Pulumi S3 state locks.
   - Ephemeral runtime directory (`$DOCIA_INFRA_RUNTIME_DIR`) wiped on exit and signals (`EXIT`, `INT`, `TERM`) via `trap`; Pulumi runs with `--non-interactive --suppress-outputs` to prevent secret leakage in CI logs.

---

## 2. Deployment Trigger & Runner Matrix

| Target | Git Trigger | Tag Regex & Ancestor Guard (`scripts/verify_release_tag.sh`) | GitHub Environment | Stacks Deployed (DAG) | Private VPC ARC Runner |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Pull Request** | `pull_request` → `develop` (`robin.yml`: manual `/robin` comment on internal PRs only, `SEC-12`) | N/A (static CI only) | None | None (`uv-lock`, `build-lint-test`, `gitleaks`, `zizmor`, `osv-scanner`; `robin` manual via `/robin`) | None (`ubuntu-latest` only) |
| **Staging + evals** | `push` → `develop` | Branch `develop` only | `staging` | **1. `staging`**: `network` → (`data` ∥ (`cluster` → `cluster_addons`)) → `postgres_main` → `apps`<br>**2. `evals` (`shared`)**: `evals` (depends on `data/staging`, `cluster/staging`, `cluster_addons/staging`, `network/staging`) | `docia-arc-staging` (`cluster_addons`, `postgres_main`, `apps`, `evals`) |
| **Sandbox** | `release` (`published`) | `^v(0\|[1-9][0-9]*)\.(0\|[1-9][0-9]*)\.(0\|[1-9][0-9]*)-sandbox$` + ancestor of `origin/sandbox` | `sandbox` | `network` → (`data` ∥ (`cluster` → `cluster_addons`)) → `postgres_main` → `apps` (`env=sandbox`) | `docia-arc-sandbox` (`cluster_addons`, `postgres_main`, `apps`) |
| **Shared + Prod + dbt + metabase** | `release` (`published`, non-draft, non-prerelease) | `^v(0\|[1-9][0-9]*)\.(0\|[1-9][0-9]*)\.(0\|[1-9][0-9]*)$` + ancestor of `origin/main` | `production` | **1. `shared`**: `base` → (`analytics` ∥ `observability`) → `postgres_analytics`<br>**2. `prod`**: `network` → (`data` ∥ (`cluster` → `cluster_addons`)) → `postgres_main` → `apps`<br>**3. `dbt` & `metabase` (`shared`)**: `dbt` ∥ `metabase` (depend on `postgres_analytics`, `network/prod`, `cluster/prod`, `cluster_addons/prod`) | `docia-arc-prod` (`postgres_analytics`, `cluster_addons`, `postgres_main`, `apps`, `dbt`, `metabase`) |

> **Production release prerequisite (`SEC-10` — Fail-closed `@sha256:` digest pinning)**:
> Because `deploy-prod.yml` automatically deploys `stacks/apps` (`env=prod`) when a GitHub Release `vX.Y.Z` is published, the 4 `apps:*_image_digest` keys in `stacks/apps/Pulumi.prod.yaml` **must** be resolved via `make resolve-app-digests version=vX.Y.Z` and committed to `main` **before** publishing the `vX.Y.Z` release (otherwise `deploy-prod.yml` fails closed at plan-time on `stacks/apps`).

### ARC Runner Isolation & Accepted Residual Risk (`SEC-02`)

- **Strict environment boundary (`production` secrets never touch `staging`)**:
  - `deploy-prod.yml` executes both `postgres_analytics` (`_reusable-deploy-shared.yml`) and `postgres_main` (`_reusable-deploy-env.yml`) exclusively on **`docia-arc-prod`**.
  - `cluster_addons:arc_analytics_subnet_cidr` (`172.16.0.0/24`) is enforced fail-closed to **`prod` only** (`stacks/cluster_addons/arc.py`): `docia-arc-staging` and `docia-arc-sandbox` have zero `NetworkPolicy` egress to `pg-analytics`.
- **Initial bootstrap prerequisite**:
  - Initial stack creations are always performed manually before CI/CD takes over. In particular, `make up stack=cluster env=prod && make up stack=cluster_addons env=prod` must be run once manually to provision `docia-arc-prod` before triggering the first `deploy-prod.yml` release (since `deploy-shared` → `postgres-analytics` executes before `deploy-prod` → `cluster` → `cluster-addons`).
- **Accepted residual risk (shared GitHub App)**:
  - Due to organizational constraints, a single GitHub App is currently shared across `staging`, `sandbox`, and `prod` (each cluster registers a unique `runnerScaleSetName`: `docia-arc-staging`, `docia-arc-sandbox`, `docia-arc-prod`, and each stack encrypts `cluster_addons:arc_github_app_private_key` with its own Pulumi `encryptionsalt`).
  - **Risk**: Compromising the Kubernetes secret `arc-github-app-secret` in `staging` or `sandbox` would expose the shared GitHub App private key (`Administration: write` on `etalab-ia/document-ia-infra`), theoretically allowing an attacker to register a rogue runner on `docia-arc-prod`.
  - **Target mitigation**: Provision two separate GitHub Apps (`nonprod` for `staging`/`sandbox` and `prod` for `prod`) once organizationally approved.

---

## 3. End-to-End CI/CD DAG Architecture

```mermaid
flowchart TD
    subgraph TRIG["Deployment Triggers"]
        DEV["Push / Merge -> develop"]
        SBX["Release vX.Y.Z-sandbox<br/>(branch: sandbox)"]
        PRD["Release vX.Y.Z<br/>(branch: main)"]
    end

    DEV --> STG_DAG
    STG_DAG --> EVALS["deploy-evals: evals (shared, docia-arc-staging)"]
    SBX --> VER_SBX["verify_release_tag.sh sandbox<br/>Regex + is-ancestor origin/sandbox"] --> SBX_DAG
    PRD --> VER_PRD["verify_release_tag.sh prod<br/>Regex + is-ancestor origin/main"] --> SHARED_DAG

    subgraph SHARED_DAG["Reusable: _reusable-deploy-shared.yml (env=shared)"]
        BASE["base (ubuntu-latest)"] --> ANA["analytics (ubuntu-latest)"]
        BASE --> OBS["observability (ubuntu-latest)"]
        ANA --> PGA["postgres_analytics (docia-arc-prod)<br/>ANALYTICS_DIRECT_CONNECT=1"]
    end

    SHARED_DAG --> PRD_DAG
    PRD_DAG --> DBT["deploy-dbt: dbt (shared, docia-arc-prod)"]
    PRD_DAG --> META["deploy-metabase: metabase (shared, docia-arc-prod)"]

    subgraph STG_DAG["Reusable: _reusable-deploy-env.yml (env=staging)"]
        SN["network (ubuntu-latest)"] --> SD["data (ubuntu-latest)"]
        SN --> SC["cluster (ubuntu-latest)"]
        SC --> SCA["cluster_addons (docia-arc-staging)"]
        SD --> SP["postgres_main (docia-arc-staging)<br/>MAIN_DB_DIRECT_CONNECT=1"]
        SCA --> SP
        SP --> SA["apps (docia-arc-staging)"]
    end

    subgraph SBX_DAG["Reusable: _reusable-deploy-env.yml (env=sandbox)"]
        BN["network (ubuntu-latest)"] --> BD["data (ubuntu-latest)"]
        BN --> BC["cluster (ubuntu-latest)"]
        BC --> BCA["cluster_addons (docia-arc-sandbox)"]
        BD --> BP["postgres_main (docia-arc-sandbox)<br/>MAIN_DB_DIRECT_CONNECT=1"]
        BCA --> BP
        BP --> BA["apps (docia-arc-sandbox)"]
    end

    subgraph PRD_DAG["Reusable: _reusable-deploy-env.yml (env=prod)"]
        PN["network (ubuntu-latest)"] --> PD["data (ubuntu-latest)"]
        PN --> PC["cluster (ubuntu-latest)"]
        PC --> PCA["cluster_addons (docia-arc-prod)"]
        PD --> PP["postgres_main (docia-arc-prod)<br/>MAIN_DB_DIRECT_CONNECT=1"]
        PCA --> PP
        PP --> PA["apps (docia-arc-prod)"]
    end
```

---

## 4. Workflow & Script Inventory

| File | Responsibility |
| :--- | :--- |
| `.github/actions/setup-pulumi-env/action.yml` | Shared non-root composite action (zero `sudo`): sets up Python 3.14, `uv`, SHA-256 verified `pulumi v3.280.0` and `scw v2.68.0` into `${RUNNER_TEMP}/docia-bin`, detects the embedded runner Node.js binary on ARC pods (for Pulumi's `pyright` typechecker), and runs `uv sync --locked`. |
| `.github/actions/install-zizmor/action.yml` | Shared composite action installing SHA-256 verified `zizmor v1.33.1` over TLS >= 1.2 into `/usr/local/bin/zizmor` for GitHub Actions security auditing (`SEC-13`). |
| `.github/zizmor.yml` | Tightly scoped `zizmor` configuration documenting justified rule exclusions (`secrets-inherit` on local reusable deploy workflows, `dangerous-triggers` on `robin.yml`). |
| `scripts/verify_release_tag.sh` | Fail-closed tag & branch ancestor verifier (executed directly from `origin/main` or `origin/sandbox` via `git show`): enforces strict SemVer regex, verifies `HEAD == refs/tags/<tag>^{commit}`, and checks `git merge-base --is-ancestor` against `origin/main` or `origin/sandbox`. |
| `scripts/ci_pulumi_deploy.sh` | Fail-closed Pulumi CI runner: validates stack/environment allowlists, sources `scripts/load_env.sh` (ephemeral S3 profile + Secret Manager vault), enforces non-empty `PULUMI_BACKEND_URL` and `PULUMI_CONFIG_PASSPHRASE_FILE`, enables direct private SQL connect for PostgreSQL stacks, injects runtime `GRAFANA_HTTP_HEADERS` (with `::add-mask::`) exclusively for `STACK=observability` so `SCW_SECRET_KEY` is never persisted in S3 state (`SEC-08`), runs `pulumi up --yes --non-interactive --diff --suppress-outputs`, writes a clean summary to `$GITHUB_STEP_SUMMARY`, and removes `$DOCIA_INFRA_RUNTIME_DIR` on `EXIT`/`INT`/`TERM`. |
| `.github/workflows/_reusable-deploy-env.yml` | Reusable parallelized DAG workflow for per-environment stacks (`staging`, `sandbox`, `prod`). |
| `.github/workflows/_reusable-deploy-shared.yml` | Reusable parallelized DAG workflow for `shared` pre-production singleton stacks (`base`, `analytics`, `observability`, `postgres_analytics`). |
| `.github/workflows/deploy-staging.yml` | Staging (`network`, `data`, `cluster`, `postgres_main`, `apps`) → `evals` (`shared`) deployment triggered on `push` to `develop`. |
| `.github/workflows/deploy-sandbox.yml` | Sandbox deployment triggered on `release` (`published`) with `-sandbox` tag verification. |
| `.github/workflows/deploy-prod.yml` | Shared (`base`, `analytics`, `observability`, `postgres_analytics`) → Production (`network`, `data`, `cluster`, `postgres_main`, `apps`) → `dbt` ∥ `metabase` (`shared`) deployment triggered on `release` (`published`) with strict SemVer tag verification on `main`. |
| `.github/workflows/robin.yml` | Manual LLM PR review workflow (`antongulin/robin`, triggered exclusively via `/robin` comment from maintainers) hardened with the `SEC-12` fail-closed `pr_origin` anti-fork guard (`head.repo.full_name == github.repository`, zero `actions/checkout`, zero `${{ ... }}` shell interpolation). |

---

## 5. GitHub Repository & Environment Configuration Guide

To activate the CD pipelines on `etalab-ia/document-ia-infra`, configure the following three **GitHub Environments** under **Settings → Environments**:

| GitHub Environment | Deployment Branch / Tag Policy | Required Environment Secrets |
| :--- | :--- | :--- |
| `staging` | Selected branches: `develop` | `SCW_ACCESS_KEY`, `SCW_SECRET_KEY`, `SCW_DEFAULT_PROJECT_ID` |
| `sandbox` | Selected tags: `v*-sandbox` | `SCW_ACCESS_KEY`, `SCW_SECRET_KEY`, `SCW_DEFAULT_PROJECT_ID` |
| `production` | Selected tags: `v*` (paired with `verify_release_tag.sh` rejecting `-sandbox` and non-`main` tags) | `SCW_ACCESS_KEY`, `SCW_SECRET_KEY`, `SCW_DEFAULT_PROJECT_ID` |

> [!IMPORTANT]
> Configure **GitHub Branch & Tag Rulesets** so that only repository maintainers can push/merge to `develop`, `sandbox`, and `main`, and only maintainers can create `v*` tags and publish GitHub Releases.

See [docs/SECURITY_AND_SECRETS.md](SECURITY_AND_SECRETS.md#4-scaleway-iam-requirements) for the exact Scaleway IAM permissions of the dedicated `document-ia-ci` IAM Application.
