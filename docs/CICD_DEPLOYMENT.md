# Automated Multi-Environment CI/CD Deployment (Pulumi & ARC)

This document describes the automated continuous deployment (CD) architecture for **`document-ia-infra`**, covering GitHub Actions workflows, hybrid runner topology (`ubuntu-latest` + ephemeral Scaleway Kapsule ARC runners), release tag verification, and security hardening (Policy D7).

---

## 1. Security & Design Principles

1. **Zero Scaleway secrets and zero self-hosted runners on Pull Requests**:
   - Because `etalab-ia/document-ia-infra` is a **public repository**, Pull Requests only trigger static verification workflows (`document-ia-infra-ci.yml`, `osv-scanner.yml`) on GitHub-hosted `ubuntu-latest` runners (`robin.yml` is triggered manually only via `/robin` PR comments).
   - No Scaleway credentials and no private VPC ARC runners are ever reachable from external PRs or forks.
2. **Maximum GitHub-hosted runner usage (`ubuntu-latest`), minimal private VPC ARC surface**:
   - **10 out of 12 stacks** (`base`, `network`, `analytics`, `observability`, `data`, `cluster`, `apps`, `dbt`, `evals`, `metabase`) communicate exclusively with public HTTPS endpoints (Scaleway API, Kapsule managed control plane) and execute on **`ubuntu-latest`**.
   - **Only 2 stacks** (`postgres_main` and `postgres_analytics`) require private `TCP/5432` access inside the Scaleway VPC and execute on **ephemeral scale-to-zero ARC runners** (`docia-arc-staging`, `docia-arc-sandbox`, `docia-arc-prod`) with `MAIN_DB_DIRECT_CONNECT=1` / `ANALYTICS_DIRECT_CONNECT=1` (no SSH bastion required in CI/CD; the SSH bastion remains reserved for local development and break-glass recovery).
3. **Strict GitHub Actions hardening (Policy D7 & OWASP)**:
   - `permissions: {}` at workflow scope; minimal `contents: read` at job scope.
   - `secrets: inherit` is strictly restricted to local reusable workflows (`./.github/workflows/_reusable-*.yml`), where GitHub Actions requires it to resolve GitHub Environment secrets declared on called jobs (never used for external workflows).
   - `GITHUB_TOKEN` (`${{ github.token }}`, scoped to `contents: read`) is passed to `pulumi up` steps to prevent GitHub API rate-limiting when downloading Pulumi resource plugins.
   - Full 40-character commit SHA pinning for all third-party actions and SHA-256 verification for downloaded binaries (`pulumi v3.280.0`, `scw v2.68.0`).
   - `persist-credentials: false` on every `actions/checkout`.
   - Zero `sudo` in `.github/actions/setup-pulumi-env/action.yml` (full compatibility with hardened non-root ARC pods: `runAsNonRoot: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]`), with automatic detection of the embedded runner Node.js binary (`${HOME}/externals/node*/bin` / `/home/runner/externals/node*/bin`, preferring `node24` before `node20`) for Pulumi's `pyright` typechecker.
   - Zero `${{ ... }}` expression interpolation inside `run:` blocks (all dynamic values are passed through `env:`).
   - Strict `concurrency` with **`cancel-in-progress: false`** per environment to prevent orphaned Pulumi S3 state locks.
   - Ephemeral runtime directory (`$DOCIA_INFRA_RUNTIME_DIR`) wiped on exit and signals (`EXIT`, `INT`, `TERM`) via `trap`; Pulumi runs with `--non-interactive --suppress-outputs` to prevent secret leakage in CI logs.

---

## 2. Deployment Trigger & Runner Matrix

| Target | Git Trigger | Tag Regex & Ancestor Guard (`scripts/verify_release_tag.sh`) | GitHub Environment | Stacks Deployed (DAG) | Private VPC ARC Runner |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Pull Request** | `pull_request` → `develop` (`robin.yml`: manual `/robin` comment only) | N/A (static CI only) | None | None (`uv-lock`, `build-lint-test`, `gitleaks`, `osv-scanner`; `robin` manual via `/robin`) | None (`ubuntu-latest` only) |
| **Staging + evals** | `push` → `develop` | Branch `develop` only | `staging` | **1. `staging`**: `network` → (`data` ∥ `cluster`) → `postgres_main` → `apps`<br>**2. `evals` (`shared`)**: `evals` (depends on `data/staging`, `cluster/staging`, `network/staging`) | `docia-arc-staging` (`postgres_main`) |
| **Sandbox** | `release` (`published`) | `^v(0\|[1-9][0-9]*)\.(0\|[1-9][0-9]*)\.(0\|[1-9][0-9]*)-sandbox$` + ancestor of `origin/sandbox` | `sandbox` | `network` → (`data` ∥ `cluster`) → `postgres_main` → `apps` (`env=sandbox`) | `docia-arc-sandbox` (`postgres_main`) |
| **Shared + Prod + dbt + metabase** | `release` (`published`, non-draft, non-prerelease) | `^v(0\|[1-9][0-9]*)\.(0\|[1-9][0-9]*)\.(0\|[1-9][0-9]*)$` + ancestor of `origin/main` | `production` | **1. `shared`**: `base` → (`analytics` ∥ `observability`) → `postgres_analytics`<br>**2. `prod`**: `network` → (`data` ∥ `cluster`) → `postgres_main` → `apps`<br>**3. `dbt` & `metabase` (`shared`)**: `dbt` ∥ `metabase` (depend on `postgres_analytics`, `network/prod`, `cluster/prod`) | `docia-arc-prod` (`postgres_analytics` + `postgres_main`) |

### ARC Runner Isolation & Accepted Residual Risk (`SEC-02`)

- **Strict environment boundary (`production` secrets never touch `staging`)**:
  - `deploy-prod.yml` executes both `postgres_analytics` (`_reusable-deploy-shared.yml`) and `postgres_main` (`_reusable-deploy-env.yml`) exclusively on **`docia-arc-prod`**.
  - `cluster:arc_analytics_subnet_cidr` (`172.16.0.0/24`) is enforced fail-closed to **`prod` only** (`stacks/cluster/arc.py`): `docia-arc-staging` and `docia-arc-sandbox` have zero `NetworkPolicy` egress to `pg-analytics`.
- **Initial bootstrap prerequisite**:
  - Initial stack creations are always performed manually before CI/CD takes over. In particular, `make up stack=cluster env=prod` must be run once manually to provision `docia-arc-prod` before triggering the first `deploy-prod.yml` release (since `deploy-shared` → `postgres-analytics` executes before `deploy-prod` → `cluster`).
- **Accepted residual risk (shared GitHub App)**:
  - Due to organizational constraints, a single GitHub App is currently shared across `staging`, `sandbox`, and `prod` (each cluster registers a unique `runnerScaleSetName`: `docia-arc-staging`, `docia-arc-sandbox`, `docia-arc-prod`, and each stack encrypts `cluster:arc_github_app_private_key` with its own Pulumi `encryptionsalt`).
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
    STG_DAG --> EVALS["deploy-evals: evals (shared, ubuntu-latest)"]
    SBX --> VER_SBX["verify_release_tag.sh sandbox<br/>Regex + is-ancestor origin/sandbox"] --> SBX_DAG
    PRD --> VER_PRD["verify_release_tag.sh prod<br/>Regex + is-ancestor origin/main"] --> SHARED_DAG

    subgraph SHARED_DAG["Reusable: _reusable-deploy-shared.yml (env=shared)"]
        BASE["base (ubuntu-latest)"] --> ANA["analytics (ubuntu-latest)"]
        BASE --> OBS["observability (ubuntu-latest)"]
        ANA --> PGA["postgres_analytics (docia-arc-prod)<br/>ANALYTICS_DIRECT_CONNECT=1"]
    end

    SHARED_DAG --> PRD_DAG
    PRD_DAG --> DBT["deploy-dbt: dbt (shared, ubuntu-latest)"]
    PRD_DAG --> META["deploy-metabase: metabase (shared, ubuntu-latest)"]

    subgraph STG_DAG["Reusable: _reusable-deploy-env.yml (env=staging)"]
        SN["network (ubuntu-latest)"] --> SD["data (ubuntu-latest)"]
        SN --> SC["cluster (ubuntu-latest)"]
        SD --> SP["postgres_main (docia-arc-staging)<br/>MAIN_DB_DIRECT_CONNECT=1"]
        SC --> SP
        SP --> SA["apps (ubuntu-latest)"]
    end

    subgraph SBX_DAG["Reusable: _reusable-deploy-env.yml (env=sandbox)"]
        BN["network (ubuntu-latest)"] --> BD["data (ubuntu-latest)"]
        BN --> BC["cluster (ubuntu-latest)"]
        BD --> BP["postgres_main (docia-arc-sandbox)<br/>MAIN_DB_DIRECT_CONNECT=1"]
        BC --> BP
        BP --> BA["apps (ubuntu-latest)"]
    end

    subgraph PRD_DAG["Reusable: _reusable-deploy-env.yml (env=prod)"]
        PN["network (ubuntu-latest)"] --> PD["data (ubuntu-latest)"]
        PN --> PC["cluster (ubuntu-latest)"]
        PD --> PP["postgres_main (docia-arc-prod)<br/>MAIN_DB_DIRECT_CONNECT=1"]
        PC --> PP
        PP --> PA["apps (ubuntu-latest)"]
    end
```

---

## 4. Workflow & Script Inventory

| File | Responsibility |
| :--- | :--- |
| `.github/actions/setup-pulumi-env/action.yml` | Shared non-root composite action (zero `sudo`): sets up Python 3.14, `uv`, SHA-256 verified `pulumi v3.280.0` and `scw v2.68.0` into `${RUNNER_TEMP}/docia-bin`, detects the embedded runner Node.js binary on ARC pods (for Pulumi's `pyright` typechecker), and runs `uv sync --locked`. |
| `scripts/verify_release_tag.sh` | Fail-closed tag & branch ancestor verifier (executed directly from `origin/main` or `origin/sandbox` via `git show`): enforces strict SemVer regex, verifies `HEAD == refs/tags/<tag>^{commit}`, and checks `git merge-base --is-ancestor` against `origin/main` or `origin/sandbox`. |
| `scripts/ci_pulumi_deploy.sh` | Fail-closed Pulumi CI runner: validates stack/environment allowlists, sources `scripts/load_env.sh` (ephemeral S3 profile + Secret Manager vault), enforces non-empty `PULUMI_BACKEND_URL` and `PULUMI_CONFIG_PASSPHRASE_FILE`, enables direct private SQL connect for PostgreSQL stacks, runs `pulumi up --yes --non-interactive --diff --suppress-outputs`, writes a clean summary to `$GITHUB_STEP_SUMMARY`, and removes `$DOCIA_INFRA_RUNTIME_DIR` on `EXIT`/`INT`/`TERM`. |
| `.github/workflows/_reusable-deploy-env.yml` | Reusable parallelized DAG workflow for per-environment stacks (`staging`, `sandbox`, `prod`). |
| `.github/workflows/_reusable-deploy-shared.yml` | Reusable parallelized DAG workflow for `shared` pre-production singleton stacks (`base`, `analytics`, `observability`, `postgres_analytics`). |
| `.github/workflows/deploy-staging.yml` | Staging (`network`, `data`, `cluster`, `postgres_main`, `apps`) → `evals` (`shared`) deployment triggered on `push` to `develop`. |
| `.github/workflows/deploy-sandbox.yml` | Sandbox deployment triggered on `release` (`published`) with `-sandbox` tag verification. |
| `.github/workflows/deploy-prod.yml` | Shared (`base`, `analytics`, `observability`, `postgres_analytics`) → Production (`network`, `data`, `cluster`, `postgres_main`, `apps`) → `dbt` ∥ `metabase` (`shared`) deployment triggered on `release` (`published`) with strict SemVer tag verification on `main`. |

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
