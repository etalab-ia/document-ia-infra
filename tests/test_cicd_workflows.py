"""Tests unitaires et fonctionnels des pipelines CI/CD Pulumi multi-environnements."""

from __future__ import annotations

import base64
import json
import os
import re
import shutil
import stat
import subprocess
from pathlib import Path
from typing import Any

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
WORKFLOWS_DIR = REPO_ROOT / ".github" / "workflows"
SETUP_ACTION_PATH = REPO_ROOT / ".github" / "actions" / "setup-pulumi-env" / "action.yml"
VERIFY_TAG_SCRIPT = REPO_ROOT / "scripts" / "verify_release_tag.sh"
CI_DEPLOY_SCRIPT = REPO_ROOT / "scripts" / "ci_pulumi_deploy.sh"

DEPLOY_WORKFLOW_FILES = [
    WORKFLOWS_DIR / "_reusable-deploy-env.yml",
    WORKFLOWS_DIR / "_reusable-deploy-shared.yml",
    WORKFLOWS_DIR / "deploy-staging.yml",
    WORKFLOWS_DIR / "deploy-sandbox.yml",
    WORKFLOWS_DIR / "deploy-prod.yml",
]

CALLER_WORKFLOW_FILES = [
    WORKFLOWS_DIR / "deploy-staging.yml",
    WORKFLOWS_DIR / "deploy-sandbox.yml",
    WORKFLOWS_DIR / "deploy-prod.yml",
]

PR_WORKFLOW_FILES = [
    WORKFLOWS_DIR / "document-ia-infra-ci.yml",
    WORKFLOWS_DIR / "osv-scanner.yml",
    WORKFLOWS_DIR / "robin.yml",
]

SHA_PIN_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*@[0-9a-f]{40}$")
EXPR_RE = re.compile(r"\$\{\{.*?\}\}")


def _load_yaml(path: Path) -> dict[Any, Any]:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert isinstance(data, dict), f"{path} doit contenir un mapping YAML"
    return data


def _workflow_triggers(data: dict[Any, Any]) -> dict[str, Any]:
    # PyYAML (YAML 1.1) parse la clé non quotée `on:` en booléen True.
    triggers = data.get("on") if "on" in data else data.get(True)
    assert isinstance(triggers, dict), "La section `on:` doit être un mapping"
    return triggers


def _iter_steps(data: dict[Any, Any]) -> list[tuple[str, dict[str, Any]]]:
    steps: list[tuple[str, dict[str, Any]]] = []
    if "jobs" in data and isinstance(data["jobs"], dict):
        for job_id, job in data["jobs"].items():
            if isinstance(job, dict) and isinstance(job.get("steps"), list):
                for step in job["steps"]:
                    if isinstance(step, dict):
                        steps.append((str(job_id), step))
    if "runs" in data and isinstance(data["runs"], dict):
        run_steps = data["runs"].get("steps")
        if isinstance(run_steps, list):
            for step in run_steps:
                if isinstance(step, dict):
                    steps.append(("composite", step))
    return steps


# =============================================================================
# 1. Validation structurelle & sécurité (Politique D7 / OWASP)
# =============================================================================


@pytest.mark.parametrize("workflow_path", DEPLOY_WORKFLOW_FILES, ids=lambda p: p.name)
def test_workflow_permissions_least_privilege(workflow_path: Path) -> None:
    """permissions: {} au niveau workflow et contents: read minimal sur chaque job."""
    data = _load_yaml(workflow_path)
    assert data.get("permissions") == {}, f"{workflow_path.name} doit définir permissions: {{}}"

    jobs = data.get("jobs")
    assert isinstance(jobs, dict) and jobs, f"{workflow_path.name} doit définir au moins un job"
    for job_id, job in jobs.items():
        assert isinstance(job, dict)
        assert job.get("permissions") == {"contents": "read"}, (
            f"{workflow_path.name}:{job_id} doit limiter permissions à contents: read"
        )


@pytest.mark.parametrize(
    "yaml_path",
    [*DEPLOY_WORKFLOW_FILES, SETUP_ACTION_PATH],
    ids=lambda p: p.relative_to(REPO_ROOT).as_posix(),
)
def test_third_party_actions_pinned_by_40_char_sha(yaml_path: Path) -> None:
    """Toutes les actions tierces sont épinglées par un SHA Git de 40 caractères."""
    data = _load_yaml(yaml_path)
    for scope, step in _iter_steps(data):
        uses = step.get("uses")
        if not isinstance(uses, str):
            continue
        if uses.startswith("./"):
            continue
        assert SHA_PIN_RE.match(uses), (
            f"{yaml_path.name}:{scope} utilise une action non épinglée par SHA-40 : {uses}"
        )


@pytest.mark.parametrize("workflow_path", DEPLOY_WORKFLOW_FILES, ids=lambda p: p.name)
def test_checkout_disables_persist_credentials(workflow_path: Path) -> None:
    """Tous les actions/checkout doivent définir persist-credentials: false."""
    data = _load_yaml(workflow_path)
    for job_id, step in _iter_steps(data):
        uses = step.get("uses")
        if isinstance(uses, str) and uses.startswith("actions/checkout@"):
            with_cfg = step.get("with")
            assert isinstance(with_cfg, dict)
            assert with_cfg.get("persist-credentials") is False, (
                f"{workflow_path.name}:{job_id} doit définir persist-credentials: false"
            )


@pytest.mark.parametrize(
    "yaml_path",
    [*DEPLOY_WORKFLOW_FILES, SETUP_ACTION_PATH],
    ids=lambda p: p.relative_to(REPO_ROOT).as_posix(),
)
def test_no_expression_interpolation_in_run_blocks(yaml_path: Path) -> None:
    """Aucune interpolation ${{ ... }} directe dans les blocs run: (anti-injection)."""
    data = _load_yaml(yaml_path)
    for scope, step in _iter_steps(data):
        run_block = step.get("run")
        if isinstance(run_block, str):
            assert not EXPR_RE.search(run_block), (
                f"{yaml_path.name}:{scope} contient une interpolation ${{{{ ... }}}} dans run:"
            )


def test_setup_pulumi_env_action_is_non_root_and_sha256_verified() -> None:
    """L'action composite setup-pulumi-env n'utilise jamais sudo et vérifie les SHA-256."""
    raw = SETUP_ACTION_PATH.read_text(encoding="utf-8")
    assert not re.search(r"(?m)^\s*[^#]*\bsudo\b", raw), (
        "setup-pulumi-env/action.yml ne doit jamais invoquer sudo"
    )
    assert "f964ca7f939b6a991ed69708f8635b873bcebdef5b0e4d01f7fcf50a87d89642" in raw
    assert "ccae8d0b4701a8e32f0808b72372c5b8a27fd3a87e268b27bed1b3d02ab9cdf7" in raw
    assert "sha256sum -c -" in raw
    assert "uv sync --locked" in raw
    assert "externals/node24/bin" in raw
    assert "${HOME}/externals/node24/bin" in raw
    assert raw.index("externals/node24/bin") < raw.index("externals/node20/bin")


@pytest.mark.parametrize("workflow_path", CALLER_WORKFLOW_FILES, ids=lambda p: p.name)
def test_deploy_workflows_concurrency_no_pr_and_scoped_secrets_inherit(
    workflow_path: Path,
) -> None:
    """cancel-in-progress: false, zéro PR et secrets: inherit réservé aux réutilisables locaux."""
    data = _load_yaml(workflow_path)
    concurrency = data.get("concurrency")
    assert isinstance(concurrency, dict)
    assert concurrency.get("cancel-in-progress") is False, (
        f"{workflow_path.name} doit définir concurrency.cancel-in-progress: false"
    )

    triggers = _workflow_triggers(data)
    assert "pull_request" not in triggers
    assert "pull_request_target" not in triggers

    for job_id, job in data["jobs"].items():
        assert isinstance(job, dict)
        uses = job.get("uses")
        is_local_reusable = (
            isinstance(uses, str)
            and uses.startswith("./.github/workflows/_reusable-")
            and uses.endswith(".yml")
        )
        if is_local_reusable:
            assert job.get("secrets") == "inherit", (
                f"{workflow_path.name}:{job_id} appelle un workflow réutilisable local "
                "et doit définir secrets: inherit pour résoudre les Environment secrets"
            )
        else:
            assert "secrets" not in job, (
                f"{workflow_path.name}:{job_id} ne doit pas propager secrets: "
                "(réservé exclusivement aux workflows réutilisables locaux)"
            )


@pytest.mark.parametrize("workflow_path", PR_WORKFLOW_FILES, ids=lambda p: p.name)
def test_pr_workflows_never_reference_scw_secrets_or_arc_runners(workflow_path: Path) -> None:
    """Les workflows exécutés sur pull_request n'utilisent ni secrets SCW_ ni runners ARC."""
    raw = workflow_path.read_text(encoding="utf-8")
    assert "SCW_" not in raw, f"{workflow_path.name} ne doit jamais référencer SCW_"
    assert "docia-arc-" not in raw, f"{workflow_path.name} ne doit jamais cibler docia-arc-"


@pytest.mark.parametrize(
    "workflow_name",
    ["document-ia-infra-ci.yml", "osv-scanner.yml"],
)
def test_ci_workflows_trigger_on_gitflow_branches_and_pr(workflow_name: str) -> None:
    """CI et OSV-Scanner déclenchent push sur develop/sandbox/main ainsi que pull_request."""
    data = _load_yaml(WORKFLOWS_DIR / workflow_name)
    triggers = _workflow_triggers(data)
    assert "pull_request" in triggers
    assert triggers["push"]["branches"] == ["develop", "sandbox", "main"]
    expected_cancel = (
        "${{ github.ref != 'refs/heads/develop' "
        "&& github.ref != 'refs/heads/sandbox' && github.ref != 'refs/heads/main' }}"
    )
    assert data["concurrency"]["cancel-in-progress"] == expected_cancel


def test_deploy_steps_pass_github_token() -> None:
    """Chaque step 'Deploy stack ...' transmet GITHUB_TOKEN pour les plugins Pulumi."""
    target_files = [
        WORKFLOWS_DIR / "_reusable-deploy-env.yml",
        WORKFLOWS_DIR / "_reusable-deploy-shared.yml",
        WORKFLOWS_DIR / "deploy-staging.yml",
        WORKFLOWS_DIR / "deploy-prod.yml",
    ]
    checked_steps = 0
    for workflow_path in target_files:
        data = _load_yaml(workflow_path)
        for job_id, step in _iter_steps(data):
            name = step.get("name")
            if isinstance(name, str) and name.startswith("Deploy stack "):
                env_cfg = step.get("env")
                assert isinstance(env_cfg, dict), (
                    f"{workflow_path.name}:{job_id}:{name} doit définir env:"
                )
                assert env_cfg.get("GITHUB_TOKEN") == "${{ github.token }}", (
                    f"{workflow_path.name}:{job_id}:{name} doit transmettre "
                    "GITHUB_TOKEN: ${{ github.token }}"
                )
                checked_steps += 1
    assert checked_steps == 13


# =============================================================================
# 2. Validation des graphes DAG (needs, runners, parallélisme, anti-TOCTOU)
# =============================================================================


def test_reusable_deploy_env_dag_and_runners() -> None:
    """Vérifie le DAG Layer 3A/3B (cluster ubuntu-latest -> cluster-addons/pg/apps sur ARC)."""
    data = _load_yaml(WORKFLOWS_DIR / "_reusable-deploy-env.yml")
    jobs = data["jobs"]

    assert set(jobs.keys()) == {
        "network",
        "data",
        "cluster",
        "cluster-addons",
        "postgres-main",
        "apps",
    }
    assert "needs" not in jobs["network"]
    assert jobs["network"]["runs-on"] == "ubuntu-latest"

    assert jobs["data"]["needs"] == ["network"]
    assert jobs["data"]["runs-on"] == "ubuntu-latest"

    assert jobs["cluster"]["needs"] == ["network"]
    assert jobs["cluster"]["runs-on"] == "ubuntu-latest"
    assert jobs["cluster"]["timeout-minutes"] == 45

    assert jobs["cluster-addons"]["needs"] == ["network", "cluster"]
    assert jobs["cluster-addons"]["runs-on"] == "${{ inputs.arc_runner }}"
    assert jobs["cluster-addons"]["timeout-minutes"] == 45

    assert jobs["postgres-main"]["needs"] == ["data", "cluster-addons"]
    assert jobs["postgres-main"]["runs-on"] == "${{ inputs.arc_runner }}"

    assert jobs["apps"]["needs"] == ["data", "cluster", "cluster-addons", "postgres-main"]
    assert jobs["apps"]["runs-on"] == "${{ inputs.arc_runner }}"


def test_reusable_deploy_shared_dag_and_runners() -> None:
    """Vérifie le DAG shared pré-prod (analytics || observability -> postgres-analytics)."""
    data = _load_yaml(WORKFLOWS_DIR / "_reusable-deploy-shared.yml")
    triggers = _workflow_triggers(data)
    inputs = triggers["workflow_call"]["inputs"]
    assert inputs["github_environment"]["default"] == "production"
    assert inputs["arc_runner"]["default"] == "docia-arc-prod"

    jobs = data["jobs"]
    assert set(jobs.keys()) == {
        "base",
        "analytics",
        "observability",
        "postgres-analytics",
    }
    assert "needs" not in jobs["base"]
    assert jobs["base"]["runs-on"] == "ubuntu-latest"
    assert jobs["analytics"]["needs"] == ["base"]
    assert jobs["analytics"]["runs-on"] == "ubuntu-latest"
    assert jobs["observability"]["needs"] == ["base"]
    assert jobs["observability"]["runs-on"] == "ubuntu-latest"
    assert jobs["postgres-analytics"]["needs"] == ["base", "analytics"]
    assert jobs["postgres-analytics"]["runs-on"] == "${{ inputs.arc_runner }}"


def test_caller_workflows_wiring_and_anti_toctou() -> None:
    """Vérifie le câblage staging (deploy-evals), sandbox et prod (deploy-dbt) et SEC-01."""
    staging = _load_yaml(WORKFLOWS_DIR / "deploy-staging.yml")
    assert _workflow_triggers(staging)["push"]["branches"] == ["develop"]
    staging_job = staging["jobs"]["deploy-staging"]
    assert staging_job["uses"] == "./.github/workflows/_reusable-deploy-env.yml"
    assert staging_job["with"]["pulumi_env"] == "staging"
    assert staging_job["with"]["github_environment"] == "staging"
    assert staging_job["with"]["arc_runner"] == "docia-arc-staging"
    assert staging_job["with"]["checkout_ref"] == "${{ github.sha }}"

    deploy_evals = staging["jobs"]["deploy-evals"]
    assert deploy_evals["name"] == "Deploy evals (shared)"
    assert deploy_evals["needs"] == ["deploy-staging"]
    assert deploy_evals["runs-on"] == "docia-arc-staging"
    assert deploy_evals["timeout-minutes"] == 30
    assert deploy_evals["environment"] == "staging"
    assert deploy_evals["permissions"] == {"contents": "read"}
    assert deploy_evals["steps"][0]["with"]["ref"] == "${{ github.sha }}"
    assert deploy_evals["steps"][0]["with"]["persist-credentials"] is False
    assert deploy_evals["steps"][1]["uses"] == "./.github/actions/setup-pulumi-env"
    assert deploy_evals["steps"][2]["env"]["STACK_NAME"] == "evals"
    assert deploy_evals["steps"][2]["env"]["PULUMI_ENV"] == "shared"
    assert (
        deploy_evals["steps"][2]["run"]
        == 'bash scripts/ci_pulumi_deploy.sh "${STACK_NAME}" "${PULUMI_ENV}"'
    )

    sandbox = _load_yaml(WORKFLOWS_DIR / "deploy-sandbox.yml")
    assert _workflow_triggers(sandbox)["release"]["types"] == ["published"]
    sbx_verify = sandbox["jobs"]["verify-release-tag"]
    assert (
        sbx_verify["if"]
        == "endsWith(github.event.release.tag_name, '-sandbox') && !github.event.release.draft"
    )
    assert sbx_verify["outputs"] == {"verified_sha": "${{ steps.verify.outputs.verified_sha }}"}
    assert sbx_verify["steps"][0]["with"]["ref"] == "refs/tags/${{ github.event.release.tag_name }}"
    sbx_verify_run = sbx_verify["steps"][1]["run"]
    assert (
        'git show "refs/remotes/origin/sandbox:scripts/verify_release_tag.sh" '
        '| bash -s -- sandbox "${RELEASE_TAG}"'
    ) in sbx_verify_run
    assert "bash scripts/verify_release_tag.sh" not in sbx_verify_run
    assert sandbox["jobs"]["deploy-sandbox"]["needs"] == ["verify-release-tag"]
    assert sandbox["jobs"]["deploy-sandbox"]["with"]["pulumi_env"] == "sandbox"
    assert sandbox["jobs"]["deploy-sandbox"]["with"]["arc_runner"] == "docia-arc-sandbox"
    assert (
        sandbox["jobs"]["deploy-sandbox"]["with"]["checkout_ref"]
        == "${{ needs.verify-release-tag.outputs.verified_sha }}"
    )

    prod = _load_yaml(WORKFLOWS_DIR / "deploy-prod.yml")
    assert _workflow_triggers(prod)["release"]["types"] == ["published"]
    prod_verify = prod["jobs"]["verify-release-tag"]
    assert prod_verify["if"] == (
        "!endsWith(github.event.release.tag_name, '-sandbox') "
        "&& !github.event.release.draft && !github.event.release.prerelease"
    )
    assert prod_verify["outputs"] == {"verified_sha": "${{ steps.verify.outputs.verified_sha }}"}
    assert (
        prod_verify["steps"][0]["with"]["ref"] == "refs/tags/${{ github.event.release.tag_name }}"
    )
    prod_verify_run = prod_verify["steps"][1]["run"]
    assert (
        'git show "refs/remotes/origin/main:scripts/verify_release_tag.sh" '
        '| bash -s -- prod "${RELEASE_TAG}"'
    ) in prod_verify_run
    assert "bash scripts/verify_release_tag.sh" not in prod_verify_run

    assert prod["jobs"]["deploy-shared"]["needs"] == ["verify-release-tag"]
    assert (
        prod["jobs"]["deploy-shared"]["uses"] == "./.github/workflows/_reusable-deploy-shared.yml"
    )
    assert prod["jobs"]["deploy-shared"]["with"]["arc_runner"] == "docia-arc-prod"
    assert (
        prod["jobs"]["deploy-shared"]["with"]["checkout_ref"]
        == "${{ needs.verify-release-tag.outputs.verified_sha }}"
    )

    assert prod["jobs"]["deploy-prod"]["needs"] == ["verify-release-tag", "deploy-shared"]
    assert prod["jobs"]["deploy-prod"]["uses"] == "./.github/workflows/_reusable-deploy-env.yml"
    assert prod["jobs"]["deploy-prod"]["with"]["pulumi_env"] == "prod"
    assert prod["jobs"]["deploy-prod"]["with"]["github_environment"] == "production"
    assert prod["jobs"]["deploy-prod"]["with"]["arc_runner"] == "docia-arc-prod"
    assert (
        prod["jobs"]["deploy-prod"]["with"]["checkout_ref"]
        == "${{ needs.verify-release-tag.outputs.verified_sha }}"
    )

    deploy_dbt = prod["jobs"]["deploy-dbt"]
    assert deploy_dbt["needs"] == ["verify-release-tag", "deploy-shared", "deploy-prod"]
    assert deploy_dbt["runs-on"] == "docia-arc-prod"
    assert deploy_dbt["timeout-minutes"] == 30
    assert deploy_dbt["environment"] == "production"
    assert deploy_dbt["permissions"] == {"contents": "read"}
    assert (
        deploy_dbt["steps"][0]["with"]["ref"]
        == "${{ needs.verify-release-tag.outputs.verified_sha }}"
    )
    assert deploy_dbt["steps"][0]["with"]["persist-credentials"] is False
    assert deploy_dbt["steps"][1]["uses"] == "./.github/actions/setup-pulumi-env"
    assert deploy_dbt["steps"][2]["env"]["STACK_NAME"] == "dbt"
    assert deploy_dbt["steps"][2]["env"]["PULUMI_ENV"] == "shared"
    assert (
        deploy_dbt["steps"][2]["run"]
        == 'bash scripts/ci_pulumi_deploy.sh "${STACK_NAME}" "${PULUMI_ENV}"'
    )

    deploy_metabase = prod["jobs"]["deploy-metabase"]
    assert deploy_metabase["name"] == "Deploy metabase (shared)"
    assert deploy_metabase["needs"] == ["verify-release-tag", "deploy-shared", "deploy-prod"]
    assert deploy_metabase["runs-on"] == "docia-arc-prod"
    assert deploy_metabase["timeout-minutes"] == 30
    assert deploy_metabase["environment"] == "production"
    assert deploy_metabase["permissions"] == {"contents": "read"}
    assert (
        deploy_metabase["steps"][0]["with"]["ref"]
        == "${{ needs.verify-release-tag.outputs.verified_sha }}"
    )
    assert deploy_metabase["steps"][0]["with"]["persist-credentials"] is False
    assert deploy_metabase["steps"][1]["uses"] == "./.github/actions/setup-pulumi-env"
    assert deploy_metabase["steps"][2]["env"]["STACK_NAME"] == "metabase"
    assert deploy_metabase["steps"][2]["env"]["PULUMI_ENV"] == "shared"
    assert (
        deploy_metabase["steps"][2]["run"]
        == 'bash scripts/ci_pulumi_deploy.sh "${STACK_NAME}" "${PULUMI_ENV}"'
    )


def test_sec02_no_staging_arc_runner_in_prod_or_shared_workflows() -> None:
    """Garde-fou SEC-02 : aucune référence à `docia-arc-staging` dans prod ou shared."""
    for filename in ("deploy-prod.yml", "_reusable-deploy-shared.yml"):
        content = (WORKFLOWS_DIR / filename).read_text(encoding="utf-8")
        assert "docia-arc-staging" not in content, (
            f"SEC-02 violation : 'docia-arc-staging' trouvé dans {filename}"
        )


# =============================================================================
# 3. Tests fonctionnels de scripts/verify_release_tag.sh dans un dépôt Git tmp
# =============================================================================


def _git(repo: Path, *args: str) -> str:
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "Test Bot",
        "GIT_AUTHOR_EMAIL": "bot@example.invalid",
        "GIT_COMMITTER_NAME": "Test Bot",
        "GIT_COMMITTER_EMAIL": "bot@example.invalid",
    }
    proc = subprocess.run(
        ["git", *args],
        cwd=repo,
        env=env,
        check=True,
        capture_output=True,
        text=True,
    )
    return proc.stdout.strip()


def _init_test_git_repo(tmp_path: Path) -> Path:
    """Crée un dépôt Git local avec origin/main, origin/sandbox et une branche divergente."""
    remote = tmp_path / "remote.git"
    work = tmp_path / "work"
    _git(tmp_path, "init", "--bare", str(remote))
    _git(tmp_path, "clone", str(remote), str(work))
    _git(work, "checkout", "-b", "main")
    (work / "README.md").write_text("init\n", encoding="utf-8")
    _git(work, "add", "README.md")
    _git(work, "commit", "-m", "initial commit on main")
    _git(work, "push", "-u", "origin", "main")

    # Branche sandbox divergente
    _git(work, "checkout", "-b", "sandbox")
    (work / "sandbox.txt").write_text("sandbox\n", encoding="utf-8")
    _git(work, "add", "sandbox.txt")
    _git(work, "commit", "-m", "sandbox commit")
    _git(work, "push", "-u", "origin", "sandbox")

    # Branche rogue non mergée dans main ni sandbox
    _git(work, "checkout", "main")
    _git(work, "checkout", "-b", "rogue")
    (work / "rogue.txt").write_text("rogue\n", encoding="utf-8")
    _git(work, "add", "rogue.txt")
    _git(work, "commit", "-m", "rogue commit")
    _git(work, "push", "-u", "origin", "rogue")

    _git(work, "fetch", "origin")
    return work


def _run_verify_tag(
    repo: Path,
    mode: str,
    tag: str,
    github_output: Path | None = None,
) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    if github_output is not None:
        env["GITHUB_OUTPUT"] = str(github_output)
    else:
        env.pop("GITHUB_OUTPUT", None)
    return subprocess.run(
        ["bash", str(VERIFY_TAG_SCRIPT), mode, tag],
        cwd=repo,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


@pytest.mark.parametrize("tag", ["v0.0.1", "v1.2.3", "v12.34.56"])
def test_verify_release_tag_prod_valid(tmp_path: Path, tag: str) -> None:
    repo = _init_test_git_repo(tmp_path)
    _git(repo, "checkout", "main")
    _git(repo, "tag", tag)
    _git(repo, "checkout", tag)

    result = _run_verify_tag(repo, "prod", tag)
    assert result.returncode == 0, result.stderr


def test_verify_release_tag_annotated_tag_and_github_output(tmp_path: Path) -> None:
    """Un tag annoté (git tag -a) est déréférencé (^{commit}) et écrit verified_sha."""
    repo = _init_test_git_repo(tmp_path)
    _git(repo, "checkout", "main")
    expected_sha = _git(repo, "rev-parse", "HEAD")
    _git(repo, "tag", "-a", "v3.1.4", "-m", "Release v3.1.4")
    _git(repo, "checkout", "refs/tags/v3.1.4")

    gh_output = tmp_path / "github_output.txt"
    result = _run_verify_tag(repo, "prod", "v3.1.4", github_output=gh_output)
    assert result.returncode == 0, result.stderr
    assert gh_output.read_text(encoding="utf-8").strip() == f"verified_sha={expected_sha}"


@pytest.mark.parametrize(
    "tag",
    [
        "v01.0.0",
        "v1.0.0-sandbox",
        "v1.0.0-rc1",
        "1.0.0",
        "v1.0",
        "v1.0.0;id",
        "v1.0.0\n::notice::injected",
    ],
)
def test_verify_release_tag_prod_invalid_syntax(tmp_path: Path, tag: str) -> None:
    repo = _init_test_git_repo(tmp_path)
    _git(repo, "checkout", "main")

    result = _run_verify_tag(repo, "prod", tag)
    assert result.returncode != 0
    assert "::error::" in result.stderr
    assert len(result.stderr.strip().splitlines()) == 1


def test_verify_release_tag_prod_rejects_divergent_branch(tmp_path: Path) -> None:
    repo = _init_test_git_repo(tmp_path)
    _git(repo, "checkout", "rogue")
    _git(repo, "tag", "v2.0.0")
    _git(repo, "checkout", "v2.0.0")

    result = _run_verify_tag(repo, "prod", "v2.0.0")
    assert result.returncode != 0
    assert "ancêtre" in result.stderr


@pytest.mark.parametrize("tag", ["v1.2.3-sandbox", "v0.1.0-sandbox"])
def test_verify_release_tag_sandbox_valid(tmp_path: Path, tag: str) -> None:
    repo = _init_test_git_repo(tmp_path)
    _git(repo, "checkout", "sandbox")
    _git(repo, "tag", tag)
    _git(repo, "checkout", tag)

    result = _run_verify_tag(repo, "sandbox", tag)
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize("tag", ["v1.2.3", "v01.2.3-sandbox", "v1.2.3-sandbox-extra"])
def test_verify_release_tag_sandbox_invalid_syntax(tmp_path: Path, tag: str) -> None:
    repo = _init_test_git_repo(tmp_path)
    _git(repo, "checkout", "sandbox")

    result = _run_verify_tag(repo, "sandbox", tag)
    assert result.returncode != 0
    assert "::error::" in result.stderr


def test_verify_release_tag_sandbox_rejects_non_sandbox_branch(tmp_path: Path) -> None:
    repo = _init_test_git_repo(tmp_path)
    _git(repo, "checkout", "rogue")
    _git(repo, "tag", "v1.0.0-sandbox")
    _git(repo, "checkout", "v1.0.0-sandbox")

    result = _run_verify_tag(repo, "sandbox", "v1.0.0-sandbox")
    assert result.returncode != 0
    assert "ancêtre" in result.stderr


def test_verify_release_tag_rejects_invalid_mode_and_head_mismatch(tmp_path: Path) -> None:
    repo = _init_test_git_repo(tmp_path)
    _git(repo, "checkout", "main")
    _git(repo, "tag", "v1.0.0")

    bad_mode = _run_verify_tag(repo, "staging", "v1.0.0")
    assert bad_mode.returncode != 0

    # HEAD sur rogue alors que v1.0.0 pointe sur main
    _git(repo, "checkout", "rogue")
    head_mismatch = _run_verify_tag(repo, "prod", "v1.0.0")
    assert head_mismatch.returncode != 0
    assert "HEAD" in head_mismatch.stderr


# =============================================================================
# 4. Tests fonctionnels de scripts/ci_pulumi_deploy.sh (fail-closed, masque, cleanup)
# =============================================================================


def _run_ci_deploy(
    args: list[str],
    extra_env: dict[str, str] | None = None,
    script_path: Path = CI_DEPLOY_SCRIPT,
    cwd: Path = REPO_ROOT,
) -> subprocess.CompletedProcess[str]:
    clean_env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": os.environ.get("HOME", "/tmp"),
    }
    if extra_env:
        clean_env.update(extra_env)
    return subprocess.run(
        ["bash", str(script_path), *args],
        cwd=cwd,
        env=clean_env,
        capture_output=True,
        text=True,
        check=False,
    )


def _prepare_isolated_deploy_workspace(
    tmp_path: Path,
    stacks: tuple[str, ...] = (
        "network",
        "postgres_main",
        "postgres_analytics",
        "evals",
        "metabase",
    ),
) -> tuple[Path, Path, Path]:
    """Copie scripts + infra.env dans un workspace isolé (sans .env.local) avec stubs bin."""
    ws = tmp_path / "repo"
    (ws / "scripts").mkdir(parents=True)
    for stack_name in stacks:
        (ws / "stacks" / stack_name).mkdir(parents=True)
    (ws / ".venv" / "bin").mkdir(parents=True)
    shutil.copy2(CI_DEPLOY_SCRIPT, ws / "scripts" / "ci_pulumi_deploy.sh")
    shutil.copy2(REPO_ROOT / "scripts" / "load_env.sh", ws / "scripts" / "load_env.sh")
    shutil.copy2(REPO_ROOT / "infra.env", ws / "infra.env")

    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    return ws, ws / "scripts" / "ci_pulumi_deploy.sh", bin_dir


def _make_executable(path: Path, content: str) -> None:
    path.write_text(content, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR)


@pytest.mark.parametrize(
    ("stack", "env_name"),
    [
        ("unknown_stack", "staging"),
        ("network", "invalid_env"),
        ("base", "prod"),
        ("postgres_analytics", "staging"),
        ("evals", "staging"),
        ("evals", "prod"),
        ("metabase", "staging"),
        ("metabase", "prod"),
        ("network", "shared"),
        ("postgres_main", "shared"),
        ("unknown\n::notice::injected", "staging"),
        ("network", "invalid\n::notice::injected"),
        ("base", "prod\r\n::notice::injected"),
    ],
)
def test_ci_pulumi_deploy_rejects_invalid_stack_or_env(stack: str, env_name: str) -> None:
    result = _run_ci_deploy(
        [stack, env_name],
        extra_env={
            "SCW_ACCESS_KEY": "SCW-TEST-KEY",
            "SCW_SECRET_KEY": "secret-sentinel-value",
            "SCW_DEFAULT_PROJECT_ID": "00000000-0000-0000-0000-000000000000",
        },
    )
    assert result.returncode != 0
    assert "::error::" in result.stderr
    assert len(result.stderr.strip().splitlines()) == 1
    assert "secret-sentinel-value" not in result.stdout
    assert "secret-sentinel-value" not in result.stderr


def test_ci_pulumi_deploy_rejects_missing_scw_credentials_without_leaking() -> None:
    sentinel_secret = "super-sensitive-scw-secret-do-not-print"
    result = _run_ci_deploy(
        ["network", "staging"],
        extra_env={
            "SCW_SECRET_KEY": sentinel_secret,
            "SCW_DEFAULT_PROJECT_ID": "00000000-0000-0000-0000-000000000000",
        },
    )
    assert result.returncode != 0
    assert "::error::" in result.stderr
    assert sentinel_secret not in result.stdout
    assert sentinel_secret not in result.stderr


def test_ci_pulumi_deploy_fail_closed_vault_and_cleans_runtime_dir(tmp_path: Path) -> None:
    """Échoue fail-closed si Scaleway Vault échoue et nettoie DOCIA_INFRA_RUNTIME_DIR."""
    ws, script_path, bin_dir = _prepare_isolated_deploy_workspace(tmp_path)
    _make_executable(bin_dir / "scw", "#!/usr/bin/env bash\nexit 1\n")

    fake_home = tmp_path / "home"
    fake_xdg = tmp_path / "xdg"
    fake_home.mkdir()
    fake_xdg.mkdir()

    result = _run_ci_deploy(
        ["network", "staging"],
        script_path=script_path,
        cwd=ws,
        extra_env={
            "PATH": f"{bin_dir}:{os.environ.get('PATH', '/usr/bin:/bin')}",
            "HOME": str(fake_home),
            "XDG_RUNTIME_DIR": str(fake_xdg),
            "USER": "ciuser",
            "SCW_ACCESS_KEY": "SCW-TEST-KEY",
            "SCW_SECRET_KEY": "secret-sentinel-value",
            "SCW_DEFAULT_PROJECT_ID": "00000000-0000-0000-0000-000000000000",
        },
    )
    assert result.returncode != 0
    assert "::error::PULUMI_BACKEND_URL" in result.stderr
    assert not (fake_home / "Library" / "Caches" / "TemporaryItems" / "document-ia-infra").exists()
    assert not (fake_xdg / "document-ia-infra-ciuser").exists()


def test_ci_pulumi_deploy_masks_backend_in_github_actions_and_cleans_up(tmp_path: Path) -> None:
    """Émet ::add-mask:: pour bucket & backend URL en CI et nettoie le runtime dir en sortie."""
    ws, script_path, bin_dir = _prepare_isolated_deploy_workspace(tmp_path)
    vault_payload = json.dumps(
        {
            "PULUMI_STATE_BUCKET": "docia-internal-state-bucket-xyz",
            "PULUMI_CONFIG_PASSPHRASE": "dummy-test-passphrase",
        }
    )
    encoded = base64.b64encode(vault_payload.encode("utf-8")).decode("ascii")
    _make_executable(
        bin_dir / "scw",
        f'#!/usr/bin/env bash\nprintf \'{{"data":"{encoded}"}}\'\n',
    )
    _make_executable(
        bin_dir / "pulumi",
        '#!/usr/bin/env bash\nif [ "${1:-}" = "version" ]; then echo "v3.280.0"; fi\nexit 0\n',
    )

    fake_home = tmp_path / "home"
    fake_xdg = tmp_path / "xdg"
    fake_home.mkdir()
    fake_xdg.mkdir()
    summary_file = tmp_path / "step_summary.md"

    result = _run_ci_deploy(
        ["network", "staging"],
        script_path=script_path,
        cwd=ws,
        extra_env={
            "PATH": f"{bin_dir}:{os.environ.get('PATH', '/usr/bin:/bin')}",
            "HOME": str(fake_home),
            "XDG_RUNTIME_DIR": str(fake_xdg),
            "USER": "ciuser",
            "GITHUB_ACTIONS": "true",
            "GITHUB_STEP_SUMMARY": str(summary_file),
            "SCW_ACCESS_KEY": "SCW-TEST-KEY",
            "SCW_SECRET_KEY": "secret-sentinel-value",
            "SCW_DEFAULT_PROJECT_ID": "00000000-0000-0000-0000-000000000000",
        },
    )
    assert result.returncode == 0, result.stderr
    assert "::add-mask::docia-internal-state-bucket-xyz" in result.stdout
    assert "::add-mask::s3://docia-internal-state-bucket-xyz?" in result.stdout
    assert "stacks/network" in summary_file.read_text(encoding="utf-8")
    assert not (fake_home / "Library" / "Caches" / "TemporaryItems" / "document-ia-infra").exists()
    assert not (fake_xdg / "document-ia-infra-ciuser").exists()


@pytest.mark.parametrize(
    ("stack", "env_name", "expected_main", "expected_analytics"),
    [
        ("postgres_main", "staging", "1", ""),
        ("postgres_analytics", "shared", "", "1"),
        ("network", "staging", "", ""),
        ("evals", "shared", "", ""),
        ("metabase", "shared", "", ""),
    ],
)
def test_ci_pulumi_deploy_sets_direct_connect_env_for_postgres_stacks(
    tmp_path: Path,
    stack: str,
    env_name: str,
    expected_main: str,
    expected_analytics: str,
) -> None:
    """Exporte MAIN_DB_DIRECT_CONNECT / ANALYTICS_DIRECT_CONNECT uniquement pour les stacks DB."""
    ws, script_path, bin_dir = _prepare_isolated_deploy_workspace(tmp_path)
    vault_payload = json.dumps(
        {
            "PULUMI_STATE_BUCKET": "docia-internal-state-bucket-xyz",
            "PULUMI_CONFIG_PASSPHRASE": "dummy-test-passphrase",
        }
    )
    encoded = base64.b64encode(vault_payload.encode("utf-8")).decode("ascii")
    _make_executable(
        bin_dir / "scw",
        f'#!/usr/bin/env bash\nprintf \'{{"data":"{encoded}"}}\'\n',
    )

    env_capture_file = tmp_path / "pulumi_env_capture.txt"
    _make_executable(
        bin_dir / "pulumi",
        "#!/usr/bin/env bash\n"
        'if [ "${1:-}" = "version" ]; then echo "v3.280.0"; exit 0; fi\n'
        f'printf "MAIN=%s\\nANALYTICS=%s\\n" "${{MAIN_DB_DIRECT_CONNECT:-}}" '
        f'"${{ANALYTICS_DIRECT_CONNECT:-}}" > "{env_capture_file}"\n'
        "exit 0\n",
    )

    fake_home = tmp_path / "home"
    fake_xdg = tmp_path / "xdg"
    fake_home.mkdir()
    fake_xdg.mkdir()

    result = _run_ci_deploy(
        [stack, env_name],
        script_path=script_path,
        cwd=ws,
        extra_env={
            "PATH": f"{bin_dir}:{os.environ.get('PATH', '/usr/bin:/bin')}",
            "HOME": str(fake_home),
            "XDG_RUNTIME_DIR": str(fake_xdg),
            "USER": "ciuser",
            "SCW_ACCESS_KEY": "SCW-TEST-KEY",
            "SCW_SECRET_KEY": "secret-sentinel-value",
            "SCW_DEFAULT_PROJECT_ID": "00000000-0000-0000-0000-000000000000",
        },
    )
    assert result.returncode == 0, result.stderr
    captured = env_capture_file.read_text(encoding="utf-8").splitlines()
    assert captured == [
        f"MAIN={expected_main}",
        f"ANALYTICS={expected_analytics}",
    ]


def test_ci_pulumi_deploy_passes_expected_pulumi_arguments(tmp_path: Path) -> None:
    """Vérifie les arguments exacts passés à pulumi (stack select puis up non-interactif durci)."""
    ws, script_path, bin_dir = _prepare_isolated_deploy_workspace(tmp_path)
    vault_payload = json.dumps(
        {
            "PULUMI_STATE_BUCKET": "docia-internal-state-bucket-xyz",
            "PULUMI_CONFIG_PASSPHRASE": "dummy-test-passphrase",
        }
    )
    encoded = base64.b64encode(vault_payload.encode("utf-8")).decode("ascii")
    _make_executable(
        bin_dir / "scw",
        f'#!/usr/bin/env bash\nprintf \'{{"data":"{encoded}"}}\'\n',
    )

    args_log_file = tmp_path / "pulumi_args.log"
    _make_executable(
        bin_dir / "pulumi",
        "#!/usr/bin/env bash\n"
        'if [ "${1:-}" = "version" ]; then echo "v3.280.0"; exit 0; fi\n'
        f'printf "%s\\n" "$*" >> "{args_log_file}"\n'
        "exit 0\n",
    )

    fake_home = tmp_path / "home"
    fake_xdg = tmp_path / "xdg"
    fake_home.mkdir()
    fake_xdg.mkdir()

    result = _run_ci_deploy(
        ["network", "staging"],
        script_path=script_path,
        cwd=ws,
        extra_env={
            "PATH": f"{bin_dir}:{os.environ.get('PATH', '/usr/bin:/bin')}",
            "HOME": str(fake_home),
            "XDG_RUNTIME_DIR": str(fake_xdg),
            "USER": "ciuser",
            "SCW_ACCESS_KEY": "SCW-TEST-KEY",
            "SCW_SECRET_KEY": "secret-sentinel-value",
            "SCW_DEFAULT_PROJECT_ID": "00000000-0000-0000-0000-000000000000",
        },
    )
    assert result.returncode == 0, result.stderr
    expected_stack_dir = ws / "stacks" / "network"
    invocations = args_log_file.read_text(encoding="utf-8").splitlines()
    assert invocations == [
        f"-C {expected_stack_dir} stack select staging",
        (
            f"-C {expected_stack_dir} up --stack staging --yes --non-interactive "
            "--diff --suppress-outputs --color=never"
        ),
    ]


def test_ci_pulumi_deploy_fails_closed_when_passphrase_missing(tmp_path: Path) -> None:
    """Échoue fail-closed si PULUMI_STATE_BUCKET est présent sans PULUMI_CONFIG_PASSPHRASE."""
    ws, script_path, bin_dir = _prepare_isolated_deploy_workspace(tmp_path)
    vault_payload = json.dumps(
        {
            "PULUMI_STATE_BUCKET": "docia-internal-state-bucket-xyz",
        }
    )
    encoded = base64.b64encode(vault_payload.encode("utf-8")).decode("ascii")
    _make_executable(
        bin_dir / "scw",
        f'#!/usr/bin/env bash\nprintf \'{{"data":"{encoded}"}}\'\n',
    )

    fake_home = tmp_path / "home"
    fake_xdg = tmp_path / "xdg"
    fake_home.mkdir()
    fake_xdg.mkdir()

    result = _run_ci_deploy(
        ["network", "staging"],
        script_path=script_path,
        cwd=ws,
        extra_env={
            "PATH": f"{bin_dir}:{os.environ.get('PATH', '/usr/bin:/bin')}",
            "HOME": str(fake_home),
            "XDG_RUNTIME_DIR": str(fake_xdg),
            "USER": "ciuser",
            "SCW_ACCESS_KEY": "SCW-TEST-KEY",
            "SCW_SECRET_KEY": "secret-sentinel-value",
            "SCW_DEFAULT_PROJECT_ID": "00000000-0000-0000-0000-000000000000",
        },
    )
    assert result.returncode != 0
    assert "::error::PULUMI_CONFIG_PASSPHRASE_FILE" in result.stderr
    assert not (fake_home / "Library" / "Caches" / "TemporaryItems" / "document-ia-infra").exists()
    assert not (fake_xdg / "document-ia-infra-ciuser").exists()


def test_load_env_redacts_scw_stderr_and_passes_org_id_fallback(tmp_path: Path) -> None:
    """Vérifie le fallback SCW_DEFAULT_ORGANIZATION_ID, l'absence de SIGPIPE et la redaction."""
    ws, script_path, bin_dir = _prepare_isolated_deploy_workspace(tmp_path)
    project_id = "11111111-2222-3333-4444-555555555555"
    leaked_key = "".join(["SCW", "1234567890", "ABCDEFG"])
    leaked_uuid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
    org_id_capture = tmp_path / "org_id_capture.txt"

    _make_executable(
        bin_dir / "scw",
        "#!/usr/bin/env bash\n"
        f'printf "%s" "${{SCW_DEFAULT_ORGANIZATION_ID:-}}" > "{org_id_capture}"\n'
        "python3 -c '"
        "import sys; "
        f'sys.stderr.write("error accessing secret with key {leaked_key} "'
        f'"and project {leaked_uuid}\n"); '
        'sys.stderr.write("x" * 120000 + "\n")'
        "'\n"
        "exit 1\n",
    )

    fake_home = tmp_path / "home"
    fake_xdg = tmp_path / "xdg"
    fake_home.mkdir()
    fake_xdg.mkdir()

    result = _run_ci_deploy(
        ["network", "staging"],
        script_path=script_path,
        cwd=ws,
        extra_env={
            "PATH": f"{bin_dir}:{os.environ.get('PATH', '/usr/bin:/bin')}",
            "HOME": str(fake_home),
            "XDG_RUNTIME_DIR": str(fake_xdg),
            "USER": "ciuser",
            "SCW_ACCESS_KEY": leaked_key,
            "SCW_SECRET_KEY": "secret-sentinel-value",
            "SCW_DEFAULT_PROJECT_ID": project_id,
        },
    )
    assert result.returncode != 0
    assert org_id_capture.read_text(encoding="utf-8") == project_id
    assert "::error::PULUMI_BACKEND_URL" in result.stderr
    assert "Détail scw :" in result.stderr
    assert "[REDACTED_SCW_KEY]" in result.stderr
    assert "[REDACTED_UUID]" in result.stderr
    assert leaked_key not in result.stderr
    assert leaked_key not in result.stdout
    assert leaked_uuid not in result.stderr
    assert leaked_uuid not in result.stdout
    assert not (fake_home / "Library" / "Caches" / "TemporaryItems" / "document-ia-infra").exists()
    assert not (fake_xdg / "document-ia-infra-ciuser").exists()


def test_robin_workflow_triggers_only_on_manual_robin_comment() -> None:
    """`robin.yml` ne se déclenche plus sur `pull_request` mais uniquement via `/robin`."""
    robin_path = WORKFLOWS_DIR / "robin.yml"
    raw_text = robin_path.read_text(encoding="utf-8")
    data = _load_yaml(robin_path)
    triggers = _workflow_triggers(data)

    assert "pull_request" not in triggers
    assert "ready_for_review" not in raw_text
    assert set(triggers.keys()) == {"issue_comment"}
    assert triggers["issue_comment"] == {"types": ["created"]}

    review_job = data["jobs"]["review"]
    condition = review_job.get("if", "")
    assert isinstance(condition, str)
    assert "github.event_name == 'issue_comment'" in condition
    assert "github.event.issue.pull_request" in condition
    assert "github.event.comment.body == '/robin'" in condition
    assert "startsWith(github.event.comment.body, '/robin ')" in condition
    assert "pull_request" not in review_job.get("concurrency", {}).get("group", "")


# =============================================================================
# 5. Tests fonctionnels de scripts/with_k8s_access.sh (preflight ACL SEC-04)
# =============================================================================

WITH_K8S_SCRIPT = REPO_ROOT / "scripts" / "with_k8s_access.sh"


def _run_with_k8s(
    args: list[str],
    extra_env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    clean_env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": os.environ.get("HOME", "/tmp"),
    }
    if extra_env:
        clean_env.update(extra_env)
    return subprocess.run(
        ["bash", str(WITH_K8S_SCRIPT), *args],
        cwd=REPO_ROOT,
        env=clean_env,
        capture_output=True,
        text=True,
        check=False,
    )


@pytest.mark.parametrize(
    ("cmd", "stack", "env_name"),
    [
        ("invalid", "apps", "staging"),
        ("preview", "unknown", "staging"),
        ("preview", "cluster_addons", "shared"),
        ("preview", "apps", "shared"),
        ("preview", "evals", "staging"),
        ("preview", "dbt", "prod"),
        ("preview", "metabase", "prod"),
    ],
)
def test_with_k8s_access_rejects_invalid_args(cmd: str, stack: str, env_name: str) -> None:
    result = _run_with_k8s([cmd, stack, env_name])
    assert result.returncode != 0
    assert "❌" in result.stderr


def test_with_k8s_access_direct_connect_bypass(tmp_path: Path) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    log_file = tmp_path / "pulumi.log"
    _make_executable(
        bin_dir / "pulumi",
        f'#!/usr/bin/env bash\necho "$@" >> "{log_file}"\nexit 0\n',
    )
    result = _run_with_k8s(
        ["preview", "cluster_addons", "staging"],
        extra_env={
            "PATH": f"{bin_dir}:{os.environ.get('PATH', '/usr/bin:/bin')}",
            "K8S_DIRECT_CONNECT": "1",
        },
    )
    assert result.returncode == 0, result.stderr
    assert "K8S_DIRECT_CONNECT=1" in result.stdout
    logged = log_file.read_text(encoding="utf-8")
    assert "stack select staging --create" in logged
    assert "preview --stack staging --diff" in logged


def test_with_k8s_access_fails_fast_with_break_glass_help_when_blocked(tmp_path: Path) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    _make_executable(
        bin_dir / "pulumi",
        (
            "#!/usr/bin/env bash\n"
            'if [[ "$*" == *"stack output stack_data"* ]]; then\n'
            '  printf "%s\\n" "{\\"apiserver_url\\":\\"https://127.0.0.1:6443\\"}"\n'
            "  exit 0\n"
            "fi\n"
            "exit 0\n"
        ),
    )
    result = _run_with_k8s(
        ["up", "apps", "staging"],
        extra_env={
            "PATH": f"{bin_dir}:{os.environ.get('PATH', '/usr/bin:/bin')}",
            "K8S_PREFLIGHT_TIMEOUT_SECONDS": "1",
        },
    )
    assert result.returncode != 0
    assert "API Server Kubernetes (staging) inaccessible" in result.stderr
    assert "cluster:k8s_api_allowed_cidrs[0]" in result.stderr
    assert "make up stack=cluster env=staging" in result.stderr
    assert "config rm --stack staging cluster:k8s_api_allowed_cidrs" in result.stderr


# =============================================================================
# 6. Tests fonctionnels SEC-08 : with_observability_auth.sh & ci_pulumi_deploy.sh
# =============================================================================

WITH_OBSERVABILITY_SCRIPT = REPO_ROOT / "scripts" / "with_observability_auth.sh"


def _run_with_observability(
    args: list[str],
    extra_env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    clean_env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": os.environ.get("HOME", "/tmp"),
    }
    if extra_env:
        clean_env.update(extra_env)
    return subprocess.run(
        ["bash", str(WITH_OBSERVABILITY_SCRIPT), *args],
        cwd=REPO_ROOT,
        env=clean_env,
        capture_output=True,
        text=True,
        check=False,
    )


@pytest.mark.parametrize(
    "args",
    [
        [],
        ["preview"],
        ["preview", "shared", "extra"],
        ["invalid", "shared"],
        ["preview", "INVALID_ENV"],
        ["preview", "../shared"],
        ["preview", "shared;id"],
        ["preview", "-shared"],
    ],
)
def test_with_observability_auth_rejects_invalid_args(args: list[str]) -> None:
    """Rejette les commandes ou noms d'environnement invalides."""
    result = _run_with_observability(args)
    assert result.returncode != 0
    assert result.stderr.strip()


@pytest.mark.parametrize(
    "bad_secret",
    [
        None,
        "",
        "   ",
        "sentinel-secret\nX-Injected: 1",
        "sentinel-secret\r\nX-Injected: 1",
        "sentinel-secret\tvalue",
    ],
)
def test_with_observability_auth_fails_closed_on_missing_or_invalid_scw_secret(
    tmp_path: Path,
    bad_secret: str | None,
) -> None:
    """Échoue fail-closed si SCW_SECRET_KEY est absent, vide ou invalide (CRLF/contrôle)."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    _make_executable(bin_dir / "pulumi", "#!/usr/bin/env bash\nexit 0\n")

    extra_env: dict[str, str] = {
        "PATH": f"{bin_dir}:{os.environ.get('PATH', '/usr/bin:/bin')}",
    }
    if bad_secret is not None:
        extra_env["SCW_SECRET_KEY"] = bad_secret

    result = _run_with_observability(["preview", "shared"], extra_env=extra_env)
    assert result.returncode != 0
    assert "SCW_SECRET_KEY" in result.stderr
    assert "sentinel-secret" not in result.stdout
    assert "sentinel-secret" not in result.stderr


@pytest.mark.parametrize(
    ("cmd", "expected_invocations"),
    [
        (
            "preview",
            [
                "-C {stack_dir} stack select shared --create",
                "-C {stack_dir} preview --stack shared --diff",
            ],
        ),
        (
            "up",
            [
                "-C {stack_dir} stack select shared --create",
                "-C {stack_dir} up --stack shared",
            ],
        ),
        (
            "refresh",
            [
                "-C {stack_dir} stack select shared",
                "-C {stack_dir} refresh --stack shared --diff",
            ],
        ),
        (
            "destroy",
            [
                "-C {stack_dir} stack select shared",
                "-C {stack_dir} destroy --stack shared",
            ],
        ),
    ],
)
def test_with_observability_auth_exports_safe_json_and_invokes_pulumi(
    tmp_path: Path,
    cmd: str,
    expected_invocations: list[str],
) -> None:
    """Sérialise GRAFANA_HTTP_HEADERS en JSON sûr (quotes/backslashes), sans fuite stdout/stderr."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    args_log = tmp_path / "pulumi_args.log"
    headers_capture = tmp_path / "grafana_headers.json"
    special_secret = 'scw-secret-with-"quotes"-and-\\backslash\\'

    _make_executable(
        bin_dir / "pulumi",
        "#!/usr/bin/env bash\n"
        f'printf "%s\\n" "$*" >> "{args_log}"\n'
        f'printf "%s" "${{GRAFANA_HTTP_HEADERS:-}}" > "{headers_capture}"\n'
        "exit 0\n",
    )

    result = _run_with_observability(
        [cmd, "shared"],
        extra_env={
            "PATH": f"{bin_dir}:{os.environ.get('PATH', '/usr/bin:/bin')}",
            "SCW_SECRET_KEY": f"  {special_secret}  ",
        },
    )
    assert result.returncode == 0, result.stderr
    assert special_secret not in result.stdout
    assert special_secret not in result.stderr
    assert "X-Auth-Token" not in result.stdout
    assert "X-Auth-Token" not in result.stderr

    captured_headers = json.loads(headers_capture.read_text(encoding="utf-8"))
    assert captured_headers == {"X-Auth-Token": special_secret}

    stack_dir = REPO_ROOT / "stacks" / "observability"
    assert args_log.read_text(encoding="utf-8").splitlines() == [
        line.format(stack_dir=stack_dir) for line in expected_invocations
    ]


def test_ci_pulumi_deploy_exports_and_masks_grafana_headers_for_observability(
    tmp_path: Path,
) -> None:
    """Exporte GRAFANA_HTTP_HEADERS en JSON sûr et émet ::add-mask:: pour STACK=observability."""
    ws, script_path, bin_dir = _prepare_isolated_deploy_workspace(
        tmp_path, stacks=("base", "observability")
    )
    vault_payload = json.dumps(
        {
            "PULUMI_STATE_BUCKET": "docia-internal-state-bucket-xyz",
            "PULUMI_CONFIG_PASSPHRASE": "dummy-test-passphrase",
        }
    )
    encoded = base64.b64encode(vault_payload.encode("utf-8")).decode("ascii")
    _make_executable(
        bin_dir / "scw",
        f'#!/usr/bin/env bash\nprintf \'{{"data":"{encoded}"}}\'\n',
    )

    headers_capture = tmp_path / "ci_grafana_headers.json"
    _make_executable(
        bin_dir / "pulumi",
        "#!/usr/bin/env bash\n"
        'if [ "${1:-}" = "version" ]; then echo "v3.280.0"; exit 0; fi\n'
        f'printf "%s" "${{GRAFANA_HTTP_HEADERS:-}}" > "{headers_capture}"\n'
        "exit 0\n",
    )

    fake_home = tmp_path / "home"
    fake_xdg = tmp_path / "xdg"
    fake_home.mkdir()
    fake_xdg.mkdir()
    special_secret = 'ci-scw-secret-"quoted"-\\slash'

    result = _run_ci_deploy(
        ["observability", "shared"],
        script_path=script_path,
        cwd=ws,
        extra_env={
            "PATH": f"{bin_dir}:{os.environ.get('PATH', '/usr/bin:/bin')}",
            "HOME": str(fake_home),
            "XDG_RUNTIME_DIR": str(fake_xdg),
            "USER": "ciuser",
            "GITHUB_ACTIONS": "true",
            "SCW_ACCESS_KEY": "SCW-TEST-KEY",
            "SCW_SECRET_KEY": special_secret,
            "SCW_DEFAULT_PROJECT_ID": "00000000-0000-0000-0000-000000000000",
        },
    )
    assert result.returncode == 0, result.stderr
    expected_json = json.dumps({"X-Auth-Token": special_secret})
    assert headers_capture.read_text(encoding="utf-8") == expected_json
    assert json.loads(headers_capture.read_text(encoding="utf-8")) == {
        "X-Auth-Token": special_secret
    }
    assert f"::add-mask::{expected_json}" in result.stdout


@pytest.mark.parametrize("bad_secret", ["   ", "ci-secret\r\nX-Injected: 1", "ci-secret\nnext"])
def test_ci_pulumi_deploy_observability_rejects_invalid_scw_secret_without_leaking(
    tmp_path: Path,
    bad_secret: str,
) -> None:
    """Échoue fail-closed en CI si SCW_SECRET_KEY est vide après trim ou contient CRLF."""
    ws, script_path, bin_dir = _prepare_isolated_deploy_workspace(
        tmp_path, stacks=("observability",)
    )
    vault_payload = json.dumps(
        {
            "PULUMI_STATE_BUCKET": "docia-internal-state-bucket-xyz",
            "PULUMI_CONFIG_PASSPHRASE": "dummy-test-passphrase",
        }
    )
    encoded = base64.b64encode(vault_payload.encode("utf-8")).decode("ascii")
    _make_executable(
        bin_dir / "scw",
        f'#!/usr/bin/env bash\nprintf \'{{"data":"{encoded}"}}\'\n',
    )
    _make_executable(
        bin_dir / "pulumi",
        "#!/usr/bin/env bash\n"
        'if [ "${1:-}" = "version" ]; then echo "v3.280.0"; exit 0; fi\n'
        "exit 0\n",
    )

    fake_home = tmp_path / "home"
    fake_xdg = tmp_path / "xdg"
    fake_home.mkdir()
    fake_xdg.mkdir()

    result = _run_ci_deploy(
        ["observability", "shared"],
        script_path=script_path,
        cwd=ws,
        extra_env={
            "PATH": f"{bin_dir}:{os.environ.get('PATH', '/usr/bin:/bin')}",
            "HOME": str(fake_home),
            "XDG_RUNTIME_DIR": str(fake_xdg),
            "USER": "ciuser",
            "GITHUB_ACTIONS": "true",
            "SCW_ACCESS_KEY": "SCW-TEST-KEY",
            "SCW_SECRET_KEY": bad_secret,
            "SCW_DEFAULT_PROJECT_ID": "00000000-0000-0000-0000-000000000000",
        },
    )
    assert result.returncode != 0
    assert "::error::SCW_SECRET_KEY" in result.stderr
    assert "ci-secret" not in result.stdout
    assert "ci-secret" not in result.stderr


@pytest.mark.parametrize(
    ("stack", "env_name"),
    [
        ("base", "shared"),
        ("network", "staging"),
        ("postgres_main", "staging"),
    ],
)
def test_ci_pulumi_deploy_does_not_export_grafana_headers_for_other_stacks(
    tmp_path: Path,
    stack: str,
    env_name: str,
) -> None:
    """N'exporte jamais GRAFANA_HTTP_HEADERS pour les stacks autres que observability."""
    ws, script_path, bin_dir = _prepare_isolated_deploy_workspace(
        tmp_path, stacks=("base", "network", "postgres_main")
    )
    vault_payload = json.dumps(
        {
            "PULUMI_STATE_BUCKET": "docia-internal-state-bucket-xyz",
            "PULUMI_CONFIG_PASSPHRASE": "dummy-test-passphrase",
        }
    )
    encoded = base64.b64encode(vault_payload.encode("utf-8")).decode("ascii")
    _make_executable(
        bin_dir / "scw",
        f'#!/usr/bin/env bash\nprintf \'{{"data":"{encoded}"}}\'\n',
    )

    headers_capture = tmp_path / "other_grafana_headers.txt"
    _make_executable(
        bin_dir / "pulumi",
        "#!/usr/bin/env bash\n"
        'if [ "${1:-}" = "version" ]; then echo "v3.280.0"; exit 0; fi\n'
        f'printf "%s" "${{GRAFANA_HTTP_HEADERS:-__UNSET__}}" > "{headers_capture}"\n'
        "exit 0\n",
    )

    fake_home = tmp_path / "home"
    fake_xdg = tmp_path / "xdg"
    fake_home.mkdir()
    fake_xdg.mkdir()

    result = _run_ci_deploy(
        [stack, env_name],
        script_path=script_path,
        cwd=ws,
        extra_env={
            "PATH": f"{bin_dir}:{os.environ.get('PATH', '/usr/bin:/bin')}",
            "HOME": str(fake_home),
            "XDG_RUNTIME_DIR": str(fake_xdg),
            "USER": "ciuser",
            "GITHUB_ACTIONS": "true",
            "SCW_ACCESS_KEY": "SCW-TEST-KEY",
            "SCW_SECRET_KEY": "secret-sentinel-value",
            "SCW_DEFAULT_PROJECT_ID": "00000000-0000-0000-0000-000000000000",
        },
    )
    assert result.returncode == 0, result.stderr
    assert headers_capture.read_text(encoding="utf-8") == "__UNSET__"
    assert "X-Auth-Token" not in result.stdout


# =============================================================================
# 7. Tests structurels et fonctionnels SEC-12 : robin.yml (garde-fou anti-fork)
# =============================================================================

ROBIN_WORKFLOW_PATH = WORKFLOWS_DIR / "robin.yml"


def _get_robin_steps() -> list[dict[str, Any]]:
    data = _load_yaml(ROBIN_WORKFLOW_PATH)
    steps = data["jobs"]["review"]["steps"]
    assert isinstance(steps, list)
    return [step for step in steps if isinstance(step, dict)]


def _extract_robin_pr_origin_run_block() -> str:
    for step in _get_robin_steps():
        if step.get("id") == "pr_origin":
            run_block = step.get("run")
            assert isinstance(run_block, str) and run_block.strip()
            return run_block
    raise AssertionError("Step `id: pr_origin` introuvable dans robin.yml")


def _run_robin_pr_origin_step(
    tmp_path: Path,
    gh_script: str,
    repository: str = "etalab-ia/document-ia-infra",
    pr_number: str = "42",
    gh_token: str = "ghs_dummy_token",
) -> tuple[subprocess.CompletedProcess[str], Path, Path]:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    gh_args_log = tmp_path / "gh_args.log"
    _make_executable(
        bin_dir / "gh",
        f'#!/usr/bin/env bash\nprintf "%s\\n" "$*" >> "{gh_args_log}"\n{gh_script}\n',
    )
    github_output = tmp_path / "github_output.txt"
    github_output.touch()

    run_block = _extract_robin_pr_origin_run_block()
    env = {
        "PATH": f"{bin_dir}:{os.environ.get('PATH', '/usr/bin:/bin')}",
        "HOME": os.environ.get("HOME", "/tmp"),
        "GITHUB_OUTPUT": str(github_output),
        "GH_TOKEN": gh_token,
        "REPOSITORY": repository,
        "PR_NUMBER": pr_number,
    }
    proc = subprocess.run(
        ["bash", "-c", run_block],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    return proc, github_output, gh_args_log


def test_robin_workflow_verifies_pr_origin_before_running_robin() -> None:
    """SEC-12 : `robin.yml` vérifie l'origine interne de la PR avant d'exécuter Robin."""
    steps = _get_robin_steps()

    for step in steps:
        uses = step.get("uses")
        if isinstance(uses, str):
            assert not uses.startswith("actions/checkout@"), (
                "robin.yml ne doit pas utiliser actions/checkout"
            )
        run_block = step.get("run")
        if isinstance(run_block, str):
            assert not EXPR_RE.search(run_block), (
                "robin.yml ne doit contenir aucune interpolation ${{ ... }} dans run:"
            )

    pr_origin_idx = next(
        (idx for idx, step in enumerate(steps) if step.get("id") == "pr_origin"),
        None,
    )
    robin_idx = next(
        (idx for idx, step in enumerate(steps) if step.get("name") == "Robin"),
        None,
    )
    assert pr_origin_idx is not None, "Le step `id: pr_origin` est manquant dans robin.yml"
    assert robin_idx is not None, "Le step `Robin` est manquant dans robin.yml"
    assert pr_origin_idx < robin_idx, "Le step `pr_origin` doit précéder le step `Robin`"

    pr_origin_step = steps[pr_origin_idx]
    env_cfg = pr_origin_step.get("env")
    assert isinstance(env_cfg, dict)
    assert env_cfg.get("GH_TOKEN") == "${{ github.token }}"
    assert env_cfg.get("REPOSITORY") == "${{ github.repository }}"
    assert env_cfg.get("PR_NUMBER") == "${{ github.event.issue.number }}"

    robin_step = steps[robin_idx]
    assert robin_step.get("if") == "steps.pr_origin.outputs.is_internal == 'true'"


def test_robin_pr_origin_allows_internal_pr(tmp_path: Path) -> None:
    """PR interne (`head.repo.full_name == REPOSITORY`) -> exit 0, `is_internal=true`."""
    result, github_output, gh_args_log = _run_robin_pr_origin_step(
        tmp_path,
        gh_script='printf "etalab-ia/document-ia-infra\\n"',
    )
    assert result.returncode == 0, result.stderr
    assert github_output.read_text(encoding="utf-8").strip() == "is_internal=true"
    assert (
        gh_args_log.read_text(encoding="utf-8").strip()
        == 'api repos/etalab-ia/document-ia-infra/pulls/42 --jq .head.repo.full_name // ""'
    )


def test_robin_pr_origin_skips_fork_pr(tmp_path: Path) -> None:
    """PR issue d'un fork -> exit 0, `is_internal=false`, `::notice::` émise."""
    result, github_output, _ = _run_robin_pr_origin_step(
        tmp_path,
        gh_script='printf "attacker/document-ia-infra\\n"',
    )
    assert result.returncode == 0, result.stderr
    assert github_output.read_text(encoding="utf-8").strip() == "is_internal=false"
    assert "::notice::" in result.stdout


def test_robin_pr_origin_skips_deleted_fork_pr(tmp_path: Path) -> None:
    """PR avec fork supprimé (`head.repo == null`, sortie vide) -> exit 0, `is_internal=false`."""
    result, github_output, _ = _run_robin_pr_origin_step(
        tmp_path,
        gh_script='printf ""',
    )
    assert result.returncode == 0, result.stderr
    assert github_output.read_text(encoding="utf-8").strip() == "is_internal=false"
    assert "::notice::" in result.stdout


def test_robin_pr_origin_fails_closed_on_github_api_error(tmp_path: Path) -> None:
    """Erreur API GitHub (`gh` exit 1) -> exit non-zéro, `is_internal=false`, `::error::`."""
    result, github_output, _ = _run_robin_pr_origin_step(
        tmp_path,
        gh_script='echo "HTTP 502 Bad Gateway" >&2\nexit 1',
    )
    assert result.returncode != 0
    assert github_output.read_text(encoding="utf-8").strip() == "is_internal=false"
    assert "::error::" in result.stdout


@pytest.mark.parametrize("invalid_pr_number", ["", "123;id", "abc", "../12"])
def test_robin_pr_origin_fails_closed_on_invalid_pr_number(
    tmp_path: Path,
    invalid_pr_number: str,
) -> None:
    """`PR_NUMBER` invalide ou vide -> exit non-zéro, `is_internal=false`, `::error::`."""
    result, github_output, gh_args_log = _run_robin_pr_origin_step(
        tmp_path,
        gh_script='printf "etalab-ia/document-ia-infra\\n"',
        pr_number=invalid_pr_number,
    )
    assert result.returncode != 0
    assert github_output.read_text(encoding="utf-8").strip() == "is_internal=false"
    assert "::error::" in result.stdout
    assert not gh_args_log.exists()


def test_robin_pr_origin_fails_closed_on_empty_repository(tmp_path: Path) -> None:
    """`REPOSITORY` vide -> exit non-zéro, `is_internal=false`, `::error::`, `gh` non appelé."""
    result, github_output, gh_args_log = _run_robin_pr_origin_step(
        tmp_path,
        gh_script='printf "etalab-ia/document-ia-infra\\n"',
        repository="",
    )
    assert result.returncode != 0
    assert github_output.read_text(encoding="utf-8").strip() == "is_internal=false"
    assert "::error::" in result.stdout
    assert not gh_args_log.exists()
