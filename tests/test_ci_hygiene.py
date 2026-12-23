from __future__ import annotations

import re
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
GITHUB_DIR = REPO_ROOT / ".github"
SHA40_RE = re.compile(r"^[0-9a-f]{40}$")
SHA256_RE = re.compile(r'ZIZMOR_SHA256="([0-9a-f]{64})"')


def _iter_github_yaml_files() -> list[Path]:
    files: list[Path] = []
    workflows_dir = GITHUB_DIR / "workflows"
    actions_dir = GITHUB_DIR / "actions"
    if workflows_dir.is_dir():
        files.extend(sorted(workflows_dir.glob("*.yml")))
        files.extend(sorted(workflows_dir.glob("*.yaml")))
    if actions_dir.is_dir():
        files.extend(sorted(actions_dir.rglob("action.yml")))
        files.extend(sorted(actions_dir.rglob("action.yaml")))
    return files


def _extract_uses_refs(data: object) -> list[str]:
    refs: list[str] = []
    if isinstance(data, dict):
        for key, value in data.items():
            if key == "uses" and isinstance(value, str):
                refs.append(value.strip())
            else:
                refs.extend(_extract_uses_refs(value))
    elif isinstance(data, list):
        for item in data:
            refs.extend(_extract_uses_refs(item))
    return refs


def test_all_third_party_actions_pinned_by_sha40_without_drift() -> None:
    """Chaque action tierce dans `.github/` est épinglée sur un SHA-40 unique (0 dérive)."""
    yaml_files = _iter_github_yaml_files()
    assert yaml_files, "Aucun workflow ou action GitHub trouvé dans .github/"

    action_shas: dict[str, set[tuple[str, str]]] = {}

    for yaml_file in yaml_files:
        doc = yaml.safe_load(yaml_file.read_text(encoding="utf-8"))
        for ref in _extract_uses_refs(doc):
            if ref.startswith("./"):
                continue
            assert "@" in ref, (
                f"Action tierce sans référence épinglée dans {yaml_file.relative_to(REPO_ROOT)}: "
                f"{ref!r}"
            )
            action_name, pinned_ref = ref.split("@", 1)
            assert SHA40_RE.fullmatch(pinned_ref), (
                f"Action tierce non épinglée par SHA-40 dans {yaml_file.relative_to(REPO_ROOT)}: "
                f"{ref!r}"
            )
            action_shas.setdefault(action_name, set()).add(
                (pinned_ref, str(yaml_file.relative_to(REPO_ROOT)))
            )

    assert action_shas, "Aucune action tierce détectée dans .github/"

    for action_name, usages in sorted(action_shas.items()):
        unique_shas = {sha for sha, _ in usages}
        assert len(unique_shas) == 1, (
            f"Dérive de SHA détectée pour {action_name!r} dans .github/: {sorted(usages)}"
        )


def test_ci_workflow_has_zizmor_job() -> None:
    """Le workflow CI principal exécute le job `zizmor` en lecture seule sur `.github/`."""
    ci_path = GITHUB_DIR / "workflows" / "document-ia-infra-ci.yml"
    ci_doc = yaml.safe_load(ci_path.read_text(encoding="utf-8"))

    jobs = ci_doc.get("jobs", {})
    assert "zizmor" in jobs, "Job `zizmor` manquant dans document-ia-infra-ci.yml"

    zizmor_job = jobs["zizmor"]
    assert zizmor_job.get("permissions") == {"contents": "read"}

    steps = zizmor_job.get("steps", [])
    uses_list = [step.get("uses") for step in steps if isinstance(step, dict) and "uses" in step]
    assert "./.github/actions/install-zizmor" in uses_list

    run_scripts = [step.get("run", "") for step in steps if isinstance(step, dict)]
    assert any(
        "zizmor --offline --persona regular --min-severity medium .github/" in script
        for script in run_scripts
    ), "Commande `zizmor --offline --persona regular --min-severity medium .github/` absente"


def test_install_zizmor_action_verifies_sha256() -> None:
    """L'action composite `install-zizmor` vérifie le SHA-256 du binaire en HTTPS TLS >= 1.2."""
    action_path = GITHUB_DIR / "actions" / "install-zizmor" / "action.yml"
    assert action_path.is_file(), "Action .github/actions/install-zizmor/action.yml absente"

    raw = action_path.read_text(encoding="utf-8")
    doc = yaml.safe_load(raw)
    assert doc.get("runs", {}).get("using") == "composite"

    match = SHA256_RE.search(raw)
    assert match is not None, "Empreinte SHA-256 (64 hex) manquante dans install-zizmor/action.yml"
    assert "sha256sum -c -" in raw
    assert "--proto '=https' --tlsv1.2" in raw
