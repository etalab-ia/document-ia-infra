from __future__ import annotations

import json
import os
import stat
import subprocess
from pathlib import Path

import pytest

_REPO_ROOT = Path(__file__).resolve().parent.parent
_SCRIPT_PATH = _REPO_ROOT / "scripts" / "list_registry_images.sh"
_DEFAULT_NAMESPACE_UUID = "11111111-2222-4333-8444-555555555555"
_DEFAULT_REGISTRY_ENDPOINT = "rg.fr-par.scw.cloud/registry-documentia-shared"


def _write_executable(path: Path, content: str) -> Path:
    path.write_text(content, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return path


def _setup_stubs(
    tmp_path: Path,
    *,
    registry_namespace_id: str = f"fr-par/{_DEFAULT_NAMESPACE_UUID}",
    region: str = "fr-par",
    registry_endpoint: str = _DEFAULT_REGISTRY_ENDPOINT,
    images_payload: list[dict[str, str]] | None = None,
    tags_payload: list[dict[str, str]] | None = None,
) -> tuple[dict[str, str], Path]:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    log_file = tmp_path / "scw_calls.log"

    pulumi_output = json.dumps(
        {
            "stack_data": {
                "region": region,
                "registry_namespace_id": registry_namespace_id,
                "registry_endpoint": registry_endpoint,
            }
        }
    )
    _write_executable(
        bin_dir / "pulumi",
        f"#!/usr/bin/env bash\nprintf '%s' {json.dumps(pulumi_output)}\n",
    )

    images_json_file = tmp_path / "images.json"
    if images_payload is not None:
        images_json_file.write_text(json.dumps(images_payload), encoding="utf-8")

    tags_json_file = tmp_path / "tags.json"
    default_tags = [
        {
            "name": "staging-newest",
            "digest": "sha256:" + "a" * 64,
            "created_at": "2026-12-15T12:00:00Z",
            "status": "ready",
        },
        {
            "name": "staging-middle",
            "digest": "sha256:" + "b" * 64,
            "created_at": "2026-12-14T12:00:00Z",
            "status": "ready",
        },
        {
            "name": "staging-oldest",
            "digest": "sha256:" + "c" * 64,
            "created_at": "2026-12-13T12:00:00Z",
            "status": "ready",
        },
    ]
    tags_json_file.write_text(
        json.dumps(default_tags if tags_payload is None else tags_payload),
        encoding="utf-8",
    )

    scw_script = f"""#!/usr/bin/env bash
set -euo pipefail
printf '%s\\n' "$*" >> {json.dumps(str(log_file))}
if [ "$1" = "registry" ] && [ "$2" = "image" ] && [ "$3" = "list" ]; then
  if [ -f {json.dumps(str(images_json_file))} ]; then
    cat {json.dumps(str(images_json_file))}
  else
    name_val=""
    for arg in "$@"; do
      case "$arg" in
        name=*) name_val="${{arg#name=}}" ;;
      esac
    done
    printf '[{{"id":"img-id-123","name":"%s"}}]\\n' "$name_val"
  fi
elif [ "$1" = "registry" ] && [ "$2" = "tag" ] && [ "$3" = "list" ]; then
  cat {json.dumps(str(tags_json_file))}
else
  echo "Unexpected scw invocation: $*" >&2
  exit 2
fi
"""
    _write_executable(bin_dir / "scw", scw_script)

    env = dict(os.environ)
    env["PATH"] = f"{bin_dir}:{env.get('PATH', '/usr/bin:/bin')}"
    env["PROJECT_ROOT"] = str(_REPO_ROOT)
    return env, log_file


def test_script_is_executable() -> None:
    assert _SCRIPT_PATH.is_file()
    assert os.access(_SCRIPT_PATH, os.X_OK)


@pytest.mark.parametrize(
    ("app_arg", "expected_image"),
    [
        ("api", "document-ia-api"),
        ("worker", "document-ia-worker"),
        ("remove-ppi", "document-ia-remove-ppi"),
        ("replicate-analytics", "document-ia-replicate-analytics"),
        ("eval", "document-ia-evals"),
        ("evals", "document-ia-evals"),
        ("dbt", "docia-dbt"),
    ],
)
def test_allowlist_mapping_resolves_exact_registry_image(
    tmp_path: Path, app_arg: str, expected_image: str
) -> None:
    env, log_file = _setup_stubs(tmp_path)

    res = subprocess.run(
        ["bash", str(_SCRIPT_PATH), app_arg],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )

    assert res.returncode == 0, res.stderr
    assert f"Image : {_DEFAULT_REGISTRY_ENDPOINT}/{expected_image}" in res.stdout
    calls = log_file.read_text(encoding="utf-8").splitlines()
    assert len(calls) == 2
    assert f"name={expected_image}" in calls[0]
    assert f"namespace-id={_DEFAULT_NAMESPACE_UUID}" in calls[0]
    assert "region=fr-par" in calls[0]
    assert "order-by=created_at_desc" in calls[1]


@pytest.mark.parametrize("bad_app", ["unknown", "metabase", "API", "api;rm", "../api"])
def test_unknown_app_fails_closed(tmp_path: Path, bad_app: str) -> None:
    env, log_file = _setup_stubs(tmp_path)

    res = subprocess.run(
        ["bash", str(_SCRIPT_PATH), bad_app],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )

    assert res.returncode != 0
    assert "Sous-projet inconnu" in res.stderr
    for allowed in ("api", "worker", "remove-ppi", "replicate-analytics", "eval", "evals", "dbt"):
        assert allowed in res.stderr
    assert not log_file.exists()


@pytest.mark.parametrize("bad_limit", ["0", "-1", "abc", "", "1.5", "01"])
def test_invalid_limit_fails_closed(tmp_path: Path, bad_limit: str) -> None:
    env, log_file = _setup_stubs(tmp_path)

    res = subprocess.run(
        ["bash", str(_SCRIPT_PATH), "api", bad_limit],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )

    assert res.returncode != 0
    assert "Limite invalide" in res.stderr
    assert not log_file.exists()


def test_strips_regional_prefix_and_limits_sorted_tag_table(tmp_path: Path) -> None:
    env, log_file = _setup_stubs(
        tmp_path,
        registry_namespace_id=f"fr-par/{_DEFAULT_NAMESPACE_UUID}",
    )

    res = subprocess.run(
        ["bash", str(_SCRIPT_PATH), "eval", "2"],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )

    assert res.returncode == 0, res.stderr
    calls = log_file.read_text(encoding="utf-8").splitlines()
    assert f"namespace-id={_DEFAULT_NAMESPACE_UUID}" in calls[0]
    assert "fr-par/" not in calls[0]
    assert "image-id=img-id-123" in calls[1]
    assert "order-by=created_at_desc" in calls[1]

    lines = res.stdout.strip().splitlines()
    assert lines[0] == f"Image : {_DEFAULT_REGISTRY_ENDPOINT}/document-ia-evals"
    assert lines[1].split() == ["TAG", "DIGEST", "CREATED_AT", "STATUS"]
    assert len(lines) == 4
    assert lines[2].split() == [
        "staging-newest",
        "sha256:" + "a" * 64,
        "2026-12-15T12:00:00Z",
        "ready",
    ]
    assert lines[3].split() == [
        "staging-middle",
        "sha256:" + "b" * 64,
        "2026-12-14T12:00:00Z",
        "ready",
    ]
    assert "staging-oldest" not in res.stdout


def test_namespace_id_without_regional_prefix_is_preserved(tmp_path: Path) -> None:
    env, log_file = _setup_stubs(
        tmp_path,
        registry_namespace_id=_DEFAULT_NAMESPACE_UUID,
    )

    res = subprocess.run(
        ["bash", str(_SCRIPT_PATH), "dbt", "1"],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )

    assert res.returncode == 0, res.stderr
    calls = log_file.read_text(encoding="utf-8").splitlines()
    assert f"namespace-id={_DEFAULT_NAMESPACE_UUID}" in calls[0]


def test_missing_image_fails_with_explicit_error(tmp_path: Path) -> None:
    env, _ = _setup_stubs(
        tmp_path,
        images_payload=[{"id": "other-id", "name": "document-ia-api-extra"}],
    )

    res = subprocess.run(
        ["bash", str(_SCRIPT_PATH), "api"],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )

    assert res.returncode != 0
    assert "document-ia-api" in res.stderr
    assert "introuvable" in res.stderr


def test_empty_tag_list_displays_clear_message(tmp_path: Path) -> None:
    env, _ = _setup_stubs(tmp_path, tags_payload=[])

    res = subprocess.run(
        ["bash", str(_SCRIPT_PATH), "worker"],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )

    assert res.returncode == 0, res.stderr
    assert f"Image : {_DEFAULT_REGISTRY_ENDPOINT}/document-ia-worker" in res.stdout
    assert "(aucun tag trouvé)" in res.stdout


def test_makefile_registry_tags_requires_app() -> None:
    res = subprocess.run(
        ["make", "registry-tags"],
        cwd=_REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )

    assert res.returncode != 0
    assert "Usage: make registry-tags" in res.stderr
