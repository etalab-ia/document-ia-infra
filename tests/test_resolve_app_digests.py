from __future__ import annotations

import base64
import json
import os
import stat
import subprocess
from pathlib import Path

import pytest

_REPO_ROOT = Path(__file__).resolve().parent.parent
_SCRIPT_PATH = _REPO_ROOT / "scripts" / "resolve_app_digests.sh"
_DEFAULT_REGISTRY_ENDPOINT = "rg.fr-par.scw.cloud/registry-documentia-shared"
_SYNTHETIC_SCW_KEY = "synthetic-scw-registry-key-for-unit-test"

_DEFAULT_DIGESTS: dict[str, str] = {
    "document-ia-api": "sha256:" + "1" * 64,
    "document-ia-worker": "sha256:" + "2" * 64,
    "document-ia-remove-ppi": "sha256:" + "3" * 64,
    "document-ia-replicate-analytics": "sha256:" + "4" * 64,
}


def _write_executable(path: Path, content: str) -> Path:
    path.write_text(content, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return path


def _setup_stubs(
    tmp_path: Path,
    *,
    registry_endpoint: str = _DEFAULT_REGISTRY_ENDPOINT,
    digests: dict[str, str] | None = None,
    scw_secret_key: str | None = _SYNTHETIC_SCW_KEY,
    fail_on_image: str | None = None,
) -> tuple[dict[str, str], Path, Path]:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    calls_log = tmp_path / "skopeo_calls.log"
    auth_capture = tmp_path / "auth_capture.json"

    pulumi_output = json.dumps({"stack_data": {"registry_endpoint": registry_endpoint}})
    _write_executable(
        bin_dir / "pulumi",
        f"#!/usr/bin/env bash\nprintf '%s' {json.dumps(pulumi_output)}\n",
    )

    digest_map = dict(_DEFAULT_DIGESTS if digests is None else digests)
    digest_map_file = tmp_path / "digests.json"
    digest_map_file.write_text(json.dumps(digest_map), encoding="utf-8")

    # Stub skopeo : journalise les arguments, capture le contenu + permissions d'authfile,
    # et retourne le digest correspondant à l'image demandée.
    skopeo_script = f"""#!/usr/bin/env python3
import json
import os
import stat
import sys
from pathlib import Path

args = sys.argv[1:]
with open({json.dumps(str(calls_log))}, "a", encoding="utf-8") as fh:
    fh.write(json.dumps(args) + "\\n")

authfile = None
for idx, arg in enumerate(args):
    if arg == "--authfile" and idx + 1 < len(args):
        authfile = args[idx + 1]

if authfile is not None:
    auth_path = Path(authfile)
    st = os.stat(auth_path)
    dir_st = os.stat(auth_path.parent)
    mode = oct(stat.S_IMODE(st.st_mode))
    dir_mode = oct(stat.S_IMODE(dir_st.st_mode))
    content = auth_path.read_text(encoding="utf-8")
    Path({json.dumps(str(auth_capture))}).write_text(
        json.dumps(
            {{
                "path": authfile,
                "mode": mode,
                "dir_path": str(auth_path.parent),
                "dir_mode": dir_mode,
                "content": json.loads(content),
            }}
        ),
        encoding="utf-8",
    )

ref = args[-1]
# docker://<registry>/<image>:<tag>
without_scheme = ref.removeprefix("docker://")
image_and_tag = without_scheme.rsplit("/", 1)[-1]
image = image_and_tag.split(":", 1)[0]

if image == {fail_on_image!r}:
    print(f"Simulated skopeo error for {{image}}", file=sys.stderr)
    sys.exit(1)

digests = json.loads(Path({json.dumps(str(digest_map_file))}).read_text(encoding="utf-8"))
if image not in digests:
    print(f"Unexpected image: {{image}}", file=sys.stderr)
    sys.exit(2)
print(digests[image])
"""
    _write_executable(bin_dir / "skopeo", skopeo_script)

    env = dict(os.environ)
    env["PATH"] = f"{bin_dir}:{env.get('PATH', '/usr/bin:/bin')}"
    env["PROJECT_ROOT"] = str(_REPO_ROOT)
    if scw_secret_key is None:
        env.pop("SCW_SECRET_KEY", None)
    else:
        env["SCW_SECRET_KEY"] = scw_secret_key
    return env, calls_log, auth_capture


def test_script_is_executable() -> None:
    assert _SCRIPT_PATH.is_file()
    assert os.access(_SCRIPT_PATH, os.X_OK)


@pytest.mark.parametrize(
    "bad_tag",
    [
        "",
        "latest",
        "LATEST",
        "Latest",
        "v1.1.1;rm -rf /",
        "../v1.1.1",
        "v1.1.1/extra",
        "bad tag",
        "-v1.1.1",
        "v1.1.1@sha256:" + "a" * 64,
    ],
)
def test_invalid_or_latest_tag_fails_closed(tmp_path: Path, bad_tag: str) -> None:
    env, calls_log, _ = _setup_stubs(tmp_path)

    res = subprocess.run(
        ["bash", str(_SCRIPT_PATH), bad_tag],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )

    assert res.returncode != 0
    assert not calls_log.exists()


def test_missing_argument_shows_usage(tmp_path: Path) -> None:
    env, calls_log, _ = _setup_stubs(tmp_path)

    res = subprocess.run(
        ["bash", str(_SCRIPT_PATH)],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )

    assert res.returncode != 0
    assert "Usage:" in res.stderr
    assert not calls_log.exists()


def test_missing_scw_secret_key_fails_closed(tmp_path: Path) -> None:
    env, calls_log, _ = _setup_stubs(tmp_path, scw_secret_key=None)

    res = subprocess.run(
        ["bash", str(_SCRIPT_PATH), "v1.1.1"],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )

    assert res.returncode != 0
    assert "SCW_SECRET_KEY" in res.stderr
    assert not calls_log.exists()


def test_nominal_resolution_uses_secure_authfile_and_prints_yaml_and_pulumi_commands(
    tmp_path: Path,
) -> None:
    env, calls_log, auth_capture = _setup_stubs(tmp_path)

    res = subprocess.run(
        ["bash", str(_SCRIPT_PATH), "v1.1.1"],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )

    assert res.returncode == 0, res.stderr

    # 1. Vérifier les 4 appels skopeo dans l'ordre exact et l'absence de fuite du secret dans argv
    calls = [json.loads(line) for line in calls_log.read_text(encoding="utf-8").splitlines()]
    assert len(calls) == 4
    expected_images = [
        "document-ia-api",
        "document-ia-worker",
        "document-ia-remove-ppi",
        "document-ia-replicate-analytics",
    ]
    for call_args, image in zip(calls, expected_images, strict=True):
        assert _SYNTHETIC_SCW_KEY not in " ".join(call_args)
        assert call_args[0] == "inspect"
        assert "--override-os" in call_args and "linux" in call_args
        assert "--override-arch" in call_args and "amd64" in call_args
        assert "--authfile" in call_args
        assert "--format" in call_args and "{{.Digest}}" in call_args
        assert call_args[-1] == f"docker://{_DEFAULT_REGISTRY_ENDPOINT}/{image}:v1.1.1"

    # 2. Vérifier permissions 0700 (dir) / 0600 (auth.json), contenu et nettoyage après sortie
    captured = json.loads(auth_capture.read_text(encoding="utf-8"))
    assert captured["dir_mode"] == "0o700"
    assert captured["mode"] == "0o600"
    expected_b64 = base64.b64encode(f"nologin:{_SYNTHETIC_SCW_KEY}".encode()).decode("ascii")
    assert captured["content"] == {"auths": {"rg.fr-par.scw.cloud": {"auth": expected_b64}}}
    assert not Path(captured["path"]).exists()
    assert not Path(captured["dir_path"]).exists()

    # 3. Vérifier la sortie YAML + commandes `pulumi config set`
    assert '  apps:app_image_version: "v1.1.1"' in res.stdout
    assert f'  apps:api_image_digest: "{_DEFAULT_DIGESTS["document-ia-api"]}"' in res.stdout
    assert f'  apps:worker_image_digest: "{_DEFAULT_DIGESTS["document-ia-worker"]}"' in res.stdout
    assert (
        f'  apps:remove_ppi_image_digest: "{_DEFAULT_DIGESTS["document-ia-remove-ppi"]}"'
        in res.stdout
    )
    assert (
        "  apps:replicate_analytics_image_digest: "
        f'"{_DEFAULT_DIGESTS["document-ia-replicate-analytics"]}"' in res.stdout
    )
    assert 'pulumi -C stacks/apps config set --stack prod apps:app_image_version "v1.1.1"' in (
        res.stdout
    )
    assert (
        "pulumi -C stacks/apps config set --stack prod apps:api_image_digest "
        f'"{_DEFAULT_DIGESTS["document-ia-api"]}"' in res.stdout
    )
    assert (
        "pulumi -C stacks/apps config set --stack prod apps:replicate_analytics_image_digest "
        f'"{_DEFAULT_DIGESTS["document-ia-replicate-analytics"]}"' in res.stdout
    )


@pytest.mark.parametrize(
    "bad_digest",
    [
        "sha256:" + "0" * 64,
        "sha256:" + "A" * 64,
        "sha256:" + "a" * 63,
        "md5:" + "a" * 64,
        "",
    ],
)
def test_invalid_or_placeholder_digest_fails_closed(tmp_path: Path, bad_digest: str) -> None:
    digests = dict(_DEFAULT_DIGESTS)
    digests["document-ia-worker"] = bad_digest
    env, _, _ = _setup_stubs(tmp_path, digests=digests)

    res = subprocess.run(
        ["bash", str(_SCRIPT_PATH), "v1.1.1"],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )

    assert res.returncode != 0
    assert "Digest SHA-256 invalide" in res.stderr


@pytest.mark.parametrize(
    "bad_endpoint",
    [
        "",
        "https://rg.fr-par.scw.cloud/registry-documentia-shared",
        "rg.fr-par.scw.cloud/../escape",
        "evil.example.com/registry-documentia-shared",
    ],
)
def test_invalid_registry_endpoint_fails_closed(tmp_path: Path, bad_endpoint: str) -> None:
    env, calls_log, _ = _setup_stubs(tmp_path, registry_endpoint=bad_endpoint)

    res = subprocess.run(
        ["bash", str(_SCRIPT_PATH), "v1.1.1"],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )

    assert res.returncode != 0
    assert not calls_log.exists()


def test_skopeo_error_cleans_up_temp_dir_and_authfile(tmp_path: Path) -> None:
    env, _, auth_capture = _setup_stubs(tmp_path, fail_on_image="document-ia-worker")

    res = subprocess.run(
        ["bash", str(_SCRIPT_PATH), "v1.1.1"],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )

    assert res.returncode != 0
    assert "Simulated skopeo error for document-ia-worker" in res.stderr
    captured = json.loads(auth_capture.read_text(encoding="utf-8"))
    assert captured["dir_mode"] == "0o700"
    assert captured["mode"] == "0o600"
    assert not Path(captured["path"]).exists()
    assert not Path(captured["dir_path"]).exists()


def test_makefile_resolve_app_digests_requires_version() -> None:
    res = subprocess.run(
        ["make", "resolve-app-digests"],
        cwd=_REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )

    assert res.returncode != 0
    assert "Usage: make resolve-app-digests" in res.stderr
