from __future__ import annotations

import os
import shlex
import stat
import subprocess
from pathlib import Path
from typing import Any, cast

import pulumi
import pytest
import yaml

from cluster import (
    ClusterStackOutput,
    ClusterStackSecrets,
    get_cluster_stack_output,
    get_cluster_stack_secrets,
)
from cluster.__main__ import (
    ClusterStackConfig,
    ClusterStackResources,
    _extract_kubeconfig,
    build_cluster_stack,
    load_cluster_config,
    validate_cluster_config,
)
from infra_lib import (
    STACK_DATA_KEY,
    STACK_SECRETS_KEY,
    InfraContext,
    validate_kapsule_apiserver_url,
)
from network import NetworkStackOutput
from pulumi_mocks import (
    DocumentIAMocks,
    get_exported_outputs,
    is_output_secret,
    resolve_output,
    run_with_pulumi_mocks,
)

_PROJECT_ID = "11111111-2222-4333-8444-555555555555"
_LB_IP_UUID = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
_REPO_ROOT = Path(__file__).resolve().parent.parent


def _cluster_context(env: str, *, project_id: str = _PROJECT_ID) -> InfraContext:
    return InfraContext(
        env=env,
        stack_name="cluster",
        project_id=project_id,
        region="fr-par",
        zone="fr-par-1",
    )


def _mock_network_output(
    env: str = "staging",
    *,
    zone: str = "fr-par-1",
    private_subnet_cidr: str = "172.16.4.0/22",
) -> NetworkStackOutput:
    return {
        "boundary": env,
        "region": "fr-par",
        "zone": zone,
        "vpc_id": "fr-par/vpc-documentia-shared-id",
        "private_network_id": f"fr-par/pn-documentia-{env}-id",
        "private_subnet_cidr": private_subnet_cidr,
        "pgw_id": f"{zone}/pgw-documentia-{env}-id",
        "pgw_network_id": f"{zone}/pgw-net-documentia-{env}-id",
        "pgw_public_ip": "198.51.100.10",
        "pgw_bastion_enabled": False,
        "pgw_bastion_host_key": None,
        "lb_reserved_ip_id": f"{zone}/{_LB_IP_UUID}",
        "lb_public_ip": "203.0.113.20",
        "cockpit_loki_url": "https://logs.cockpit.fr-par.scw.cloud/loki/api/v1/push",
        "cockpit_metrics_url": "https://metrics.cockpit.fr-par.scw.cloud/api/v1/push",
    }


class _FakeConfig:
    """Stub minimal de `pulumi.Config` pour tester `load_cluster_config` hors runtime."""

    def __init__(self, values: dict[str, Any]) -> None:
        self._values = values

    def get(self, key: str) -> str | None:
        val = self._values.get(key)
        return str(val) if val is not None else None

    def get_int(self, key: str) -> int | None:
        val = self._values.get(key)
        return None if val is None else int(val)

    def get_object(self, key: str) -> Any:
        return self._values.get(key)


async def _await_cluster_resources(resources: ClusterStackResources) -> None:
    """Attend l'enregistrement complet des ressources Layer 3A de la stack cluster."""
    await resolve_output(resources["kapsule_cluster"].id)
    await resolve_output(resources["api_system_pool"].id)
    await resolve_output(resources["workers_pool"].id)
    await resolve_output(resources["kapsule_acl"].id)


# =============================================================================
# 1. Validation plan-time & chargement config (`stacks/cluster` Layer 3A)
# =============================================================================


def test_load_cluster_config_defaults_non_prod_and_prod() -> None:
    cfg_stg = load_cluster_config(
        cast(pulumi.Config, _FakeConfig({})), env="staging", is_prod=False
    )
    assert cfg_stg.network_env == "staging"
    assert cfg_stg.kapsule_version == "1.37"
    assert cfg_stg.pool_zone == "fr-par-1"
    assert cfg_stg.api_system_node_type == "DEV1-M"
    assert cfg_stg.api_system_size == 1
    assert cfg_stg.workers_node_type == "DEV1-M"
    assert cfg_stg.workers_size == 1
    assert cfg_stg.workers_min_size == 1
    assert cfg_stg.workers_max_size == 3
    assert cfg_stg.k8s_api_allowed_cidrs is None

    cfg_prod = load_cluster_config(cast(pulumi.Config, _FakeConfig({})), env="prod", is_prod=True)
    assert cfg_prod.network_env == "prod"
    assert cfg_prod.kapsule_version == "1.37"
    assert cfg_prod.pool_zone == "fr-par-2"
    assert cfg_prod.api_system_node_type == "PRO2-XXS"
    assert cfg_prod.api_system_size == 2
    assert cfg_prod.workers_node_type == "PRO2-XXS"
    assert cfg_prod.workers_size == 1
    assert cfg_prod.workers_min_size == 1
    assert cfg_prod.workers_max_size == 5
    assert cfg_prod.k8s_api_allowed_cidrs is None


def test_load_cluster_config_preserves_explicit_empty_network_env() -> None:
    """Un `network_env=""` explicite n'est pas masqué par `env` et échoue en validation."""
    cfg = load_cluster_config(
        cast(pulumi.Config, _FakeConfig({"network_env": ""})),
        env="staging",
        is_prod=False,
    )
    assert cfg.network_env == ""
    with pytest.raises(ValueError, match="network_env invalide"):
        validate_cluster_config(_cluster_context("staging"), cfg)


def test_load_cluster_config_loads_k8s_api_allowed_cidrs() -> None:
    cfg = load_cluster_config(
        cast(pulumi.Config, _FakeConfig({"k8s_api_allowed_cidrs": ["203.0.113.10/32"]})),
        env="staging",
        is_prod=False,
    )
    assert cfg.k8s_api_allowed_cidrs == ("203.0.113.10/32",)


@pytest.mark.parametrize(
    ("env", "cfg", "match"),
    [
        ("shared", ClusterStackConfig(), "env='shared'"),
        ("Prod_Bad", ClusterStackConfig(), "Nom d'environnement invalide"),
        ("staging", ClusterStackConfig(network_env="BAD_ENV"), "network_env invalide"),
        ("staging", ClusterStackConfig(network_env="shared"), "network_env invalide"),
        ("staging", ClusterStackConfig(kapsule_version="latest"), "auto_upgrade=True"),
        ("staging", ClusterStackConfig(kapsule_version="v1.37"), "auto_upgrade=True"),
        ("staging", ClusterStackConfig(kapsule_version="1.37.2"), "auto_upgrade=True"),
        ("staging", ClusterStackConfig(kapsule_version="1.29"), "auto_upgrade=True"),
        ("staging", ClusterStackConfig(pool_zone="nl-ams-1"), "Zone de node pool"),
        ("staging", ClusterStackConfig(pool_zone="invalid-zone"), "Zone de node pool"),
        ("staging", ClusterStackConfig(api_system_node_type="bad_node"), "api-system invalide"),
        ("staging", ClusterStackConfig(api_system_node_type="DEV1-"), "api-system invalide"),
        ("staging", ClusterStackConfig(workers_node_type=""), "workers invalide"),
        ("staging", ClusterStackConfig(api_system_size=0), "api_system_size invalide"),
        (
            "prod",
            ClusterStackConfig(
                network_env="prod",
                pool_zone="fr-par-2",
                api_system_node_type="PRO2-XXS",
                api_system_size=1,
                workers_node_type="PRO2-XXS",
            ),
            "api_system_size invalide",
        ),
        ("staging", ClusterStackConfig(workers_min_size=0), "pool workers invalide"),
        (
            "staging",
            ClusterStackConfig(workers_min_size=2, workers_size=1, workers_max_size=3),
            "pool workers invalide",
        ),
        (
            "staging",
            ClusterStackConfig(workers_min_size=1, workers_size=4, workers_max_size=3),
            "pool workers invalide",
        ),
    ],
)
def test_validate_cluster_config_rejects_invalid_configs(
    env: str,
    cfg: ClusterStackConfig,
    match: str,
) -> None:
    """`validate_cluster_config` rejette fail-closed toute configuration Layer 3A invalide."""
    with pytest.raises(ValueError, match=match):
        validate_cluster_config(_cluster_context(env), cfg)


@pytest.mark.parametrize(
    "bad_cidrs",
    [
        ["0.0.0.0/0"],
        ["0.0.0.0/8"],
        ["198.51.0.0/15"],
        ["10.0.0.0/8"],
        ["172.16.4.0/22"],
        ["192.168.1.0/24"],
        ["127.0.0.1/32"],
        ["169.254.169.254/32"],
        ["2001:db8::/32"],
        ["203.0.113.10"],
        ["203.0.113.10/24"],
        "203.0.113.10/32",
    ],
)
def test_validate_cluster_config_rejects_unsafe_k8s_api_allowed_cidrs(bad_cidrs: Any) -> None:
    with pytest.raises(ValueError):
        validate_cluster_config(
            _cluster_context("staging"),
            ClusterStackConfig(k8s_api_allowed_cidrs=bad_cidrs),
        )


def test_validate_cluster_config_accepts_and_deduplicates_public_cidrs() -> None:
    result = validate_cluster_config(
        _cluster_context("staging"),
        ClusterStackConfig(
            k8s_api_allowed_cidrs=["203.0.113.10/32", "198.51.100.0/24", "203.0.113.10/32"]
        ),
    )
    assert result == ("203.0.113.10/32", "198.51.100.0/24")


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "http://cluster.api.k8s.fr-par.scw.cloud:6443",
        "https://cluster.api.k8s.fr-par.scw.cloud:443",
        "https://203.0.113.10:6443",
        "https://*.api.k8s.fr-par.scw.cloud:6443",
        "https://user:pass@cluster.api.k8s.fr-par.scw.cloud:6443",
        "https://cluster.api.k8s.fr-par.scw.cloud:6443/api",
    ],
)
def test_validate_kapsule_apiserver_url_rejects_invalid(bad_url: str) -> None:
    with pytest.raises(ValueError, match="apiserver_url"):
        validate_kapsule_apiserver_url(bad_url)


def test_extract_kubeconfig_rejects_empty_without_leaking() -> None:
    assert _extract_kubeconfig([{"configFile": "apiVersion: v1\nkind: Config\n"}]).startswith(
        "apiVersion: v1"
    )
    with pytest.raises(ValueError, match="aucun kubeconfig"):
        _extract_kubeconfig([])
    with pytest.raises(ValueError, match="valeur masquée"):
        _extract_kubeconfig([{"config_file": "   "}])


# =============================================================================
# 2. Construction de `stacks/cluster` (Layer 3A + `scaleway.kubernetes.Acl`)
# =============================================================================


@pytest.mark.parametrize("env", ["staging", "sandbox", "prod"])
def test_build_cluster_stack_creates_acl_protected_on_all_envs(env: str) -> None:
    """`scaleway.kubernetes.Acl` est créée avec `scaleway_ranges=True` et `protect=True` partout."""
    mocks = DocumentIAMocks()
    ctx = _cluster_context(env)
    is_prod = env == "prod"
    cfg = ClusterStackConfig(
        network_env=env,
        pool_zone="fr-par-2" if is_prod else "fr-par-1",
        api_system_node_type="PRO2-XXS" if is_prod else "DEV1-M",
        api_system_size=2 if is_prod else 1,
        workers_node_type="PRO2-XXS" if is_prod else "DEV1-M",
        workers_max_size=5 if is_prod else 3,
    )

    async def _run() -> None:
        recorded_ignore_changes: dict[str, list[str]] = {}

        def _capture_options(
            args: pulumi.ResourceTransformationArgs,
        ) -> pulumi.ResourceTransformationResult | None:
            if args.opts.ignore_changes:
                recorded_ignore_changes[args.name] = list(args.opts.ignore_changes)
            return None

        pulumi.runtime.register_stack_transformation(_capture_options)

        res: ClusterStackResources = build_cluster_stack(
            ctx,
            cfg,
            pulumi.Output.from_input(_mock_network_output(env)),
        )
        await _await_cluster_resources(res)

        acl_id = await resolve_output(res["kapsule_acl"].id)
        apiserver_url = await resolve_output(res["stack_data"]["apiserver_url"])
        assert acl_id == f"fr-par/k8s-documentia-{env}-id"
        assert apiserver_url == f"https://k8s-documentia-{env}.api.k8s.fr-par.scw.cloud:6443"
        assert await is_output_secret(res["stack_secrets"]["kubeconfig"]) is True
        assert set(res["stack_data"].keys()) == set(ClusterStackOutput.__annotations__)
        assert "kubeconfig" not in res["stack_data"]

        # Protect=True universel sur l'ACL (SEC-04), prod-only sur cluster & pools
        assert res["kapsule_acl"]._protect is True  # type: ignore[attr-defined]
        assert res["kapsule_cluster"]._protect is is_prod  # type: ignore[attr-defined]
        assert res["api_system_pool"]._protect is is_prod  # type: ignore[attr-defined]
        assert res["workers_pool"]._protect is is_prod  # type: ignore[attr-defined]

        # ignore_changes=["version"] sur api-system et ["size", "version"] sur workers (SEC-11)
        assert recorded_ignore_changes.get(f"pool-api-system-documentia-{env}", []) == ["version"]
        assert recorded_ignore_changes.get(f"pool-workers-documentia-{env}", []) == [
            "size",
            "version",
        ]

        # Aucune ressource Kubernetes dans Layer 3A
        k8s_resources = [r for r in mocks.resources if r.type_token.startswith("kubernetes:")]
        assert k8s_resources == []

        # Cluster Kapsule (SEC-11 : format mineur X.Y, upgrade_pools=True, auto_upgrade décalé)
        clusters = mocks.resources_by_type("scaleway:kubernetes/cluster:Cluster")
        assert len(clusters) == 1
        cluster_inputs = clusters[0].inputs
        assert cluster_inputs["name"] == f"k8s-documentia-{env}"
        assert cluster_inputs["version"] == "1.37"
        assert cluster_inputs["cni"] == "cilium"
        assert cluster_inputs["privateNetworkId"] == f"fr-par/pn-documentia-{env}-id"
        assert cluster_inputs["deleteAdditionalResources"] is False
        assert cluster_inputs["upgradePools"] is True
        assert cluster_inputs["autoUpgrade"] == {
            "enable": True,
            "maintenanceWindowDay": "sunday" if is_prod else "saturday",
            "maintenanceWindowStartHour": 3,
        }
        assert cluster_inputs["region"] == "fr-par"
        assert cluster_inputs["projectId"] == _PROJECT_ID
        assert cluster_inputs["tags"] == ctx.default_tags()

        # Node Pools 100 % privés (héritent la version du cluster — zéro champ `version`)
        pools = mocks.resources_by_type("scaleway:kubernetes/pool:Pool")
        assert len(pools) == 2
        pools_by_name = {p.inputs["name"]: p.inputs for p in pools}

        api_pool = pools_by_name["api-system"]
        assert "version" not in api_pool
        assert api_pool["nodeType"] == ("PRO2-XXS" if is_prod else "DEV1-M")
        assert api_pool["size"] == (2 if is_prod else 1)
        assert api_pool["zone"] == ("fr-par-2" if is_prod else "fr-par-1")
        assert api_pool["publicIpDisabled"] is True
        assert api_pool["autohealing"] is True
        assert api_pool["autoscaling"] is False
        assert api_pool["waitForPoolReady"] is True
        assert api_pool["labels"] == {"workload": "api-system"}

        workers_pool = pools_by_name["workers"]
        assert "version" not in workers_pool
        assert workers_pool["nodeType"] == ("PRO2-XXS" if is_prod else "DEV1-M")
        assert workers_pool["size"] == 1
        assert workers_pool["minSize"] == 1
        assert workers_pool["maxSize"] == (5 if is_prod else 3)
        assert workers_pool["zone"] == ("fr-par-2" if is_prod else "fr-par-1")
        assert workers_pool["publicIpDisabled"] is True
        assert workers_pool["autoscaling"] is True
        assert workers_pool["autohealing"] is True
        assert workers_pool["waitForPoolReady"] is True
        assert workers_pool["labels"] == {"workload": "worker"}
        assert workers_pool["taints"] == [
            {"key": "workload", "value": "worker", "effect": "NoSchedule"}
        ]

        # ACL Kapsule : scaleway_ranges=True seul par défaut
        acl_resources = mocks.resources_by_type("scaleway:kubernetes/acl:Acl")
        assert len(acl_resources) == 1
        rules = acl_resources[0].inputs["aclRules"]
        assert len(rules) == 1
        assert rules[0]["scalewayRanges"] is True
        assert "ip" not in rules[0]

    run_with_pulumi_mocks(mocks, _run, project="cluster", stack=env)


def test_build_cluster_stack_includes_break_glass_cidrs_in_acl() -> None:
    """`k8s_api_allowed_cidrs` ajoute des règles IP sans jamais retirer `scaleway_ranges`."""
    mocks = DocumentIAMocks()
    cfg = ClusterStackConfig(
        network_env="staging",
        k8s_api_allowed_cidrs=["203.0.113.42/32", "198.51.100.0/24"],
    )

    async def _run() -> None:
        res = build_cluster_stack(
            _cluster_context("staging"),
            cfg,
            pulumi.Output.from_input(_mock_network_output("staging")),
        )
        await _await_cluster_resources(res)
        acl_resources = mocks.resources_by_type("scaleway:kubernetes/acl:Acl")
        assert len(acl_resources) == 1
        rules = acl_resources[0].inputs["aclRules"]
        assert len(rules) == 3
        assert rules[0]["scalewayRanges"] is True
        assert [r["ip"] for r in rules[1:]] == ["203.0.113.42/32", "198.51.100.0/24"]

        exported = get_exported_outputs()
        assert STACK_DATA_KEY in exported
        assert STACK_SECRETS_KEY in exported
        assert await is_output_secret(exported[STACK_SECRETS_KEY]) is True

    run_with_pulumi_mocks(mocks, _run, project="cluster", stack="staging")


def test_build_cluster_stack_rejects_empty_upstream_private_network_id() -> None:
    """`build_cluster_stack` échoue proprement si `private_network_id` amont est vide."""
    mocks = DocumentIAMocks()
    bad_net_out: dict[str, Any] = dict(_mock_network_output("staging"))
    bad_net_out["private_network_id"] = ""

    async def _check() -> None:
        res = build_cluster_stack(
            _cluster_context("staging"),
            ClusterStackConfig(network_env="staging"),
            pulumi.Output.from_input(cast(NetworkStackOutput, bad_net_out)),
        )
        await _await_cluster_resources(res)

    with pytest.raises(ValueError, match="private_network_id"):
        run_with_pulumi_mocks(mocks, _check, project="cluster", stack="staging")


def test_get_cluster_stack_output_and_secrets_helpers() -> None:
    expected_data: ClusterStackOutput = {
        "boundary": "staging",
        "kapsule_cluster_id": "fr-par/k8s-documentia-staging-id",
        "kapsule_version": "1.37",
        "apiserver_url": "https://k8s-documentia-staging.api.k8s.fr-par.scw.cloud:6443",
        "api_system_pool_id": "fr-par/pool-api-system-staging-id",
        "workers_pool_id": "fr-par/pool-workers-staging-id",
    }
    expected_secrets: ClusterStackSecrets = {"kubeconfig": "apiVersion: v1\nkind: Config\n"}
    mocks = DocumentIAMocks(
        stack_outputs={"organization/cluster/staging": expected_data},
        stack_secrets={"organization/cluster/staging": expected_secrets},
    )

    async def _run() -> None:
        out = get_cluster_stack_output("staging")
        sec = get_cluster_stack_secrets("staging")
        assert await resolve_output(out) == expected_data
        assert await is_output_secret(sec) is True
        assert await resolve_output(sec) == expected_secrets

    run_with_pulumi_mocks(mocks, _run, project="cluster_addons", stack="staging")


# =============================================================================
# 3. Fichiers `stacks/cluster/Pulumi.{staging,sandbox,prod}.yaml` (hygiène Git)
# =============================================================================


@pytest.mark.parametrize("env", ["staging", "sandbox", "prod"])
def test_cluster_pulumi_yaml_has_no_personal_ips_and_is_valid(env: str) -> None:
    """Aucune IP perso (`k8s_api_allowed_cidrs`) ne doit être commitée dans Git."""
    yaml_path = _REPO_ROOT / "stacks" / "cluster" / f"Pulumi.{env}.yaml"
    data = yaml.safe_load(yaml_path.read_text(encoding="utf-8"))
    raw_cfg = data["config"]
    assert "cluster:k8s_api_allowed_cidrs" not in raw_cfg
    assert not any(k.startswith("cluster:arc_") for k in raw_cfg)
    assert "cluster:traefik_replicas" not in raw_cfg

    stripped = {k.removeprefix("cluster:"): v for k, v in raw_cfg.items()}
    cfg = load_cluster_config(
        cast(pulumi.Config, _FakeConfig(stripped)), env=env, is_prod=(env == "prod")
    )
    assert cfg.kapsule_version == "1.37"
    assert validate_cluster_config(_cluster_context(env), cfg) == ()


# =============================================================================
# 4. Script helper `scripts/kubeconfig.sh` (permissions, sécurité & break-glass SEC-04)
# =============================================================================


def test_kubeconfig_script_extracts_chmod_600_and_prints_sec04_break_glass(tmp_path: Path) -> None:
    script_path = _REPO_ROOT / "scripts" / "kubeconfig.sh"
    assert script_path.is_file()
    assert os.access(script_path, os.X_OK)

    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    fake_kubeconfig = "apiVersion: v1\nkind: Config\nsecret-sentinel-value\n"
    fake_pulumi = bin_dir / "pulumi"
    fake_pulumi.write_text(
        "#!/usr/bin/env bash\n"
        "cat <<'EOF'\n"
        '{"kubeconfig": "apiVersion: v1\\nkind: Config\\nsecret-sentinel-value\\n"}\n'
        "EOF\n",
        encoding="utf-8",
    )
    fake_pulumi.chmod(0o755)

    out_file = tmp_path / "kubeconfig-staging.yaml"
    env = {
        "PATH": f"{bin_dir}:{os.environ.get('PATH', '/usr/bin:/bin')}",
        "HOME": str(tmp_path),
    }
    proc = subprocess.run(
        ["bash", str(script_path), "staging", str(out_file)],
        cwd=_REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert out_file.exists()
    assert stat.S_IMODE(out_file.stat().st_mode) == 0o600
    assert out_file.read_text(encoding="utf-8") == fake_kubeconfig
    assert "secret-sentinel-value" not in proc.stdout
    assert "secret-sentinel-value" not in proc.stderr
    assert "export KUBECONFIG=" in proc.stdout
    assert "cluster:k8s_api_allowed_cidrs[0]" in proc.stdout
    assert "make up stack=cluster env=staging" in proc.stdout
    assert "config rm --stack staging cluster:k8s_api_allowed_cidrs" in proc.stdout

    # Chemin de destination contenant un espace : échappement shell correct (`printf %q`)
    spaced_dir = tmp_path / "dir with space"
    spaced_dir.mkdir()
    spaced_file = spaced_dir / "docia kubeconfig.yaml"
    res_space = subprocess.run(
        ["bash", str(script_path), "staging", str(spaced_file)],
        cwd=_REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert res_space.returncode == 0, res_space.stderr
    assert spaced_file.is_file()
    assert stat.S_IMODE(spaced_file.stat().st_mode) == 0o600
    export_lines = [
        line.strip()
        for line in res_space.stdout.splitlines()
        if line.strip().startswith("export KUBECONFIG=")
    ]
    assert len(export_lines) == 1
    assert shlex.split(export_lines[0]) == ["export", f"KUBECONFIG={spaced_file.resolve()}"]

    # Refus env=shared et chemin dans le dépôt Git
    bad_env = subprocess.run(
        ["bash", str(script_path), "shared"],
        cwd=_REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert bad_env.returncode != 0

    in_repo = subprocess.run(
        ["bash", str(script_path), "staging", str(_REPO_ROOT / "leaked.yaml")],
        cwd=_REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert in_repo.returncode != 0
    assert not (_REPO_ROOT / "leaked.yaml").exists()


def test_kubeconfig_script_rejects_symlinks_dirs_dash_names_and_cleans_up_on_error(
    tmp_path: Path,
) -> None:
    """`scripts/kubeconfig.sh` bloque symlinks, répertoires, noms `-*`, JSON invalide et nettoie."""
    script_path = _REPO_ROOT / "scripts" / "kubeconfig.sh"

    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    fake_pulumi = fake_bin / "pulumi"
    fake_pulumi.write_text(
        "#!/usr/bin/env bash\n"
        "cat <<'EOF'\n"
        '{"kubeconfig": "apiVersion: v1\\nkind: Config\\n"}\n'
        "EOF\n",
        encoding="utf-8",
    )
    fake_pulumi.chmod(0o755)
    env = dict(os.environ)
    env["PATH"] = f"{fake_bin}:{env.get('PATH', '')}"

    # 1. Rejet d'un symlink pointant vers le dépôt Git
    symlink_to_repo = tmp_path / "repo-link"
    symlink_to_repo.symlink_to(_REPO_ROOT)
    res_symlink_repo = subprocess.run(
        [str(script_path), "staging", str(symlink_to_repo)],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert res_symlink_repo.returncode != 0
    assert "lien symbolique" in res_symlink_repo.stderr

    # 2. Rejet d'un symlink vers un fichier hors dépôt
    target_file = tmp_path / "real-target.yaml"
    target_file.write_text("original", encoding="utf-8")
    symlink_file = tmp_path / "file-link.yaml"
    symlink_file.symlink_to(target_file)
    res_symlink_file = subprocess.run(
        [str(script_path), "staging", str(symlink_file)],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert res_symlink_file.returncode != 0
    assert target_file.read_text(encoding="utf-8") == "original"

    # 3. Rejet d'un répertoire existant
    existing_dir = tmp_path / "existing-dir"
    existing_dir.mkdir()
    res_dir = subprocess.run(
        [str(script_path), "staging", str(existing_dir)],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert res_dir.returncode != 0
    assert list(existing_dir.iterdir()) == []

    # 4. Rejet d'un chemin terminé par `/` (ex. répertoire inexistant)
    trailing_slash_path = f"{tmp_path / 'newdir'}/"
    res_trailing_slash = subprocess.run(
        [str(script_path), "staging", trailing_slash_path],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert res_trailing_slash.returncode != 0
    assert not (tmp_path / "newdir").exists()

    # 5. Rejet d'un nom de fichier commençant par "-" ou "."/".."
    for bad_name in ("-evil.yaml", ".", ".."):
        res_bad = subprocess.run(
            [str(script_path), "staging", str(tmp_path / bad_name)],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
        assert res_bad.returncode != 0

    # 6. Nettoyage du fichier temporaire lorsque `pulumi` échoue
    failing_bin = tmp_path / "fail-bin"
    failing_bin.mkdir()
    failing_pulumi = failing_bin / "pulumi"
    failing_pulumi.write_text("#!/usr/bin/env bash\nexit 1\n", encoding="utf-8")
    failing_pulumi.chmod(0o755)
    fail_env = dict(os.environ)
    fail_env["PATH"] = f"{failing_bin}:{fail_env.get('PATH', '')}"

    out_dir = tmp_path / "fail-out"
    out_dir.mkdir()
    res_fail = subprocess.run(
        [str(script_path), "staging", str(out_dir / "kubeconfig.yaml")],
        capture_output=True,
        text=True,
        env=fail_env,
        check=False,
    )
    assert res_fail.returncode != 0
    assert list(out_dir.iterdir()) == []

    # 7. Rejet d'un JSON malformé ou sans clé `kubeconfig` + nettoyage du fichier temporaire
    for idx, bad_payload in enumerate(("not-valid-json", '{"other_key": "value"}')):
        bad_json_bin = tmp_path / f"bad-json-bin-{idx}"
        bad_json_bin.mkdir()
        bad_json_pulumi = bad_json_bin / "pulumi"
        bad_json_pulumi.write_text(
            f"#!/usr/bin/env bash\ncat <<'EOF'\n{bad_payload}\nEOF\n",
            encoding="utf-8",
        )
        bad_json_pulumi.chmod(0o755)
        bad_json_env = dict(os.environ)
        bad_json_env["PATH"] = f"{bad_json_bin}:{bad_json_env.get('PATH', '')}"

        bad_json_out_dir = tmp_path / f"bad-json-out-{idx}"
        bad_json_out_dir.mkdir()
        res_bad_json = subprocess.run(
            [str(script_path), "staging", str(bad_json_out_dir / "kubeconfig.yaml")],
            capture_output=True,
            text=True,
            env=bad_json_env,
            check=False,
        )
        assert res_bad_json.returncode != 0
        assert list(bad_json_out_dir.iterdir()) == []
