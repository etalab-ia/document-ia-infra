from __future__ import annotations

import json
from pathlib import Path
from typing import Any, cast

import pulumi
import pytest
import yaml

from base import BaseStackOutput, get_base_stack_output
from base.__main__ import (
    BaseStackConfig,
    build_base_stack,
    load_base_config,
    validate_ipam_config,
)
from infra_lib import STACK_DATA_KEY, STACK_SECRETS_KEY, InfraContext
from pulumi_mocks import (
    DocumentIAMocks,
    get_exported_outputs,
    is_output_secret,
    resolve_output,
    run_with_pulumi_mocks,
)

_PROJECT_ID = "11111111-2222-3333-4444-555555555555"
_REPO_ROOT = Path(__file__).resolve().parent.parent


def _shared_context(*, project_id: str = _PROJECT_ID) -> InfraContext:
    return InfraContext(
        env="shared",
        stack_name="base",
        project_id=project_id,
        region="fr-par",
        zone="fr-par-1",
    )


def _topology_a_config(
    *,
    retention_days: int = 90,
    metrics_retention_days: int = 30,
) -> BaseStackConfig:
    return BaseStackConfig(
        analytics_subnet_cidr="172.16.0.0/24",
        boundary_subnet_cidrs={
            "staging": "172.16.4.0/22",
            "sandbox": "172.16.8.0/22",
            "prod": "172.16.12.0/22",
        },
        cockpit_logs_retention_days=retention_days,
        cockpit_metrics_retention_days=metrics_retention_days,
    )


# ---------------------------------------------------------------------------
# 1. Validation IPAM & Configuration
# ---------------------------------------------------------------------------


def test_validate_ipam_config_topology_a_nominal() -> None:
    """La configuration nominale Topologie A passe la validation IPAM sans erreur."""
    validate_ipam_config(_topology_a_config())


@pytest.mark.parametrize("valid_logs_retention", [90, 180])
def test_validate_ipam_config_accepts_cnil_compliant_logs_retention(
    valid_logs_retention: int,
) -> None:
    """`validate_ipam_config` accepte une rétention logs >= 90 jours (conformité CNIL)."""
    validate_ipam_config(_topology_a_config(retention_days=valid_logs_retention))


@pytest.mark.parametrize(
    ("analytics_cidr", "boundaries", "retention", "error_fragment"),
    [
        (
            "172.16.0.0/24",
            {"staging": "172.16.0.0/22"},
            90,
            "Chevauchement IPAM",
        ),
        (
            "172.16.0.0/24",
            {"staging": "172.16.4.0/22", "sandbox": "172.16.4.0/23"},
            90,
            "Chevauchement IPAM",
        ),
        (
            "172.16.0.1/24",
            {"staging": "172.16.4.0/22"},
            90,
            "CIDR IPv4 strict invalide",
        ),
        (
            "172.16.0.0/24",
            {"staging": "172.16.4.1/22"},
            90,
            "CIDR IPv4 strict invalide",
        ),
        (
            "8.8.8.0/24",
            {"staging": "172.16.4.0/22"},
            90,
            "RFC 1918",
        ),
        (
            "172.16.0.0/24",
            {"staging": "127.0.0.0/24"},
            90,
            "RFC 1918",
        ),
        (
            "fd00::/64",
            {"staging": "172.16.4.0/22"},
            90,
            "CIDR IPv4 strict invalide",
        ),
        (
            "172.16.0.0/24",
            {},
            90,
            "ne peut pas être vide",
        ),
        (
            "172.16.0.0/24",
            {"   ": "172.16.4.0/22"},
            90,
            "Nom d'environnement invalide",
        ),
        (
            "172.16.0.0/24",
            {"Staging": "172.16.4.0/22"},
            90,
            "Nom d'environnement invalide",
        ),
        (
            "172.16.0.0/24",
            {"prod/eu": "172.16.4.0/22"},
            90,
            "Nom d'environnement invalide",
        ),
        (
            "172.16.0.0/24",
            {"prod\ninjected": "172.16.4.0/22"},
            90,
            "Nom d'environnement invalide",
        ),
        (
            "172.16.0.0/24",
            {"staging": "172.16.4.0/22"},
            0,
            "cockpit_logs_retention_days.*90.*CNIL",
        ),
        (
            "172.16.0.0/24",
            {"staging": "172.16.4.0/22"},
            30,
            "cockpit_logs_retention_days.*90.*CNIL",
        ),
        (
            "172.16.0.0/24",
            {"staging": "172.16.4.0/22"},
            89,
            "cockpit_logs_retention_days.*90.*CNIL",
        ),
        (
            "172.16.0.0/24",
            {"staging": "172.16.4.0/22"},
            -1,
            "cockpit_logs_retention_days.*90.*CNIL",
        ),
        (
            "172.16.0.0/24",
            {"staging": "172.16.4.0/22"},
            True,
            "cockpit_logs_retention_days.*90.*CNIL",
        ),
        (
            "172.16.0.0/24",
            {"staging": "172.16.4.0/22"},
            False,
            "cockpit_logs_retention_days.*90.*CNIL",
        ),
        (
            "172.16.0.0/24",
            {"staging": "172.16.4.0/22"},
            None,
            "cockpit_logs_retention_days.*90.*CNIL",
        ),
        (
            "172.16.0.0/24",
            {"staging": "172.16.4.0/22"},
            "90",
            "cockpit_logs_retention_days.*90.*CNIL",
        ),
    ],
)
def test_validate_ipam_config_rejects_invalid_inputs(
    analytics_cidr: str,
    boundaries: dict[str, str],
    retention: Any,
    error_fragment: str,
) -> None:
    """`validate_ipam_config` rejette tout plan IPAM ou rétention invalide."""
    cfg = BaseStackConfig(
        analytics_subnet_cidr=analytics_cidr,
        boundary_subnet_cidrs=boundaries,
        cockpit_logs_retention_days=retention,
    )
    with pytest.raises(ValueError, match=error_fragment):
        validate_ipam_config(cfg)


def test_pulumi_shared_yaml_loads_and_validates() -> None:
    """`stacks/base/Pulumi.shared.yaml` est valide, conforme Topologie A et sans secret."""
    yaml_path = _REPO_ROOT / "stacks" / "base" / "Pulumi.shared.yaml"
    raw = yaml.safe_load(yaml_path.read_text(encoding="utf-8"))
    assert isinstance(raw, dict)
    config_map = raw["config"]

    assert config_map["base:analytics_subnet_cidr"] == "172.16.0.0/24"
    assert "base:analytics_db_private_ip" not in config_map
    assert config_map["base:boundary_subnet_cidrs"] == {
        "staging": "172.16.4.0/22",
        "sandbox": "172.16.8.0/22",
        "prod": "172.16.12.0/22",
    }
    retention_days = int(config_map["base:cockpit_logs_retention_days"])
    assert retention_days == 90
    metrics_retention_days = int(config_map["base:cockpit_metrics_retention_days"])
    assert metrics_retention_days == 30

    cfg = BaseStackConfig(
        analytics_subnet_cidr=config_map["base:analytics_subnet_cidr"],
        boundary_subnet_cidrs=config_map["base:boundary_subnet_cidrs"],
        cockpit_logs_retention_days=retention_days,
        cockpit_metrics_retention_days=metrics_retention_days,
    )
    validate_ipam_config(cfg)


def test_load_base_config_reads_pulumi_config_and_default_retention() -> None:
    """`load_base_config` lit la configuration Pulumi et applique les rétentions par défaut."""

    class _FakeConfig:
        def __init__(self, values: dict[str, Any]) -> None:
            self._values = values

        def require(self, key: str) -> str:
            return str(self._values[key])

        def require_object(self, key: str) -> Any:
            return self._values[key]

        def get_int(self, key: str) -> int | None:
            val = self._values.get(key)
            return int(val) if val is not None else None

    fake = _FakeConfig(
        {
            "analytics_subnet_cidr": "172.16.0.0/24",
            "boundary_subnet_cidrs": {"staging": "172.16.4.0/22"},
        }
    )
    cfg = load_base_config(cast(pulumi.Config, fake))
    assert cfg.cockpit_logs_retention_days == 90
    assert cfg.cockpit_metrics_retention_days == 30
    assert cfg.boundary_subnet_cidrs == {"staging": "172.16.4.0/22"}

    bad_fake = _FakeConfig(
        {
            "analytics_subnet_cidr": "172.16.0.0/24",
            "boundary_subnet_cidrs": ["172.16.4.0/22"],
        }
    )
    with pytest.raises(ValueError, match="mapping"):
        load_base_config(cast(pulumi.Config, bad_fake))

    bad_key_fake = _FakeConfig(
        {
            "analytics_subnet_cidr": "172.16.0.0/24",
            "boundary_subnet_cidrs": {123: "172.16.4.0/22"},
        }
    )
    with pytest.raises(ValueError, match="de type str"):
        load_base_config(cast(pulumi.Config, bad_key_fake))

    bad_value_fake = _FakeConfig(
        {
            "analytics_subnet_cidr": "172.16.0.0/24",
            "boundary_subnet_cidrs": {"staging": 1721640},
        }
    )
    with pytest.raises(ValueError, match="de type str"):
        load_base_config(cast(pulumi.Config, bad_value_fake))


# ---------------------------------------------------------------------------
# 2. Exécution complète `build_base_stack` avec `DocumentIAMocks`
# ---------------------------------------------------------------------------


def test_build_base_stack_provisions_all_layer0_resources_and_invariants() -> None:
    """Vérifie les ressources Layer 0, protections, absence d'ACL/IAM/Secret et zéro fuite."""
    mocks = DocumentIAMocks()
    ctx = _shared_context()
    cfg = _topology_a_config()

    async def _scenario() -> None:
        resources = build_base_stack(ctx, cfg)

        # Résolution des outputs pour garantir la fin des RPCs mockés
        exported = get_exported_outputs()
        assert STACK_DATA_KEY in exported
        assert STACK_SECRETS_KEY not in exported

        stack_data_output = pulumi.Output.from_input(exported[STACK_DATA_KEY])
        assert await is_output_secret(stack_data_output) is False
        resolved_data = await resolve_output(stack_data_output)

        # 1. VPC (routage natif Scaleway v2, transitivité explicitement désactivée, protect=True)
        vpcs = mocks.resources_by_type("scaleway:network/vpc:Vpc")
        assert len(vpcs) == 1
        vpc_inputs = vpcs[0].inputs
        assert vpcs[0].name == "vpc-documentia-shared"
        assert vpc_inputs["name"] == "vpc-documentia-shared"
        assert "enableRouting" not in vpc_inputs
        assert vpc_inputs["enableTransitivity"] is False
        assert vpc_inputs["projectId"] == _PROJECT_ID
        assert vpc_inputs["region"] == "fr-par"
        assert vpc_inputs["tags"] == ctx.default_tags()
        assert getattr(resources["vpc"], "_protect", None) is True

        # 2. Aucune VPC ACL dans Layer 0 (déplacées vers `stacks/analytics`, ADR-009 / Issue #9)
        acls = mocks.resources_by_type("scaleway:network/acl:Acl")
        assert acls == []

        # 3. Cockpit Grafana + Config + Logs Source (protect=True)
        grafana_calls = mocks.calls_by_token("scaleway:observability/getGrafana:getGrafana")
        assert len(grafana_calls) == 1
        assert grafana_calls[0].args["projectId"] == _PROJECT_ID

        config_calls = mocks.calls_by_token("scaleway:observability/getConfig:getConfig")
        assert len(config_calls) == 1
        assert config_calls[0].args["region"] == "fr-par"

        sources = mocks.resources_by_type("scaleway:observability/source:Source")
        assert len(sources) == 2
        sources_by_name = {src.name: src for src in sources}
        assert set(sources_by_name) == {"logs-documentia-shared", "metrics-documentia-shared"}

        logs_inputs = sources_by_name["logs-documentia-shared"].inputs
        assert logs_inputs["name"] == "logs-documentia-shared"
        assert logs_inputs["type"] == "logs"
        assert logs_inputs["projectId"] == _PROJECT_ID
        assert logs_inputs["region"] == "fr-par"
        assert logs_inputs["retentionDays"] == 90
        assert getattr(resources["logs_source"], "_protect", None) is True

        metrics_inputs = sources_by_name["metrics-documentia-shared"].inputs
        assert metrics_inputs["name"] == "metrics-documentia-shared"
        assert metrics_inputs["type"] == "metrics"
        assert metrics_inputs["projectId"] == _PROJECT_ID
        assert metrics_inputs["region"] == "fr-par"
        assert metrics_inputs["retentionDays"] == 30
        assert getattr(resources["metrics_source"], "_protect", None) is True

        # 4. Container Registry privé (protect=True)
        registries = mocks.resources_by_type("scaleway:registry/namespace:Namespace")
        assert len(registries) == 1
        reg_inputs = registries[0].inputs
        assert registries[0].name == "registry-documentia-shared"
        assert reg_inputs["name"] == "registry-documentia-shared"
        assert reg_inputs["isPublic"] is False
        assert reg_inputs["projectId"] == _PROJECT_ID
        assert reg_inputs["region"] == "fr-par"
        assert getattr(resources["registry"], "_protect", None) is True

        # 5. Aucune ressource IAM ni Secret Manager créée dans Layer 0
        # (IAM Applications pré-créées par le gérant d'organisation DINUM)
        iam_resources = [
            res for res in mocks.resources if res.type_token.startswith("scaleway:iam/")
        ]
        assert iam_resources == []
        secret_resources = [
            res for res in mocks.resources if res.type_token.startswith("scaleway:secrets/")
        ]
        assert secret_resources == []

        # 6. Contrat BaseStackOutput exact (9 clés) & zéro fuite de secret
        expected_keys = set(BaseStackOutput.__annotations__)
        assert len(expected_keys) == 9
        assert "analytics_db_private_ip" not in resolved_data
        assert "analytics_db_private_ip" not in resources["stack_data"]
        assert "ci_registry_secret_id" not in resolved_data
        assert "ci_registry_secret_id" not in resources["stack_data"]
        assert set(resolved_data.keys()) == expected_keys
        assert resolved_data["region"] == "fr-par"
        assert resolved_data["vpc_id"] == "fr-par/vpc-documentia-shared-id"
        assert resolved_data["analytics_subnet_cidr"] == "172.16.0.0/24"
        assert resolved_data["boundary_subnet_cidrs"] == {
            "staging": "172.16.4.0/22",
            "sandbox": "172.16.8.0/22",
            "prod": "172.16.12.0/22",
        }
        assert resolved_data["cockpit_grafana_url"] == (
            f"https://{_PROJECT_ID}.dashboard.obs.fr-par.scw.cloud"
        )
        assert resolved_data["cockpit_loki_url"] == (
            "https://logs.cockpit.fr-par.scw.cloud/loki/api/v1/push"
        )
        assert resolved_data["cockpit_metrics_url"] == (
            "https://metrics.cockpit.fr-par.scw.cloud/api/v1/push"
        )
        assert resolved_data["registry_namespace_id"] == "fr-par/registry-documentia-shared-id"
        assert (
            resolved_data["registry_endpoint"] == "rg.fr-par.scw.cloud/registry-documentia-shared"
        )

        serialized_stack_data = json.dumps(resolved_data)
        assert "mock-secret-key" not in serialized_stack_data
        assert "secret_key" not in serialized_stack_data

    run_with_pulumi_mocks(mocks, _scenario, project="base", stack="shared")


def test_build_base_stack_rejects_non_cnil_logs_retention_before_creating_resources() -> None:
    """`build_base_stack` rejette fail-closed une rétention < 90j avant tout appel/ressource."""
    mocks = DocumentIAMocks()
    ctx = _shared_context()
    cfg = _topology_a_config(retention_days=30)

    def _scenario() -> None:
        with pytest.raises(ValueError, match="cockpit_logs_retention_days.*90.*CNIL"):
            build_base_stack(ctx, cfg)
        assert mocks.resources == []
        assert mocks.calls == []

    run_with_pulumi_mocks(mocks, _scenario, project="base", stack="shared")


def test_build_base_stack_rejects_retention_above_dynamic_cockpit_max() -> None:
    """`build_base_stack` rejette une rétention dépassant `maxDays` retourné par `getConfig`."""
    mocks = DocumentIAMocks()
    ctx = _shared_context()
    cfg = _topology_a_config(retention_days=400)

    def _scenario() -> None:
        build_base_stack(ctx, cfg)

    with pytest.raises(ValueError, match="1 et 365"):
        run_with_pulumi_mocks(mocks, _scenario, project="base", stack="shared")

    config_calls = mocks.calls_by_token("scaleway:observability/getConfig:getConfig")
    assert len(config_calls) == 1
    # La source logs échoue avant sa création (la source metrics peut être enregistrée en parallèle)
    logs_sources = [
        s
        for s in mocks.resources_by_type("scaleway:observability/source:Source")
        if s.name == "logs-documentia-shared"
    ]
    assert logs_sources == []


def test_build_base_stack_rejects_metrics_retention_above_dynamic_cockpit_max() -> None:
    """`build_base_stack` rejette une rétention metrics dépassant `maxDays` de `getConfig`."""
    mocks = DocumentIAMocks()
    ctx = _shared_context()
    cfg = _topology_a_config(metrics_retention_days=400)

    def _scenario() -> None:
        build_base_stack(ctx, cfg)

    with pytest.raises(ValueError, match="cockpit_metrics_retention_days.*1 et 365"):
        run_with_pulumi_mocks(mocks, _scenario, project="base", stack="shared")

    metrics_sources = [
        s
        for s in mocks.resources_by_type("scaleway:observability/source:Source")
        if s.name == "metrics-documentia-shared"
    ]
    assert metrics_sources == []


@pytest.mark.parametrize("bad_metrics_retention", [0, -7, True])
def test_validate_ipam_config_rejects_invalid_metrics_retention(
    bad_metrics_retention: Any,
) -> None:
    """`validate_ipam_config` rejette toute rétention metrics non strictement positive."""
    cfg = BaseStackConfig(
        analytics_subnet_cidr="172.16.0.0/24",
        boundary_subnet_cidrs={"staging": "172.16.4.0/22"},
        cockpit_metrics_retention_days=bad_metrics_retention,
    )
    with pytest.raises(ValueError, match="cockpit_metrics_retention_days"):
        validate_ipam_config(cfg)


def test_build_base_stack_accepts_retention_within_custom_cockpit_bounds() -> None:
    """`build_base_stack` accepte une rétention dans des bornes dynamiques personnalisées."""

    def _custom_config(args: pulumi.runtime.MockCallArgs) -> dict[str, Any]:
        region = str(args.args.get("region") or "fr-par")
        return {
            "id": f"{region}/cockpit-config",
            "region": region,
            "customLogsRetentions": [{"minDays": 7, "maxDays": 90, "defaultDays": 30}],
            "customMetricsRetentions": [{"minDays": 7, "maxDays": 90, "defaultDays": 30}],
            "customTracesRetentions": [{"minDays": 7, "maxDays": 90, "defaultDays": 30}],
            "productLogsRetentions": [{"minDays": 7, "maxDays": 90, "defaultDays": 30}],
            "productMetricsRetentions": [{"minDays": 7, "maxDays": 90, "defaultDays": 30}],
        }

    mocks = DocumentIAMocks(
        call_handlers={"scaleway:observability/getConfig:getConfig": _custom_config}
    )
    ctx = _shared_context()
    cfg = _topology_a_config(retention_days=90, metrics_retention_days=60)

    async def _scenario() -> None:
        resources = build_base_stack(ctx, cfg)
        await resolve_output(resources["logs_source"].id)
        await resolve_output(resources["metrics_source"].id)

        sources = {
            src.name: src for src in mocks.resources_by_type("scaleway:observability/source:Source")
        }
        assert len(sources) == 2
        assert sources["logs-documentia-shared"].inputs["retentionDays"] == 90
        assert sources["metrics-documentia-shared"].inputs["retentionDays"] == 60

    run_with_pulumi_mocks(mocks, _scenario, project="base", stack="shared")


def test_build_base_stack_rejects_retention_below_custom_cockpit_min() -> None:
    """`build_base_stack` rejette une rétention inférieure à `minDays` retourné par `getConfig`."""

    def _custom_config(args: pulumi.runtime.MockCallArgs) -> dict[str, Any]:
        region = str(args.args.get("region") or "fr-par")
        return {
            "id": f"{region}/cockpit-config",
            "region": region,
            "customLogsRetentions": [{"minDays": 120, "maxDays": 365, "defaultDays": 120}],
            "customMetricsRetentions": [{"minDays": 7, "maxDays": 90, "defaultDays": 30}],
            "customTracesRetentions": [{"minDays": 7, "maxDays": 90, "defaultDays": 30}],
            "productLogsRetentions": [{"minDays": 7, "maxDays": 90, "defaultDays": 30}],
            "productMetricsRetentions": [{"minDays": 7, "maxDays": 90, "defaultDays": 30}],
        }

    mocks = DocumentIAMocks(
        call_handlers={"scaleway:observability/getConfig:getConfig": _custom_config}
    )
    ctx = _shared_context()
    cfg = _topology_a_config(retention_days=90)

    def _scenario() -> None:
        build_base_stack(ctx, cfg)

    with pytest.raises(ValueError, match="120 et 365"):
        run_with_pulumi_mocks(mocks, _scenario, project="base", stack="shared")

    logs_sources = [
        s
        for s in mocks.resources_by_type("scaleway:observability/source:Source")
        if s.name == "logs-documentia-shared"
    ]
    assert logs_sources == []


def test_build_base_stack_rejects_empty_cockpit_retention_bounds() -> None:
    """`build_base_stack` lève `ValueError` si `getConfig` ne retourne aucune borne logs."""

    def _empty_config(args: pulumi.runtime.MockCallArgs) -> dict[str, Any]:
        region = str(args.args.get("region") or "fr-par")
        return {
            "id": f"{region}/cockpit-config",
            "region": region,
            "customLogsRetentions": [],
            "customMetricsRetentions": [{"minDays": 1, "maxDays": 365, "defaultDays": 30}],
            "customTracesRetentions": [],
            "productLogsRetentions": [],
            "productMetricsRetentions": [],
        }

    mocks = DocumentIAMocks(
        call_handlers={"scaleway:observability/getConfig:getConfig": _empty_config}
    )
    ctx = _shared_context()
    cfg = _topology_a_config(retention_days=90)

    def _scenario() -> None:
        build_base_stack(ctx, cfg)

    with pytest.raises(ValueError, match="custom_logs_retentions"):
        run_with_pulumi_mocks(mocks, _scenario, project="base", stack="shared")

    logs_sources = [
        s
        for s in mocks.resources_by_type("scaleway:observability/source:Source")
        if s.name == "logs-documentia-shared"
    ]
    assert logs_sources == []


def test_build_base_stack_rejects_empty_cockpit_metrics_retention_bounds() -> None:
    """`build_base_stack` lève `ValueError` si `getConfig` ne retourne aucune borne metrics."""

    def _empty_metrics_config(args: pulumi.runtime.MockCallArgs) -> dict[str, Any]:
        region = str(args.args.get("region") or "fr-par")
        return {
            "id": f"{region}/cockpit-config",
            "region": region,
            "customLogsRetentions": [{"minDays": 1, "maxDays": 365, "defaultDays": 30}],
            "customMetricsRetentions": [],
            "customTracesRetentions": [],
            "productLogsRetentions": [],
            "productMetricsRetentions": [],
        }

    mocks = DocumentIAMocks(
        call_handlers={"scaleway:observability/getConfig:getConfig": _empty_metrics_config}
    )
    ctx = _shared_context()
    cfg = _topology_a_config(metrics_retention_days=30)

    def _scenario() -> None:
        build_base_stack(ctx, cfg)

    with pytest.raises(ValueError, match="custom_metrics_retentions"):
        run_with_pulumi_mocks(mocks, _scenario, project="base", stack="shared")

    metrics_sources = [
        s
        for s in mocks.resources_by_type("scaleway:observability/source:Source")
        if s.name == "metrics-documentia-shared"
    ]
    assert metrics_sources == []


@pytest.mark.parametrize("invalid_env", ["dev", "prod", "staging", "sandbox"])
def test_build_base_stack_rejects_non_shared_env(invalid_env: str) -> None:
    """`build_base_stack` refuse toute exécution hors `env='shared'` sans créer de ressource."""
    mocks = DocumentIAMocks()
    ctx = InfraContext(
        env=invalid_env,
        stack_name="base",
        project_id=_PROJECT_ID,
        region="fr-par",
        zone="fr-par-1",
    )
    cfg = _topology_a_config()

    def _scenario() -> None:
        with pytest.raises(ValueError, match="env='shared'"):
            build_base_stack(ctx, cfg)
        assert mocks.resources == []

    run_with_pulumi_mocks(mocks, _scenario, project="base", stack=invalid_env)


def test_build_base_stack_requires_project_id() -> None:
    """`build_base_stack` échoue immédiatement si `SCW_DEFAULT_PROJECT_ID` est absent."""
    mocks = DocumentIAMocks()
    ctx = _shared_context(project_id="")
    cfg = _topology_a_config()

    def _scenario() -> None:
        with pytest.raises(ValueError, match="SCW_DEFAULT_PROJECT_ID"):
            build_base_stack(ctx, cfg)

    run_with_pulumi_mocks(mocks, _scenario, project="base", stack="shared")


# ---------------------------------------------------------------------------
# 3. Contrat consommateur `get_base_stack_output()`
# ---------------------------------------------------------------------------


def test_get_base_stack_output_reads_shared_stack_reference() -> None:
    """`get_base_stack_output()` lit `organization/base/shared` par défaut."""
    expected: BaseStackOutput = {
        "region": "fr-par",
        "vpc_id": "fr-par/vpc-123",
        "analytics_subnet_cidr": "172.16.0.0/24",
        "boundary_subnet_cidrs": {
            "staging": "172.16.4.0/22",
            "sandbox": "172.16.8.0/22",
            "prod": "172.16.12.0/22",
        },
        "cockpit_grafana_url": "https://proj.dashboard.obs.fr-par.scw.cloud",
        "cockpit_loki_url": "https://logs.cockpit.fr-par.scw.cloud/loki/api/v1/push",
        "cockpit_metrics_url": "https://metrics.cockpit.fr-par.scw.cloud/api/v1/push",
        "registry_namespace_id": "fr-par/reg-123",
        "registry_endpoint": "rg.fr-par.scw.cloud/registry-documentia-shared",
    }
    mocks = DocumentIAMocks(
        stack_outputs={
            "organization/base/shared": expected,
        }
    )

    async def _scenario() -> None:
        output = get_base_stack_output()
        resolved = await resolve_output(output)
        assert resolved == expected

        refs = mocks.resources_by_type("pulumi:pulumi:StackReference")
        assert len(refs) == 1
        assert refs[0].name == "organization/base/shared"

    run_with_pulumi_mocks(mocks, _scenario, project="network", stack="staging")
