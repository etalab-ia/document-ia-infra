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
    build_vpc_acl_rules,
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


def _topology_a_config() -> BaseStackConfig:
    return BaseStackConfig(
        analytics_subnet_cidr="172.16.0.0/24",
        analytics_db_private_ip="172.16.0.10",
        boundary_subnet_cidrs={
            "staging": "172.16.4.0/22",
            "sandbox": "172.16.8.0/22",
            "prod": "172.16.12.0/22",
        },
        cockpit_logs_retention_days=30,
    )


# ---------------------------------------------------------------------------
# 1. Validation IPAM & Configuration
# ---------------------------------------------------------------------------


def test_validate_ipam_config_topology_a_nominal() -> None:
    """La configuration nominale Topologie A passe la validation IPAM sans erreur."""
    validate_ipam_config(_topology_a_config())


@pytest.mark.parametrize(
    ("analytics_cidr", "db_ip", "boundaries", "retention", "error_fragment"),
    [
        (
            "172.16.0.0/24",
            "172.16.1.10",
            {"staging": "172.16.4.0/22"},
            30,
            "n'appartient pas",
        ),
        (
            "172.16.0.0/24",
            "172.16.0.0",
            {"staging": "172.16.4.0/22"},
            30,
            "adresse réservée",
        ),
        (
            "172.16.0.0/24",
            "172.16.0.1",
            {"staging": "172.16.4.0/22"},
            30,
            "adresse réservée",
        ),
        (
            "172.16.0.0/24",
            "172.16.0.254",
            {"staging": "172.16.4.0/22"},
            30,
            "adresse réservée",
        ),
        (
            "172.16.0.0/24",
            "172.16.0.255",
            {"staging": "172.16.4.0/22"},
            30,
            "adresse réservée",
        ),
        (
            "172.16.0.0/24",
            "not-an-ip",
            {"staging": "172.16.4.0/22"},
            30,
            "Adresse IPv4 invalide",
        ),
        (
            "172.16.0.0/24",
            "172.16.0.10",
            {"staging": "172.16.0.0/22"},
            30,
            "Chevauchement IPAM",
        ),
        (
            "172.16.0.0/24",
            "172.16.0.10",
            {"staging": "172.16.4.0/22", "sandbox": "172.16.4.0/23"},
            30,
            "Chevauchement IPAM",
        ),
        (
            "172.16.0.1/24",
            "172.16.0.10",
            {"staging": "172.16.4.0/22"},
            30,
            "CIDR IPv4 strict invalide",
        ),
        (
            "172.16.0.0/24",
            "172.16.0.10",
            {"staging": "172.16.4.1/22"},
            30,
            "CIDR IPv4 strict invalide",
        ),
        (
            "8.8.8.0/24",
            "8.8.8.10",
            {"staging": "172.16.4.0/22"},
            30,
            "RFC 1918",
        ),
        (
            "172.16.0.0/24",
            "172.16.0.10",
            {"staging": "127.0.0.0/24"},
            30,
            "RFC 1918",
        ),
        (
            "fd00::/64",
            "172.16.0.10",
            {"staging": "172.16.4.0/22"},
            30,
            "CIDR IPv4 strict invalide",
        ),
        (
            "172.16.0.0/24",
            "172.16.0.10",
            {},
            30,
            "ne peut pas être vide",
        ),
        (
            "172.16.0.0/24",
            "172.16.0.10",
            {"   ": "172.16.4.0/22"},
            30,
            "Nom d'environnement invalide",
        ),
        (
            "172.16.0.0/24",
            "172.16.0.10",
            {"Staging": "172.16.4.0/22"},
            30,
            "Nom d'environnement invalide",
        ),
        (
            "172.16.0.0/24",
            "172.16.0.10",
            {"prod/eu": "172.16.4.0/22"},
            30,
            "Nom d'environnement invalide",
        ),
        (
            "172.16.0.0/24",
            "172.16.0.10",
            {"prod\ninjected": "172.16.4.0/22"},
            30,
            "Nom d'environnement invalide",
        ),
        (
            "172.16.0.0/24",
            "172.16.0.10",
            {"staging": "172.16.4.0/22"},
            0,
            "cockpit_logs_retention_days",
        ),
        (
            "172.16.0.0/24",
            "172.16.0.10",
            {"staging": "172.16.4.0/22"},
            -7,
            "cockpit_logs_retention_days",
        ),
        (
            "172.16.0.0/24",
            "172.16.0.10",
            {"staging": "172.16.4.0/22"},
            1826,
            "cockpit_logs_retention_days",
        ),
        (
            "172.16.0.0/24",
            "172.16.0.10",
            {"staging": "172.16.4.0/22"},
            True,
            "cockpit_logs_retention_days",
        ),
    ],
)
def test_validate_ipam_config_rejects_invalid_inputs(
    analytics_cidr: str,
    db_ip: str,
    boundaries: dict[str, str],
    retention: Any,
    error_fragment: str,
) -> None:
    """`validate_ipam_config` rejette tout plan IPAM ou rétention invalide."""
    cfg = BaseStackConfig(
        analytics_subnet_cidr=analytics_cidr,
        analytics_db_private_ip=db_ip,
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
    assert config_map["base:analytics_db_private_ip"] == "172.16.0.10"
    assert config_map["base:boundary_subnet_cidrs"] == {
        "staging": "172.16.4.0/22",
        "sandbox": "172.16.8.0/22",
        "prod": "172.16.12.0/22",
    }
    assert config_map["base:cockpit_logs_retention_days"] == 30

    cfg = BaseStackConfig(
        analytics_subnet_cidr=config_map["base:analytics_subnet_cidr"],
        analytics_db_private_ip=config_map["base:analytics_db_private_ip"],
        boundary_subnet_cidrs=config_map["base:boundary_subnet_cidrs"],
        cockpit_logs_retention_days=config_map["base:cockpit_logs_retention_days"],
    )
    validate_ipam_config(cfg)


def test_load_base_config_reads_pulumi_config_and_default_retention() -> None:
    """`load_base_config` lit la configuration Pulumi et applique la rétention par défaut (30j)."""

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
            "analytics_db_private_ip": "172.16.0.10",
            "boundary_subnet_cidrs": {"staging": "172.16.4.0/22"},
        }
    )
    cfg = load_base_config(cast(pulumi.Config, fake))
    assert cfg.cockpit_logs_retention_days == 30
    assert cfg.boundary_subnet_cidrs == {"staging": "172.16.4.0/22"}

    bad_fake = _FakeConfig(
        {
            "analytics_subnet_cidr": "172.16.0.0/24",
            "analytics_db_private_ip": "172.16.0.10",
            "boundary_subnet_cidrs": ["172.16.4.0/22"],
        }
    )
    with pytest.raises(ValueError, match="mapping"):
        load_base_config(cast(pulumi.Config, bad_fake))

    bad_key_fake = _FakeConfig(
        {
            "analytics_subnet_cidr": "172.16.0.0/24",
            "analytics_db_private_ip": "172.16.0.10",
            "boundary_subnet_cidrs": {123: "172.16.4.0/22"},
        }
    )
    with pytest.raises(ValueError, match="de type str"):
        load_base_config(cast(pulumi.Config, bad_key_fake))

    bad_value_fake = _FakeConfig(
        {
            "analytics_subnet_cidr": "172.16.0.0/24",
            "analytics_db_private_ip": "172.16.0.10",
            "boundary_subnet_cidrs": {"staging": 1721640},
        }
    )
    with pytest.raises(ValueError, match="de type str"):
        load_base_config(cast(pulumi.Config, bad_value_fake))


# ---------------------------------------------------------------------------
# 2. Règles VPC ACL déterministes et épinglées au /32 (ADR-009)
# ---------------------------------------------------------------------------


def test_build_vpc_acl_rules_pinned_to_host_32_and_deterministic() -> None:
    """Génère exactement 6 règles stateless épinglées à 172.16.0.10/32 (jamais /24)."""
    cfg = _topology_a_config()
    rules = build_vpc_acl_rules(cfg)

    assert len(rules) == 6
    expected_cidrs = [
        ("staging", "172.16.4.0/22"),
        ("sandbox", "172.16.8.0/22"),
        ("prod", "172.16.12.0/22"),
    ]
    for index, (env_name, cidr) in enumerate(expected_cidrs):
        outbound = rules[2 * index]
        return_rule = rules[2 * index + 1]

        assert outbound.action == "accept"
        assert outbound.protocol == "TCP"
        assert outbound.source == cidr
        assert outbound.src_port_low == 32768
        assert outbound.src_port_high == 65535
        assert outbound.destination == "172.16.0.10/32"
        assert outbound.dst_port_low == 5432
        assert outbound.dst_port_high == 5432
        assert env_name in str(outbound.description)

        assert return_rule.action == "accept"
        assert return_rule.protocol == "TCP"
        assert return_rule.source == "172.16.0.10/32"
        assert return_rule.src_port_low == 5432
        assert return_rule.src_port_high == 5432
        assert return_rule.destination == cidr
        assert return_rule.dst_port_low == 32768
        assert return_rule.dst_port_high == 65535
        assert env_name in str(return_rule.description)

    for rule in rules:
        assert "172.16.0.0/24" not in str(rule.source)
        assert "172.16.0.0/24" not in str(rule.destination)


# ---------------------------------------------------------------------------
# 3. Exécution complète `build_base_stack` avec `DocumentIAMocks`
# ---------------------------------------------------------------------------


def test_build_base_stack_provisions_all_layer0_resources_and_invariants() -> None:
    """Vérifie toutes les ressources Scaleway, protections, ACL /32 + IPv6 et zéro fuite."""
    mocks = DocumentIAMocks()
    ctx = _shared_context()
    cfg = _topology_a_config()

    async def _scenario() -> None:
        resources = build_base_stack(ctx, cfg)

        # Résolution des outputs et ressources feuilles pour garantir la fin des RPCs mockés
        exported = get_exported_outputs()
        assert STACK_DATA_KEY in exported
        assert STACK_SECRETS_KEY not in exported

        stack_data_output = pulumi.Output.from_input(exported[STACK_DATA_KEY])
        assert await is_output_secret(stack_data_output) is False
        resolved_data = await resolve_output(stack_data_output)
        await resolve_output(resources["vpc_acl"].id)
        await resolve_output(resources["vpc_acl_ipv6"].id)
        await resolve_output(resources["ci_policy"].id)
        await resolve_output(resources["ci_secret_version"].id)

        # 1. VPC (routage natif Scaleway v2, transitivité explicitement désactivée, protect=True)
        vpcs = mocks.resources_by_type("scaleway:network/vpc:Vpc")
        assert len(vpcs) == 1
        vpc_inputs = vpcs[0].inputs
        assert vpcs[0].name == "docia-shared-vpc"
        assert vpc_inputs["name"] == "docia-shared-vpc"
        assert "enableRouting" not in vpc_inputs
        assert vpc_inputs["enableTransitivity"] is False
        assert vpc_inputs["projectId"] == _PROJECT_ID
        assert vpc_inputs["region"] == "fr-par"
        assert vpc_inputs["tags"] == ctx.default_tags()
        assert getattr(resources["vpc"], "_protect", None) is True

        # 2. VPC ACL IPv4 (/32 pinned, default drop) + VPC ACL IPv6 (default drop, 0 règles)
        acls = mocks.resources_by_type("scaleway:network/acl:Acl")
        assert len(acls) == 2
        acls_by_name = {acl.name: acl for acl in acls}
        assert set(acls_by_name) == {"docia-shared-vpc-acl", "docia-shared-vpc-acl-ipv6"}

        acl_ipv4 = acls_by_name["docia-shared-vpc-acl"]
        acl_ipv4_inputs = acl_ipv4.inputs
        assert acl_ipv4_inputs["vpcId"] == "fr-par/docia-shared-vpc-id"
        assert acl_ipv4_inputs["region"] == "fr-par"
        assert acl_ipv4_inputs["isIpv6"] is False
        assert acl_ipv4_inputs["defaultPolicy"] == "drop"
        acl_rules = acl_ipv4_inputs["rules"]
        assert len(acl_rules) == 6
        for rule in acl_rules:
            assert "172.16.0.0/24" not in str(rule.get("source", ""))
            assert "172.16.0.0/24" not in str(rule.get("destination", ""))
        assert getattr(resources["vpc_acl"], "_protect", None) is True

        acl_ipv6 = acls_by_name["docia-shared-vpc-acl-ipv6"]
        acl_ipv6_inputs = acl_ipv6.inputs
        assert acl_ipv6_inputs["vpcId"] == "fr-par/docia-shared-vpc-id"
        assert acl_ipv6_inputs["region"] == "fr-par"
        assert acl_ipv6_inputs["isIpv6"] is True
        assert acl_ipv6_inputs["defaultPolicy"] == "drop"
        assert acl_ipv6_inputs["rules"] == []
        assert getattr(resources["vpc_acl_ipv6"], "_protect", None) is True

        # 3. Cockpit Grafana + Logs Source (protect=True)
        grafana_calls = mocks.calls_by_token("scaleway:observability/getGrafana:getGrafana")
        assert len(grafana_calls) == 1
        assert grafana_calls[0].args["projectId"] == _PROJECT_ID

        log_sources = mocks.resources_by_type("scaleway:observability/source:Source")
        assert len(log_sources) == 1
        source_inputs = log_sources[0].inputs
        assert log_sources[0].name == "docia-shared-logs"
        assert source_inputs["name"] == "docia-shared-logs"
        assert source_inputs["type"] == "logs"
        assert source_inputs["projectId"] == _PROJECT_ID
        assert source_inputs["region"] == "fr-par"
        assert source_inputs["retentionDays"] == 30
        assert getattr(resources["logs_source"], "_protect", None) is True

        # 4. Container Registry privé (protect=True)
        registries = mocks.resources_by_type("scaleway:registry/namespace:Namespace")
        assert len(registries) == 1
        reg_inputs = registries[0].inputs
        assert registries[0].name == "docia-shared-registry"
        assert reg_inputs["name"] == "docia-shared"
        assert reg_inputs["isPublic"] is False
        assert reg_inputs["projectId"] == _PROJECT_ID
        assert reg_inputs["region"] == "fr-par"
        assert getattr(resources["registry"], "_protect", None) is True

        # 5. IAM Application + Policy (scopée projet uniquement, protect=True) + ApiKey (rotatable)
        apps = mocks.resources_by_type("scaleway:iam/application:Application")
        assert len(apps) == 1
        assert apps[0].inputs["name"] == "docia-ci-registry"
        assert apps[0].inputs["tags"] == ctx.default_tags()
        assert getattr(resources["ci_app"], "_protect", None) is True

        policies = mocks.resources_by_type("scaleway:iam/policy:Policy")
        assert len(policies) == 1
        policy_inputs = policies[0].inputs
        assert policy_inputs["name"] == "docia-ci-registry-policy"
        assert policy_inputs["applicationId"] == apps[0].resource_id
        assert "imagePullSecret" in policy_inputs["description"]
        assert len(policy_inputs["rules"]) == 1
        policy_rule = policy_inputs["rules"][0]
        assert policy_rule["permissionSetNames"] == ["ContainerRegistryFullAccess"]
        assert policy_rule["projectIds"] == [_PROJECT_ID]
        assert policy_rule.get("organizationId") is None
        assert getattr(resources["ci_policy"], "_protect", None) is True

        api_keys = mocks.resources_by_type("scaleway:iam/apiKey:ApiKey")
        assert len(api_keys) == 1
        assert api_keys[0].inputs["applicationId"] == apps[0].resource_id
        assert api_keys[0].inputs["defaultProjectId"] == _PROJECT_ID
        assert "imagePullSecret" in api_keys[0].inputs["description"]
        assert "ContainerRegistryReadOnly" in api_keys[0].inputs["description"]
        assert getattr(resources["ci_api_key"], "_protect", None) is not True

        # 6. Secret Manager + Version (protect=True + protected=True + payload JSON secret)
        secrets = mocks.resources_by_type("scaleway:secrets/secret:Secret")
        assert len(secrets) == 1
        secret_inputs = secrets[0].inputs
        assert secrets[0].name == "docia-shared-ci-registry-credentials"
        assert secret_inputs["name"] == "ci-registry-credentials"
        assert secret_inputs["path"] == "/docia/shared"
        assert secret_inputs["type"] == "key_value"
        assert secret_inputs["protected"] is True
        assert "imagePullSecret" in secret_inputs["description"]
        assert secret_inputs["projectId"] == _PROJECT_ID
        assert secret_inputs["region"] == "fr-par"
        assert secret_inputs["tags"] == ctx.default_tags()
        assert getattr(resources["ci_secret"], "_protect", None) is True

        versions = mocks.resources_by_type("scaleway:secrets/version:Version")
        assert len(versions) == 1
        assert versions[0].inputs["secretId"] == secrets[0].resource_id
        assert versions[0].inputs["region"] == "fr-par"
        assert versions[0].inputs["description"]
        assert getattr(resources["ci_secret_version"], "_protect", None) is not True
        secret_version_data_out = resources["ci_secret_version"].data
        assert await is_output_secret(secret_version_data_out) is True
        resolved_secret_json = await resolve_output(secret_version_data_out)
        assert resolved_secret_json is not None
        parsed_creds = json.loads(resolved_secret_json)
        assert parsed_creds == {
            "access_key": "mock-access-key-docia-ci-registry-api-key",
            "secret_key": "mock-secret-key-docia-ci-registry-api-key",
        }

        # 7. Contrat BaseStackOutput exact (10 clés) & zéro fuite de secret
        expected_keys = set(BaseStackOutput.__annotations__)
        assert len(expected_keys) == 10
        assert set(resolved_data.keys()) == expected_keys
        assert resolved_data["region"] == "fr-par"
        assert resolved_data["vpc_id"] == "fr-par/docia-shared-vpc-id"
        assert resolved_data["analytics_subnet_cidr"] == "172.16.0.0/24"
        assert resolved_data["analytics_db_private_ip"] == "172.16.0.10"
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
        assert resolved_data["registry_namespace_id"] == "fr-par/docia-shared-registry-id"
        assert resolved_data["registry_endpoint"] == "rg.fr-par.scw.cloud/docia-shared"
        assert (
            resolved_data["ci_registry_secret_id"]
            == "fr-par/docia-shared-ci-registry-credentials-id"
        )

        serialized_stack_data = json.dumps(resolved_data)
        assert "mock-secret-key" not in serialized_stack_data
        assert "secret_key" not in serialized_stack_data

    run_with_pulumi_mocks(mocks, _scenario, project="base", stack="shared")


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
# 4. Contrat consommateur `get_base_stack_output()`
# ---------------------------------------------------------------------------


def test_get_base_stack_output_reads_shared_stack_reference() -> None:
    """`get_base_stack_output()` lit `organization/base/shared` par défaut."""
    expected: BaseStackOutput = {
        "region": "fr-par",
        "vpc_id": "fr-par/vpc-123",
        "analytics_subnet_cidr": "172.16.0.0/24",
        "analytics_db_private_ip": "172.16.0.10",
        "boundary_subnet_cidrs": {
            "staging": "172.16.4.0/22",
            "sandbox": "172.16.8.0/22",
            "prod": "172.16.12.0/22",
        },
        "cockpit_grafana_url": "https://proj.dashboard.obs.fr-par.scw.cloud",
        "cockpit_loki_url": "https://logs.cockpit.fr-par.scw.cloud/loki/api/v1/push",
        "registry_namespace_id": "fr-par/reg-123",
        "registry_endpoint": "rg.fr-par.scw.cloud/docia-shared",
        "ci_registry_secret_id": "fr-par/sec-123",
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
