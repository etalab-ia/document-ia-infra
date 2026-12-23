from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any, cast
from unittest.mock import patch

import pulumi
import pytest
import yaml

from base import BaseStackOutput
from infra_lib import STACK_DATA_KEY, STACK_SECRETS_KEY, InfraContext
from network import (
    NetworkStackOutput,
    NetworkStackSecrets,
    get_network_stack_output,
    get_network_stack_secrets,
)
from network.__main__ import (
    BastionHostKeyProvider,
    NetworkStackConfig,
    build_network_stack,
    load_network_config,
    validate_network_config,
)
from pulumi_mocks import (
    DEFAULT_MOCK_BASTION_HOST_KEY,
    DocumentIAMocks,
    get_exported_outputs,
    is_output_secret,
    resolve_output,
    run_with_pulumi_mocks,
)

_PROJECT_ID = "11111111-2222-3333-4444-555555555555"
_REPO_ROOT = Path(__file__).resolve().parent.parent
_SAMPLE_ED25519_HOST_KEY = (
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockBastionHostKeyForUnitTestsOnly012345678"
)


def _network_context(env: str, *, project_id: str = _PROJECT_ID) -> InfraContext:
    return InfraContext(
        env=env,
        stack_name="network",
        project_id=project_id,
        region="fr-par",
        zone="fr-par-1",
    )


def _mock_base_output(
    *,
    boundary_subnet_cidrs: dict[str, str] | None = None,
) -> BaseStackOutput:
    return {
        "region": "fr-par",
        "vpc_id": "fr-par/vpc-documentia-shared-id",
        "analytics_subnet_cidr": "172.16.0.0/24",
        "boundary_subnet_cidrs": (
            boundary_subnet_cidrs
            if boundary_subnet_cidrs is not None
            else {
                "staging": "172.16.4.0/22",
                "sandbox": "172.16.8.0/22",
                "prod": "172.16.12.0/22",
            }
        ),
        "cockpit_grafana_url": f"https://{_PROJECT_ID}.dashboard.obs.fr-par.scw.cloud",
        "cockpit_loki_url": "https://logs.cockpit.fr-par.scw.cloud/loki/api/v1/push",
        "cockpit_metrics_url": "https://metrics.cockpit.fr-par.scw.cloud/api/v1/push",
        "registry_namespace_id": "fr-par/registry-documentia-shared-id",
        "registry_endpoint": "rg.fr-par.scw.cloud/registry-documentia-shared",
    }


class _FakeConfig:
    """Stub minimal de `pulumi.Config` pour tester `load_network_config` hors runtime."""

    def __init__(self, values: dict[str, Any]) -> None:
        self._values = values

    def get(self, key: str) -> str | None:
        val = self._values.get(key)
        return str(val) if val is not None else None

    def get_bool(self, key: str) -> bool | None:
        val = self._values.get(key)
        if val is None:
            return None
        if isinstance(val, bool):
            return val
        return str(val).lower() == "true"

    def get_int(self, key: str) -> int | None:
        val = self._values.get(key)
        return int(val) if val is not None else None

    def get_object(self, key: str) -> Any:
        return self._values.get(key)


# ---------------------------------------------------------------------------
# 1. Chargement & Validation de la configuration (`load_network_config`, `validate_network_config`)
# ---------------------------------------------------------------------------


def test_load_network_config_applies_defaults_by_env() -> None:
    """`load_network_config` applique VPC-GW-S/M et bastion_enabled=False par défaut partout."""
    non_prod_cfg = load_network_config(cast(pulumi.Config, _FakeConfig({})), is_prod=False)
    assert non_prod_cfg.base_env == "shared"
    assert non_prod_cfg.gateway_type == "VPC-GW-S"
    assert non_prod_cfg.bastion_enabled is False
    assert non_prod_cfg.bastion_port == 61000
    assert non_prod_cfg.bastion_allowed_ips is None

    prod_cfg = load_network_config(cast(pulumi.Config, _FakeConfig({})), is_prod=True)
    assert prod_cfg.base_env == "shared"
    assert prod_cfg.gateway_type == "VPC-GW-M"
    assert prod_cfg.bastion_enabled is False
    assert prod_cfg.bastion_port == 61000
    assert prod_cfg.bastion_allowed_ips is None


def test_load_network_config_reads_explicit_values_and_rejects_bad_types() -> None:
    """`load_network_config` lit les surcharges explicites et rejette les types invalides."""
    cfg = load_network_config(
        cast(
            pulumi.Config,
            _FakeConfig(
                {
                    "base_env": "shared",
                    "gateway_type": "VPC-GW-L",
                    "bastion_enabled": True,
                    "bastion_port": 2222,
                    "bastion_allowed_ips": ["203.0.113.10/32", "198.51.100.0/24"],
                }
            ),
        ),
        is_prod=True,
    )
    assert cfg.gateway_type == "VPC-GW-L"
    assert cfg.bastion_enabled is True
    assert cfg.bastion_port == 2222
    assert cfg.bastion_allowed_ips == ("203.0.113.10/32", "198.51.100.0/24")

    with pytest.raises(ValueError, match="liste de CIDRs"):
        load_network_config(
            cast(pulumi.Config, _FakeConfig({"bastion_allowed_ips": {"ip": "203.0.113.10/32"}}))
        )

    with pytest.raises(ValueError, match="de type str"):
        load_network_config(cast(pulumi.Config, _FakeConfig({"bastion_allowed_ips": [12345]})))


@pytest.mark.parametrize(
    ("env", "cfg"),
    [
        ("staging", NetworkStackConfig(gateway_type="VPC-GW-S", bastion_enabled=False)),
        ("sandbox", NetworkStackConfig(gateway_type="VPC-GW-S", bastion_enabled=False)),
        (
            "sandbox",
            NetworkStackConfig(
                gateway_type="VPC-GW-S",
                bastion_enabled=True,
                bastion_port=1024,
                bastion_allowed_ips=["198.51.100.0/24"],
            ),
        ),
        (
            "staging",
            NetworkStackConfig(
                gateway_type="VPC-GW-S",
                bastion_enabled=True,
                bastion_port=59999,
                bastion_allowed_ips=["203.0.113.10/32"],
            ),
        ),
        (
            "prod",
            NetworkStackConfig(
                gateway_type="VPC-GW-M",
                bastion_enabled=True,
                bastion_port=61000,
                bastion_allowed_ips=["203.0.113.10/32", "192.0.2.0/24"],
            ),
        ),
        (
            "prod",
            NetworkStackConfig(
                gateway_type="VPC-GW-XL",
                bastion_enabled=False,
                bastion_allowed_ips=None,
            ),
        ),
    ],
)
def test_validate_network_config_accepts_valid_configs(
    env: str,
    cfg: NetworkStackConfig,
) -> None:
    """`validate_network_config` accepte les configurations nominales staging/sandbox/prod."""
    validate_network_config(_network_context(env), cfg)


@pytest.mark.parametrize(
    ("env", "cfg", "error_fragment"),
    [
        ("shared", NetworkStackConfig(), "env='shared'"),
        ("Staging", NetworkStackConfig(), "Nom d'environnement invalide"),
        ("prod/eu", NetworkStackConfig(), "Nom d'environnement invalide"),
        ("   ", NetworkStackConfig(), "Nom d'environnement invalide"),
        ("prod\ninjected", NetworkStackConfig(), "Nom d'environnement invalide"),
        ("staging", NetworkStackConfig(base_env="Shared"), "base_env invalide"),
        ("staging", NetworkStackConfig(gateway_type="VPC-GW-XXL"), "Type de Public Gateway"),
        ("staging", NetworkStackConfig(gateway_type=""), "Type de Public Gateway"),
        ("staging", NetworkStackConfig(bastion_port=0), "bastion_port"),
        ("staging", NetworkStackConfig(bastion_port=-1), "bastion_port"),
        ("staging", NetworkStackConfig(bastion_port=22), "bastion_port"),
        ("staging", NetworkStackConfig(bastion_port=1023), "bastion_port"),
        ("staging", NetworkStackConfig(bastion_port=60000), "bastion_port"),
        ("staging", NetworkStackConfig(bastion_port=65535), "bastion_port"),
        ("staging", NetworkStackConfig(bastion_port=65536), "bastion_port"),
        ("staging", NetworkStackConfig(bastion_enabled=cast(Any, "true")), "bastion_enabled"),
        ("staging", NetworkStackConfig(bastion_port=cast(Any, True)), "bastion_port"),
        (
            "staging",
            NetworkStackConfig(bastion_allowed_ips=["203.0.113.10"]),
            "CIDR IPv4 strict invalide",
        ),
        (
            "staging",
            NetworkStackConfig(bastion_allowed_ips=[""]),
            "CIDR IPv4 strict invalide",
        ),
        (
            "staging",
            NetworkStackConfig(bastion_allowed_ips=[" 203.0.113.10/32 "]),
            "CIDR IPv4 strict invalide",
        ),
        (
            "staging",
            NetworkStackConfig(bastion_allowed_ips=["203.0.113.10/24"]),
            "CIDR IPv4 strict invalide",
        ),
        (
            "staging",
            NetworkStackConfig(bastion_allowed_ips=["not-a-cidr"]),
            "CIDR IPv4 strict invalide",
        ),
        (
            "staging",
            NetworkStackConfig(bastion_allowed_ips=["2001:db8::/32"]),
            "CIDR IPv4 strict invalide",
        ),
        (
            "prod",
            NetworkStackConfig(
                gateway_type="VPC-GW-M",
                bastion_enabled=True,
                bastion_allowed_ips=["::/0"],
            ),
            "CIDR IPv4 strict invalide",
        ),
        (
            "staging",
            NetworkStackConfig(bastion_allowed_ips=cast(Any, "203.0.113.10/32")),
            "pas une chaîne brute",
        ),
        # Anti fail-open Scaleway : liste explicitement vide rejetée même en non-prod
        (
            "staging",
            NetworkStackConfig(bastion_enabled=True, bastion_allowed_ips=[]),
            "liste vide",
        ),
        (
            "sandbox",
            NetworkStackConfig(bastion_enabled=True, bastion_allowed_ips=[]),
            "liste vide",
        ),
        # Garde-fous fail-closed en production
        (
            "prod",
            NetworkStackConfig(
                gateway_type="VPC-GW-M",
                bastion_enabled=True,
                bastion_allowed_ips=None,
            ),
            "fail-closed",
        ),
        (
            "prod",
            NetworkStackConfig(
                gateway_type="VPC-GW-M",
                bastion_enabled=True,
                bastion_allowed_ips=[],
            ),
            "fail-closed",
        ),
        (
            "prod",
            NetworkStackConfig(
                gateway_type="VPC-GW-M",
                bastion_enabled=True,
                bastion_allowed_ips=["0.0.0.0/0"],
            ),
            "préfixe CIDR trop large",
        ),
        (
            "prod",
            NetworkStackConfig(
                gateway_type="VPC-GW-M",
                bastion_enabled=True,
                bastion_allowed_ips=["0.0.0.0/1", "128.0.0.0/1"],
            ),
            "préfixe CIDR trop large",
        ),
        (
            "prod",
            NetworkStackConfig(
                gateway_type="VPC-GW-M",
                bastion_enabled=True,
                bastion_allowed_ips=["1.0.0.0/8"],
            ),
            "préfixe CIDR trop large",
        ),
        (
            "prod",
            NetworkStackConfig(
                gateway_type="VPC-GW-M",
                bastion_enabled=True,
                bastion_allowed_ips=["198.50.0.0/15"],
            ),
            "préfixe CIDR trop large",
        ),
        (
            "prod",
            NetworkStackConfig(
                gateway_type="VPC-GW-M",
                bastion_enabled=True,
                bastion_allowed_ips=["203.0.113.10/32", "0.0.0.0/0"],
            ),
            "préfixe CIDR trop large",
        ),
        # Plages IPv4 non routables / privées interdites en production
        (
            "prod",
            NetworkStackConfig(
                gateway_type="VPC-GW-M",
                bastion_enabled=True,
                bastion_allowed_ips=["0.0.0.0/24"],
            ),
            "non routable/privée",
        ),
        (
            "prod",
            NetworkStackConfig(
                gateway_type="VPC-GW-M",
                bastion_enabled=True,
                bastion_allowed_ips=["10.0.0.0/8"],
            ),
            "fail-closed",
        ),
        (
            "prod",
            NetworkStackConfig(
                gateway_type="VPC-GW-M",
                bastion_enabled=True,
                bastion_allowed_ips=["10.0.0.0/24"],
            ),
            "non routable/privée",
        ),
        (
            "prod",
            NetworkStackConfig(
                gateway_type="VPC-GW-M",
                bastion_enabled=True,
                bastion_allowed_ips=["172.16.4.0/22"],
            ),
            "non routable/privée",
        ),
        (
            "prod",
            NetworkStackConfig(
                gateway_type="VPC-GW-M",
                bastion_enabled=True,
                bastion_allowed_ips=["192.168.1.0/24"],
            ),
            "non routable/privée",
        ),
        (
            "prod",
            NetworkStackConfig(
                gateway_type="VPC-GW-M",
                bastion_enabled=True,
                bastion_allowed_ips=["127.0.0.1/32"],
            ),
            "non routable/privée",
        ),
        (
            "prod",
            NetworkStackConfig(
                gateway_type="VPC-GW-M",
                bastion_enabled=True,
                bastion_allowed_ips=["169.254.1.0/24"],
            ),
            "non routable/privée",
        ),
        (
            "prod",
            NetworkStackConfig(
                gateway_type="VPC-GW-M",
                bastion_enabled=True,
                bastion_allowed_ips=["100.64.0.0/10"],
            ),
            "fail-closed",
        ),
        (
            "prod",
            NetworkStackConfig(
                gateway_type="VPC-GW-M",
                bastion_enabled=True,
                bastion_allowed_ips=["100.64.0.0/16"],
            ),
            "non routable/privée",
        ),
        (
            "prod",
            NetworkStackConfig(
                gateway_type="VPC-GW-M",
                bastion_enabled=True,
                bastion_allowed_ips=["224.0.0.0/24"],
            ),
            "non routable/privée",
        ),
        (
            "prod",
            NetworkStackConfig(
                gateway_type="VPC-GW-M",
                bastion_enabled=True,
                bastion_allowed_ips=["240.0.0.0/24"],
            ),
            "non routable/privée",
        ),
    ],
)
def test_validate_network_config_rejects_invalid_inputs(
    env: str,
    cfg: NetworkStackConfig,
    error_fragment: str,
) -> None:
    """`validate_network_config` rejette tout paramètre invalide ou config Bastion non sûre."""
    with pytest.raises(ValueError, match=error_fragment):
        validate_network_config(_network_context(env), cfg)


@pytest.mark.parametrize("env", ["staging", "sandbox", "prod"])
@pytest.mark.parametrize(
    ("bastion_allowed_ips", "error_fragment"),
    [
        (None, "fail-closed"),
        ([], "liste vide"),
        (["0.0.0.0/0"], "préfixe CIDR trop large"),
        (["0.0.0.0/1", "128.0.0.0/1"], "préfixe CIDR trop large"),
        (["1.0.0.0/8"], "préfixe CIDR trop large"),
        (["198.50.0.0/15"], "préfixe CIDR trop large"),
        (["203.0.113.10/32", "0.0.0.0/0"], "préfixe CIDR trop large"),
        (["0.0.0.0/24"], "non routable/privée"),
        (["10.0.0.0/8"], "fail-closed"),
        (["10.0.0.0/24"], "non routable/privée"),
        (["172.16.4.0/22"], "non routable/privée"),
        (["192.168.1.0/24"], "non routable/privée"),
        (["127.0.0.1/32"], "non routable/privée"),
        (["169.254.1.0/24"], "non routable/privée"),
        (["100.64.0.0/10"], "fail-closed"),
        (["100.64.0.0/16"], "non routable/privée"),
        (["224.0.0.0/24"], "non routable/privée"),
        (["240.0.0.0/24"], "non routable/privée"),
    ],
)
def test_validate_network_config_enforces_bastion_fail_closed_across_all_envs(
    env: str,
    bastion_allowed_ips: list[str] | None,
    error_fragment: str,
) -> None:
    """Le garde-fou Bastion fail-closed (allowlist publique >= /16) s'applique à tous les envs."""
    gateway_type = "VPC-GW-M" if env == "prod" else "VPC-GW-S"
    cfg = NetworkStackConfig(
        gateway_type=gateway_type,
        bastion_enabled=True,
        bastion_allowed_ips=bastion_allowed_ips,
    )
    with pytest.raises(ValueError, match=error_fragment):
        validate_network_config(_network_context(env), cfg)


# ---------------------------------------------------------------------------
# 2. Validation des fichiers YAML (`Pulumi.{staging,sandbox,prod}.yaml`)
# ---------------------------------------------------------------------------


def _load_yaml_stack_config(env: str) -> tuple[dict[str, Any], NetworkStackConfig]:
    yaml_path = _REPO_ROOT / "stacks" / "network" / f"Pulumi.{env}.yaml"
    raw = yaml.safe_load(yaml_path.read_text(encoding="utf-8"))
    assert isinstance(raw, dict)
    config_map = raw["config"]
    assert isinstance(config_map, dict)
    stripped = {str(k).removeprefix("network:"): v for k, v in config_map.items()}
    cfg = load_network_config(cast(pulumi.Config, _FakeConfig(stripped)), is_prod=(env == "prod"))
    return config_map, cfg


@pytest.mark.parametrize(
    ("env", "expected_gateway_type"),
    [
        ("staging", "VPC-GW-S"),
        ("sandbox", "VPC-GW-S"),
        ("prod", "VPC-GW-M"),
    ],
)
def test_pulumi_yaml_defaults_to_break_glass_disabled_for_all_envs(
    env: str,
    expected_gateway_type: str,
) -> None:
    """`Pulumi.{staging,sandbox,prod}.yaml` désactivent le Bastion par défaut (SEC-03 / ADR-008)."""
    config_map, cfg = _load_yaml_stack_config(env)

    assert "network:bastion_allowed_ips" not in config_map
    assert cfg.gateway_type == expected_gateway_type
    assert cfg.bastion_enabled is False
    assert cfg.bastion_port == 61000
    assert cfg.bastion_allowed_ips is None

    # Déploiement/preview propre depuis Git en mode break-glass désactivé
    validate_network_config(_network_context(env), cfg)

    # Si l'opérateur active bastion_enabled=True sans fournir d'allowlist, garde-fou fail-closed
    break_glass_without_allowlist = NetworkStackConfig(
        base_env=cfg.base_env,
        gateway_type=cfg.gateway_type,
        bastion_enabled=True,
        bastion_port=cfg.bastion_port,
        bastion_allowed_ips=cfg.bastion_allowed_ips,
    )
    with pytest.raises(ValueError, match="fail-closed"):
        validate_network_config(_network_context(env), break_glass_without_allowlist)


# ---------------------------------------------------------------------------
# 3. Exécution complète `build_network_stack` avec `DocumentIAMocks`
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("env", "expected_cidr"),
    [
        ("staging", "172.16.4.0/22"),
        ("sandbox", "172.16.8.0/22"),
    ],
)
def test_build_network_stack_non_prod_provisions_all_resources_and_invariants(
    env: str,
    expected_cidr: str,
) -> None:
    """Vérifie les 6 ressources Layer 1A en non-prod, scopes write-only et séparation secrets."""
    mocks = DocumentIAMocks()
    ctx = _network_context(env)
    cfg = NetworkStackConfig(gateway_type="VPC-GW-S", bastion_enabled=False, bastion_port=61000)

    async def _scenario() -> None:
        base_out = pulumi.Output.from_input(_mock_base_output())
        resources = build_network_stack(ctx, cfg, base_out)

        exported = get_exported_outputs()
        assert STACK_DATA_KEY in exported
        assert STACK_SECRETS_KEY in exported

        stack_data_output = pulumi.Output.from_input(exported[STACK_DATA_KEY])
        stack_secrets_output = pulumi.Output.from_input(exported[STACK_SECRETS_KEY])
        assert await is_output_secret(stack_data_output) is False
        assert await is_output_secret(stack_secrets_output) is True

        resolved_data = await resolve_output(stack_data_output)
        resolved_secrets = await resolve_output(stack_secrets_output)

        # 1. PrivateNetwork
        pns = mocks.resources_by_type("scaleway:network/privateNetwork:PrivateNetwork")
        assert len(pns) == 1
        assert pns[0].name == f"pn-documentia-{env}"
        assert pns[0].inputs["name"] == f"pn-documentia-{env}"
        assert pns[0].inputs["vpcId"] == "fr-par/vpc-documentia-shared-id"
        assert pns[0].inputs["ipv4Subnet"] == {"subnet": expected_cidr}
        assert pns[0].inputs["projectId"] == _PROJECT_ID
        assert pns[0].inputs["region"] == "fr-par"
        assert pns[0].inputs["tags"] == ctx.default_tags()
        assert "isRegional" not in pns[0].inputs
        assert "zone" not in pns[0].inputs
        assert getattr(resources["private_network"], "_protect", None) is False

        # 2. PublicGatewayIp
        pgw_ips = mocks.resources_by_type("scaleway:network/publicGatewayIp:PublicGatewayIp")
        assert len(pgw_ips) == 1
        assert pgw_ips[0].name == f"pgw-ip-documentia-{env}"
        assert pgw_ips[0].inputs["projectId"] == _PROJECT_ID
        assert pgw_ips[0].inputs["zone"] == "fr-par-1"
        assert pgw_ips[0].inputs["tags"] == ctx.default_tags()
        assert getattr(resources["pgw_ip"], "_protect", None) is False

        # 3. PublicGateway
        pgws = mocks.resources_by_type("scaleway:network/publicGateway:PublicGateway")
        assert len(pgws) == 1
        assert pgws[0].name == f"pgw-documentia-{env}"
        assert pgws[0].inputs["name"] == f"pgw-documentia-{env}"
        assert pgws[0].inputs["type"] == "VPC-GW-S"
        assert pgws[0].inputs["ipId"] == f"fr-par-1/pgw-ip-documentia-{env}-id"
        assert pgws[0].inputs["bastionEnabled"] is False
        assert pgws[0].inputs["bastionPort"] == 61000
        assert pgws[0].inputs.get("allowedIpRanges") is None
        assert pgws[0].inputs["enableSmtp"] is False
        assert "moveToIpam" not in pgws[0].inputs
        assert pgws[0].inputs["projectId"] == _PROJECT_ID
        assert pgws[0].inputs["zone"] == "fr-par-1"
        assert pgws[0].inputs["tags"] == ctx.default_tags()
        assert getattr(resources["pgw"], "_protect", None) is False

        # 4. GatewayNetwork
        gw_nets = mocks.resources_by_type("scaleway:network/gatewayNetwork:GatewayNetwork")
        assert len(gw_nets) == 1
        assert gw_nets[0].name == f"pgw-net-documentia-{env}"
        assert gw_nets[0].inputs["gatewayId"] == f"fr-par-1/pgw-documentia-{env}-id"
        assert gw_nets[0].inputs["privateNetworkId"] == f"fr-par/pn-documentia-{env}-id"
        assert gw_nets[0].inputs["enableMasquerade"] is True
        assert gw_nets[0].inputs["ipamConfigs"] == [{"pushDefaultRoute": True}]
        assert gw_nets[0].inputs["zone"] == "fr-par-1"
        for deprecated_field in ("enableDhcp", "cleanupDhcp", "dhcpId", "staticAddress"):
            assert deprecated_field not in gw_nets[0].inputs
        assert getattr(resources["pgw_network"], "_protect", None) is False

        # 5. Load Balancer reserved IPv4
        lb_ips = mocks.resources_by_type("scaleway:loadbalancers/ip:Ip")
        assert len(lb_ips) == 1
        assert lb_ips[0].name == f"lb-ip-documentia-{env}"
        assert lb_ips[0].inputs["isIpv6"] is False
        assert lb_ips[0].inputs["projectId"] == _PROJECT_ID
        assert lb_ips[0].inputs["zone"] == "fr-par-1"
        assert lb_ips[0].inputs["tags"] == ctx.default_tags()
        assert getattr(resources["lb_ip"], "_protect", None) is False

        # 6. Cockpit Tokens strictement séparés et write-only (9 scopes explicites) et non protégés
        tokens = mocks.resources_by_type("scaleway:observability/token:Token")
        assert len(tokens) == 2
        tokens_by_name = {tok.name: tok for tok in tokens}
        assert set(tokens_by_name) == {
            f"loki-push-documentia-{env}",
            f"metrics-push-documentia-{env}",
        }

        loki_tok = tokens_by_name[f"loki-push-documentia-{env}"]
        assert loki_tok.inputs["name"] == f"loki-push-documentia-{env}"
        assert loki_tok.inputs["projectId"] == _PROJECT_ID
        assert loki_tok.inputs["region"] == "fr-par"
        assert loki_tok.inputs["scopes"] == {
            "writeLogs": True,
            "queryLogs": False,
            "writeMetrics": False,
            "queryMetrics": False,
            "writeTraces": False,
            "queryTraces": False,
            "setupLogsRules": False,
            "setupMetricsRules": False,
            "setupAlerts": False,
        }
        assert getattr(resources["cockpit_token"], "_protect", None) is False
        assert getattr(resources["cockpit_metrics_token"], "_protect", None) is False

        metrics_tok = tokens_by_name[f"metrics-push-documentia-{env}"]
        assert metrics_tok.inputs["name"] == f"metrics-push-documentia-{env}"
        assert metrics_tok.inputs["projectId"] == _PROJECT_ID
        assert metrics_tok.inputs["region"] == "fr-par"
        assert metrics_tok.inputs["scopes"] == {
            "writeLogs": False,
            "queryLogs": False,
            "writeMetrics": True,
            "queryMetrics": False,
            "writeTraces": False,
            "queryTraces": False,
            "setupLogsRules": False,
            "setupMetricsRules": False,
            "setupAlerts": False,
        }
        assert getattr(resources["cockpit_metrics_token"], "_protect", None) is False

        # 7. Contrat NetworkStackOutput (15 clés) & NetworkStackSecrets (2 clés) sans fuite
        expected_data_keys = set(NetworkStackOutput.__annotations__)
        expected_secret_keys = set(NetworkStackSecrets.__annotations__)
        assert len(expected_data_keys) == 15
        assert expected_secret_keys == {"cockpit_loki_token", "cockpit_metrics_token"}
        assert set(resolved_data.keys()) == expected_data_keys
        assert set(resolved_secrets.keys()) == expected_secret_keys

        assert resolved_data["boundary"] == env
        assert resolved_data["region"] == "fr-par"
        assert resolved_data["zone"] == "fr-par-1"
        assert resolved_data["vpc_id"] == "fr-par/vpc-documentia-shared-id"
        assert resolved_data["private_network_id"] == f"fr-par/pn-documentia-{env}-id"
        assert resolved_data["private_subnet_cidr"] == expected_cidr
        assert resolved_data["pgw_id"] == f"fr-par-1/pgw-documentia-{env}-id"
        assert resolved_data["pgw_network_id"] == f"fr-par-1/pgw-net-documentia-{env}-id"
        assert resolved_data["pgw_public_ip"] == "198.51.100.10"
        assert resolved_data["pgw_bastion_enabled"] is False
        assert resolved_data["pgw_bastion_host_key"] is None

        assert mocks.resources_by_type("pulumi-python:dynamic:Resource") == []
        assert resources["bastion_host_key"] is None
        assert resolved_data["lb_reserved_ip_id"] == f"fr-par-1/lb-ip-documentia-{env}-id"
        assert resolved_data["lb_public_ip"] == "203.0.113.20"
        assert (
            resolved_data["cockpit_loki_url"]
            == "https://logs.cockpit.fr-par.scw.cloud/loki/api/v1/push"
        )
        assert (
            resolved_data["cockpit_metrics_url"]
            == "https://metrics.cockpit.fr-par.scw.cloud/api/v1/push"
        )

        token_value = resolved_secrets["cockpit_loki_token"]
        metrics_token_value = resolved_secrets["cockpit_metrics_token"]
        assert token_value == f"mock-cockpit-token-loki-push-documentia-{env}"
        assert metrics_token_value == f"mock-cockpit-token-metrics-push-documentia-{env}"
        assert token_value != metrics_token_value
        assert "cockpit_loki_token" not in resolved_data
        assert "cockpit_metrics_token" not in resolved_data
        serialized_data = json.dumps(resolved_data)
        assert token_value not in serialized_data
        assert metrics_token_value not in serialized_data

    run_with_pulumi_mocks(mocks, _scenario, project="network", stack=env)


@pytest.mark.parametrize("env", ["staging", "sandbox"])
def test_build_network_stack_non_prod_break_glass_provisions_allowlist_and_host_key(
    env: str,
) -> None:
    """En non-prod break-glass actif : allowlist IPv4 propagée + BastionHostKey capturée."""
    mocks = DocumentIAMocks()
    ctx = _network_context(env)
    cfg = NetworkStackConfig(
        gateway_type="VPC-GW-S",
        bastion_enabled=True,
        bastion_port=61000,
        bastion_allowed_ips=["203.0.113.10/32"],
    )

    async def _scenario() -> None:
        base_out = pulumi.Output.from_input(_mock_base_output())
        resources = build_network_stack(ctx, cfg, base_out)

        exported = get_exported_outputs()
        resolved_data = await resolve_output(pulumi.Output.from_input(exported[STACK_DATA_KEY]))

        pgws = mocks.resources_by_type("scaleway:network/publicGateway:PublicGateway")
        assert len(pgws) == 1
        assert pgws[0].inputs["bastionEnabled"] is True
        assert pgws[0].inputs["allowedIpRanges"] == ["203.0.113.10/32"]

        dyn_keys = mocks.resources_by_type("pulumi-python:dynamic:Resource")
        assert len(dyn_keys) == 1
        assert dyn_keys[0].name == f"pgw-bastion-host-key-documentia-{env}"
        assert dyn_keys[0].inputs["pgw_id"] == f"fr-par-1/pgw-documentia-{env}-id"
        assert dyn_keys[0].inputs["pgw_public_ip"] == "198.51.100.10"
        assert dyn_keys[0].inputs["bastion_port"] == 61000
        assert resources["bastion_host_key"] is not None
        assert getattr(resources["bastion_host_key"], "_protect", None) is False
        assert resolved_data["pgw_bastion_enabled"] is True
        assert resolved_data["pgw_bastion_host_key"] == DEFAULT_MOCK_BASTION_HOST_KEY

    run_with_pulumi_mocks(mocks, _scenario, project="network", stack=env)


def test_build_network_stack_prod_enforces_sizing_allowlist_and_protection() -> None:
    """En prod : VPC-GW-M, allowlist Bastion propagée, protect=True sauf sur le token Cockpit."""
    mocks = DocumentIAMocks()
    ctx = _network_context("prod")
    cfg = NetworkStackConfig(
        gateway_type="VPC-GW-M",
        bastion_enabled=True,
        bastion_port=61000,
        bastion_allowed_ips=["203.0.113.10/32", "198.51.100.20/32"],
    )

    async def _scenario() -> None:
        base_out = pulumi.Output.from_input(_mock_base_output())
        resources = build_network_stack(ctx, cfg, base_out)

        exported = get_exported_outputs()
        resolved_data = await resolve_output(pulumi.Output.from_input(exported[STACK_DATA_KEY]))
        assert resolved_data["boundary"] == "prod"
        assert resolved_data["private_subnet_cidr"] == "172.16.12.0/22"

        pgws = mocks.resources_by_type("scaleway:network/publicGateway:PublicGateway")
        assert len(pgws) == 1
        assert pgws[0].inputs["type"] == "VPC-GW-M"
        assert pgws[0].inputs["bastionEnabled"] is True
        assert pgws[0].inputs["allowedIpRanges"] == ["203.0.113.10/32", "198.51.100.20/32"]

        # Protection active en production sur les 5 ressources réseau, False sur le token Cockpit
        assert getattr(resources["private_network"], "_protect", None) is True
        assert getattr(resources["pgw_ip"], "_protect", None) is True
        assert getattr(resources["pgw"], "_protect", None) is True
        assert getattr(resources["pgw_network"], "_protect", None) is True
        assert getattr(resources["lb_ip"], "_protect", None) is True
        assert getattr(resources["cockpit_token"], "_protect", None) is False
        assert resources["bastion_host_key"] is not None
        assert getattr(resources["bastion_host_key"], "_protect", None) is False
        assert resolved_data["pgw_bastion_enabled"] is True
        assert resolved_data["pgw_bastion_host_key"] == DEFAULT_MOCK_BASTION_HOST_KEY

    run_with_pulumi_mocks(mocks, _scenario, project="network", stack="prod")


def test_build_network_stack_deduplicates_bastion_allowed_ips() -> None:
    """`build_network_stack` déduplique et canonicalise `allowedIpRanges` (idempotence 0 diff)."""
    mocks = DocumentIAMocks()
    ctx = _network_context("prod")
    cfg = NetworkStackConfig(
        gateway_type="VPC-GW-M",
        bastion_enabled=True,
        bastion_port=61000,
        bastion_allowed_ips=["203.0.113.10/32", "203.0.113.10/32", "198.51.100.0/24"],
    )

    async def _scenario() -> None:
        base_out = pulumi.Output.from_input(_mock_base_output())
        build_network_stack(ctx, cfg, base_out)

        exported = get_exported_outputs()
        await resolve_output(pulumi.Output.from_input(exported[STACK_DATA_KEY]))

        pgws = mocks.resources_by_type("scaleway:network/publicGateway:PublicGateway")
        assert len(pgws) == 1
        assert pgws[0].inputs["allowedIpRanges"] == ["203.0.113.10/32", "198.51.100.0/24"]

    run_with_pulumi_mocks(mocks, _scenario, project="network", stack="prod")


def test_build_network_stack_prod_allows_explicit_bastion_disabled() -> None:
    """En prod avec bastion_enabled=False, allowed_ip_ranges reste None."""
    mocks = DocumentIAMocks()
    ctx = _network_context("prod")
    cfg = NetworkStackConfig(
        gateway_type="VPC-GW-M",
        bastion_enabled=False,
        bastion_allowed_ips=["203.0.113.10/32"],
    )

    async def _scenario() -> None:
        base_out = pulumi.Output.from_input(_mock_base_output())
        resources = build_network_stack(ctx, cfg, base_out)

        exported = get_exported_outputs()
        resolved_data = await resolve_output(pulumi.Output.from_input(exported[STACK_DATA_KEY]))

        pgws = mocks.resources_by_type("scaleway:network/publicGateway:PublicGateway")
        assert len(pgws) == 1
        assert pgws[0].inputs["bastionEnabled"] is False
        assert pgws[0].inputs.get("allowedIpRanges") is None
        assert resources["bastion_host_key"] is None
        assert mocks.resources_by_type("pulumi-python:dynamic:Resource") == []
        assert resolved_data["pgw_bastion_enabled"] is False
        assert resolved_data["pgw_bastion_host_key"] is None

    run_with_pulumi_mocks(mocks, _scenario, project="network", stack="prod")


def test_build_network_stack_fails_explicitly_when_boundary_missing_from_base() -> None:
    """Une erreur explicite `ValueError` est levée si `ctx.env` manque dans `base`."""
    mocks = DocumentIAMocks()
    ctx = _network_context("preview-42")
    cfg = NetworkStackConfig()

    def _scenario() -> None:
        base_out = pulumi.Output.from_input(_mock_base_output())
        build_network_stack(ctx, cfg, base_out)

    with pytest.raises(ValueError, match="absent de base.boundary_subnet_cidrs"):
        run_with_pulumi_mocks(mocks, _scenario, project="network", stack="preview-42")


@pytest.mark.parametrize(
    ("missing_key", "bad_value"),
    [
        ("vpc_id", ""),
        ("vpc_id", None),
        ("cockpit_loki_url", ""),
        ("cockpit_loki_url", None),
        ("cockpit_metrics_url", ""),
        ("cockpit_metrics_url", None),
    ],
)
def test_build_network_stack_fails_explicitly_when_base_required_str_missing(
    missing_key: str,
    bad_value: Any,
) -> None:
    """Une erreur explicite `ValueError` est levée si `vpc_id` ou `cockpit_loki_url` manque."""
    mocks = DocumentIAMocks()
    ctx = _network_context("staging")
    cfg = NetworkStackConfig()
    broken_base = dict(_mock_base_output())
    if bad_value is None:
        broken_base.pop(missing_key)
    else:
        broken_base[missing_key] = bad_value

    def _scenario() -> None:
        base_out = pulumi.Output.from_input(cast(BaseStackOutput, broken_base))
        build_network_stack(ctx, cfg, base_out)

    with pytest.raises(ValueError, match=f"Champ '{missing_key}' absent ou vide"):
        run_with_pulumi_mocks(mocks, _scenario, project="network", stack="staging")


def test_build_network_stack_requires_project_id() -> None:
    """`build_network_stack` échoue immédiatement si `SCW_DEFAULT_PROJECT_ID` est absent."""
    mocks = DocumentIAMocks()
    ctx = _network_context("staging", project_id="")
    cfg = NetworkStackConfig()

    def _scenario() -> None:
        base_out = pulumi.Output.from_input(_mock_base_output())
        with pytest.raises(ValueError, match="SCW_DEFAULT_PROJECT_ID"):
            build_network_stack(ctx, cfg, base_out)
        assert mocks.resources == []

    run_with_pulumi_mocks(mocks, _scenario, project="network", stack="staging")


# ---------------------------------------------------------------------------
# 4. Contrats consommateurs `get_network_stack_output()` & `get_network_stack_secrets()`
# ---------------------------------------------------------------------------


def test_get_network_stack_output_and_secrets_share_single_stack_reference() -> None:
    """Les helpers consommateurs lisent `organization/network/<boundary>` via une ref unique."""
    expected_data: NetworkStackOutput = {
        "boundary": "staging",
        "region": "fr-par",
        "zone": "fr-par-1",
        "vpc_id": "fr-par/vpc-123",
        "private_network_id": "fr-par/pn-123",
        "private_subnet_cidr": "172.16.4.0/22",
        "pgw_id": "fr-par-1/pgw-123",
        "pgw_network_id": "fr-par-1/pgw-net-123",
        "pgw_public_ip": "198.51.100.10",
        "pgw_bastion_enabled": True,
        "pgw_bastion_host_key": _SAMPLE_ED25519_HOST_KEY,
        "lb_reserved_ip_id": "fr-par-1/lb-ip-123",
        "lb_public_ip": "203.0.113.20",
        "cockpit_loki_url": "https://logs.cockpit.fr-par.scw.cloud/loki/api/v1/push",
        "cockpit_metrics_url": "https://metrics.cockpit.fr-par.scw.cloud/api/v1/push",
    }
    expected_secrets: NetworkStackSecrets = {
        "cockpit_loki_token": "mock-cockpit-token-loki-push-documentia-staging",
        "cockpit_metrics_token": "mock-cockpit-token-metrics-push-documentia-staging",
    }
    mocks = DocumentIAMocks(
        stack_outputs={"organization/network/staging": expected_data},
        stack_secrets={"organization/network/staging": expected_secrets},
    )

    async def _scenario() -> None:
        out_data = get_network_stack_output("staging")
        out_secrets = get_network_stack_secrets("staging")

        assert await is_output_secret(out_data) is False
        assert await is_output_secret(out_secrets) is True
        assert await resolve_output(out_data) == expected_data
        assert await resolve_output(out_secrets) == expected_secrets

        refs = mocks.resources_by_type("pulumi:pulumi:StackReference")
        assert len(refs) == 1
        assert refs[0].name == "organization/network/staging"

    run_with_pulumi_mocks(mocks, _scenario, project="data", stack="staging")


# ---------------------------------------------------------------------------
# 5. Non-régression exécution standalone Pulumi (`cwd=stacks/network`, sans PYTHONPATH)
# ---------------------------------------------------------------------------


def test_network_main_imports_cleanly_from_stack_dir_without_pythonpath() -> None:
    """Le chargement de `stacks/network/__main__.py` hors `pytest` résout `base` et `network`."""
    clean_env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    probe = (
        "import importlib.util, sys; "
        'spec = importlib.util.spec_from_file_location("network_main_probe", "__main__.py"); '
        "assert spec is not None and spec.loader is not None; "
        "mod = importlib.util.module_from_spec(spec); "
        "sys.modules[spec.name] = mod; "
        "spec.loader.exec_module(mod); "
        'assert hasattr(mod, "build_network_stack") and hasattr(mod, "NetworkStackOutput")'
    )
    completed = subprocess.run(
        [sys.executable, "-c", probe],
        cwd=_REPO_ROOT / "stacks" / "network",
        env=clean_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert completed.returncode == 0, (
        f"Import standalone échoué (rc={completed.returncode}) :\n"
        f"STDOUT: {completed.stdout}\nSTDERR: {completed.stderr}"
    )


# ---------------------------------------------------------------------------
# 6. Capture automatique & pinning S3 de la clé hôte SSH (`BastionHostKeyProvider`)
# ---------------------------------------------------------------------------


def test_bastion_host_key_provider_create_parses_ed25519_key_and_skips_comments() -> None:
    """`create()` capture la clé Ed25519 via `ssh-keyscan`, ignore les `#` et retourne l'état."""
    provider = BastionHostKeyProvider(max_attempts=3, retry_delay_seconds=0.0)
    stdout = (
        "# 198.51.100.10:61000 SSH-2.0-ScalewayBastion\n"
        f"[198.51.100.10]:61000 {_SAMPLE_ED25519_HOST_KEY}\n"
    )
    completed = subprocess.CompletedProcess(
        args=["ssh-keyscan"], returncode=0, stdout=stdout, stderr=""
    )

    with patch("subprocess.run", return_value=completed) as mock_run:
        result = provider.create(
            {
                "pgw_id": "fr-par-1/pgw-1",
                "pgw_public_ip": "198.51.100.10",
                "bastion_port": 61000,
            }
        )

    assert result.id == "fr-par-1/pgw-1:61000"
    assert result.outs == {
        "host_key": _SAMPLE_ED25519_HOST_KEY,
        "pgw_id": "fr-par-1/pgw-1",
        "pgw_public_ip": "198.51.100.10",
        "bastion_port": 61000,
    }
    mock_run.assert_called_once()
    called_cmd = mock_run.call_args.args[0]
    assert called_cmd == ["ssh-keyscan", "-T", "5", "-p", "61000", "-t", "ed25519", "198.51.100.10"]


def test_bastion_host_key_provider_create_accepts_protobuf_float_port() -> None:
    """`create()` tolère un port entier encodé en `float` par Protobuf (`61000.0`)."""
    provider = BastionHostKeyProvider(max_attempts=1, retry_delay_seconds=0.0)
    completed = subprocess.CompletedProcess(
        args=["ssh-keyscan"],
        returncode=0,
        stdout=f"[198.51.100.10]:61000 {_SAMPLE_ED25519_HOST_KEY}\n",
        stderr="",
    )
    with patch("subprocess.run", return_value=completed):
        result = provider.create(
            {
                "pgw_id": "fr-par-1/pgw-1",
                "pgw_public_ip": "198.51.100.10",
                "bastion_port": 61000.0,
            }
        )
    assert result.id == "fr-par-1/pgw-1:61000"
    assert result.outs is not None
    assert result.outs["bastion_port"] == 61000


def test_bastion_host_key_provider_create_retries_then_succeeds() -> None:
    """`create()` réessaie après erreurs transitoires puis réussit dès que le Bastion répond."""
    provider = BastionHostKeyProvider(max_attempts=4, retry_delay_seconds=0.0)
    empty = subprocess.CompletedProcess(args=["ssh-keyscan"], returncode=1, stdout="", stderr="")
    ok = subprocess.CompletedProcess(
        args=["ssh-keyscan"],
        returncode=0,
        stdout=f"[198.51.100.10]:61000 {_SAMPLE_ED25519_HOST_KEY}\n",
        stderr="",
    )
    side_effects: list[Any] = [
        subprocess.TimeoutExpired(cmd="ssh-keyscan", timeout=10),
        empty,
        ok,
    ]

    with patch("subprocess.run", side_effect=side_effects) as mock_run:
        result = provider.create(
            {
                "pgw_id": "fr-par-1/pgw-1",
                "pgw_public_ip": "198.51.100.10",
                "bastion_port": 61000,
            }
        )

    assert mock_run.call_count == 3
    assert result.outs is not None
    assert result.outs["host_key"] == _SAMPLE_ED25519_HOST_KEY


def test_bastion_host_key_provider_create_raises_after_exhausting_retries() -> None:
    """`create()` lève `RuntimeError` si le Bastion reste injoignable après tous les essais."""
    provider = BastionHostKeyProvider(max_attempts=2, retry_delay_seconds=0.0)
    empty = subprocess.CompletedProcess(args=["ssh-keyscan"], returncode=1, stdout="", stderr="")

    with (
        patch("subprocess.run", return_value=empty) as mock_run,
        pytest.raises(RuntimeError, match="après 2 tentative"),
    ):
        provider.create(
            {
                "pgw_id": "fr-par-1/pgw-1",
                "pgw_public_ip": "198.51.100.10",
                "bastion_port": 61000,
            }
        )
    assert mock_run.call_count == 2


@pytest.mark.parametrize(
    "bad_stdout",
    [
        "[198.51.100.10]:61000 ssh-dss AAAAB3NzaC1kc3MAAACBAMockWeakDsaHostKey0123456789==\n",
        "[198.51.100.10]:61000 ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQDMockRsaHostKey0123456789==\n",
        "[198.51.100.10]:61000 ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYMockKey0123==\n",
        "[198.51.100.10]:61000 ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQMockKey0123==\n",
        "[198.51.100.10]:61000 ecdsa-sha2-nistp521 AAAAE2VjZHNhLXNoYTItbmlzdHA1MjFMockKey0123==\n",
        f"[198.51.100.10]:61000 {_SAMPLE_ED25519_HOST_KEY} trailing-comment\n",
        f"[198.51.100.10]:61000\t{_SAMPLE_ED25519_HOST_KEY}\n",
        "[198.51.100.10]:61000 ssh-ed25519 short\n",
        "[198.51.100.10]:61000 ssh-ed25519 not!valid@base64#chars!!\n",
        "[198.51.100.10]:61000 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5A\n",
        f"[198.51.100.10]:61000 {_SAMPLE_ED25519_HOST_KEY} # comment\n",
    ],
)
def test_bastion_host_key_provider_create_rejects_malformed_keyscan_output(
    bad_stdout: str,
) -> None:
    """`create()` rejette toute sortie `ssh-keyscan` faible, malformée ou injectée."""
    provider = BastionHostKeyProvider(max_attempts=1, retry_delay_seconds=0.0)
    completed = subprocess.CompletedProcess(
        args=["ssh-keyscan"], returncode=0, stdout=bad_stdout, stderr=""
    )
    with (
        patch("subprocess.run", return_value=completed),
        pytest.raises(RuntimeError, match="Échec de la capture"),
    ):
        provider.create(
            {
                "pgw_id": "fr-par-1/pgw-1",
                "pgw_public_ip": "198.51.100.10",
                "bastion_port": 61000,
            }
        )


@pytest.mark.parametrize(
    ("props", "error_fragment"),
    [
        ({"pgw_id": "", "pgw_public_ip": "198.51.100.10", "bastion_port": 61000}, "pgw_id"),
        (
            {"pgw_id": "pgw-1", "pgw_public_ip": "-oProxyCommand=evil", "bastion_port": 61000},
            "pgw_public_ip",
        ),
        (
            {"pgw_id": "pgw-1", "pgw_public_ip": " 198.51.100.10 ", "bastion_port": 61000},
            "pgw_public_ip",
        ),
        (
            {"pgw_id": "pgw-1", "pgw_public_ip": "2001:db8::1", "bastion_port": 61000},
            "pgw_public_ip",
        ),
        ({"pgw_id": "pgw-1", "pgw_public_ip": "198.51.100.10", "bastion_port": 0}, "bastion_port"),
        (
            {"pgw_id": "pgw-1", "pgw_public_ip": "198.51.100.10", "bastion_port": 70000},
            "bastion_port",
        ),
        (
            {"pgw_id": "pgw-1", "pgw_public_ip": "198.51.100.10", "bastion_port": True},
            "bastion_port",
        ),
        (
            {"pgw_id": "pgw-1", "pgw_public_ip": "198.51.100.10", "bastion_port": "61000"},
            "bastion_port",
        ),
    ],
)
def test_bastion_host_key_provider_create_rejects_invalid_inputs(
    props: dict[str, Any],
    error_fragment: str,
) -> None:
    """`create()` rejette tout input invalide avant d'invoquer `ssh-keyscan`."""
    provider = BastionHostKeyProvider(max_attempts=1, retry_delay_seconds=0.0)
    with (
        patch("subprocess.run") as mock_run,
        pytest.raises(ValueError, match=error_fragment),
    ):
        provider.create(props)
    mock_run.assert_not_called()


def test_bastion_host_key_provider_diff_and_delete() -> None:
    """`diff()` reste stable sans changement et déclenche un replace sur pgw/ip/port."""
    provider = BastionHostKeyProvider()
    olds = {
        "pgw_id": "fr-par-1/pgw-1",
        "pgw_public_ip": "198.51.100.10",
        "bastion_port": 61000.0,
        "host_key": _SAMPLE_ED25519_HOST_KEY,
    }

    # Aucun changement -> la clé figée dans le state S3 n'est jamais re-scannée
    same = provider.diff(
        "fr-par-1/pgw-1:61000",
        olds,
        {"pgw_id": "fr-par-1/pgw-1", "pgw_public_ip": "198.51.100.10", "bastion_port": 61000},
    )
    assert same.changes is False

    # Changement de PGW, IP ou port -> replace
    for field, new_value in (
        ("pgw_id", "fr-par-1/pgw-2"),
        ("pgw_public_ip", "198.51.100.99"),
        ("bastion_port", 2222),
        ("pgw_id", "04da6b54-80e4-46f7-96ec-b56ff0331ba9"),
    ):
        news = {
            "pgw_id": "fr-par-1/pgw-1",
            "pgw_public_ip": "198.51.100.10",
            "bastion_port": 61000,
            field: new_value,
        }
        diff_res = provider.diff("fr-par-1/pgw-1:61000", olds, news)
        assert diff_res.changes is True
        assert diff_res.replaces == [field]

    # delete() est un no-op propre
    assert provider.delete("fr-par-1/pgw-1:61000", olds) is None
