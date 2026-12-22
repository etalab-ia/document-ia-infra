from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any, cast

import pulumi
import pytest
import yaml

from analytics import (
    AnalyticsStackOutput,
    AnalyticsStackSecrets,
    get_analytics_stack_output,
    get_analytics_stack_secrets,
)
from analytics.__main__ import (
    ANALYTICS_DB_ADMIN_USER,
    ANALYTICS_DB_NAME,
    AnalyticsStackConfig,
    _validate_pg_ca_cert,
    build_analytics_stack,
    load_analytics_config,
    validate_analytics_config,
)
from base import BaseStackOutput
from infra_lib import STACK_DATA_KEY, STACK_SECRETS_KEY, InfraContext
from postgres_analytics import (
    PostgresAnalyticsStackOutput,
    PostgresAnalyticsStackSecrets,
    get_postgres_analytics_stack_output,
    get_postgres_analytics_stack_secrets,
)
from postgres_analytics.__main__ import (
    PostgresAnalyticsStackConfig,
    _resolve_required_port,
    _resolve_required_str,
    _resolve_tunnel_port,
    build_postgres_analytics_stack,
    load_postgres_analytics_config,
    validate_postgres_analytics_config,
)
from pulumi_mocks import (
    DEFAULT_MOCK_PG_CA_CERT,
    DocumentIAMocks,
    get_exported_outputs,
    is_output_secret,
    resolve_output,
    run_with_pulumi_mocks,
)

_PROJECT_ID = "11111111-2222-3333-4444-555555555555"
_REPO_ROOT = Path(__file__).resolve().parent.parent
_SAMPLE_BASTION_HOST_KEY = (
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockBastionHostKeyForUnitTestsOnly012345678"
)
_SAMPLE_NETWORK_JSON = json.dumps(
    {
        "stack_data": {
            "pgw_public_ip": "198.51.100.10",
            "pgw_bastion_host_key": _SAMPLE_BASTION_HOST_KEY,
        }
    }
)
_OTHER_DIGEST = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
_EXPECTED_TABLE_RW = {
    "SELECT",
    "INSERT",
    "UPDATE",
    "DELETE",
    "TRUNCATE",
    "REFERENCES",
    "TRIGGER",
}
_EXPECTED_SEQUENCE_RW = {"USAGE", "SELECT", "UPDATE"}


def _analytics_ctx(*, env: str = "shared", project_id: str = _PROJECT_ID) -> InfraContext:
    return InfraContext(
        env=env,
        stack_name="analytics",
        project_id=project_id,
        region="fr-par",
        zone="fr-par-1",
    )


def _pg_analytics_ctx(*, env: str = "shared", project_id: str = _PROJECT_ID) -> InfraContext:
    return InfraContext(
        env=env,
        stack_name="postgres_analytics",
        project_id=project_id,
        region="fr-par",
        zone="fr-par-1",
    )


def _mock_base_output(
    *,
    analytics_subnet_cidr: str = "172.16.0.0/24",
    boundaries: dict[str, str] | None = None,
) -> BaseStackOutput:
    return {
        "region": "fr-par",
        "vpc_id": "fr-par/vpc-documentia-shared-id",
        "analytics_subnet_cidr": analytics_subnet_cidr,
        "boundary_subnet_cidrs": boundaries
        if boundaries is not None
        else {
            "staging": "172.16.4.0/22",
            "sandbox": "172.16.8.0/22",
            "prod": "172.16.12.0/22",
        },
        "cockpit_grafana_url": "https://mock.dashboard.obs.fr-par.scw.cloud",
        "cockpit_loki_url": "https://logs.cockpit.fr-par.scw.cloud/loki/api/v1/push",
        "cockpit_metrics_url": "https://metrics.cockpit.fr-par.scw.cloud/api/v1/push",
        "registry_namespace_id": "fr-par/registry-documentia-shared-id",
        "registry_endpoint": "rg.fr-par.scw.cloud/registry-documentia-shared",
    }


def _mock_analytics_output() -> AnalyticsStackOutput:
    return {
        "analytics_private_network_id": "fr-par/pn-analytics-documentia-shared-id",
        "analytics_subnet_cidr": "172.16.0.0/24",
        "analytics_instance_id": "fr-par/pg-analytics-documentia-shared-id",
        "analytics_db_private_host": "172.16.0.10",
        "analytics_db_port": 5432,
        "analytics_db_name": ANALYTICS_DB_NAME,
        "analytics_db_admin_user": ANALYTICS_DB_ADMIN_USER,
    }


def _mock_analytics_secrets() -> AnalyticsStackSecrets:
    return {
        "analytics_db_admin_password": "mock-analytics-admin-secret",
        "pg_ca_certificate": DEFAULT_MOCK_PG_CA_CERT,
    }


# ===========================================================================
# 1. Stack 1 : `stacks/analytics` — Validation & Configuration
# ===========================================================================


def test_validate_analytics_config_nominal() -> None:
    validate_analytics_config(_analytics_ctx(), AnalyticsStackConfig())


@pytest.mark.parametrize("bad_env", ["staging", "sandbox", "prod", "dev"])
def test_validate_analytics_config_rejects_non_shared_env(bad_env: str) -> None:
    with pytest.raises(ValueError, match="env='shared'"):
        validate_analytics_config(_analytics_ctx(env=bad_env), AnalyticsStackConfig())


@pytest.mark.parametrize(
    ("kwargs", "error_fragment"),
    [
        ({"base_env": "bad/env"}, "base_env invalide"),
        ({"node_type": "DB-FREE-S"}, "Type de nœud PostgreSQL"),
        ({"node_type": "db-dev-m"}, "Type de nœud PostgreSQL"),
        ({"volume_type": "nvme"}, "Type de volume invalide"),
        ({"volume_size_in_gb": 4}, "volume_size_in_gb"),
        ({"volume_size_in_gb": 10001}, "volume_size_in_gb"),
        ({"volume_size_in_gb": True}, "volume_size_in_gb"),
        ({"backup_schedule_retention": 29}, "backup_schedule_retention"),
        ({"backup_schedule_retention": 366}, "backup_schedule_retention"),
        ({"backup_schedule_retention": False}, "backup_schedule_retention"),
        ({"encryption_at_rest": False}, "encryption_at_rest"),
    ],
)
def test_validate_analytics_config_rejects_invalid_values(
    kwargs: dict[str, Any],
    error_fragment: str,
) -> None:
    cfg = AnalyticsStackConfig(**kwargs)
    with pytest.raises(ValueError, match=error_fragment):
        validate_analytics_config(_analytics_ctx(), cfg)


def test_analytics_pulumi_yaml_and_shared_config(monkeypatch: pytest.MonkeyPatch) -> None:
    pulumi_yaml = yaml.safe_load(
        (_REPO_ROOT / "stacks" / "analytics" / "Pulumi.yaml").read_text(encoding="utf-8")
    )
    assert pulumi_yaml["name"] == "analytics"
    assert pulumi_yaml["runtime"]["name"] == "python"
    assert pulumi_yaml["runtime"]["options"]["toolchain"] == "uv"
    assert pulumi_yaml["runtime"]["options"]["typechecker"] == "pyright"

    shared_yaml = yaml.safe_load(
        (_REPO_ROOT / "stacks" / "analytics" / "Pulumi.shared.yaml").read_text(encoding="utf-8")
    )
    raw_config = shared_yaml["config"]
    monkeypatch.setenv("PULUMI_CONFIG", json.dumps(raw_config))

    mocks = DocumentIAMocks()

    def _check() -> None:
        cfg = load_analytics_config(pulumi.Config("analytics"))
        assert cfg.base_env == "shared"
        assert cfg.node_type == "DB-DEV-M"
        assert cfg.is_ha_cluster is False
        assert cfg.volume_type == "sbs_5k"
        assert cfg.volume_size_in_gb == 20
        assert cfg.encryption_at_rest is True
        assert cfg.backup_schedule_retention == 30
        validate_analytics_config(_analytics_ctx(), cfg)

    run_with_pulumi_mocks(mocks, _check, project="analytics", stack="shared")


# ===========================================================================
# 2. Stack 1 : `stacks/analytics` — Ressources Scaleway, VPC ACLs & Outputs
# ===========================================================================


def test_build_analytics_stack_nominal() -> None:
    mocks = DocumentIAMocks()

    async def _run() -> None:
        resources = build_analytics_stack(
            _analytics_ctx(),
            AnalyticsStackConfig(),
            pulumi.Output.from_input(_mock_base_output()),
        )

        # Résoudre les outputs clés pour forcer l'enregistrement complet des ressources
        data_out = await resolve_output(pulumi.Output.from_input(resources["stack_data"]))
        secrets_out = await resolve_output(pulumi.Output.from_input(resources["stack_secrets"]))
        await resolve_output(resources["pg_acl"].id)
        await resolve_output(resources["vpc_acl_ipv4"].id)
        await resolve_output(resources["vpc_acl_ipv6"].id)

        # 1. PrivateNetwork
        pn = mocks.find_resource("pn-analytics-documentia-shared")
        assert pn is not None
        assert pn.type_token == "scaleway:network/privateNetwork:PrivateNetwork"
        assert pn.inputs["vpcId"] == "fr-par/vpc-documentia-shared-id"
        assert pn.inputs["ipv4Subnet"]["subnet"] == "172.16.0.0/24"
        assert pn.inputs["region"] == "fr-par"

        # 2. RandomPassword admin
        pwd = mocks.find_resource("pg-analytics-admin-pwd-documentia-shared")
        assert pwd is not None
        assert pwd.type_token == "random:index/randomPassword:RandomPassword"
        assert pwd.inputs["length"] == 32
        assert pwd.inputs["special"] is True
        assert pwd.inputs["overrideSpecial"] == "-_=+!#^*()"
        assert pwd.inputs["minLower"] == 1
        assert pwd.inputs["minUpper"] == 1
        assert pwd.inputs["minNumeric"] == 1
        assert pwd.inputs["minSpecial"] == 1

        # 3. PostgreSQL 16 RDB (IPAM, 0 public IP, 0 load_balancer, backup 30j)
        pg = mocks.find_resource("pg-analytics-documentia-shared")
        assert pg is not None
        assert pg.type_token == "scaleway:databases/instance:Instance"
        assert pg.inputs["engine"] == "PostgreSQL-16"
        assert pg.inputs["nodeType"] == "DB-DEV-M"
        assert pg.inputs["isHaCluster"] is False
        assert pg.inputs["volumeType"] == "sbs_5k"
        assert pg.inputs["volumeSizeInGb"] == 20
        assert pg.inputs["encryptionAtRest"] is True
        assert pg.inputs["userName"] == ANALYTICS_DB_ADMIN_USER
        assert pg.inputs["privateNetwork"]["enableIpam"] is True
        assert "ipNet" not in pg.inputs["privateNetwork"]
        assert "loadBalancer" not in pg.inputs
        assert pg.inputs["disableBackup"] is False
        assert pg.inputs["backupSameRegion"] is True
        assert pg.inputs["backupScheduleFrequency"] == 24
        assert pg.inputs["backupScheduleRetention"] == 30
        # Scaleway Managed RDB PG-16 ne supporte pas log_connections/log_disconnections
        assert "settings" not in pg.inputs

        # 4. databases.Acl vide (docia_analytics est créée dans stacks/postgres_analytics)
        pg_acl = mocks.find_resource("pg-analytics-acl-documentia-shared")
        assert pg_acl is not None
        assert pg_acl.type_token == "scaleway:databases/acl:Acl"
        assert pg_acl.inputs["aclRules"] == []

        assert mocks.resources_by_type("scaleway:databases/database:Database") == []
        assert mocks.resources_by_type("scaleway:databases/privilege:Privilege") == []

        # 5. VPC Network ACLs IPv4 (/32 x 3 boundaries = 6 règles) + IPv6 drop
        acl_v4 = mocks.find_resource("vpc-acl-documentia-shared")
        assert acl_v4 is not None
        assert acl_v4.type_token == "scaleway:network/acl:Acl"
        assert acl_v4.inputs["isIpv6"] is False
        assert acl_v4.inputs["defaultPolicy"] == "drop"
        rules = acl_v4.inputs["rules"]
        assert len(rules) == 6
        expected_cidrs = ["172.16.12.0/22", "172.16.8.0/22", "172.16.4.0/22"]  # prod, sandbox, stg
        for idx, boundary_cidr in enumerate(expected_cidrs):
            fwd = rules[idx * 2]
            ret = rules[idx * 2 + 1]
            assert fwd["source"] == boundary_cidr
            assert fwd["srcPortHigh"] == 65535
            assert "srcPortLow" not in fwd
            assert fwd["destination"] == "172.16.0.10/32"
            assert fwd["protocol"] == "TCP"
            assert fwd["dstPortLow"] == 5432
            assert fwd["dstPortHigh"] == 5432
            assert fwd["action"] == "accept"

            assert ret["source"] == "172.16.0.10/32"
            assert ret["srcPortLow"] == 5432
            assert ret["srcPortHigh"] == 5432
            assert ret["destination"] == boundary_cidr
            assert ret["dstPortLow"] == 32768
            assert ret["dstPortHigh"] == 65535
            assert ret["protocol"] == "TCP"
            assert ret["action"] == "accept"

        acl_v6 = mocks.find_resource("vpc-acl-ipv6-documentia-shared")
        assert acl_v6 is not None
        assert acl_v6.type_token == "scaleway:network/acl:Acl"
        assert acl_v6.inputs["isIpv6"] is True
        assert acl_v6.inputs["defaultPolicy"] == "drop"
        assert acl_v6.inputs["rules"] == []

        # 5b. Protection anti-destruction (protect=True) sur les ressources critiques
        for protected_key in (
            "private_network",
            "admin_password",
            "pg_instance",
            "pg_acl",
            "vpc_acl_ipv4",
            "vpc_acl_ipv6",
        ):
            assert getattr(resources[protected_key], "_protect", None) is True, protected_key

        # 6. Contrats d'outputs + séparation secrets
        assert set(data_out.keys()) == set(AnalyticsStackOutput.__annotations__)
        assert data_out["analytics_db_private_host"] == "172.16.0.10"
        assert data_out["analytics_db_port"] == 5432
        assert data_out["analytics_db_name"] == ANALYTICS_DB_NAME
        assert data_out["analytics_db_admin_user"] == ANALYTICS_DB_ADMIN_USER

        assert set(secrets_out.keys()) == set(AnalyticsStackSecrets.__annotations__)
        assert len(secrets_out) == 2
        assert secrets_out["analytics_db_admin_password"].startswith("mock-password-")
        assert secrets_out["pg_ca_certificate"] == DEFAULT_MOCK_PG_CA_CERT
        assert await is_output_secret(resources["stack_secrets"]["pg_ca_certificate"]) is True

        exported = get_exported_outputs()
        assert STACK_DATA_KEY in exported
        assert STACK_SECRETS_KEY in exported
        assert await is_output_secret(exported[STACK_SECRETS_KEY]) is True

    run_with_pulumi_mocks(mocks, _run, project="analytics", stack="shared")


def test_analytics_stack_output_helpers() -> None:
    mocks = DocumentIAMocks(
        stack_outputs={"organization/analytics/shared": _mock_analytics_output()},
        stack_secrets={"organization/analytics/shared": _mock_analytics_secrets()},
    )

    async def _run() -> None:
        out = await resolve_output(get_analytics_stack_output())
        sec_out = get_analytics_stack_secrets()
        assert out["analytics_db_private_host"] == "172.16.0.10"
        assert await is_output_secret(sec_out) is True
        sec = await resolve_output(sec_out)
        assert sec["analytics_db_admin_password"] == "mock-analytics-admin-secret"
        assert sec["pg_ca_certificate"] == DEFAULT_MOCK_PG_CA_CERT

    run_with_pulumi_mocks(mocks, _run, project="consumer", stack="shared")


def test_build_analytics_stack_rejects_invalid_private_ip() -> None:
    def _bad_pg(args: pulumi.runtime.MockResourceArgs) -> tuple[str, dict[str, Any]]:
        state = dict(args.inputs or {})
        state["privateNetwork"] = {"pnId": "fr-par/pn-id", "enableIpam": True, "ip": "not-an-ip"}
        state["certificate"] = DEFAULT_MOCK_PG_CA_CERT
        return f"fr-par/{args.name}-id", state

    mocks = DocumentIAMocks(
        resource_handlers={"scaleway:databases/instance:Instance": _bad_pg},
    )

    def _run() -> None:
        build_analytics_stack(
            _analytics_ctx(),
            AnalyticsStackConfig(),
            pulumi.Output.from_input(_mock_base_output()),
        )

    with pytest.raises(ValueError, match="Adresse IPv4 privée invalide"):
        run_with_pulumi_mocks(mocks, _run, project="analytics", stack="shared")


def test_build_analytics_stack_rejects_public_ip() -> None:
    def _public_ip_pg(args: pulumi.runtime.MockResourceArgs) -> tuple[str, dict[str, Any]]:
        state = dict(args.inputs or {})
        state["privateNetwork"] = {
            "pnId": "fr-par/pn-id",
            "enableIpam": True,
            "ip": "198.51.100.10",
            "port": 5432,
        }
        state["certificate"] = DEFAULT_MOCK_PG_CA_CERT
        return f"fr-par/{args.name}-id", state

    mocks = DocumentIAMocks(
        resource_handlers={"scaleway:databases/instance:Instance": _public_ip_pg},
    )

    def _run() -> None:
        build_analytics_stack(
            _analytics_ctx(),
            AnalyticsStackConfig(),
            pulumi.Output.from_input(_mock_base_output()),
        )

    with pytest.raises(ValueError, match=r"doit être privée \(RFC 1918\)"):
        run_with_pulumi_mocks(mocks, _run, project="analytics", stack="shared")


@pytest.mark.parametrize("public_cidr", ["0.0.0.0/0", "198.51.100.0/24"])
def test_build_analytics_stack_rejects_public_boundary_cidr(public_cidr: str) -> None:
    mocks = DocumentIAMocks()

    def _run() -> None:
        build_analytics_stack(
            _analytics_ctx(),
            AnalyticsStackConfig(),
            pulumi.Output.from_input(
                _mock_base_output(
                    boundaries={
                        "staging": public_cidr,
                        "sandbox": "172.16.8.0/22",
                        "prod": "172.16.12.0/22",
                    }
                )
            ),
        )

    with pytest.raises(ValueError, match=r"doit être privé \(RFC 1918\)"):
        run_with_pulumi_mocks(mocks, _run, project="analytics", stack="shared")


def test_build_analytics_stack_propagates_dynamic_db_port_to_vpc_acl() -> None:
    def _custom_port_pg(args: pulumi.runtime.MockResourceArgs) -> tuple[str, dict[str, Any]]:
        state = dict(args.inputs or {})
        state["privateNetwork"] = {
            "pnId": "fr-par/pn-id",
            "enableIpam": True,
            "ip": "172.16.0.10",
            "port": 15432,
        }
        state["certificate"] = DEFAULT_MOCK_PG_CA_CERT
        return f"fr-par/{args.name}-id", state

    mocks = DocumentIAMocks(
        resource_handlers={"scaleway:databases/instance:Instance": _custom_port_pg},
    )

    async def _run() -> None:
        resources = build_analytics_stack(
            _analytics_ctx(),
            AnalyticsStackConfig(),
            pulumi.Output.from_input(_mock_base_output()),
        )
        data_out = await resolve_output(pulumi.Output.from_input(resources["stack_data"]))
        await resolve_output(resources["vpc_acl_ipv4"].id)
        assert data_out["analytics_db_port"] == 15432

        acl_v4 = mocks.find_resource("vpc-acl-documentia-shared")
        assert acl_v4 is not None
        rules = acl_v4.inputs["rules"]
        assert len(rules) == 6
        for idx in range(0, 6, 2):
            assert rules[idx]["dstPortLow"] == 15432
            assert rules[idx]["dstPortHigh"] == 15432
            assert rules[idx + 1]["srcPortLow"] == 15432
            assert rules[idx + 1]["srcPortHigh"] == 15432

    run_with_pulumi_mocks(mocks, _run, project="analytics", stack="shared")


@pytest.mark.parametrize(
    "bad_cert",
    [
        "",
        "   ",
        "not-a-pem-certificate-ANALYTICS_LEAK_MARKER",
        "-----BEGIN CERTIFICATE-----\nMIIBIjANtruncated",
        "-----END CERTIFICATE-----\nMIIBIjAN\n-----BEGIN CERTIFICATE-----",
        "-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----",
        "-----BEGIN CERTIFICATE-----\n   \n\t  \n-----END CERTIFICATE-----",
        None,
        12345,
    ],
)
def test_validate_pg_ca_cert_rejects_invalid_values_without_leaking(bad_cert: object) -> None:
    with pytest.raises(
        ValueError, match="Certificat CA PEM invalide pour PostgreSQL analytics"
    ) as exc_info:
        _validate_pg_ca_cert(bad_cert)
    assert "ANALYTICS_LEAK_MARKER" not in str(exc_info.value)


@pytest.mark.parametrize(
    "bad_cert",
    [
        "",
        "not-a-pem-certificate-ANALYTICS_STACK_LEAK",
        "-----BEGIN CERTIFICATE-----\nMIIBIjANtruncated",
    ],
)
def test_build_analytics_stack_rejects_invalid_pg_ca_cert(bad_cert: str) -> None:
    def _bad_cert_pg(args: pulumi.runtime.MockResourceArgs) -> tuple[str, dict[str, Any]]:
        state = dict(args.inputs or {})
        state["privateNetwork"] = {
            "pnId": "fr-par/pn-id",
            "enableIpam": True,
            "ip": "172.16.0.10",
            "port": 5432,
        }
        state["certificate"] = bad_cert
        return f"fr-par/{args.name}-id", state

    mocks = DocumentIAMocks(
        resource_handlers={"scaleway:databases/instance:Instance": _bad_cert_pg},
    )

    def _run() -> None:
        build_analytics_stack(
            _analytics_ctx(),
            AnalyticsStackConfig(),
            pulumi.Output.from_input(_mock_base_output()),
        )

    with pytest.raises(
        ValueError, match="Certificat CA PEM invalide pour PostgreSQL analytics"
    ) as exc_info:
        run_with_pulumi_mocks(mocks, _run, project="analytics", stack="shared")
    assert "ANALYTICS_STACK_LEAK" not in str(exc_info.value)


# ===========================================================================
# 3. Stack 2 : `stacks/postgres_analytics` — Validation & Configuration
# ===========================================================================


def _valid_pg_analytics_cfg() -> PostgresAnalyticsStackConfig:
    return PostgresAnalyticsStackConfig()


def test_validate_postgres_analytics_config_nominal() -> None:
    envs = validate_postgres_analytics_config(
        _pg_analytics_ctx(),
        _valid_pg_analytics_cfg(),
    )
    assert envs == ("prod", "sandbox", "staging")


@pytest.mark.parametrize("bad_env", ["staging", "sandbox", "prod"])
def test_validate_postgres_analytics_config_rejects_non_shared(bad_env: str) -> None:
    with pytest.raises(ValueError, match="env='shared'"):
        validate_postgres_analytics_config(
            _pg_analytics_ctx(env=bad_env),
            _valid_pg_analytics_cfg(),
        )


@pytest.mark.parametrize(
    ("overrides", "error_fragment"),
    [
        ({"base_env": "INVALID"}, "base_env invalide"),
        ({"analytics_env": "INVALID"}, "analytics_env invalide"),
        ({"environments": ()}, "environments doit être une séquence non vide"),
        ({"environments": ("prod", "prod")}, "Doublon détecté"),
        ({"environments": ("bad-env",)}, "Nom d'environnement SQL invalide"),
    ],
)
def test_validate_postgres_analytics_config_rejects_invalid_values(
    overrides: dict[str, Any],
    error_fragment: str,
) -> None:
    cfg = PostgresAnalyticsStackConfig(**overrides)
    with pytest.raises(ValueError, match=error_fragment):
        validate_postgres_analytics_config(_pg_analytics_ctx(), cfg)


def test_postgres_analytics_pulumi_yaml_and_shared_config(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pulumi_yaml = yaml.safe_load(
        (_REPO_ROOT / "stacks" / "postgres_analytics" / "Pulumi.yaml").read_text(encoding="utf-8")
    )
    assert pulumi_yaml["name"] == "postgres_analytics"
    assert pulumi_yaml["runtime"]["name"] == "python"
    assert pulumi_yaml["runtime"]["options"]["toolchain"] == "uv"
    assert pulumi_yaml["runtime"]["options"]["typechecker"] == "pyright"

    shared_yaml = yaml.safe_load(
        (_REPO_ROOT / "stacks" / "postgres_analytics" / "Pulumi.shared.yaml").read_text(
            encoding="utf-8"
        )
    )
    assert "postgres_analytics:metabase_version" not in shared_yaml["config"]
    assert "postgres_analytics:metabase_image_digest" not in shared_yaml["config"]
    assert "postgres_analytics:metabase_memory_limit" not in shared_yaml["config"]
    monkeypatch.setenv("PULUMI_CONFIG", json.dumps(shared_yaml["config"]))

    mocks = DocumentIAMocks()

    def _check() -> None:
        cfg = load_postgres_analytics_config(pulumi.Config("postgres_analytics"))
        assert cfg.base_env == "shared"
        assert cfg.analytics_env == "shared"
        validate_postgres_analytics_config(_pg_analytics_ctx(), cfg)

    run_with_pulumi_mocks(mocks, _check, project="postgres_analytics", stack="shared")


# ===========================================================================
# 4. Stack 2 : `stacks/postgres_analytics` — RBAC SQL & Metabase Container
# ===========================================================================


def test_build_postgres_analytics_stack_rbac_and_metabase_default_domain(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("ANALYTICS_DIRECT_CONNECT", raising=False)
    monkeypatch.setenv("ANALYTICS_TUNNEL_PORT", "15432")
    mocks = DocumentIAMocks()

    async def _run() -> None:
        resources = build_postgres_analytics_stack(
            _pg_analytics_ctx(),
            _valid_pg_analytics_cfg(),
            pulumi.Output.from_input(_mock_base_output()),
            pulumi.Output.from_input(_mock_analytics_output()),
            pulumi.Output.secret(_mock_analytics_secrets()),
        )

        data_out = await resolve_output(pulumi.Output.from_input(resources["stack_data"]))
        secrets_out = await resolve_output(pulumi.Output.from_input(resources["stack_secrets"]))
        await resolve_output(resources["pg_provider"].id)
        await resolve_output(resources["database"].id)
        for schema_res in resources["schemas"].values():
            await resolve_output(schema_res.id)
        for role_res in resources["roles"].values():
            await resolve_output(role_res.id)
        for grant_role_res in resources["grant_roles"].values():
            await resolve_output(grant_role_res.id)
        for grant_res in resources["grants"]:
            await resolve_output(grant_res.id)
        for defpriv_res in resources["default_privileges"]:
            await resolve_output(defpriv_res.id)

        # 1. Provider PostgreSQL (base rdb, tunnel 127.0.0.1:15432, TLS, superuser=False)
        pg_prov = mocks.find_resource("pg-analytics-provider-documentia-shared")
        assert pg_prov is not None
        assert pg_prov.inputs["host"] == "127.0.0.1"
        assert int(pg_prov.inputs["port"]) == 15432
        assert pg_prov.inputs["sslmode"] == "require"
        assert str(pg_prov.inputs["superuser"]).lower() == "false"
        assert pg_prov.inputs["database"] == "rdb"
        assert pg_prov.inputs["username"] == ANALYTICS_DB_ADMIN_USER

        # 1b. Base docia_analytics (postgresql.Database, owner=admin, protect=True)
        pg_db = mocks.find_resource("pg-analytics-db-documentia-shared")
        assert pg_db is not None
        assert pg_db.type_token == "postgresql:index/database:Database"
        assert pg_db.inputs["name"] == ANALYTICS_DB_NAME
        assert pg_db.inputs["owner"] == ANALYTICS_DB_ADMIN_USER
        assert getattr(resources["database"], "_protect", None) is True

        # 2. 5 schémas SQL créés
        schema_names = {
            r.inputs["name"] for r in mocks.resources_by_type("postgresql:index/schema:Schema")
        }
        assert schema_names == {"data_prod", "data_sandbox", "data_staging", "dbt_dev", "dbt_prod"}

        # 3. 5 rôles SQL non-privilégiés
        role_resources = {
            r.inputs["name"]: r for r in mocks.resources_by_type("postgresql:index/role:Role")
        }
        assert set(role_resources.keys()) == {
            "docia_prod_analytics",
            "docia_sandbox_analytics",
            "docia_staging_analytics",
            "dbt",
            "metabase",
        }
        for role_name, role_res in role_resources.items():
            assert role_res.inputs["login"] is True
            assert role_res.inputs["superuser"] is False
            assert role_res.inputs["createDatabase"] is False
            assert role_res.inputs["createRole"] is False
            assert role_res.inputs["replication"] is False
            if role_name.startswith("docia_"):
                env_slug = role_name.removeprefix("docia_").removesuffix("_analytics")
                assert role_res.inputs["searchPaths"] == [f"data_{env_slug}"]
        assert role_resources["dbt"].inputs["searchPaths"] == ["dbt_dev", "dbt_prod"]

        # 4. GrantRole PG 16 pour ALTER DEFAULT PRIVILEGES & REVOKE/GRANT (3 envs + dbt + metabase)
        grant_roles = mocks.resources_by_type("postgresql:index/grantRole:GrantRole")
        granted_memberships = {(r.inputs["role"], r.inputs["grantRole"]) for r in grant_roles}
        assert granted_memberships == {
            (ANALYTICS_DB_ADMIN_USER, "docia_prod_analytics"),
            (ANALYTICS_DB_ADMIN_USER, "docia_sandbox_analytics"),
            (ANALYTICS_DB_ADMIN_USER, "docia_staging_analytics"),
            (ANALYTICS_DB_ADMIN_USER, "dbt"),
            (ANALYTICS_DB_ADMIN_USER, "metabase"),
        }

        # 5. Matrice RBAC stricte + révocation PUBLIC + zéro privileges=["ALL"]
        all_grants = mocks.resources_by_type("postgresql:index/grant:Grant")
        all_defprivs = mocks.resources_by_type(
            "postgresql:index/defaultPrivileges:DefaultPrivileges"
        )
        assert all("ALL" not in g.inputs["privileges"] for g in all_grants)

        # 5.0 Révocation explicite du pseudo-rôle PUBLIC sur docia_analytics et public
        public_grants = [g for g in all_grants if g.inputs["role"] == "public"]
        assert len(public_grants) == 2
        public_by_obj = {
            (g.inputs["objectType"], g.inputs.get("schema")): g.inputs["privileges"]
            for g in public_grants
        }
        assert public_by_obj == {
            ("database", None): [],
            ("schema", "public"): [],
        }

        # 5a. docia_<env>_analytics : uniquement sa DB (CONNECT) + son schéma data_<env>
        for env_slug in ("prod", "sandbox", "staging"):
            role_name = f"docia_{env_slug}_analytics"
            env_grants = [g for g in all_grants if g.inputs["role"] == role_name]
            schemas_touched = {
                g.inputs.get("schema") for g in env_grants if g.inputs.get("schema") is not None
            }
            assert schemas_touched == {f"data_{env_slug}"}
            by_obj = {g.inputs["objectType"]: set(g.inputs["privileges"]) for g in env_grants}
            assert by_obj == {
                "database": {"CONNECT"},
                "schema": {"USAGE", "CREATE"},
                "table": _EXPECTED_TABLE_RW,
                "sequence": _EXPECTED_SEQUENCE_RW,
            }

        # 5b. dbt : CONNECT+TEMPORARY, RW dbt_dev/dbt_prod, RO data_*, zéro droit sur public
        dbt_grants = [g for g in all_grants if g.inputs["role"] == "dbt"]
        dbt_db_grant = next(g for g in dbt_grants if g.inputs["objectType"] == "database")
        assert set(dbt_db_grant.inputs["privileges"]) == {"CONNECT", "TEMPORARY"}
        dbt_schemas_touched = {
            g.inputs.get("schema") for g in dbt_grants if g.inputs.get("schema") is not None
        }
        assert "public" not in dbt_schemas_touched
        assert dbt_schemas_touched == {
            "dbt_dev",
            "dbt_prod",
            "data_prod",
            "data_sandbox",
            "data_staging",
        }
        for dbt_schema in ("dbt_dev", "dbt_prod"):
            dbt_rw = {
                g.inputs["objectType"]: set(g.inputs["privileges"])
                for g in dbt_grants
                if g.inputs.get("schema") == dbt_schema
            }
            assert dbt_rw == {
                "schema": {"USAGE", "CREATE"},
                "table": _EXPECTED_TABLE_RW,
                "sequence": _EXPECTED_SEQUENCE_RW,
            }
        for env_slug in ("prod", "sandbox", "staging"):
            env_ro = {
                g.inputs["objectType"]: set(g.inputs["privileges"])
                for g in dbt_grants
                if g.inputs.get("schema") == f"data_{env_slug}"
            }
            assert env_ro == {"schema": {"USAGE"}, "table": {"SELECT"}}

        dbt_defprivs = [d for d in all_defprivs if d.inputs["role"] == "dbt"]
        assert {
            (d.inputs["owner"], d.inputs["schema"], d.inputs["objectType"]) for d in dbt_defprivs
        } == {
            ("docia_prod_analytics", "data_prod", "table"),
            ("docia_sandbox_analytics", "data_sandbox", "table"),
            ("docia_staging_analytics", "data_staging", "table"),
        }

        # 5c. metabase : RW public + RO UNIQUEMENT dbt_prod (zéro droit dbt_dev / data_*)
        mb_grants = [g for g in all_grants if g.inputs["role"] == "metabase"]
        mb_schemas_touched = {
            g.inputs.get("schema") for g in mb_grants if g.inputs.get("schema") is not None
        }
        assert mb_schemas_touched == {"public", "dbt_prod"}
        assert "dbt_dev" not in mb_schemas_touched
        assert not any(isinstance(s, str) and s.startswith("data_") for s in mb_schemas_touched)
        mb_db_grant = next(g for g in mb_grants if g.inputs["objectType"] == "database")
        assert set(mb_db_grant.inputs["privileges"]) == {"CONNECT", "TEMPORARY"}
        mb_public_rw = {
            g.inputs["objectType"]: set(g.inputs["privileges"])
            for g in mb_grants
            if g.inputs.get("schema") == "public"
        }
        assert mb_public_rw == {
            "schema": {"USAGE", "CREATE"},
            "table": _EXPECTED_TABLE_RW,
            "sequence": _EXPECTED_SEQUENCE_RW,
        }

        mb_defprivs = [d for d in all_defprivs if d.inputs["role"] == "metabase"]
        assert len(mb_defprivs) == 1
        assert mb_defprivs[0].inputs["owner"] == "dbt"
        assert mb_defprivs[0].inputs["schema"] == "dbt_prod"
        assert mb_defprivs[0].inputs["objectType"] == "table"
        assert mb_defprivs[0].inputs["privileges"] == ["SELECT"]

        # 6. Zéro Scaleway Serverless Container (Metabase migré vers stacks/metabase)
        assert mocks.resources_by_type("scaleway:containers/namespace:Namespace") == []
        assert mocks.resources_by_type("scaleway:containers/container:Container") == []
        assert mocks.resources_by_type("scaleway:containers/domain:Domain") == []
        assert mocks.calls_by_token("scaleway:registry/getImage:getImage") == []
        assert mocks.calls_by_token("scaleway:registry/getImageTag:getImageTag") == []

        # 7. Protection anti-destruction sur les 5 schémas SQL
        for schema_name, schema_res in resources["schemas"].items():
            assert getattr(schema_res, "_protect", None) is True, schema_name

        # 8. Contrats d'outputs & secrets
        assert set(data_out.keys()) == set(PostgresAnalyticsStackOutput.__annotations__)
        assert data_out["dbt_schemas"] == {"dev": "dbt_dev", "prod": "dbt_prod"}
        assert data_out["env_schemas"] == {
            "prod": {"schema_name": "data_prod", "db_user": "docia_prod_analytics"},
            "sandbox": {"schema_name": "data_sandbox", "db_user": "docia_sandbox_analytics"},
            "staging": {"schema_name": "data_staging", "db_user": "docia_staging_analytics"},
        }
        assert set(secrets_out.keys()) == set(PostgresAnalyticsStackSecrets.__annotations__)
        assert set(secrets_out["env_db_passwords"].keys()) == {"prod", "sandbox", "staging"}
        assert secrets_out["pg_ca_certificate"] == DEFAULT_MOCK_PG_CA_CERT
        assert await is_output_secret(resources["stack_secrets"]["pg_ca_certificate"]) is True

        exported = get_exported_outputs()
        assert STACK_DATA_KEY in exported
        assert STACK_SECRETS_KEY in exported
        assert await is_output_secret(exported[STACK_SECRETS_KEY]) is True

    run_with_pulumi_mocks(mocks, _run, project="postgres_analytics", stack="shared")


def test_build_postgres_analytics_direct_connect(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("ANALYTICS_DIRECT_CONNECT", "1")
    mocks = DocumentIAMocks()

    async def _run() -> None:
        resources = build_postgres_analytics_stack(
            _pg_analytics_ctx(),
            _valid_pg_analytics_cfg(),
            pulumi.Output.from_input(_mock_base_output()),
            pulumi.Output.from_input(_mock_analytics_output()),
            pulumi.Output.secret(_mock_analytics_secrets()),
        )

        await resolve_output(pulumi.Output.from_input(resources["stack_data"]))
        await resolve_output(resources["pg_provider"].id)

        pg_prov = mocks.find_resource("pg-analytics-provider-documentia-shared")
        assert pg_prov is not None
        assert pg_prov.inputs["host"] == "172.16.0.10"
        assert int(pg_prov.inputs["port"]) == 5432

    run_with_pulumi_mocks(mocks, _run, project="postgres_analytics", stack="shared")


@pytest.mark.parametrize(("raw_port", "expected"), [(5432, 5432), (5432.0, 5432)])
def test_resolve_required_port_accepts_int_and_integer_float(
    raw_port: object,
    expected: int,
) -> None:
    port = _resolve_required_port({"analytics_db_port": raw_port}, "analytics_db_port", "Test")
    assert port == expected
    assert type(port) is int


@pytest.mark.parametrize(
    "invalid_port",
    [5432.5, True, False, 0, 0.0, 70000, 70000.0, "5432", None, float("inf"), float("nan")],
)
def test_resolve_required_port_rejects_invalid_values(invalid_port: object) -> None:
    with pytest.raises(ValueError, match="Port 'analytics_db_port' invalide"):
        _resolve_required_port({"analytics_db_port": invalid_port}, "analytics_db_port", "Test")


def test_build_postgres_analytics_accepts_protobuf_float_db_port(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("ANALYTICS_DIRECT_CONNECT", "1")
    mocks = DocumentIAMocks()
    analytics_out = dict(_mock_analytics_output())
    analytics_out["analytics_db_port"] = 5432.0

    async def _run() -> None:
        resources = build_postgres_analytics_stack(
            _pg_analytics_ctx(),
            _valid_pg_analytics_cfg(),
            pulumi.Output.from_input(_mock_base_output()),
            pulumi.Output.from_input(cast(AnalyticsStackOutput, analytics_out)),
            pulumi.Output.secret(_mock_analytics_secrets()),
        )

        data_out = await resolve_output(pulumi.Output.from_input(resources["stack_data"]))
        await resolve_output(resources["pg_provider"].id)

        assert data_out["analytics_db_port"] == 5432
        assert type(data_out["analytics_db_port"]) is int

    run_with_pulumi_mocks(mocks, _run, project="postgres_analytics", stack="shared")


def test_build_postgres_analytics_rejects_boundary_drift() -> None:
    mocks = DocumentIAMocks()

    def _run() -> None:
        build_postgres_analytics_stack(
            _pg_analytics_ctx(),
            _valid_pg_analytics_cfg(),
            pulumi.Output.from_input(
                _mock_base_output(boundaries={"staging": "172.16.4.0/22", "prod": "172.16.12.0/22"})
            ),
            pulumi.Output.from_input(_mock_analytics_output()),
            pulumi.Output.secret(_mock_analytics_secrets()),
        )

    with pytest.raises(ValueError, match="Incohérence entre base.boundary_subnet_cidrs"):
        run_with_pulumi_mocks(mocks, _run, project="postgres_analytics", stack="shared")


@pytest.mark.parametrize(
    "bad_cert",
    [
        "",
        "not-a-pem-PG_ANALYTICS_FORWARD_LEAK",
        "-----BEGIN CERTIFICATE-----\n   \n-----END CERTIFICATE-----",
        None,
    ],
)
def test_build_postgres_analytics_rejects_invalid_pg_ca_cert(bad_cert: object) -> None:
    mocks = DocumentIAMocks()
    bad_secrets = cast(
        AnalyticsStackSecrets,
        {
            "analytics_db_admin_password": "mock-analytics-admin-secret",
            "pg_ca_certificate": bad_cert,
        },
    )

    def _run() -> None:
        build_postgres_analytics_stack(
            _pg_analytics_ctx(),
            _valid_pg_analytics_cfg(),
            pulumi.Output.from_input(_mock_base_output()),
            pulumi.Output.from_input(_mock_analytics_output()),
            pulumi.Output.secret(bad_secrets),
        )

    with pytest.raises(
        ValueError, match="Certificat CA PEM invalide pour PostgreSQL analytics"
    ) as exc_info:
        run_with_pulumi_mocks(mocks, _run, project="postgres_analytics", stack="shared")
    assert "PG_ANALYTICS_FORWARD_LEAK" not in str(exc_info.value)


def test_postgres_analytics_output_helpers() -> None:
    sample_data: PostgresAnalyticsStackOutput = {
        "analytics_db_private_host": "172.16.0.10",
        "analytics_db_port": 5432,
        "analytics_db_name": ANALYTICS_DB_NAME,
        "metabase_db_user": "metabase",
        "dbt_db_user": "dbt",
        "dbt_schemas": {"dev": "dbt_dev", "prod": "dbt_prod"},
        "env_schemas": {
            "prod": {"schema_name": "data_prod", "db_user": "docia_prod_analytics"},
            "sandbox": {"schema_name": "data_sandbox", "db_user": "docia_sandbox_analytics"},
            "staging": {"schema_name": "data_staging", "db_user": "docia_staging_analytics"},
        },
    }
    sample_secrets: PostgresAnalyticsStackSecrets = {
        "metabase_db_password": "mock-mb-password",
        "dbt_db_password": "mock-dbt-password",
        "env_db_passwords": {"prod": "p1", "sandbox": "p2", "staging": "p3"},
        "pg_ca_certificate": DEFAULT_MOCK_PG_CA_CERT,
    }
    mocks = DocumentIAMocks(
        stack_outputs={"organization/postgres_analytics/shared": sample_data},
        stack_secrets={"organization/postgres_analytics/shared": sample_secrets},
    )

    async def _run() -> None:
        out = await resolve_output(get_postgres_analytics_stack_output())
        sec_out = get_postgres_analytics_stack_secrets()
        assert out["dbt_db_user"] == "dbt"
        assert await is_output_secret(sec_out) is True
        sec = await resolve_output(sec_out)
        assert sec["metabase_db_password"] == "mock-mb-password"
        assert sec["pg_ca_certificate"] == DEFAULT_MOCK_PG_CA_CERT

    run_with_pulumi_mocks(mocks, _run, project="consumer", stack="shared")


# ===========================================================================
# 5. Scripts Bash : `with_analytics_tunnel.sh` & `mirror_metabase.sh`
# ===========================================================================


@pytest.mark.parametrize(
    "script_rel",
    [
        "scripts/with_analytics_tunnel.sh",
        "scripts/mirror_metabase.sh",
        "scripts/dbAnalyticsConnection.sh",
    ],
)
def test_bash_scripts_syntax_and_executable(script_rel: str) -> None:
    script_path = _REPO_ROOT / script_rel
    assert script_path.is_file()
    assert bool(script_path.stat().st_mode & stat.S_IXUSR)
    res = subprocess.run(["bash", "-n", str(script_path)], capture_output=True, text=True)
    assert res.returncode == 0, res.stderr


def _write_executable(path: Path, content: str) -> None:
    path.write_text(content, encoding="utf-8")
    path.chmod(0o755)


def test_with_analytics_tunnel_direct_connect_mode(tmp_path: Path) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    log_file = tmp_path / "calls.log"

    _write_executable(
        bin_dir / "pulumi",
        f'#!/usr/bin/env bash\necho "pulumi $*" >> "{log_file}"\n',
    )
    _write_executable(
        bin_dir / "ssh",
        '#!/usr/bin/env bash\necho "SSH_SHOULD_NOT_BE_CALLED" >&2\nexit 99\n',
    )

    env = dict(os.environ)
    env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
    env["ANALYTICS_DIRECT_CONNECT"] = "1"
    env["PROJECT_ROOT"] = str(_REPO_ROOT)

    res = subprocess.run(
        ["bash", str(_REPO_ROOT / "scripts" / "with_analytics_tunnel.sh"), "preview", "shared"],
        capture_output=True,
        text=True,
        env=env,
    )
    assert res.returncode == 0, res.stderr
    logged = log_file.read_text(encoding="utf-8")
    assert "stacks/postgres_analytics stack select shared --create" in logged
    assert "stacks/postgres_analytics preview --stack shared --diff" in logged


def test_with_analytics_tunnel_rejects_malicious_ipv4(tmp_path: Path) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()

    _write_executable(
        bin_dir / "pulumi",
        """#!/usr/bin/env bash
if [[ "$*" == *"stacks/network"* ]]; then
  echo '{"stack_data": {"pgw_public_ip": "-oProxyCommand=evil"}}'
else
  echo '{{"stack_data": {{"analytics_db_private_host": "172.16.0.10", "analytics_db_port": 5432}}}}'
fi
""",
    )
    _write_executable(
        bin_dir / "ssh",
        '#!/usr/bin/env bash\necho "SSH_SHOULD_NOT_BE_CALLED" >&2\nexit 99\n',
    )

    env = dict(os.environ)
    env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
    env.pop("ANALYTICS_DIRECT_CONNECT", None)
    env["PROJECT_ROOT"] = str(_REPO_ROOT)

    res = subprocess.run(
        ["bash", str(_REPO_ROOT / "scripts" / "with_analytics_tunnel.sh"), "preview", "shared"],
        capture_output=True,
        text=True,
        env=env,
    )
    assert res.returncode != 0
    assert "Adresse IPv4 invalide" in res.stderr


def test_with_analytics_tunnel_rejects_non_rfc1918_db_host(tmp_path: Path) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()

    _write_executable(
        bin_dir / "pulumi",
        f"""#!/usr/bin/env bash
if [[ "$*" == *"stacks/network"* ]]; then
  echo '{_SAMPLE_NETWORK_JSON}'
else
  echo '{{"stack_data":{{"analytics_db_private_host":"203.0.113.42","analytics_db_port":5432}}}}'
fi
""",
    )
    _write_executable(
        bin_dir / "ssh",
        '#!/usr/bin/env bash\necho "SSH_SHOULD_NOT_BE_CALLED" >&2\nexit 99\n',
    )

    env = dict(os.environ)
    env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
    env.pop("ANALYTICS_DIRECT_CONNECT", None)
    env["PROJECT_ROOT"] = str(_REPO_ROOT)

    res = subprocess.run(
        ["bash", str(_REPO_ROOT / "scripts" / "with_analytics_tunnel.sh"), "preview", "shared"],
        capture_output=True,
        text=True,
        env=env,
    )
    assert res.returncode != 0
    assert "RFC 1918 requis" in res.stderr


def test_with_analytics_tunnel_opens_and_cleans_up_control_socket(tmp_path: Path) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    runtime_dir = tmp_path / "runtime"
    ssh_log = tmp_path / "ssh.log"
    sock_record = tmp_path / "sock_path.txt"

    _write_executable(
        bin_dir / "pulumi",
        f"""#!/usr/bin/env bash
if [[ "$*" == *"stacks/network"* ]]; then
  echo '{_SAMPLE_NETWORK_JSON}'
elif [[ "$*" == *"stacks/analytics"* ]]; then
  echo '{{"stack_data": {{"analytics_db_private_host": "172.16.0.10", "analytics_db_port": 5432}}}}'
else
  exit 0
fi
""",
    )
    _write_executable(
        bin_dir / "ssh",
        f"""#!/usr/bin/env bash
echo "$*" >> "{ssh_log}"
args=("$@")
for ((i=0; i<${{#args[@]}}; i++)); do
  if [ "${{args[$i]}}" = "-S" ] && [ $((i+1)) -lt ${{#args[@]}} ]; then
    echo "${{args[$((i+1))]}}" > "{sock_record}"
  fi
done
exit 0
""",
    )

    env = dict(os.environ)
    env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
    env.pop("ANALYTICS_DIRECT_CONNECT", None)
    env.pop("ANALYTICS_SSH_KNOWN_HOSTS_FILE", None)
    env["DOCIA_INFRA_RUNTIME_DIR"] = str(runtime_dir)
    env["PROJECT_ROOT"] = str(_REPO_ROOT)

    res = subprocess.run(
        ["bash", str(_REPO_ROOT / "scripts" / "with_analytics_tunnel.sh"), "up", "shared"],
        capture_output=True,
        text=True,
        env=env,
    )
    assert res.returncode == 0, res.stderr
    ssh_calls = ssh_log.read_text(encoding="utf-8")
    assert "-M -S /tmp/docia-tun." in ssh_calls
    assert "-L 127.0.0.1:15432:172.16.0.10:5432" in ssh_calls
    assert "-o StrictHostKeyChecking=yes" in ssh_calls
    assert "accept-new" not in ssh_calls
    assert "-o UserKnownHostsFile=/tmp/docia-tun." in ssh_calls
    assert str(Path.home() / ".ssh" / "known_hosts") not in ssh_calls
    assert "-p 61000 -- bastion@198.51.100.10" in ssh_calls
    assert "ExitOnForwardFailure=yes" in ssh_calls
    assert "BatchMode=yes" in ssh_calls

    sock_path = Path(sock_record.read_text(encoding="utf-8").strip())
    assert len(str(sock_path)) < 104
    assert not sock_path.parent.exists()


def test_mirror_metabase_rejects_latest_tag() -> None:
    res = subprocess.run(
        ["bash", str(_REPO_ROOT / "scripts" / "mirror_metabase.sh"), "latest"],
        capture_output=True,
        text=True,
    )
    assert res.returncode != 0
    assert "Format de version Metabase invalide" in res.stderr


def test_mirror_metabase_uses_secure_authfile_and_updates_config(tmp_path: Path) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    skopeo_log = tmp_path / "skopeo.log"
    pulumi_log = tmp_path / "pulumi.log"
    auth_mode_file = tmp_path / "auth_mode.txt"
    auth_dir_file = tmp_path / "auth_dir.txt"
    policy_path_file = tmp_path / "policy_path.txt"
    policy_mode_file = tmp_path / "policy_mode.txt"
    policy_copy_file = tmp_path / "policy_copy.json"
    fake_secret = "unit-test-secret-never-in-argv"

    _write_executable(
        bin_dir / "pulumi",
        f"""#!/usr/bin/env bash
if [[ "$*" == *"stack output"* ]]; then
  echo '{{"stack_data": {{"registry_endpoint": "rg.fr-par.scw.cloud/registry-documentia-shared"}}}}'
else
  echo "$*" >> "{pulumi_log}"
fi
""",
    )
    _write_executable(
        bin_dir / "skopeo",
        f"""#!/usr/bin/env bash
echo "$*" >> "{skopeo_log}"
args=("$@")
for ((i=0; i<${{#args[@]}}; i++)); do
  if [ "${{args[$i]}}" = "--policy" ]; then
    policy_path="${{args[$((i+1))]}}"
    printf '%s' "$policy_path" > "{policy_path_file}"
    cp "$policy_path" "{policy_copy_file}"
    "{sys.executable}" -c \
      'import os, sys; print(oct(os.stat(sys.argv[1]).st_mode & 0o777)[2:])' \
      "$policy_path" > "{policy_mode_file}"
  elif [ "${{args[$i]}}" = "--dest-authfile" ]; then
    auth_path="${{args[$((i+1))]}}"
    dirname "$auth_path" > "{auth_dir_file}"
    "{sys.executable}" -c \
      'import os, sys; print(oct(os.stat(sys.argv[1]).st_mode & 0o777)[2:])' \
      "$auth_path" > "{auth_mode_file}"
  elif [ "${{args[$i]}}" = "--digestfile" ]; then
    echo "{_OTHER_DIGEST}" > "${{args[$((i+1))]}}"
  fi
done
""",
    )

    env = dict(os.environ)
    env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
    env["SCW_SECRET_KEY"] = fake_secret
    env["PROJECT_ROOT"] = str(_REPO_ROOT)

    res = subprocess.run(
        ["bash", str(_REPO_ROOT / "scripts" / "mirror_metabase.sh"), "v0.54.5"],
        capture_output=True,
        text=True,
        env=env,
    )
    assert res.returncode == 0, res.stderr

    skopeo_args = skopeo_log.read_text(encoding="utf-8")
    policy_path = Path(policy_path_file.read_text(encoding="utf-8").strip())
    auth_dir = Path(auth_dir_file.read_text(encoding="utf-8").strip())
    assert policy_path == auth_dir / "policy.json"
    assert skopeo_args.startswith(f"--policy {policy_path} copy ")
    assert "--insecure-policy" not in skopeo_args
    assert "--override-os linux --override-arch amd64" in skopeo_args
    assert "--dest-authfile" in skopeo_args
    assert "--dest-creds" not in skopeo_args
    assert fake_secret not in skopeo_args
    assert fake_secret not in res.stdout
    assert fake_secret not in res.stderr
    assert auth_mode_file.read_text(encoding="utf-8").strip() == "600"
    assert policy_mode_file.read_text(encoding="utf-8").strip() == "600"

    policy_raw = policy_copy_file.read_text(encoding="utf-8")
    assert '"type": "reject"' in policy_raw
    assert "docker.io/metabase/metabase" in policy_raw
    policy_data = json.loads(policy_raw)
    assert policy_data == {
        "default": [{"type": "reject"}],
        "transports": {
            "docker": {
                "docker.io/metabase/metabase": [{"type": "insecureAcceptAnything"}],
            }
        },
    }

    # Le répertoire temporaire contenant auth.json et policy.json doit être purgé par trap EXIT
    assert not policy_path.exists()
    assert not auth_dir.exists()

    pulumi_lines = pulumi_log.read_text(encoding="utf-8").splitlines()
    assert len(pulumi_lines) == 3
    assert "stacks/metabase stack select shared --create" in pulumi_lines[0]
    assert "metabase:metabase_version v0.54.5" in pulumi_lines[1]
    assert f"metabase:metabase_image_digest {_OTHER_DIGEST}" in pulumi_lines[2]


def test_with_analytics_tunnel_rejects_leading_zero_port(tmp_path: Path) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    _write_executable(bin_dir / "pulumi", "#!/usr/bin/env bash\nexit 0\n")
    _write_executable(bin_dir / "ssh", "#!/usr/bin/env bash\nexit 99\n")

    env = dict(os.environ)
    env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
    env.pop("ANALYTICS_DIRECT_CONNECT", None)
    env["ANALYTICS_TUNNEL_PORT"] = "05432"
    env["PROJECT_ROOT"] = str(_REPO_ROOT)

    res = subprocess.run(
        ["bash", str(_REPO_ROOT / "scripts" / "with_analytics_tunnel.sh"), "preview", "shared"],
        capture_output=True,
        text=True,
        env=env,
    )
    assert res.returncode != 0
    assert "Port TCP invalide" in res.stderr


@pytest.mark.parametrize(
    "bad_endpoint",
    [
        "-evil.scw.cloud/ns",
        "rg..fr-par.scw.cloud/ns",
        "docker.io/metabase",
        "evil.example.com/ns",
    ],
)
def test_mirror_metabase_rejects_malformed_registry_endpoint(
    tmp_path: Path,
    bad_endpoint: str,
) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    payload = json.dumps({"stack_data": {"registry_endpoint": bad_endpoint}})
    _write_executable(
        bin_dir / "pulumi",
        f"#!/usr/bin/env bash\necho '{payload}'\n",
    )
    _write_executable(bin_dir / "skopeo", "#!/usr/bin/env bash\nexit 99\n")

    env = dict(os.environ)
    env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
    env["SCW_SECRET_KEY"] = "unit-test-secret"
    env["PROJECT_ROOT"] = str(_REPO_ROOT)

    res = subprocess.run(
        ["bash", str(_REPO_ROOT / "scripts" / "mirror_metabase.sh"), "v0.54.5"],
        capture_output=True,
        text=True,
        env=env,
    )
    assert res.returncode != 0
    assert "Format de registry_endpoint invalide" in res.stderr


def test_gitignore_excludes_project_ssh_dir() -> None:
    gitignore_lines = (_REPO_ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
    assert ".ssh/" in gitignore_lines


def test_load_env_script_syntax() -> None:
    script_path = _REPO_ROOT / "scripts" / "load_env.sh"
    assert script_path.is_file()
    res = subprocess.run(["bash", "-n", str(script_path)], capture_output=True, text=True)
    assert res.returncode == 0, res.stderr


def test_with_analytics_tunnel_uses_docia_bastion_ssh_key(tmp_path: Path) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    runtime_dir = tmp_path / "runtime"
    ssh_log = tmp_path / "ssh.log"
    key_file = tmp_path / "id_ed25519_docia_bastion"
    key_file.write_text("dummy-private-key-placeholder\n", encoding="utf-8")
    key_file.chmod(0o600)

    _write_executable(
        bin_dir / "pulumi",
        f"""#!/usr/bin/env bash
if [[ "$*" == *"stacks/network"* ]]; then
  echo '{_SAMPLE_NETWORK_JSON}'
elif [[ "$*" == *"stacks/analytics"* ]]; then
  echo '{{"stack_data": {{"analytics_db_private_host": "172.16.0.10", "analytics_db_port": 5432}}}}'
else
  exit 0
fi
""",
    )
    _write_executable(
        bin_dir / "ssh",
        f'#!/usr/bin/env bash\necho "$*" >> "{ssh_log}"\nexit 0\n',
    )

    env = dict(os.environ)
    env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
    env.pop("ANALYTICS_DIRECT_CONNECT", None)
    env.pop("ANALYTICS_SSH_KEY_FILE", None)
    env.pop("ANALYTICS_SSH_KNOWN_HOSTS_FILE", None)
    env["DOCIA_BASTION_SSH_KEY"] = str(key_file)
    env["DOCIA_INFRA_RUNTIME_DIR"] = str(runtime_dir)
    env["PROJECT_ROOT"] = str(_REPO_ROOT)

    res = subprocess.run(
        ["bash", str(_REPO_ROOT / "scripts" / "with_analytics_tunnel.sh"), "preview", "shared"],
        capture_output=True,
        text=True,
        env=env,
    )
    assert res.returncode == 0, res.stderr
    ssh_calls = ssh_log.read_text(encoding="utf-8")
    assert f"-i {key_file}" in ssh_calls
    assert "-o IdentitiesOnly=yes" in ssh_calls


def test_with_analytics_tunnel_rejects_symlink_ssh_key(tmp_path: Path) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    real_key = tmp_path / "real_key"
    real_key.write_text("dummy-private-key-placeholder\n", encoding="utf-8")
    real_key.chmod(0o600)
    symlink_key = tmp_path / "symlink_key"
    symlink_key.symlink_to(real_key)

    _write_executable(bin_dir / "pulumi", "#!/usr/bin/env bash\nexit 0\n")
    _write_executable(
        bin_dir / "ssh",
        '#!/usr/bin/env bash\necho "SSH_SHOULD_NOT_BE_CALLED" >&2\nexit 99\n',
    )

    env = dict(os.environ)
    env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
    env.pop("ANALYTICS_DIRECT_CONNECT", None)
    env["ANALYTICS_SSH_KEY_FILE"] = str(symlink_key)
    env["PROJECT_ROOT"] = str(_REPO_ROOT)

    res = subprocess.run(
        ["bash", str(_REPO_ROOT / "scripts" / "with_analytics_tunnel.sh"), "preview", "shared"],
        capture_output=True,
        text=True,
        env=env,
    )
    assert res.returncode != 0
    assert "Clé SSH Bastion invalide" in res.stderr
    assert "SSH_SHOULD_NOT_BE_CALLED" not in res.stderr


def test_with_analytics_tunnel_prints_ssh_help_on_failure(tmp_path: Path) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    runtime_dir = tmp_path / "runtime"
    key_file = tmp_path / "id_ed25519_docia_bastion"
    key_file.write_text("dummy-private-key-placeholder\n", encoding="utf-8")
    key_file.chmod(0o600)

    _write_executable(
        bin_dir / "pulumi",
        f"""#!/usr/bin/env bash
if [[ "$*" == *"stacks/network"* ]]; then
  echo '{_SAMPLE_NETWORK_JSON}'
elif [[ "$*" == *"stacks/analytics"* ]]; then
  echo '{{"stack_data": {{"analytics_db_private_host": "172.16.0.10", "analytics_db_port": 5432}}}}'
else
  exit 0
fi
""",
    )
    _write_executable(bin_dir / "ssh", "#!/usr/bin/env bash\nexit 255\n")

    env = dict(os.environ)
    env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
    env.pop("ANALYTICS_DIRECT_CONNECT", None)
    env.pop("ANALYTICS_SSH_KEY_FILE", None)
    env.pop("ANALYTICS_SSH_KNOWN_HOSTS_FILE", None)
    env["DOCIA_BASTION_SSH_KEY"] = str(key_file)
    env["DOCIA_INFRA_RUNTIME_DIR"] = str(runtime_dir)
    env["PROJECT_ROOT"] = str(_REPO_ROOT)

    res = subprocess.run(
        ["bash", str(_REPO_ROOT / "scripts" / "with_analytics_tunnel.sh"), "preview", "shared"],
        capture_output=True,
        text=True,
        env=env,
    )
    assert res.returncode != 0
    assert f"{key_file}.pub" in res.stderr
    assert "Scaleway Console" in res.stderr
    assert "SSH Keys" in res.stderr
    assert "bastion_allowed_ips" in res.stderr
    assert "network:bastion_enabled false" in res.stderr
    assert "config rm --stack staging network:bastion_allowed_ips" in res.stderr


def _dummy_test_sentinel(label: str) -> str:
    return f"dummy-{label}-value"


@pytest.mark.parametrize(
    ("role_args", "expected_user", "sentinel_label"),
    [
        ([], "docia_analytics_admin", "admin"),
        (["dbt"], "dbt", "dbt"),
        (["staging"], "docia_staging_analytics", "staging"),
    ],
)
def test_db_analytics_connection_opens_tunnel_and_copies_password_without_leaking(
    tmp_path: Path,
    role_args: list[str],
    expected_user: str,
    sentinel_label: str,
) -> None:
    expected_secret = _dummy_test_sentinel(sentinel_label)
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    runtime_dir = tmp_path / "runtime"
    ssh_log = tmp_path / "ssh.log"
    clipboard_file = tmp_path / "clipboard.txt"
    key_file = tmp_path / "id_ed25519_docia_bastion"
    key_file.write_text("dummy-private-key-placeholder\n", encoding="utf-8")
    key_file.chmod(0o600)

    analytics_data = {
        "analytics_db_private_host": "172.16.0.10",
        "analytics_db_port": 5432,
        "analytics_db_name": "docia_analytics",
        "analytics_db_admin_user": "docia_analytics_admin",
    }
    analytics_public = json.dumps({"stack_data": analytics_data, "stack_secrets": "[secret]"})
    analytics_secret = json.dumps(
        {
            "stack_data": analytics_data,
            "stack_secrets": {
                "analytics_db_admin_password": _dummy_test_sentinel("admin"),
            },
        }
    )
    pg_data = {
        "dbt_db_user": "dbt",
        "metabase_db_user": "metabase",
        "env_schemas": {
            "staging": {
                "schema_name": "data_staging",
                "db_user": "docia_staging_analytics",
            },
        },
    }
    pg_public = json.dumps({"stack_data": pg_data, "stack_secrets": "[secret]"})
    pg_secret = json.dumps(
        {
            "stack_data": pg_data,
            "stack_secrets": {
                "dbt_db_password": _dummy_test_sentinel("dbt"),
                "metabase_db_password": _dummy_test_sentinel("metabase"),
                "env_db_passwords": {"staging": _dummy_test_sentinel("staging")},
            },
        }
    )

    _write_executable(
        bin_dir / "pulumi",
        f"""#!/usr/bin/env bash
if [[ "$*" == *"stacks/network"* ]]; then
  echo '{_SAMPLE_NETWORK_JSON}'
elif [[ "$*" == *"stacks/analytics"* ]]; then
  if [[ "$*" == *"--show-secrets"* ]]; then
    echo '{analytics_secret}'
  else
    echo '{analytics_public}'
  fi
elif [[ "$*" == *"stacks/postgres_analytics"* ]]; then
  if [[ "$*" == *"--show-secrets"* ]]; then
    echo '{pg_secret}'
  else
    echo '{pg_public}'
  fi
else
  exit 1
fi
""",
    )
    _write_executable(
        bin_dir / "ssh",
        f'#!/usr/bin/env bash\necho "$*" >> "{ssh_log}"\nexit 0\n',
    )
    _write_executable(
        bin_dir / "pbcopy",
        f'#!/usr/bin/env bash\ncat > "{clipboard_file}"\n',
    )

    env = dict(os.environ)
    env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
    env.pop("ANALYTICS_SSH_KEY_FILE", None)
    env.pop("ANALYTICS_SSH_KNOWN_HOSTS_FILE", None)
    env.pop("NO_CLIPBOARD", None)
    env["DOCIA_BASTION_SSH_KEY"] = str(key_file)
    env["DOCIA_INFRA_RUNTIME_DIR"] = str(runtime_dir)
    env["PROJECT_ROOT"] = str(_REPO_ROOT)

    res = subprocess.run(
        ["bash", str(_REPO_ROOT / "scripts" / "dbAnalyticsConnection.sh"), *role_args],
        capture_output=True,
        text=True,
        env=env,
    )
    assert res.returncode == 0, res.stderr

    ssh_calls = ssh_log.read_text(encoding="utf-8")
    assert ssh_calls.startswith("-N ")
    assert "-L 127.0.0.1:15432:172.16.0.10:5432" in ssh_calls
    assert f"-i {key_file}" in ssh_calls
    assert "-o IdentitiesOnly=yes" in ssh_calls
    assert "-o StrictHostKeyChecking=yes" in ssh_calls
    assert "accept-new" not in ssh_calls
    assert "-o UserKnownHostsFile=/tmp/docia-db-conn." in ssh_calls
    assert "-p 61000 -- bastion@198.51.100.10" in ssh_calls
    assert "ExitOnForwardFailure=yes" in ssh_calls
    assert "BatchMode=yes" in ssh_calls

    assert clipboard_file.read_text(encoding="utf-8") == expected_secret
    assert expected_secret not in res.stdout
    assert expected_secret not in res.stderr
    assert expected_secret not in ssh_calls

    assert "Host     : 127.0.0.1" in res.stdout
    assert "Port     : 15432" in res.stdout
    assert "Database : docia_analytics" in res.stdout
    assert f"User     : {expected_user}" in res.stdout
    assert "SSL Mode : require" in res.stdout
    assert "pbcopy < /dev/null" in res.stdout


def test_db_analytics_connection_rejects_non_rfc1918_db_host(tmp_path: Path) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()

    _write_executable(
        bin_dir / "pulumi",
        f"""#!/usr/bin/env bash
if [[ "$*" == *"stacks/network"* ]]; then
  echo '{_SAMPLE_NETWORK_JSON}'
else
  echo '{{"stack_data":{{"analytics_db_private_host":"203.0.113.42","analytics_db_port":5432}}}}'
fi
""",
    )
    _write_executable(
        bin_dir / "ssh",
        '#!/usr/bin/env bash\necho "SSH_SHOULD_NOT_BE_CALLED" >&2\nexit 99\n',
    )

    env = dict(os.environ)
    env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
    env["PROJECT_ROOT"] = str(_REPO_ROOT)

    res = subprocess.run(
        ["bash", str(_REPO_ROOT / "scripts" / "dbAnalyticsConnection.sh"), "admin"],
        capture_output=True,
        text=True,
        env=env,
    )
    assert res.returncode != 0
    assert "RFC 1918 requis" in res.stderr
    assert "SSH_SHOULD_NOT_BE_CALLED" not in res.stderr


def test_db_analytics_connection_rejects_unknown_role() -> None:
    res = subprocess.run(
        ["bash", str(_REPO_ROOT / "scripts" / "dbAnalyticsConnection.sh"), "superuser"],
        capture_output=True,
        text=True,
    )
    assert res.returncode != 0
    assert "Rôle invalide" in res.stderr


@pytest.mark.parametrize(
    "bad_cidr", ["0.0.0.0/0", "198.51.100.0/24", "172.16.0.1/24", "not-a-cidr"]
)
def test_build_analytics_stack_rejects_invalid_or_public_analytics_subnet_cidr(
    bad_cidr: str,
) -> None:
    mocks = DocumentIAMocks()

    def _run() -> None:
        build_analytics_stack(
            _analytics_ctx(),
            AnalyticsStackConfig(),
            pulumi.Output.from_input(_mock_base_output(analytics_subnet_cidr=bad_cidr)),
        )

    with pytest.raises(ValueError, match=r"CIDR|RFC 1918"):
        run_with_pulumi_mocks(mocks, _run, project="analytics", stack="shared")


def test_analytics_ssh_common_script_syntax() -> None:
    script_path = _REPO_ROOT / "scripts" / "lib" / "analytics_ssh_common.sh"
    assert script_path.is_file()
    res = subprocess.run(["bash", "-n", str(script_path)], capture_output=True, text=True)
    assert res.returncode == 0, res.stderr


def test_db_analytics_connection_metabase_role_and_no_clipboard(tmp_path: Path) -> None:
    expected_secret = _dummy_test_sentinel("metabase")
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    runtime_dir = tmp_path / "runtime"
    ssh_log = tmp_path / "ssh.log"
    clipboard_marker = tmp_path / "clipboard_called"
    key_file = tmp_path / "id_ed25519_docia_bastion"
    key_file.write_text("dummy-private-key-placeholder\n", encoding="utf-8")
    key_file.chmod(0o600)

    analytics_data = {
        "analytics_db_private_host": "172.16.0.10",
        "analytics_db_port": 5432,
        "analytics_db_name": "docia_analytics",
        "analytics_db_admin_user": "docia_analytics_admin",
    }
    analytics_public = json.dumps({"stack_data": analytics_data, "stack_secrets": "[secret]"})
    pg_data = {"dbt_db_user": "dbt", "metabase_db_user": "metabase", "env_schemas": {}}
    pg_public = json.dumps({"stack_data": pg_data, "stack_secrets": "[secret]"})
    pg_secret = json.dumps(
        {
            "stack_data": pg_data,
            "stack_secrets": {"metabase_db_password": expected_secret},
        }
    )

    _write_executable(
        bin_dir / "pulumi",
        f"""#!/usr/bin/env bash
if [[ "$*" == *"stacks/network"* ]]; then
  echo '{_SAMPLE_NETWORK_JSON}'
elif [[ "$*" == *"stacks/analytics"* ]]; then
  echo '{analytics_public}'
elif [[ "$*" == *"stacks/postgres_analytics"* ]]; then
  if [[ "$*" == *"--show-secrets"* ]]; then
    echo '{pg_secret}'
  else
    echo '{pg_public}'
  fi
else
  exit 1
fi
""",
    )
    _write_executable(
        bin_dir / "ssh",
        f'#!/usr/bin/env bash\necho "$*" >> "{ssh_log}"\nexit 0\n',
    )
    _write_executable(
        bin_dir / "pbcopy",
        f'#!/usr/bin/env bash\ntouch "{clipboard_marker}"\nexit 99\n',
    )

    env = dict(os.environ)
    env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
    env.pop("ANALYTICS_SSH_KEY_FILE", None)
    env.pop("ANALYTICS_SSH_KNOWN_HOSTS_FILE", None)
    env["NO_CLIPBOARD"] = "1"
    env["DOCIA_BASTION_SSH_KEY"] = str(key_file)
    env["DOCIA_INFRA_RUNTIME_DIR"] = str(runtime_dir)
    env["PROJECT_ROOT"] = str(_REPO_ROOT)

    res = subprocess.run(
        ["bash", str(_REPO_ROOT / "scripts" / "dbAnalyticsConnection.sh"), "metabase"],
        capture_output=True,
        text=True,
        env=env,
    )
    assert res.returncode == 0, res.stderr
    assert not clipboard_marker.exists()
    assert "User     : metabase" in res.stdout
    assert "non copié (NO_CLIPBOARD=1)" in res.stdout
    assert expected_secret not in res.stdout
    assert expected_secret not in res.stderr
    assert "-L 127.0.0.1:15432:172.16.0.10:5432" in ssh_log.read_text(encoding="utf-8")


@pytest.mark.parametrize("bad_password", ["", "[secret]"])
def test_db_analytics_connection_rejects_empty_or_unrevealed_secret(
    tmp_path: Path,
    bad_password: str,
) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    key_file = tmp_path / "id_ed25519_docia_bastion"
    key_file.write_text("dummy-private-key-placeholder\n", encoding="utf-8")
    key_file.chmod(0o600)

    analytics_data = {
        "analytics_db_private_host": "172.16.0.10",
        "analytics_db_port": 5432,
        "analytics_db_name": "docia_analytics",
        "analytics_db_admin_user": "docia_analytics_admin",
    }
    analytics_payload = json.dumps(
        {
            "stack_data": analytics_data,
            "stack_secrets": {"analytics_db_admin_password": bad_password},
        }
    )

    _write_executable(
        bin_dir / "pulumi",
        f"""#!/usr/bin/env bash
if [[ "$*" == *"stacks/network"* ]]; then
  echo '{_SAMPLE_NETWORK_JSON}'
else
  echo '{analytics_payload}'
fi
""",
    )
    _write_executable(
        bin_dir / "ssh",
        '#!/usr/bin/env bash\necho "SSH_SHOULD_NOT_BE_CALLED" >&2\nexit 99\n',
    )

    env = dict(os.environ)
    env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
    env.pop("ANALYTICS_SSH_KEY_FILE", None)
    env["DOCIA_BASTION_SSH_KEY"] = str(key_file)
    env["NO_CLIPBOARD"] = "1"
    env["PROJECT_ROOT"] = str(_REPO_ROOT)

    res = subprocess.run(
        ["bash", str(_REPO_ROOT / "scripts" / "dbAnalyticsConnection.sh"), "admin"],
        capture_output=True,
        text=True,
        env=env,
    )
    assert res.returncode != 0
    assert "Impossible de récupérer le mot de passe PostgreSQL" in res.stderr
    assert "SSH_SHOULD_NOT_BE_CALLED" not in res.stderr


def test_db_analytics_connection_rejects_symlink_ssh_key(tmp_path: Path) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    real_key = tmp_path / "real_key"
    real_key.write_text("dummy-private-key-placeholder\n", encoding="utf-8")
    real_key.chmod(0o600)
    symlink_key = tmp_path / "symlink_key"
    symlink_key.symlink_to(real_key)

    _write_executable(bin_dir / "pulumi", "#!/usr/bin/env bash\nexit 0\n")
    _write_executable(
        bin_dir / "ssh",
        '#!/usr/bin/env bash\necho "SSH_SHOULD_NOT_BE_CALLED" >&2\nexit 99\n',
    )

    env = dict(os.environ)
    env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
    env["ANALYTICS_SSH_KEY_FILE"] = str(symlink_key)
    env["PROJECT_ROOT"] = str(_REPO_ROOT)

    res = subprocess.run(
        ["bash", str(_REPO_ROOT / "scripts" / "dbAnalyticsConnection.sh"), "admin"],
        capture_output=True,
        text=True,
        env=env,
    )
    assert res.returncode != 0
    assert "Clé SSH Bastion invalide" in res.stderr
    assert "SSH_SHOULD_NOT_BE_CALLED" not in res.stderr


@pytest.mark.parametrize(
    ("script_name", "script_args"),
    [
        ("with_analytics_tunnel.sh", ["preview", "shared"]),
        ("dbAnalyticsConnection.sh", ["admin"]),
    ],
)
def test_analytics_tunnel_scripts_reject_symlink_known_hosts_file(
    tmp_path: Path,
    script_name: str,
    script_args: list[str],
) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    key_file = tmp_path / "id_ed25519_docia_bastion"
    key_file.write_text("dummy-private-key-placeholder\n", encoding="utf-8")
    key_file.chmod(0o600)

    target_file = tmp_path / "real_known_hosts"
    target_file.write_text("", encoding="utf-8")
    symlink_known_hosts = tmp_path / "known_hosts_link"
    symlink_known_hosts.symlink_to(target_file)

    analytics_data = {
        "analytics_db_private_host": "172.16.0.10",
        "analytics_db_port": 5432,
        "analytics_db_name": "docia_analytics",
        "analytics_db_admin_user": "docia_analytics_admin",
    }
    analytics_payload = json.dumps(
        {
            "stack_data": analytics_data,
            "stack_secrets": {"analytics_db_admin_password": _dummy_test_sentinel("admin")},
        }
    )

    _write_executable(
        bin_dir / "pulumi",
        f"""#!/usr/bin/env bash
if [[ "$*" == *"stacks/network"* ]]; then
  echo '{_SAMPLE_NETWORK_JSON}'
else
  echo '{analytics_payload}'
fi
""",
    )
    _write_executable(
        bin_dir / "ssh",
        '#!/usr/bin/env bash\necho "SSH_SHOULD_NOT_BE_CALLED" >&2\nexit 99\n',
    )

    env = dict(os.environ)
    env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
    env.pop("ANALYTICS_DIRECT_CONNECT", None)
    env.pop("ANALYTICS_SSH_KEY_FILE", None)
    env["DOCIA_BASTION_SSH_KEY"] = str(key_file)
    env["ANALYTICS_SSH_KNOWN_HOSTS_FILE"] = str(symlink_known_hosts)
    env["NO_CLIPBOARD"] = "1"
    env["PROJECT_ROOT"] = str(_REPO_ROOT)

    res = subprocess.run(
        ["bash", str(_REPO_ROOT / "scripts" / script_name), *script_args],
        capture_output=True,
        text=True,
        env=env,
    )
    assert res.returncode != 0
    assert "Fichier known_hosts invalide (lien symbolique refusé)" in res.stderr
    assert "SSH_SHOULD_NOT_BE_CALLED" not in res.stderr


@pytest.mark.parametrize("raw_port", ["abc", "0", "70000"])
def test_resolve_tunnel_port_rejects_invalid_env_values(
    monkeypatch: pytest.MonkeyPatch,
    raw_port: str,
) -> None:
    monkeypatch.setenv("ANALYTICS_TUNNEL_PORT", raw_port)
    with pytest.raises(ValueError, match=r"ANALYTICS_TUNNEL_PORT (invalide|hors plage)"):
        _resolve_tunnel_port()


@pytest.mark.parametrize("bad_value", [None, "", "   ", 123456])
def test_resolve_required_str_redacts_secret_value_on_error(bad_value: object) -> None:
    with pytest.raises(ValueError) as exc_info:
        _resolve_required_str(
            {"analytics_db_admin_password": bad_value},
            "analytics_db_admin_password",
            "AnalyticsStackSecrets",
            redact_value=True,
        )
    message = str(exc_info.value)
    assert "analytics_db_admin_password" in message
    assert f"type={type(bad_value).__name__}" in message
    assert "reçu :" not in message
    if bad_value not in (None, ""):
        assert str(bad_value) not in message


@pytest.mark.parametrize(
    ("script_name", "script_args"),
    [
        ("with_analytics_tunnel.sh", ["preview", "shared"]),
        ("dbAnalyticsConnection.sh", ["admin"]),
    ],
)
def test_analytics_ssh_scripts_fail_closed_without_pinned_host_key(
    tmp_path: Path,
    script_name: str,
    script_args: list[str],
) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    key_file = tmp_path / "id_ed25519_docia_bastion"
    key_file.write_text("dummy-private-key-placeholder\n", encoding="utf-8")
    key_file.chmod(0o600)

    analytics_payload = json.dumps(
        {
            "stack_data": {
                "analytics_db_private_host": "172.16.0.10",
                "analytics_db_port": 5432,
                "analytics_db_name": "docia_analytics",
                "analytics_db_admin_user": "docia_analytics_admin",
            },
            "stack_secrets": {"analytics_db_admin_password": _dummy_test_sentinel("admin")},
        }
    )
    _write_executable(
        bin_dir / "pulumi",
        f"""#!/usr/bin/env bash
if [[ "$*" == *"stacks/network"* ]]; then
  echo '{{"stack_data": {{"pgw_public_ip": "198.51.100.10", "pgw_bastion_host_key": null}}}}'
else
  echo '{analytics_payload}'
fi
""",
    )
    _write_executable(
        bin_dir / "ssh",
        '#!/usr/bin/env bash\necho "SSH_SHOULD_NOT_BE_CALLED" >&2\nexit 99\n',
    )

    env = dict(os.environ)
    env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
    env.pop("ANALYTICS_DIRECT_CONNECT", None)
    env.pop("ANALYTICS_SSH_KEY_FILE", None)
    env.pop("ANALYTICS_SSH_KNOWN_HOSTS_FILE", None)
    env.pop("ANALYTICS_BASTION_HOST_KEY", None)
    env["DOCIA_BASTION_SSH_KEY"] = str(key_file)
    env["NO_CLIPBOARD"] = "1"
    env["PROJECT_ROOT"] = str(_REPO_ROOT)

    res = subprocess.run(
        ["bash", str(_REPO_ROOT / "scripts" / script_name), *script_args],
        capture_output=True,
        text=True,
        env=env,
    )
    assert res.returncode != 0
    assert "non pinnée (mode fail-closed : StrictHostKeyChecking=yes)" in res.stderr
    assert "ANALYTICS_SSH_KNOWN_HOSTS_FILE" in res.stderr
    assert "SSH_SHOULD_NOT_BE_CALLED" not in res.stderr


@pytest.mark.parametrize(
    ("script_name", "script_args"),
    [
        ("with_analytics_tunnel.sh", ["preview", "shared"]),
        ("dbAnalyticsConnection.sh", ["admin"]),
    ],
)
@pytest.mark.parametrize("with_known_hosts_override", [False, True])
def test_analytics_ssh_scripts_fail_fast_when_bastion_disabled_without_reading_secrets(
    tmp_path: Path,
    script_name: str,
    script_args: list[str],
    with_known_hosts_override: bool,
) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    key_file = tmp_path / "id_ed25519_docia_bastion"
    key_file.write_text("dummy-private-key-placeholder\n", encoding="utf-8")
    key_file.chmod(0o600)
    secrets_marker = tmp_path / "secrets_called"
    clipboard_marker = tmp_path / "clipboard_called"

    network_closed = json.dumps(
        {
            "stack_data": {
                "pgw_public_ip": "198.51.100.10",
                "pgw_bastion_enabled": False,
                "pgw_bastion_host_key": None,
            }
        }
    )
    _write_executable(
        bin_dir / "pulumi",
        f"""#!/usr/bin/env bash
if [[ "$*" == *"--show-secrets"* ]]; then
  touch "{secrets_marker}"
  echo "SHOW_SECRETS_SHOULD_NOT_BE_CALLED" >&2
  exit 98
fi
if [[ "$*" == *"stacks/network"* ]]; then
  echo '{network_closed}'
else
  echo '{{"stack_data": {{"analytics_db_private_host": "172.16.0.10", "analytics_db_port": 5432}}}}'
fi
""",
    )
    _write_executable(
        bin_dir / "ssh",
        '#!/usr/bin/env bash\necho "SSH_SHOULD_NOT_BE_CALLED" >&2\nexit 99\n',
    )
    for clip_bin in ("pbcopy", "wl-copy", "xclip"):
        _write_executable(
            bin_dir / clip_bin,
            f'#!/usr/bin/env bash\ntouch "{clipboard_marker}"\nexit 97\n',
        )

    env = dict(os.environ)
    env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
    env.pop("ANALYTICS_DIRECT_CONNECT", None)
    env.pop("ANALYTICS_SSH_KEY_FILE", None)
    env.pop("ANALYTICS_BASTION_HOST_KEY", None)
    env.pop("NO_CLIPBOARD", None)
    env["DOCIA_BASTION_SSH_KEY"] = str(key_file)
    env["PROJECT_ROOT"] = str(_REPO_ROOT)
    if with_known_hosts_override:
        custom_kh = tmp_path / "known_hosts"
        custom_kh.write_text(
            f"[198.51.100.10]:61000 {_SAMPLE_BASTION_HOST_KEY}\n", encoding="utf-8"
        )
        env["ANALYTICS_SSH_KNOWN_HOSTS_FILE"] = str(custom_kh)
    else:
        env.pop("ANALYTICS_SSH_KNOWN_HOSTS_FILE", None)

    res = subprocess.run(
        ["bash", str(_REPO_ROOT / "scripts" / script_name), *script_args],
        capture_output=True,
        text=True,
        env=env,
    )
    assert res.returncode != 0
    assert "pgw_bastion_enabled=false" in res.stderr
    assert "curl -4 -fsS https://ifconfig.me" in res.stderr
    assert "network:bastion_enabled true" in res.stderr
    assert "network:bastion_allowed_ips[0]" in res.stderr
    assert "make up stack=network env=staging" in res.stderr
    assert "network:bastion_enabled false" in res.stderr
    assert "config rm --stack staging network:bastion_allowed_ips" in res.stderr
    assert "git diff stacks/network/Pulumi.staging.yaml" in res.stderr
    assert "ANALYTICS_BASTION_ENV=sandbox|prod" in res.stderr
    assert "SSH_SHOULD_NOT_BE_CALLED" not in res.stderr
    assert not secrets_marker.exists()
    assert not clipboard_marker.exists()


def test_db_analytics_connection_never_reads_secrets_or_clipboard_when_host_key_missing(
    tmp_path: Path,
) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    key_file = tmp_path / "id_ed25519_docia_bastion"
    key_file.write_text("dummy-private-key-placeholder\n", encoding="utf-8")
    key_file.chmod(0o600)
    secrets_marker = tmp_path / "secrets_called"
    clipboard_marker = tmp_path / "clipboard_called"

    analytics_public = json.dumps(
        {
            "stack_data": {
                "analytics_db_private_host": "172.16.0.10",
                "analytics_db_port": 5432,
                "analytics_db_name": "docia_analytics",
                "analytics_db_admin_user": "docia_analytics_admin",
            }
        }
    )
    _write_executable(
        bin_dir / "pulumi",
        f"""#!/usr/bin/env bash
if [[ "$*" == *"--show-secrets"* ]]; then
  touch "{secrets_marker}"
  exit 98
fi
if [[ "$*" == *"stacks/network"* ]]; then
  echo '{{"stack_data": {{"pgw_public_ip": "198.51.100.10", "pgw_bastion_host_key": null}}}}'
else
  echo '{analytics_public}'
fi
""",
    )
    _write_executable(
        bin_dir / "ssh",
        '#!/usr/bin/env bash\necho "SSH_SHOULD_NOT_BE_CALLED" >&2\nexit 99\n',
    )
    for clip_bin in ("pbcopy", "wl-copy", "xclip"):
        _write_executable(
            bin_dir / clip_bin,
            f'#!/usr/bin/env bash\ntouch "{clipboard_marker}"\nexit 97\n',
        )

    env = dict(os.environ)
    env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
    env.pop("ANALYTICS_SSH_KEY_FILE", None)
    env.pop("ANALYTICS_SSH_KNOWN_HOSTS_FILE", None)
    env.pop("ANALYTICS_BASTION_HOST_KEY", None)
    env.pop("NO_CLIPBOARD", None)
    env["DOCIA_BASTION_SSH_KEY"] = str(key_file)
    env["PROJECT_ROOT"] = str(_REPO_ROOT)

    res = subprocess.run(
        ["bash", str(_REPO_ROOT / "scripts" / "dbAnalyticsConnection.sh"), "admin"],
        capture_output=True,
        text=True,
        env=env,
    )
    assert res.returncode != 0
    assert "curl -4 -fsS https://ifconfig.me" in res.stderr
    assert "network:bastion_enabled true" in res.stderr
    assert "network:bastion_enabled false" in res.stderr
    assert "config rm --stack staging network:bastion_allowed_ips" in res.stderr
    assert "SSH_SHOULD_NOT_BE_CALLED" not in res.stderr
    assert not secrets_marker.exists()
    assert not clipboard_marker.exists()
