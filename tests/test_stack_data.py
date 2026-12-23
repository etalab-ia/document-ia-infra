from __future__ import annotations

import json
import os
import re
import stat
import subprocess
import sys
import urllib.parse
from pathlib import Path
from typing import Any, cast

import pulumi
import pytest
import yaml

from data import (
    DataStackOutput,
    DataStackSecrets,
    get_data_stack_output,
    get_data_stack_secrets,
)
from data.__main__ import (
    _EVALS_PASSWORD_OVERRIDE_SPECIAL,
    _PASSWORD_OVERRIDE_SPECIAL,
    EVALS_DB_NAME,
    MAIN_DB_NAME,
    DataStackConfig,
    _extract_pg_private_port,
    _extract_redis_port,
    _validate_pem_ca_cert,
    _validate_redis_ca_cert,
    _validate_tcp_port,
    build_data_stack,
    load_data_config,
    validate_data_config,
)
from infra_lib import STACK_DATA_KEY, STACK_SECRETS_KEY, InfraContext
from network import NetworkStackOutput
from postgres_analytics import PostgresAnalyticsStackOutput
from pulumi_mocks import (
    DEFAULT_MOCK_PG_CA_CERT,
    DEFAULT_MOCK_REDIS_CA_CERT,
    DocumentIAMocks,
    get_exported_outputs,
    is_output_secret,
    resolve_output,
    run_with_pulumi_mocks,
)

_PROJECT_ID = "11111111-2222-4333-8444-555555555555"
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

# Identifiants synthétiques construits dynamiquement (zéro motif littéral Gitleaks dans le dépôt)
_TEST_APP_ID = "11111111-2222-4333-8444-555555555551"
_TEST_ACCESS_KEY = "SCW" + "TESTACCESSKEY0001"
_TEST_SECRET_KEY = "11111111-2222-4333-9444-555555555552"
_UUID_RE = re.compile(
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
)


def _data_ctx(*, env: str = "staging", project_id: str = _PROJECT_ID) -> InfraContext:
    return InfraContext(
        env=env,
        stack_name="data",
        project_id=project_id,
        region="fr-par",
        zone="fr-par-1",
    )


def _valid_cfg(
    *,
    env: str = "staging",
    is_prod: bool = False,
    **overrides: Any,
) -> DataStackConfig:
    defaults: dict[str, Any] = {
        "s3_iam_application_id": _TEST_APP_ID,
        "s3_access_key": _TEST_ACCESS_KEY,
        "s3_secret_key": _TEST_SECRET_KEY,
        "network_env": env,
        "postgres_analytics_env": "shared",
        "pg_node_type": "RDB-DEDICATED3-2C-8G" if is_prod else "DB-DEV-S",
        "pg_is_ha_cluster": is_prod,
        "pg_volume_size_in_gb": 50 if is_prod else 20,
        "pg_backup_schedule_frequency": 6 if is_prod else 24,
        "redis_node_type": "RED1-2XS" if is_prod else "RED1-micro",
        "redis_cluster_size": 2 if is_prod else 1,
    }
    defaults.update(overrides)
    return DataStackConfig(**defaults)


def _mock_network_output(*, boundary: str = "staging") -> NetworkStackOutput:
    return {
        "boundary": boundary,
        "region": "fr-par",
        "zone": "fr-par-1",
        "vpc_id": "fr-par/vpc-documentia-shared-id",
        "private_network_id": f"fr-par/pn-documentia-{boundary}-id",
        "private_subnet_cidr": "172.16.4.0/22",
        "pgw_id": f"fr-par-1/pgw-documentia-{boundary}-id",
        "pgw_network_id": f"fr-par-1/pgw-net-documentia-{boundary}-id",
        "pgw_public_ip": "198.51.100.10",
        "pgw_bastion_enabled": False,
        "pgw_bastion_host_key": None,
        "lb_reserved_ip_id": f"fr-par-1/lb-ip-documentia-{boundary}-id",
        "lb_public_ip": "203.0.113.20",
        "cockpit_loki_url": "https://logs.cockpit.fr-par.scw.cloud/loki/api/v1/push",
        "cockpit_metrics_url": "https://metrics.cockpit.fr-par.scw.cloud/api/v1/push",
    }


def _mock_pg_analytics_output() -> PostgresAnalyticsStackOutput:
    return {
        "analytics_db_private_host": "172.16.0.10",
        "analytics_db_port": 5432,
        "analytics_db_name": "docia_analytics",
        "metabase_db_user": "metabase",
        "dbt_db_user": "dbt",
        "dbt_schemas": {"dev": "dbt_dev", "prod": "dbt_prod"},
        "env_schemas": {
            "staging": {"schema_name": "data_staging", "db_user": "docia_staging_analytics"},
            "sandbox": {"schema_name": "data_sandbox", "db_user": "docia_sandbox_analytics"},
            "prod": {"schema_name": "data_prod", "db_user": "docia_prod_analytics"},
        },
    }


# ===========================================================================
# 1. Fichiers Pulumi.yaml & Pulumi.<env>.yaml
# ===========================================================================


def test_data_pulumi_yaml_structure() -> None:
    pulumi_yaml = yaml.safe_load(
        (_REPO_ROOT / "stacks" / "data" / "Pulumi.yaml").read_text(encoding="utf-8")
    )
    assert pulumi_yaml["name"] == "data"
    assert pulumi_yaml["runtime"]["name"] == "python"
    assert pulumi_yaml["runtime"]["options"]["toolchain"] == "uv"
    assert pulumi_yaml["runtime"]["options"]["virtualenv"] == "../../.venv"
    assert pulumi_yaml["runtime"]["options"]["typechecker"] == "pyright"


@pytest.mark.parametrize(
    ("env", "expected_pg_node", "expected_ha", "expected_vol", "expected_freq", "expected_redis"),
    [
        ("staging", "DB-DEV-S", False, 20, 24, ("RED1-micro", 1)),
        ("sandbox", "DB-DEV-S", False, 20, 24, ("RED1-micro", 1)),
        ("prod", "RDB-DEDICATED3-2C-8G", True, 50, 6, ("RED1-2XS", 2)),
    ],
)
def test_data_env_yaml_has_no_secrets_and_loads_cleanly(
    monkeypatch: pytest.MonkeyPatch,
    env: str,
    expected_pg_node: str,
    expected_ha: bool,
    expected_vol: int,
    expected_freq: int,
    expected_redis: tuple[str, int],
) -> None:
    yaml_path = _REPO_ROOT / "stacks" / "data" / f"Pulumi.{env}.yaml"
    raw_text = yaml_path.read_text(encoding="utf-8")
    # Zéro UUID ou clé d'accès Scaleway en clair dans les fichiers versionnés
    assert _UUID_RE.search(raw_text) is None
    assert re.search(r"SCW[A-Z0-9]{17}", raw_text) is None

    parsed = yaml.safe_load(raw_text)
    config_map: dict[str, Any] = dict(parsed["config"])
    # Toute clé sensible présente doit être chiffrée Pulumi (`secure: v1:...`)
    for secret_key in (
        "data:s3_iam_application_id",
        "data:s3_access_key",
        "data:s3_secret_key",
    ):
        if secret_key in config_map:
            secret_entry = config_map[secret_key]
            assert isinstance(secret_entry, dict)
            assert set(secret_entry.keys()) == {"secure"}
            assert isinstance(secret_entry["secure"], str)
            assert secret_entry["secure"].startswith("v1:")

    # Remplacement en mémoire par des valeurs synthétiques pour tester `load_data_config` hors-ligne
    config_map["data:s3_iam_application_id"] = _TEST_APP_ID
    config_map["data:s3_access_key"] = _TEST_ACCESS_KEY
    config_map["data:s3_secret_key"] = _TEST_SECRET_KEY
    monkeypatch.setenv("PULUMI_CONFIG", json.dumps(config_map))

    mocks = DocumentIAMocks()

    async def _check() -> None:
        is_prod = env == "prod"
        cfg = load_data_config(pulumi.Config("data"), env=env, is_prod=is_prod)
        assert cfg.network_env == env
        assert cfg.postgres_analytics_env == "shared"
        assert cfg.s3_lifecycle_expiration_days == 7
        assert cfg.s3_abort_multipart_days == 1
        assert cfg.pg_engine == "PostgreSQL-16"
        assert cfg.pg_node_type == expected_pg_node
        assert cfg.pg_is_ha_cluster is expected_ha
        assert cfg.pg_volume_type == "sbs_5k"
        assert cfg.pg_volume_size_in_gb == expected_vol
        assert cfg.pg_encryption_at_rest is True
        assert cfg.pg_backup_schedule_frequency == expected_freq
        assert cfg.pg_backup_schedule_retention == 7
        assert cfg.redis_version == "8.6.6"
        assert (cfg.redis_node_type, cfg.redis_cluster_size) == expected_redis
        assert cfg.redis_tls_enabled is True
        assert cfg.redis_maxmemory_policy == "noeviction"

        assert isinstance(cfg.s3_iam_application_id, pulumi.Output)
        assert isinstance(cfg.s3_access_key, pulumi.Output)
        assert isinstance(cfg.s3_secret_key, pulumi.Output)
        assert await is_output_secret(cfg.s3_iam_application_id) is True
        assert await is_output_secret(cfg.s3_access_key) is True
        assert await is_output_secret(cfg.s3_secret_key) is True

        validate_data_config(_data_ctx(env=env), cfg)

    run_with_pulumi_mocks(mocks, _check, project="data", stack=env)


# ===========================================================================
# 2. Garde-fous plan-time (`validate_data_config`) — Positifs & Négatifs
# ===========================================================================


@pytest.mark.parametrize(
    ("env", "is_prod"),
    [("staging", False), ("sandbox", False), ("prod", True)],
)
def test_validate_data_config_nominal(env: str, is_prod: bool) -> None:
    validate_data_config(_data_ctx(env=env), _valid_cfg(env=env, is_prod=is_prod))


@pytest.mark.parametrize(
    "node_type",
    [
        "DB-DEV-S",
        "db-dev-s",
        "DB-PRO2-XS",
        "DB-POP2-2C-8G",
        "RDB-DEDICATED3-2C-8G",
        "rdb-dedicated3-4c-16g",
    ],
)
def test_validate_data_config_accepts_scaleway_pg_node_types(node_type: str) -> None:
    validate_data_config(_data_ctx(), _valid_cfg(pg_node_type=node_type))


@pytest.mark.parametrize(
    ("bad_env", "error_fragment"),
    [
        ("shared", "env='shared'"),
        ("staging-1", "SQL-safe"),
        ("1staging", "SQL-safe"),
        ("STAGING", "SQL-safe"),
    ],
)
def test_validate_data_config_rejects_invalid_env(bad_env: str, error_fragment: str) -> None:
    with pytest.raises(ValueError, match=error_fragment):
        validate_data_config(_data_ctx(env=bad_env), _valid_cfg())


@pytest.mark.parametrize(
    ("field_name", "bad_value"),
    [
        ("s3_iam_application_id", ""),
        ("s3_iam_application_id", "00000000-0000-0000-0000-000000000000"),
        ("s3_iam_application_id", "not-a-valid-uuid-secret-value-xyz"),
        ("s3_iam_application_id", "a1b2c3d4-e5f6-0a7b-8c9d-0e1f2a3b4c5d"),  # version 0 != RFC4122
        ("s3_access_key", ""),
        ("s3_access_key", "AKIAIOSFODNN7EXAMPLE"),
        ("s3_access_key", "scw" + "lowercasekey00001"),
        ("s3_access_key", "SCWSHORT"),
        ("s3_secret_key", ""),
        ("s3_secret_key", "00000000-0000-0000-0000-000000000000"),
        ("s3_secret_key", "super-secret-non-uuid-leak-check-999"),
    ],
)
def test_validate_data_config_rejects_invalid_s3_secrets_without_leaking(
    field_name: str,
    bad_value: str,
) -> None:
    overrides: dict[str, Any] = {field_name: bad_value}
    cfg = _valid_cfg(**overrides)
    with pytest.raises(ValueError, match=field_name) as exc_info:
        validate_data_config(_data_ctx(), cfg)
    message = str(exc_info.value)
    assert "valeur masquée" in message
    if bad_value:
        assert bad_value not in message


@pytest.mark.parametrize(
    ("overrides", "error_fragment"),
    [
        ({"network_env": "bad/boundary"}, "network_env invalide"),
        ({"postgres_analytics_env": "bad/env"}, "postgres_analytics_env invalide"),
        ({"s3_lifecycle_expiration_days": 0}, "s3_lifecycle_expiration_days"),
        ({"s3_lifecycle_expiration_days": 8}, "s3_lifecycle_expiration_days"),
        ({"s3_lifecycle_expiration_days": True}, "s3_lifecycle_expiration_days"),
        ({"s3_abort_multipart_days": 0}, "s3_abort_multipart_days"),
        ({"s3_abort_multipart_days": 8}, "s3_abort_multipart_days"),
        ({"pg_engine": "PostgreSQL-15"}, "Moteur PostgreSQL invalide"),
        ({"pg_engine": "MySQL-8"}, "Moteur PostgreSQL invalide"),
        ({"pg_node_type": "DB-FREE-S"}, "Type de nœud PostgreSQL"),
        ({"pg_volume_type": "nvme"}, "Type de volume PostgreSQL"),
        ({"pg_volume_size_in_gb": 4}, "pg_volume_size_in_gb"),
        ({"pg_volume_size_in_gb": 10001}, "pg_volume_size_in_gb"),
        ({"pg_volume_size_in_gb": True}, "pg_volume_size_in_gb"),
        ({"pg_encryption_at_rest": False}, "pg_encryption_at_rest"),
        ({"pg_backup_schedule_frequency": 0}, "pg_backup_schedule_frequency"),
        ({"pg_backup_schedule_frequency": 25}, "pg_backup_schedule_frequency"),
        ({"pg_backup_schedule_retention": 0}, "pg_backup_schedule_retention"),
        ({"pg_backup_schedule_retention": 8}, "pg_backup_schedule_retention"),
        ({"pg_backup_schedule_retention": True}, "pg_backup_schedule_retention"),
        ({"redis_version": "6.2.14"}, "Version Redis invalide"),
        ({"redis_version": "7.0"}, "Version Redis invalide"),
        ({"redis_version": "latest"}, "Version Redis invalide"),
        ({"redis_node_type": "RED1-MICRO"}, "Type de nœud Redis"),
        ({"redis_node_type": "RED2-S"}, "Type de nœud Redis"),
        ({"redis_cluster_size": 0}, "redis_cluster_size invalide"),
        ({"redis_cluster_size": 3}, "redis_cluster_size invalide"),
        ({"redis_cluster_size": True}, "redis_cluster_size invalide"),
        ({"redis_tls_enabled": False}, "redis_tls_enabled"),
        ({"redis_maxmemory_policy": "allkeys-lru"}, "redis_maxmemory_policy"),
    ],
)
def test_validate_data_config_rejects_invalid_values(
    overrides: dict[str, Any],
    error_fragment: str,
) -> None:
    cfg = _valid_cfg(**overrides)
    with pytest.raises(ValueError, match=error_fragment):
        validate_data_config(_data_ctx(), cfg)


@pytest.mark.parametrize(
    ("overrides", "error_fragment"),
    [
        ({"pg_is_ha_cluster": False}, "pg_is_ha_cluster doit être True"),
        ({"pg_backup_schedule_frequency": 13}, "pg_backup_schedule_frequency"),
        ({"redis_cluster_size": 1}, "redis_cluster_size doit être égal à 2"),
    ],
)
def test_validate_data_config_prod_guardrails(
    overrides: dict[str, Any],
    error_fragment: str,
) -> None:
    cfg = _valid_cfg(env="prod", is_prod=True, **overrides)
    with pytest.raises(ValueError, match=error_fragment):
        validate_data_config(_data_ctx(env="prod"), cfg)


# ===========================================================================
# 3. Construction complète `staging` (Topologie A) — S3, PG 16, Redis 8.6.6
# ===========================================================================


def test_build_data_stack_staging_topology_a() -> None:
    mocks = DocumentIAMocks()

    async def _run() -> None:
        recorded_depends_on: dict[str, list[pulumi.Input[pulumi.Resource]]] = {}

        def _capture_depends_on(
            args: pulumi.ResourceTransformationArgs,
        ) -> pulumi.ResourceTransformationResult | None:
            deps = args.opts.depends_on
            if isinstance(deps, list):
                recorded_depends_on[args.name] = list(deps)
            return None

        pulumi.runtime.register_stack_transformation(_capture_depends_on)

        resources = build_data_stack(
            _data_ctx(env="staging"),
            _valid_cfg(env="staging", is_prod=False),
            pulumi.Output.from_input(_mock_network_output(boundary="staging")),
            pulumi.Output.from_input(_mock_pg_analytics_output()),
        )

        data_out = await resolve_output(pulumi.Output.from_input(resources["stack_data"]))
        secrets_out = await resolve_output(pulumi.Output.from_input(resources["stack_secrets"]))
        await resolve_output(resources["s3_bucket_acl"].id)
        await resolve_output(resources["s3_bucket_sse"].id)
        await resolve_output(resources["s3_bucket_policy"].id)
        await resolve_output(resources["pg_acl"].id)
        await resolve_output(resources["pg_privilege_api"].id)
        await resolve_output(resources["pg_privilege_worker"].id)
        await resolve_output(resources["pg_privilege_evals"].id)

        # 0. INVARIANT DINUM : ZERO ressource scaleway:iam/*
        iam_resources = [r for r in mocks.resources if r.type_token.startswith("scaleway:iam/")]
        assert iam_resources == []

        # 1. S3 Documents : Bucket + BucketAcl (private) + BucketPolicy (JSON exact)
        bucket = mocks.find_resource("documents-documentia-staging")
        assert bucket is not None
        assert bucket.type_token == "scaleway:object/bucket:Bucket"
        assert bucket.inputs["name"] == "documents-documentia-staging"
        assert "acl" not in bucket.inputs
        assert bucket.inputs["forceDestroy"] is False
        assert bucket.inputs["projectId"] == _PROJECT_ID
        assert bucket.inputs["region"] == "fr-par"
        assert bucket.inputs["tags"]["env"] == "staging"
        rules = bucket.inputs["lifecycleRules"]
        assert len(rules) == 1
        assert rules[0]["id"] == "expire-documents-rgpd-7d"
        assert rules[0]["enabled"] is True
        assert rules[0]["expiration"]["days"] == 7
        assert rules[0]["abortIncompleteMultipartUploadDays"] == 1

        bucket_acl = mocks.find_resource("documents-acl-documentia-staging")
        assert bucket_acl is not None
        assert bucket_acl.type_token == "scaleway:object/bucketAcl:BucketAcl"
        assert bucket_acl.inputs["acl"] == "private"
        assert bucket_acl.inputs["projectId"] == _PROJECT_ID
        assert bucket_acl.inputs["region"] == "fr-par"

        bucket_sse = mocks.find_resource("documents-sse-documentia-staging")
        assert bucket_sse is not None
        assert bucket_sse.type_token == "pulumi-python:dynamic:Resource"
        assert bucket_sse.inputs["bucket_name"] == "documents-documentia-staging"
        assert bucket_sse.inputs["region"] == "fr-par"
        assert bucket_sse.inputs["sse_algorithm"] == "AES256"
        assert bucket_sse.resource_id == "s3-sse:fr-par/documents-documentia-staging"
        assert recorded_depends_on.get("documents-sse-documentia-staging") == [
            resources["s3_bucket"],
        ]

        bucket_policy = mocks.find_resource("documents-policy-documentia-staging")
        assert bucket_policy is not None
        assert bucket_policy.type_token == "scaleway:object/bucketPolicy:BucketPolicy"
        assert bucket_policy.inputs["projectId"] == _PROJECT_ID
        assert bucket_policy.inputs["region"] == "fr-par"
        assert await is_output_secret(resources["s3_bucket_policy"].policy) is True

        # Ordonnancement explicite : BucketPolicy appliquée après BucketAcl et BucketSSE
        assert recorded_depends_on.get("documents-policy-documentia-staging") == [
            resources["s3_bucket_acl"],
            resources["s3_bucket_sse"],
        ]
        resource_names = [r.name for r in mocks.resources]
        assert resource_names.index("documents-acl-documentia-staging") < resource_names.index(
            "documents-policy-documentia-staging"
        )
        assert resource_names.index("documents-sse-documentia-staging") < resource_names.index(
            "documents-policy-documentia-staging"
        )

        raw_policy = await resolve_output(resources["s3_bucket_policy"].policy)
        policy_doc = json.loads(raw_policy)
        assert policy_doc == {
            "Version": "2023-04-17",
            "Id": "docia-staging-documents-isolation",
            "Statement": [
                {
                    "Sid": "AllowEnvAppBucketAccess",
                    "Effect": "Allow",
                    "Principal": {"SCW": [f"application_id:{_TEST_APP_ID}"]},
                    "Action": [
                        "s3:ListBucket",
                        "s3:GetObject",
                        "s3:PutObject",
                        "s3:DeleteObject",
                        "s3:AbortMultipartUpload",
                    ],
                    "Resource": [
                        "documents-documentia-staging",
                        "documents-documentia-staging/*",
                    ],
                },
                {
                    "Sid": "DenyInsecureTransport",
                    "Effect": "Deny",
                    "Principal": "*",
                    "Action": "s3:*",
                    "Resource": [
                        "documents-documentia-staging",
                        "documents-documentia-staging/*",
                    ],
                    "Condition": {"Bool": {"aws:SecureTransport": "false"}},
                },
            ],
        }
        # Zéro Deny non conditionné : seul DenyInsecureTransport (aws:SecureTransport=false)
        deny_stmts = [stmt for stmt in policy_doc["Statement"] if stmt["Effect"] == "Deny"]
        assert len(deny_stmts) == 1
        assert deny_stmts[0]["Sid"] == "DenyInsecureTransport"
        assert deny_stmts[0]["Condition"] == {"Bool": {"aws:SecureTransport": "false"}}

        # 2. Main PostgreSQL 16 (RandomPasswords URL-safe sans '#', IPAM, ACL vide, users+priv)
        expected_specials = {
            "pg-main-admin-pwd-documentia-staging": _PASSWORD_OVERRIDE_SPECIAL,
            "pg-main-api-pwd-documentia-staging": _PASSWORD_OVERRIDE_SPECIAL,
            "pg-main-worker-pwd-documentia-staging": _PASSWORD_OVERRIDE_SPECIAL,
            "pg-main-evals-pwd-documentia-staging": _EVALS_PASSWORD_OVERRIDE_SPECIAL,
            "redis-pwd-documentia-staging": _PASSWORD_OVERRIDE_SPECIAL,
        }
        for pwd_name, expected_special in expected_specials.items():
            pwd = mocks.find_resource(pwd_name)
            assert pwd is not None
            assert pwd.type_token == "random:index/randomPassword:RandomPassword"
            assert pwd.inputs["length"] == 32
            assert pwd.inputs["special"] is True
            assert "#" not in pwd.inputs["overrideSpecial"]
            assert "^" not in pwd.inputs["overrideSpecial"]
            assert pwd.inputs["overrideSpecial"] == expected_special
            assert pwd.inputs["minLower"] == 1
            assert pwd.inputs["minUpper"] == 1
            assert pwd.inputs["minNumeric"] == 1
            assert pwd.inputs["minSpecial"] == 1

        pg = mocks.find_resource("pg-main-documentia-staging")
        assert pg is not None
        assert pg.type_token == "scaleway:databases/instance:Instance"
        assert pg.inputs["engine"] == "PostgreSQL-16"
        assert pg.inputs["nodeType"] == "DB-DEV-S"
        assert pg.inputs["isHaCluster"] is False
        assert pg.inputs["volumeType"] == "sbs_5k"
        assert pg.inputs["volumeSizeInGb"] == 20
        assert pg.inputs["encryptionAtRest"] is True
        assert pg.inputs["userName"] == "docia_staging_admin"
        assert pg.inputs["privateNetwork"]["pnId"] == "fr-par/pn-documentia-staging-id"
        assert pg.inputs["privateNetwork"]["enableIpam"] is True
        assert pg.inputs["disableBackup"] is False
        assert pg.inputs["backupSameRegion"] is True
        assert pg.inputs["backupScheduleFrequency"] == 24
        assert pg.inputs["backupScheduleRetention"] == 7
        # Scaleway Managed RDB PG-16 ne supporte pas log_connections/log_disconnections
        assert "settings" not in pg.inputs

        pg_acl = mocks.find_resource("pg-main-acl-documentia-staging")
        assert pg_acl is not None
        assert pg_acl.type_token == "scaleway:databases/acl:Acl"
        assert pg_acl.inputs["aclRules"] == []

        pg_db = mocks.find_resource("pg-main-db-documentia-staging")
        assert pg_db is not None
        assert pg_db.type_token == "scaleway:databases/database:Database"
        assert pg_db.inputs["name"] == MAIN_DB_NAME

        pg_db_evals = mocks.find_resource("pg-main-db-evals-documentia-staging")
        assert pg_db_evals is not None
        assert pg_db_evals.type_token == "scaleway:databases/database:Database"
        assert pg_db_evals.inputs["name"] == EVALS_DB_NAME

        pg_users = {
            r.inputs["name"]: r for r in mocks.resources_by_type("scaleway:databases/user:User")
        }
        assert set(pg_users) == {
            "docia_staging_api",
            "docia_staging_worker",
            "docia_staging_evals",
        }
        # SEC-05 : moindre privilège strict sur tous les rôles applicatifs (is_admin=False)
        assert pg_users["docia_staging_api"].inputs["isAdmin"] is False
        assert pg_users["docia_staging_worker"].inputs["isAdmin"] is False
        assert pg_users["docia_staging_evals"].inputs["isAdmin"] is False

        pg_privs = {
            r.inputs["userName"]: r
            for r in mocks.resources_by_type("scaleway:databases/privilege:Privilege")
        }
        assert set(pg_privs) == {
            "docia_staging_api",
            "docia_staging_worker",
            "docia_staging_evals",
        }
        assert pg_privs["docia_staging_api"].inputs["databaseName"] == MAIN_DB_NAME
        assert pg_privs["docia_staging_api"].inputs["permission"] == "all"
        assert pg_privs["docia_staging_worker"].inputs["databaseName"] == MAIN_DB_NAME
        assert pg_privs["docia_staging_worker"].inputs["permission"] == "readwrite"
        assert pg_privs["docia_staging_evals"].inputs["databaseName"] == EVALS_DB_NAME
        assert pg_privs["docia_staging_evals"].inputs["permission"] == "all"

        # 3. Managed Redis 8.6.6 (100% privé, TLS, noeviction, cluster_size=1)
        redis = mocks.find_resource("redis-documentia-staging")
        assert redis is not None
        assert redis.type_token == "scaleway:redis/cluster:Cluster"
        assert redis.inputs["version"] == "8.6.6"
        assert redis.inputs["nodeType"] == "RED1-micro"
        assert redis.inputs["clusterSize"] == 1
        assert redis.inputs["userName"] == "docia_staging_redis"
        assert redis.inputs["tlsEnabled"] is True
        assert redis.inputs["settings"] == {"maxmemory-policy": "noeviction"}
        assert redis.inputs["privateNetworks"] == [{"id": "fr-par/pn-documentia-staging-id"}]
        assert "publicNetwork" not in redis.inputs
        assert "acls" not in redis.inputs

        # 4. protect=False en staging sur les ressources de données, mais protect=True
        # universel (SEC-11) sur les garde-fous sécurité (ACL/SSE/Policy S3 et ACL PG)
        for res_key in (
            "s3_bucket",
            "pg_instance",
            "pg_database",
            "pg_database_evals",
            "pg_user_evals",
            "redis_cluster",
        ):
            assert getattr(resources[res_key], "_protect", False) is False, res_key
        for protected_guardrail in (
            "s3_bucket_acl",
            "s3_bucket_sse",
            "s3_bucket_policy",
            "pg_acl",
        ):
            assert getattr(resources[protected_guardrail], "_protect", None) is True, (
                protected_guardrail
            )

        # 5. Contrats d'outputs `stack_data` (22 clés non sensibles) & `stack_secrets` (10 clés)
        assert set(data_out.keys()) == set(DataStackOutput.__annotations__)
        assert len(data_out) == 22
        assert data_out["env"] == "staging"
        assert data_out["network_boundary"] == "staging"
        assert data_out["s3_bucket_name"] == "documents-documentia-staging"
        assert data_out["s3_endpoint_url"] == "https://s3.fr-par.scw.cloud"
        assert data_out["s3_region"] == "fr-par"
        assert data_out["pg_main_private_host"] == "172.16.0.10"
        assert data_out["pg_main_port"] == 5432
        assert data_out["pg_main_db_name"] == MAIN_DB_NAME
        assert data_out["pg_main_api_user"] == "docia_staging_api"
        assert data_out["pg_main_worker_user"] == "docia_staging_worker"
        assert data_out["pg_main_evals_db_name"] == EVALS_DB_NAME
        assert data_out["pg_main_evals_user"] == "docia_staging_evals"
        assert data_out["redis_private_host"] == "172.16.4.20"
        assert data_out["redis_port"] == 6379
        assert data_out["redis_tls_enabled"] is True
        assert data_out["analytics_db_private_host"] == "172.16.0.10"
        assert data_out["analytics_db_port"] == 5432
        assert data_out["analytics_db_name"] == "docia_analytics"
        assert data_out["analytics_db_schema"] == "data_staging"
        assert data_out["analytics_db_user"] == "docia_staging_analytics"

        assert set(secrets_out.keys()) == set(DataStackSecrets.__annotations__)
        assert len(secrets_out) == 10
        assert secrets_out["s3_iam_application_id"] == _TEST_APP_ID
        assert secrets_out["s3_access_key"] == _TEST_ACCESS_KEY
        assert secrets_out["s3_secret_key"] == _TEST_SECRET_KEY
        assert secrets_out["pg_main_api_password"].startswith("mock-password-")
        assert secrets_out["pg_main_worker_password"].startswith("mock-password-")
        assert secrets_out["pg_main_evals_password"].startswith("mock-password-")
        assert secrets_out["pg_ca_certificate"] == DEFAULT_MOCK_PG_CA_CERT
        assert await is_output_secret(resources["stack_secrets"]["pg_ca_certificate"]) is True
        assert secrets_out["redis_username"] == "docia_staging_redis"
        assert secrets_out["redis_password"].startswith("mock-password-")
        assert "-----BEGIN CERTIFICATE-----" in secrets_out["redis_ca_cert"]

        # Séparation des identifiants : docia_<env>_admin n'est PAS exposé dans stack_secrets
        admin_pwd_val = await resolve_output(resources["pg_admin_password"].result)
        assert admin_pwd_val not in secrets_out.values()
        assert admin_pwd_val not in data_out.values()

        exported = get_exported_outputs()
        assert STACK_DATA_KEY in exported
        assert STACK_SECRETS_KEY in exported
        assert await is_output_secret(pulumi.Output.from_input(exported[STACK_DATA_KEY])) is False
        assert await is_output_secret(exported[STACK_SECRETS_KEY]) is True

    run_with_pulumi_mocks(mocks, _run, project="data", stack="staging")


# ===========================================================================
# 4. Production (`env="prod"`) : HA PG + Redis HA + `protect=True`
# ===========================================================================


def test_build_data_stack_prod_ha_and_protect() -> None:
    mocks = DocumentIAMocks()

    async def _run() -> None:
        resources = build_data_stack(
            _data_ctx(env="prod"),
            _valid_cfg(env="prod", is_prod=True),
            pulumi.Output.from_input(_mock_network_output(boundary="prod")),
            pulumi.Output.from_input(_mock_pg_analytics_output()),
        )
        data_out = await resolve_output(pulumi.Output.from_input(resources["stack_data"]))
        await resolve_output(resources["s3_bucket_policy"].id)
        await resolve_output(resources["pg_privilege_api"].id)
        await resolve_output(resources["pg_privilege_worker"].id)
        await resolve_output(resources["pg_privilege_evals"].id)

        pg = mocks.find_resource("pg-main-documentia-prod")
        assert pg is not None
        assert pg.inputs["nodeType"] == "RDB-DEDICATED3-2C-8G"
        assert pg.inputs["isHaCluster"] is True
        assert pg.inputs["volumeSizeInGb"] == 50
        assert pg.inputs["backupScheduleFrequency"] == 6
        assert pg.inputs["backupScheduleRetention"] == 7

        redis = mocks.find_resource("redis-documentia-prod")
        assert redis is not None
        assert redis.inputs["nodeType"] == "RED1-2XS"
        assert redis.inputs["clusterSize"] == 2

        for protected_key in (
            "s3_bucket",
            "s3_bucket_acl",
            "s3_bucket_sse",
            "s3_bucket_policy",
            "pg_admin_password",
            "pg_api_password",
            "pg_worker_password",
            "pg_evals_password",
            "pg_instance",
            "pg_acl",
            "pg_database",
            "pg_database_evals",
            "pg_user_api",
            "pg_user_worker",
            "pg_user_evals",
            "redis_password",
            "redis_cluster",
        ):
            assert getattr(resources[protected_key], "_protect", None) is True, protected_key

        # SEC-05 : moindre privilège garanti en prod également (aucun rôle applicatif admin)
        pg_users = {
            r.inputs["name"]: r for r in mocks.resources_by_type("scaleway:databases/user:User")
        }
        assert set(pg_users) == {
            "docia_prod_api",
            "docia_prod_worker",
            "docia_prod_evals",
        }
        for app_user in ("docia_prod_api", "docia_prod_worker", "docia_prod_evals"):
            assert pg_users[app_user].inputs["isAdmin"] is False, app_user

        pg_privs = {
            r.inputs["userName"]: r
            for r in mocks.resources_by_type("scaleway:databases/privilege:Privilege")
        }
        assert pg_privs["docia_prod_api"].inputs["databaseName"] == MAIN_DB_NAME
        assert pg_privs["docia_prod_api"].inputs["permission"] == "all"
        assert pg_privs["docia_prod_worker"].inputs["databaseName"] == MAIN_DB_NAME
        assert pg_privs["docia_prod_worker"].inputs["permission"] == "readwrite"
        assert pg_privs["docia_prod_evals"].inputs["databaseName"] == EVALS_DB_NAME
        assert pg_privs["docia_prod_evals"].inputs["permission"] == "all"

        assert data_out["env"] == "prod"
        assert data_out["analytics_db_schema"] == "data_prod"
        assert data_out["analytics_db_user"] == "docia_prod_analytics"

    run_with_pulumi_mocks(mocks, _run, project="data", stack="prod")


# ===========================================================================
# 5. Topologie B (`env="sandbox"`, `network_env="non-prod"`)
# ===========================================================================


def test_build_data_stack_topology_b_shared_non_prod_network() -> None:
    mocks = DocumentIAMocks()

    async def _run() -> None:
        resources = build_data_stack(
            _data_ctx(env="sandbox"),
            _valid_cfg(env="sandbox", is_prod=False, network_env="non-prod"),
            pulumi.Output.from_input(_mock_network_output(boundary="non-prod")),
            pulumi.Output.from_input(_mock_pg_analytics_output()),
        )
        data_out = await resolve_output(pulumi.Output.from_input(resources["stack_data"]))

        pg = mocks.find_resource("pg-main-documentia-sandbox")
        assert pg is not None
        assert pg.inputs["privateNetwork"]["pnId"] == "fr-par/pn-documentia-non-prod-id"

        redis = mocks.find_resource("redis-documentia-sandbox")
        assert redis is not None
        assert redis.inputs["privateNetworks"] == [{"id": "fr-par/pn-documentia-non-prod-id"}]

        # SEC-11 : protect=True universel en sandbox sur les garde-fous sécurité,
        # protect=False sur les ressources de données hors prod
        for res_key in ("s3_bucket", "pg_instance", "redis_cluster"):
            assert getattr(resources[res_key], "_protect", False) is False, res_key
        for protected_guardrail in (
            "s3_bucket_acl",
            "s3_bucket_sse",
            "s3_bucket_policy",
            "pg_acl",
        ):
            assert getattr(resources[protected_guardrail], "_protect", None) is True, (
                protected_guardrail
            )

        assert data_out["env"] == "sandbox"
        assert data_out["network_boundary"] == "non-prod"
        assert data_out["analytics_db_schema"] == "data_sandbox"
        assert data_out["analytics_db_user"] == "docia_sandbox_analytics"

    run_with_pulumi_mocks(mocks, _run, project="data", stack="sandbox")


# ===========================================================================
# 6. Extraction Outputs Privés, Fallback Redis & Cas d'Erreur Runtime
# ===========================================================================


def test_redis_private_host_falls_back_to_private_ips() -> None:
    def _redis_fallback(args: pulumi.runtime.MockResourceArgs) -> tuple[str, dict[str, Any]]:
        state = dict(args.inputs or {})
        state["privateNetworks"] = [{"id": "fr-par/pn-id", "ips": [], "port": 6380}]
        state["privateIps"] = [{"id": "fr-par-1/ip-0", "address": "10.20.30.40"}]
        state["certificate"] = DEFAULT_MOCK_REDIS_CA_CERT
        return f"fr-par-1/{args.name}-id", state

    mocks = DocumentIAMocks(
        resource_handlers={"scaleway:redis/cluster:Cluster": _redis_fallback},
    )

    async def _run() -> None:
        resources = build_data_stack(
            _data_ctx(),
            _valid_cfg(),
            pulumi.Output.from_input(_mock_network_output()),
            pulumi.Output.from_input(_mock_pg_analytics_output()),
        )
        data_out = await resolve_output(pulumi.Output.from_input(resources["stack_data"]))
        assert data_out["redis_private_host"] == "10.20.30.40"
        assert data_out["redis_port"] == 6380

    run_with_pulumi_mocks(mocks, _run, project="data", stack="staging")


def test_build_data_stack_rejects_public_pg_ip() -> None:
    def _public_pg(args: pulumi.runtime.MockResourceArgs) -> tuple[str, dict[str, Any]]:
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
        resource_handlers={"scaleway:databases/instance:Instance": _public_pg},
    )

    def _run() -> None:
        build_data_stack(
            _data_ctx(),
            _valid_cfg(),
            pulumi.Output.from_input(_mock_network_output()),
            pulumi.Output.from_input(_mock_pg_analytics_output()),
        )

    with pytest.raises(ValueError, match=r"doit être privée \(RFC 1918\)"):
        run_with_pulumi_mocks(mocks, _run, project="data", stack="staging")


def test_build_data_stack_rejects_public_redis_ip() -> None:
    def _public_redis(args: pulumi.runtime.MockResourceArgs) -> tuple[str, dict[str, Any]]:
        state = dict(args.inputs or {})
        state["privateNetworks"] = [{"id": "fr-par/pn-id", "ips": ["203.0.113.5"], "port": 6379}]
        state["privateIps"] = []
        state["certificate"] = DEFAULT_MOCK_REDIS_CA_CERT
        return f"fr-par-1/{args.name}-id", state

    mocks = DocumentIAMocks(
        resource_handlers={"scaleway:redis/cluster:Cluster": _public_redis},
    )

    def _run() -> None:
        build_data_stack(
            _data_ctx(),
            _valid_cfg(),
            pulumi.Output.from_input(_mock_network_output()),
            pulumi.Output.from_input(_mock_pg_analytics_output()),
        )

    with pytest.raises(ValueError, match=r"doit être privée \(RFC 1918\)"):
        run_with_pulumi_mocks(mocks, _run, project="data", stack="staging")


def test_build_data_stack_rejects_invalid_redis_ca_cert() -> None:
    def _no_cert_redis(args: pulumi.runtime.MockResourceArgs) -> tuple[str, dict[str, Any]]:
        state = dict(args.inputs or {})
        state["privateNetworks"] = [{"id": "fr-par/pn-id", "ips": ["172.16.4.20"], "port": 6379}]
        state["privateIps"] = [{"id": "fr-par-1/ip-0", "address": "172.16.4.20"}]
        state["certificate"] = "not-a-pem-certificate"
        return f"fr-par-1/{args.name}-id", state

    mocks = DocumentIAMocks(
        resource_handlers={"scaleway:redis/cluster:Cluster": _no_cert_redis},
    )

    def _run() -> None:
        build_data_stack(
            _data_ctx(),
            _valid_cfg(),
            pulumi.Output.from_input(_mock_network_output()),
            pulumi.Output.from_input(_mock_pg_analytics_output()),
        )

    with pytest.raises(ValueError, match="Certificat CA PEM invalide pour TLS Redis"):
        run_with_pulumi_mocks(mocks, _run, project="data", stack="staging")


def test_build_data_stack_rejects_missing_env_in_analytics_schemas() -> None:
    mocks = DocumentIAMocks()
    analytics_out = _mock_pg_analytics_output()
    analytics_out["env_schemas"] = {
        "prod": {"schema_name": "data_prod", "db_user": "docia_prod_analytics"},
    }

    def _run() -> None:
        build_data_stack(
            _data_ctx(env="staging"),
            _valid_cfg(env="staging"),
            pulumi.Output.from_input(_mock_network_output()),
            pulumi.Output.from_input(analytics_out),
        )

    with pytest.raises(ValueError, match="absent de postgres_analytics.env_schemas"):
        run_with_pulumi_mocks(mocks, _run, project="data", stack="staging")


def test_build_data_stack_rejects_invalid_secret_output_without_leaking() -> None:
    mocks = DocumentIAMocks()
    bad_key = "LEAK_TEST_INVALID_ACCESS_KEY_999"

    def _run() -> None:
        build_data_stack(
            _data_ctx(),
            _valid_cfg(s3_access_key=pulumi.Output.secret(bad_key)),
            pulumi.Output.from_input(_mock_network_output()),
            pulumi.Output.from_input(_mock_pg_analytics_output()),
        )

    with pytest.raises(ValueError, match="s3_access_key invalide") as exc_info:
        run_with_pulumi_mocks(mocks, _run, project="data", stack="staging")
    assert bad_key not in str(exc_info.value)


# ===========================================================================
# 7. Helpers StackReference (`get_data_stack_output` / `get_data_stack_secrets`)
# ===========================================================================


def test_data_stack_output_and_secrets_helpers() -> None:
    mock_data: DataStackOutput = {
        "env": "staging",
        "network_boundary": "staging",
        "s3_bucket_name": "documents-documentia-staging",
        "s3_endpoint_url": "https://s3.fr-par.scw.cloud",
        "s3_region": "fr-par",
        "pg_main_instance_id": "fr-par/pg-main-documentia-staging-id",
        "pg_main_private_host": "172.16.4.10",
        "pg_main_port": 5432,
        "pg_main_db_name": MAIN_DB_NAME,
        "pg_main_api_user": "docia_staging_api",
        "pg_main_worker_user": "docia_staging_worker",
        "pg_main_evals_db_name": EVALS_DB_NAME,
        "pg_main_evals_user": "docia_staging_evals",
        "redis_cluster_id": "fr-par-1/redis-documentia-staging-id",
        "redis_private_host": "172.16.4.20",
        "redis_port": 6379,
        "redis_tls_enabled": True,
        "analytics_db_private_host": "172.16.0.10",
        "analytics_db_port": 5432,
        "analytics_db_name": "docia_analytics",
        "analytics_db_schema": "data_staging",
        "analytics_db_user": "docia_staging_analytics",
    }
    mock_secrets: DataStackSecrets = {
        "s3_iam_application_id": _TEST_APP_ID,
        "s3_access_key": _TEST_ACCESS_KEY,
        "s3_secret_key": _TEST_SECRET_KEY,
        "pg_main_api_password": "mock-api-password",
        "pg_main_worker_password": "mock-worker-password",
        "pg_main_evals_password": "mock-evals-password",
        "pg_ca_certificate": DEFAULT_MOCK_PG_CA_CERT,
        "redis_username": "docia_staging_redis",
        "redis_password": "mock-redis-password",
        "redis_ca_cert": DEFAULT_MOCK_REDIS_CA_CERT,
    }

    mocks = DocumentIAMocks(
        stack_outputs={"organization/data/staging": mock_data},
        stack_secrets={"organization/data/staging": mock_secrets},
    )

    async def _run() -> None:
        out = await resolve_output(get_data_stack_output("staging"))
        sec_out = get_data_stack_secrets("staging")
        assert out["s3_bucket_name"] == "documents-documentia-staging"
        assert out["pg_main_api_user"] == "docia_staging_api"
        assert out["pg_main_worker_user"] == "docia_staging_worker"
        assert await is_output_secret(sec_out) is True
        sec = await resolve_output(sec_out)
        assert sec["s3_iam_application_id"] == _TEST_APP_ID
        assert sec["pg_ca_certificate"] == DEFAULT_MOCK_PG_CA_CERT
        assert sec["redis_ca_cert"] == DEFAULT_MOCK_REDIS_CA_CERT

    run_with_pulumi_mocks(mocks, _run, project="apps", stack="staging")


# ===========================================================================
# 8. Correctifs revue sécurité & qualité (SEC-01, QUAL-02, QUAL-03, QUAL-04)
# ===========================================================================


def test_data_stack_config_repr_hides_s3_secrets() -> None:
    cfg = _valid_cfg()
    rendered = repr(cfg)
    assert _TEST_APP_ID not in rendered
    assert _TEST_ACCESS_KEY not in rendered
    assert _TEST_SECRET_KEY not in rendered


def test_build_data_stack_rejects_truncated_redis_ca_cert() -> None:
    def _truncated_cert_redis(args: pulumi.runtime.MockResourceArgs) -> tuple[str, dict[str, Any]]:
        state = dict(args.inputs or {})
        state["privateNetworks"] = [{"id": "fr-par/pn-id", "ips": ["172.16.4.20"], "port": 6379}]
        state["privateIps"] = [{"id": "fr-par-1/ip-0", "address": "172.16.4.20"}]
        state["certificate"] = "-----BEGIN CERTIFICATE-----\nMIIBIjANtruncated"
        return f"fr-par-1/{args.name}-id", state

    mocks = DocumentIAMocks(
        resource_handlers={"scaleway:redis/cluster:Cluster": _truncated_cert_redis},
    )

    def _run() -> None:
        build_data_stack(
            _data_ctx(),
            _valid_cfg(),
            pulumi.Output.from_input(_mock_network_output()),
            pulumi.Output.from_input(_mock_pg_analytics_output()),
        )

    with pytest.raises(ValueError, match="Certificat CA PEM invalide pour TLS Redis"):
        run_with_pulumi_mocks(mocks, _run, project="data", stack="staging")


def test_build_data_stack_rejects_public_analytics_db_host() -> None:
    mocks = DocumentIAMocks()
    analytics_out = _mock_pg_analytics_output()
    analytics_out["analytics_db_private_host"] = "198.51.100.42"

    def _run() -> None:
        build_data_stack(
            _data_ctx(),
            _valid_cfg(),
            pulumi.Output.from_input(_mock_network_output()),
            pulumi.Output.from_input(analytics_out),
        )

    with pytest.raises(ValueError, match=r"doit être privée \(RFC 1918\)"):
        run_with_pulumi_mocks(mocks, _run, project="data", stack="staging")


@pytest.mark.parametrize("bool_port", [True, False])
def test_extract_ports_reject_bool(bool_port: bool) -> None:
    class _FakePgPrivateNet:
        port: Any = bool_port

    with pytest.raises(ValueError, match="Port TCP invalide"):
        _extract_pg_private_port(cast(Any, _FakePgPrivateNet()))

    with pytest.raises(ValueError, match="Port TCP invalide"):
        _extract_redis_port([{"port": bool_port}])


def test_build_data_stack_accepts_float_integer_analytics_port() -> None:
    mocks = DocumentIAMocks()
    analytics_out = cast(dict[str, Any], _mock_pg_analytics_output())
    analytics_out["analytics_db_port"] = 5432.0

    async def _run() -> None:
        resources = build_data_stack(
            _data_ctx(),
            _valid_cfg(),
            pulumi.Output.from_input(_mock_network_output()),
            pulumi.Output.from_input(cast(PostgresAnalyticsStackOutput, analytics_out)),
        )
        data_out = await resolve_output(pulumi.Output.from_input(resources["stack_data"]))
        assert data_out["analytics_db_port"] == 5432
        assert type(data_out["analytics_db_port"]) is int

    run_with_pulumi_mocks(mocks, _run, project="data", stack="staging")


@pytest.mark.parametrize(
    ("bad_port", "error_fragment"),
    [
        (5432.5, "Port TCP invalide"),
        ("5432", "Port TCP invalide"),
        ("abc", "Port TCP invalide"),
        (True, "Port TCP invalide"),
        (False, "Port TCP invalide"),
        (0, "Port TCP hors plage"),
        (65536, "Port TCP hors plage"),
    ],
)
def test_validate_tcp_port_rejects_non_integer_float_and_str(
    bad_port: object,
    error_fragment: str,
) -> None:
    with pytest.raises(ValueError, match=error_fragment):
        _validate_tcp_port(bad_port, "test-endpoint")


def test_password_override_special_matches_scaleway_and_rfc3986() -> None:
    scaleway_iso27001_specials = set("!@#$%^&*()_+-=[]{}|;:,.<>?")
    # RFC 3986 userinfo-safe (sans ':', '@', '/', '?', '#', '%', '[', ']', '^', '~')
    rfc3986_userinfo_safe = set("-._!$&'()*+,;=")

    special_chars = set(_PASSWORD_OVERRIDE_SPECIAL)
    assert special_chars
    assert special_chars <= scaleway_iso27001_specials
    assert special_chars <= rfc3986_userinfo_safe
    assert special_chars.isdisjoint(set("#^~:@/?%"))


def test_evals_password_override_special_matches_scaleway_and_never_percent_encodes() -> None:
    scaleway_iso27001_specials = set("!@#$%^&*()_+-=[]{}|;:,.<>?")

    evals_special_chars = set(_EVALS_PASSWORD_OVERRIDE_SPECIAL)
    assert evals_special_chars
    assert evals_special_chars <= scaleway_iso27001_specials
    quoted = urllib.parse.quote(_EVALS_PASSWORD_OVERRIDE_SPECIAL, safe="")
    assert "%" not in quoted
    assert quoted == _EVALS_PASSWORD_OVERRIDE_SPECIAL


@pytest.mark.parametrize(
    "bad_pem",
    [
        "-----END CERTIFICATE-----\nMIIBIjAN\n-----BEGIN CERTIFICATE-----",
        "-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----",
        "-----BEGIN CERTIFICATE-----\n   \n\t  \n-----END CERTIFICATE-----",
    ],
)
def test_validate_redis_ca_cert_rejects_empty_or_inverted_pem(bad_pem: str) -> None:
    with pytest.raises(ValueError, match="Certificat CA PEM invalide pour TLS Redis"):
        _validate_redis_ca_cert(bad_pem)


@pytest.mark.parametrize(
    "bad_cert",
    [
        "",
        "   ",
        "not-a-pem-certificate-SENSITIVE_LEAK_MARKER",
        "-----BEGIN CERTIFICATE-----\nMIIBIjANtruncated",
        "-----END CERTIFICATE-----\nMIIBIjAN\n-----BEGIN CERTIFICATE-----",
        "-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----",
        "-----BEGIN CERTIFICATE-----\n   \n\t  \n-----END CERTIFICATE-----",
        None,
        12345,
    ],
)
def test_validate_pem_ca_cert_rejects_invalid_pg_cert_without_leaking(bad_cert: object) -> None:
    with pytest.raises(
        ValueError, match="Certificat CA PEM invalide pour PostgreSQL Main"
    ) as exc_info:
        _validate_pem_ca_cert(bad_cert, "PostgreSQL Main")
    assert "SENSITIVE_LEAK_MARKER" not in str(exc_info.value)


@pytest.mark.parametrize(
    "bad_cert",
    [
        "",
        "not-a-pem-certificate-PG_LEAK_SENTINEL",
        "-----BEGIN CERTIFICATE-----\nMIIBIjANtruncated",
    ],
)
def test_build_data_stack_rejects_invalid_pg_ca_cert(bad_cert: str) -> None:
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
        build_data_stack(
            _data_ctx(),
            _valid_cfg(),
            pulumi.Output.from_input(_mock_network_output()),
            pulumi.Output.from_input(_mock_pg_analytics_output()),
        )

    with pytest.raises(
        ValueError, match="Certificat CA PEM invalide pour PostgreSQL Main"
    ) as exc_info:
        run_with_pulumi_mocks(mocks, _run, project="data", stack="staging")
    assert "PG_LEAK_SENTINEL" not in str(exc_info.value)


# ===========================================================================
# 9. Scripts tunnels SSH Bastion (`dbMainConnection.sh`, `redisConnection.sh`)
# ===========================================================================


def _write_executable(path: Path, content: str) -> None:
    path.write_text(content, encoding="utf-8")
    path.chmod(0o755)


def _dummy_data_sentinel(label: str) -> str:
    return f"dummy-data-{label}-value"


@pytest.mark.parametrize("script_name", ["dbMainConnection.sh", "redisConnection.sh"])
def test_data_connection_scripts_executable_and_syntax(script_name: str) -> None:
    script_path = _REPO_ROOT / "scripts" / script_name
    assert script_path.is_file()
    mode = script_path.stat().st_mode
    assert (mode & stat.S_IXUSR) != 0
    assert (mode & stat.S_IXGRP) != 0
    assert (mode & stat.S_IXOTH) != 0
    res = subprocess.run(["bash", "-n", str(script_path)], capture_output=True, text=True)
    assert res.returncode == 0, res.stderr


@pytest.mark.parametrize(
    ("cli_args", "expected_env", "expected_user", "sentinel_label"),
    [
        ([], "staging", "docia_staging_api", "pg-api"),
        (["prod", "worker"], "prod", "docia_prod_worker", "pg-worker"),
    ],
)
def test_db_main_connection_opens_tunnel_and_copies_password_without_leaking(
    tmp_path: Path,
    cli_args: list[str],
    expected_env: str,
    expected_user: str,
    sentinel_label: str,
) -> None:
    expected_secret = _dummy_data_sentinel(sentinel_label)
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    runtime_dir = tmp_path / "runtime"
    ssh_log = tmp_path / "ssh.log"
    clipboard_file = tmp_path / "clipboard.txt"
    key_file = tmp_path / "id_ed25519_docia_bastion"
    key_file.write_text("dummy-private-key-placeholder\n", encoding="utf-8")
    key_file.chmod(0o600)

    data_public_dict = {
        "network_boundary": expected_env,
        "pg_main_private_host": "172.16.4.10",
        "pg_main_port": 5432,
        "pg_main_db_name": MAIN_DB_NAME,
        "pg_main_api_user": f"docia_{expected_env}_api",
        "pg_main_worker_user": f"docia_{expected_env}_worker",
    }
    data_public = json.dumps({"stack_data": data_public_dict, "stack_secrets": "[secret]"})
    data_secret = json.dumps(
        {
            "stack_data": data_public_dict,
            "stack_secrets": {
                "pg_main_api_password": _dummy_data_sentinel("pg-api"),
                "pg_main_worker_password": _dummy_data_sentinel("pg-worker"),
            },
        }
    )

    _write_executable(
        bin_dir / "pulumi",
        f"""#!/usr/bin/env bash
if [[ "$*" == *"stacks/network"* ]]; then
  echo '{_SAMPLE_NETWORK_JSON}'
elif [[ "$*" == *"stacks/data"* ]]; then
  if [[ "$*" == *"--show-secrets"* ]]; then
    echo '{data_secret}'
  else
    echo '{data_public}'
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
    env.pop("DATA_SSH_KEY_FILE", None)
    env.pop("DATA_BASTION_ENV", None)
    env.pop("DATA_BASTION_PORT", None)
    env.pop("DATA_PG_TUNNEL_PORT", None)
    env.pop("DATA_SSH_KNOWN_HOSTS_FILE", None)
    env.pop("DATA_BASTION_HOST_KEY", None)
    env.pop("ANALYTICS_SSH_KNOWN_HOSTS_FILE", None)
    env.pop("NO_CLIPBOARD", None)
    env["DOCIA_BASTION_SSH_KEY"] = str(key_file)
    env["DOCIA_INFRA_RUNTIME_DIR"] = str(runtime_dir)
    env["PROJECT_ROOT"] = str(_REPO_ROOT)

    res = subprocess.run(
        ["bash", str(_REPO_ROOT / "scripts" / "dbMainConnection.sh"), *cli_args],
        capture_output=True,
        text=True,
        env=env,
    )
    assert res.returncode == 0, res.stderr

    ssh_calls = ssh_log.read_text(encoding="utf-8")
    assert ssh_calls.startswith("-N ")
    assert "-L 127.0.0.1:15433:172.16.4.10:5432" in ssh_calls
    assert f"-i {key_file}" in ssh_calls
    assert "-o IdentitiesOnly=yes" in ssh_calls
    assert "-o StrictHostKeyChecking=yes" in ssh_calls
    assert "accept-new" not in ssh_calls
    assert "-o UserKnownHostsFile=/tmp/docia-pg-main." in ssh_calls
    assert "-p 61000 -- bastion@198.51.100.10" in ssh_calls
    assert "ExitOnForwardFailure=yes" in ssh_calls
    assert "BatchMode=yes" in ssh_calls

    assert clipboard_file.read_text(encoding="utf-8") == expected_secret
    assert expected_secret not in res.stdout
    assert expected_secret not in res.stderr
    assert expected_secret not in ssh_calls

    assert "Host     : 127.0.0.1" in res.stdout
    assert "Port     : 15433" in res.stdout
    assert f"Database : {MAIN_DB_NAME}" in res.stdout
    assert f"User     : {expected_user}" in res.stdout
    assert "SSL Mode : require" in res.stdout
    assert (
        f'psql "host=127.0.0.1 port=15433 dbname={MAIN_DB_NAME} '
        f'user={expected_user} sslmode=require"'
    ) in res.stdout
    assert "pbcopy < /dev/null" in res.stdout


@pytest.mark.parametrize(
    ("cli_args", "error_fragment"),
    [
        (["shared"], "Environnement invalide"),
        (["dev"], "Environnement invalide"),
        (["staging", "admin"], "Rôle invalide"),
        (["staging", "api", "extra"], "Usage:"),
    ],
)
def test_db_main_connection_rejects_invalid_args(
    cli_args: list[str],
    error_fragment: str,
) -> None:
    res = subprocess.run(
        ["bash", str(_REPO_ROOT / "scripts" / "dbMainConnection.sh"), *cli_args],
        capture_output=True,
        text=True,
    )
    assert res.returncode != 0
    assert error_fragment in res.stderr


def test_db_main_connection_rejects_non_rfc1918_host(tmp_path: Path) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()

    bad_pg_payload = json.dumps(
        {
            "stack_data": {
                "network_boundary": "staging",
                "pg_main_private_host": "203.0.113.42",
                "pg_main_port": 5432,
            }
        }
    )
    _write_executable(
        bin_dir / "pulumi",
        f"""#!/usr/bin/env bash
if [[ "$*" == *"stacks/network"* ]]; then
  echo '{_SAMPLE_NETWORK_JSON}'
else
  echo '{bad_pg_payload}'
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
        ["bash", str(_REPO_ROOT / "scripts" / "dbMainConnection.sh"), "staging", "api"],
        capture_output=True,
        text=True,
        env=env,
    )
    assert res.returncode != 0
    assert "RFC 1918 requis" in res.stderr
    assert "SSH_SHOULD_NOT_BE_CALLED" not in res.stderr


def test_db_main_connection_rejects_symlink_ssh_key(tmp_path: Path) -> None:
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
    env["DATA_SSH_KEY_FILE"] = str(symlink_key)
    env["PROJECT_ROOT"] = str(_REPO_ROOT)

    res = subprocess.run(
        ["bash", str(_REPO_ROOT / "scripts" / "dbMainConnection.sh"), "staging", "api"],
        capture_output=True,
        text=True,
        env=env,
    )
    assert res.returncode != 0
    assert "Clé SSH Bastion invalide" in res.stderr
    assert "SSH_SHOULD_NOT_BE_CALLED" not in res.stderr


def test_redis_connection_opens_tunnel_writes_0600_ca_and_cleans_up(tmp_path: Path) -> None:
    expected_secret = _dummy_data_sentinel("redis-pass")
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    runtime_dir = tmp_path / "runtime"
    ssh_log = tmp_path / "ssh.log"
    ca_check_log = tmp_path / "ca_check.json"
    clipboard_file = tmp_path / "clipboard.txt"
    key_file = tmp_path / "id_ed25519_docia_bastion"
    key_file.write_text("dummy-private-key-placeholder\n", encoding="utf-8")
    key_file.chmod(0o600)

    data_public_dict = {
        "network_boundary": "staging",
        "redis_private_host": "172.16.4.20",
        "redis_port": 6379,
        "redis_tls_enabled": True,
    }
    data_public = json.dumps({"stack_data": data_public_dict, "stack_secrets": "[secret]"})
    data_secret = json.dumps(
        {
            "stack_data": data_public_dict,
            "stack_secrets": {
                "redis_username": "docia_staging_redis",
                "redis_password": expected_secret,
                "redis_ca_cert": DEFAULT_MOCK_REDIS_CA_CERT,
            },
        }
    )

    _write_executable(
        bin_dir / "pulumi",
        f"""#!/usr/bin/env bash
if [[ "$*" == *"stacks/network"* ]]; then
  echo '{_SAMPLE_NETWORK_JSON}'
elif [[ "$*" == *"stacks/data"* ]]; then
  if [[ "$*" == *"--show-secrets"* ]]; then
    cat <<'JSON'
{data_secret}
JSON
  else
    echo '{data_public}'
  fi
else
  exit 1
fi
""",
    )
    _write_executable(
        bin_dir / "ssh",
        f"""#!/usr/bin/env bash
echo "$*" >> "{ssh_log}"
"{sys.executable}" -c '
import glob, json, os, stat
paths = sorted(glob.glob("/tmp/docia-redis.*/redis-ca.pem"), key=os.path.getmtime)
assert paths, "redis-ca.pem not found"
p = paths[-1]
mode = stat.S_IMODE(os.stat(p).st_mode)
content = open(p, encoding="utf-8").read()
with open("{ca_check_log}", "w", encoding="utf-8") as f:
    json.dump({{"path": p, "mode": mode, "content": content}}, f)
'
exit 0
""",
    )
    _write_executable(
        bin_dir / "pbcopy",
        f'#!/usr/bin/env bash\ncat > "{clipboard_file}"\n',
    )

    env = dict(os.environ)
    env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
    env.pop("DATA_SSH_KEY_FILE", None)
    env.pop("DATA_BASTION_ENV", None)
    env.pop("DATA_BASTION_PORT", None)
    env.pop("DATA_REDIS_TUNNEL_PORT", None)
    env.pop("DATA_SSH_KNOWN_HOSTS_FILE", None)
    env.pop("DATA_BASTION_HOST_KEY", None)
    env.pop("ANALYTICS_SSH_KNOWN_HOSTS_FILE", None)
    env.pop("NO_CLIPBOARD", None)
    env["DOCIA_BASTION_SSH_KEY"] = str(key_file)
    env["DOCIA_INFRA_RUNTIME_DIR"] = str(runtime_dir)
    env["PROJECT_ROOT"] = str(_REPO_ROOT)

    res = subprocess.run(
        ["bash", str(_REPO_ROOT / "scripts" / "redisConnection.sh"), "staging"],
        capture_output=True,
        text=True,
        env=env,
    )
    assert res.returncode == 0, res.stderr

    ssh_calls = ssh_log.read_text(encoding="utf-8")
    assert ssh_calls.startswith("-N ")
    assert "-L 127.0.0.1:16379:172.16.4.20:6379" in ssh_calls
    assert f"-i {key_file}" in ssh_calls
    assert "-o IdentitiesOnly=yes" in ssh_calls
    assert "-o StrictHostKeyChecking=yes" in ssh_calls
    assert "accept-new" not in ssh_calls
    assert "-o UserKnownHostsFile=/tmp/docia-redis." in ssh_calls
    assert "-p 61000 -- bastion@198.51.100.10" in ssh_calls
    assert "ExitOnForwardFailure=yes" in ssh_calls
    assert "BatchMode=yes" in ssh_calls

    # Certificat CA écrit en 0600 pendant l'exécution puis nettoyé par trap EXIT
    ca_info = json.loads(ca_check_log.read_text(encoding="utf-8"))
    ca_path = Path(ca_info["path"])
    assert ca_info["mode"] == 0o600
    assert "-----BEGIN CERTIFICATE-----" in ca_info["content"]
    assert "-----END CERTIFICATE-----" in ca_info["content"]
    assert not ca_path.exists()
    assert not ca_path.parent.exists()

    # Mot de passe copié dans le presse-papiers sans fuite stdout/stderr/ssh
    assert clipboard_file.read_text(encoding="utf-8") == expected_secret
    assert expected_secret not in res.stdout
    assert expected_secret not in res.stderr
    assert expected_secret not in ssh_calls

    assert "Host      : 127.0.0.1" in res.stdout
    assert "Port      : 16379" in res.stdout
    assert "TLS       : enabled" in res.stdout
    assert f"CA Cert   : {ca_path}" in res.stdout
    assert "User      : docia_staging_redis" in res.stdout
    assert (
        f'redis-cli --tls --cacert "{ca_path}" -h 127.0.0.1 -p "16379" '
        '--user "docia_staging_redis" --askpass'
    ) in res.stdout
    assert "pbcopy < /dev/null" in res.stdout


@pytest.mark.parametrize(
    ("cli_args", "error_fragment"),
    [
        (["shared"], "Environnement invalide"),
        (["dev"], "Environnement invalide"),
        (["staging", "extra"], "Usage:"),
    ],
)
def test_redis_connection_rejects_invalid_args(
    cli_args: list[str],
    error_fragment: str,
) -> None:
    res = subprocess.run(
        ["bash", str(_REPO_ROOT / "scripts" / "redisConnection.sh"), *cli_args],
        capture_output=True,
        text=True,
    )
    assert res.returncode != 0
    assert error_fragment in res.stderr


def test_redis_connection_rejects_non_rfc1918_host(tmp_path: Path) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()

    bad_redis_payload = json.dumps(
        {
            "stack_data": {
                "network_boundary": "staging",
                "redis_private_host": "203.0.113.55",
                "redis_port": 6379,
                "redis_tls_enabled": True,
            }
        }
    )
    _write_executable(
        bin_dir / "pulumi",
        f"""#!/usr/bin/env bash
if [[ "$*" == *"stacks/network"* ]]; then
  echo '{_SAMPLE_NETWORK_JSON}'
else
  echo '{bad_redis_payload}'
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
        ["bash", str(_REPO_ROOT / "scripts" / "redisConnection.sh"), "staging"],
        capture_output=True,
        text=True,
        env=env,
    )
    assert res.returncode != 0
    assert "RFC 1918 requis" in res.stderr
    assert "SSH_SHOULD_NOT_BE_CALLED" not in res.stderr


def test_redis_connection_rejects_invalid_ca_cert(tmp_path: Path) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    key_file = tmp_path / "id_ed25519_docia_bastion"
    key_file.write_text("dummy-private-key-placeholder\n", encoding="utf-8")
    key_file.chmod(0o600)

    payload = json.dumps(
        {
            "stack_data": {
                "network_boundary": "staging",
                "redis_private_host": "172.16.4.20",
                "redis_port": 6379,
                "redis_tls_enabled": True,
            },
            "stack_secrets": {
                "redis_username": "docia_staging_redis",
                "redis_password": _dummy_data_sentinel("redis-pass"),
                "redis_ca_cert": "not-a-valid-pem",
            },
        }
    )

    _write_executable(
        bin_dir / "pulumi",
        f"""#!/usr/bin/env bash
if [[ "$*" == *"stacks/network"* ]]; then
  echo '{_SAMPLE_NETWORK_JSON}'
else
  echo '{payload}'
fi
""",
    )
    _write_executable(
        bin_dir / "ssh",
        '#!/usr/bin/env bash\necho "SSH_SHOULD_NOT_BE_CALLED" >&2\nexit 99\n',
    )

    env = dict(os.environ)
    env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
    env.pop("DATA_SSH_KEY_FILE", None)
    env["DOCIA_BASTION_SSH_KEY"] = str(key_file)
    env["NO_CLIPBOARD"] = "1"
    env["PROJECT_ROOT"] = str(_REPO_ROOT)

    res = subprocess.run(
        ["bash", str(_REPO_ROOT / "scripts" / "redisConnection.sh"), "staging"],
        capture_output=True,
        text=True,
        env=env,
    )
    assert res.returncode != 0
    assert "Certificat CA TLS Redis absent ou invalide" in res.stderr
    assert "SSH_SHOULD_NOT_BE_CALLED" not in res.stderr


@pytest.mark.parametrize(
    ("script_name", "cli_args"),
    [
        ("dbMainConnection.sh", ["staging", "api"]),
        ("redisConnection.sh", ["staging"]),
    ],
)
def test_data_connection_scripts_fail_closed_without_pinned_host_key(
    tmp_path: Path,
    script_name: str,
    cli_args: list[str],
) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    key_file = tmp_path / "id_ed25519_docia_bastion"
    key_file.write_text("dummy-private-key-placeholder\n", encoding="utf-8")
    key_file.chmod(0o600)

    data_public = json.dumps(
        {
            "stack_data": {
                "network_boundary": "staging",
                "pg_main_private_host": "172.16.4.10",
                "pg_main_port": 5432,
                "pg_main_db_name": MAIN_DB_NAME,
                "pg_main_api_user": "docia_staging_api",
                "redis_private_host": "172.16.4.20",
                "redis_port": 6379,
                "redis_tls_enabled": True,
            },
            "stack_secrets": "[secret]",
        }
    )
    data_secret = json.dumps(
        {
            "stack_data": {},
            "stack_secrets": {
                "pg_main_api_password": _dummy_data_sentinel("pg-api"),
                "redis_username": "docia_staging_redis",
                "redis_password": _dummy_data_sentinel("redis"),
                "redis_ca_cert": DEFAULT_MOCK_REDIS_CA_CERT,
            },
        }
    )
    _write_executable(
        bin_dir / "pulumi",
        f"""#!/usr/bin/env bash
if [[ "$*" == *"stacks/network"* ]]; then
  echo '{{"stack_data": {{"pgw_public_ip": "198.51.100.10", "pgw_bastion_host_key": null}}}}'
elif [[ "$*" == *"--show-secrets"* ]]; then
  cat <<'JSON'
{data_secret}
JSON
else
  echo '{data_public}'
fi
""",
    )
    _write_executable(
        bin_dir / "ssh",
        '#!/usr/bin/env bash\necho "SSH_SHOULD_NOT_BE_CALLED" >&2\nexit 99\n',
    )

    env = dict(os.environ)
    env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
    env.pop("DATA_SSH_KEY_FILE", None)
    env.pop("DATA_SSH_KNOWN_HOSTS_FILE", None)
    env.pop("DATA_BASTION_HOST_KEY", None)
    env["DOCIA_BASTION_SSH_KEY"] = str(key_file)
    env["NO_CLIPBOARD"] = "1"
    env["PROJECT_ROOT"] = str(_REPO_ROOT)

    res = subprocess.run(
        ["bash", str(_REPO_ROOT / "scripts" / script_name), *cli_args],
        capture_output=True,
        text=True,
        env=env,
    )
    assert res.returncode != 0
    assert "non pinnée (mode fail-closed : StrictHostKeyChecking=yes)" in res.stderr
    assert "DATA_SSH_KNOWN_HOSTS_FILE" in res.stderr
    assert "SSH_SHOULD_NOT_BE_CALLED" not in res.stderr


@pytest.mark.parametrize(
    ("script_name", "cli_args"),
    [
        ("dbMainConnection.sh", ["staging", "api"]),
        ("redisConnection.sh", ["staging"]),
    ],
)
@pytest.mark.parametrize(
    ("network_state", "with_known_hosts_override"),
    [
        (
            {
                "pgw_public_ip": "198.51.100.10",
                "pgw_bastion_enabled": False,
                "pgw_bastion_host_key": None,
            },
            False,
        ),
        (
            {
                "pgw_public_ip": "198.51.100.10",
                "pgw_bastion_enabled": False,
                "pgw_bastion_host_key": None,
            },
            True,
        ),
        ({"pgw_public_ip": "198.51.100.10", "pgw_bastion_host_key": None}, False),
    ],
)
def test_data_connection_scripts_fail_fast_without_reading_secrets_or_clipboard_when_bastion_closed(
    tmp_path: Path,
    script_name: str,
    cli_args: list[str],
    network_state: dict[str, Any],
    with_known_hosts_override: bool,
) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    key_file = tmp_path / "id_ed25519_docia_bastion"
    key_file.write_text("dummy-private-key-placeholder\n", encoding="utf-8")
    key_file.chmod(0o600)
    secrets_marker = tmp_path / "secrets_called"
    clipboard_marker = tmp_path / "clipboard_called"

    data_public = json.dumps(
        {
            "stack_data": {
                "network_boundary": "staging",
                "pg_main_private_host": "172.16.4.10",
                "pg_main_port": 5432,
                "pg_main_db_name": MAIN_DB_NAME,
                "pg_main_api_user": "docia_staging_api",
                "redis_private_host": "172.16.4.20",
                "redis_port": 6379,
                "redis_tls_enabled": True,
            },
            "stack_secrets": "[secret]",
        }
    )
    network_json = json.dumps({"stack_data": network_state})
    _write_executable(
        bin_dir / "pulumi",
        f"""#!/usr/bin/env bash
if [[ "$*" == *"--show-secrets"* ]]; then
  touch "{secrets_marker}"
  echo "SHOW_SECRETS_SHOULD_NOT_BE_CALLED" >&2
  exit 98
fi
if [[ "$*" == *"stacks/network"* ]]; then
  echo '{network_json}'
else
  echo '{data_public}'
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
    env.pop("DATA_SSH_KEY_FILE", None)
    env.pop("DATA_BASTION_HOST_KEY", None)
    env.pop("NO_CLIPBOARD", None)
    env["DOCIA_BASTION_SSH_KEY"] = str(key_file)
    env["PROJECT_ROOT"] = str(_REPO_ROOT)
    if with_known_hosts_override:
        custom_kh = tmp_path / "known_hosts"
        custom_kh.write_text(
            f"[198.51.100.10]:61000 {_SAMPLE_BASTION_HOST_KEY}\n", encoding="utf-8"
        )
        env["DATA_SSH_KNOWN_HOSTS_FILE"] = str(custom_kh)
    else:
        env.pop("DATA_SSH_KNOWN_HOSTS_FILE", None)

    res = subprocess.run(
        ["bash", str(_REPO_ROOT / "scripts" / script_name), *cli_args],
        capture_output=True,
        text=True,
        env=env,
    )
    assert res.returncode != 0
    assert "curl -4 -fsS https://ifconfig.me" in res.stderr
    assert "network:bastion_enabled true" in res.stderr
    assert "network:bastion_allowed_ips[0]" in res.stderr
    assert "make up stack=network env=staging" in res.stderr
    assert "network:bastion_enabled false" in res.stderr
    assert "config rm --stack staging network:bastion_allowed_ips" in res.stderr
    assert "git diff stacks/network/Pulumi.staging.yaml" in res.stderr
    assert "SSH_SHOULD_NOT_BE_CALLED" not in res.stderr
    assert not secrets_marker.exists()
    assert not clipboard_marker.exists()
