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

from data import DataStackOutput, DataStackSecrets
from infra_lib import STACK_DATA_KEY, STACK_SECRETS_KEY, InfraContext
from postgres_main import (
    PostgresMainStackOutput,
    get_postgres_main_stack_output,
)
from postgres_main.__main__ import (
    PostgresMainStackConfig,
    _resolve_required_port,
    _resolve_required_str,
    _resolve_tunnel_port,
    build_postgres_main_stack,
    load_postgres_main_config,
    validate_postgres_main_config,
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
_EXPECTED_TABLE_PRIVS = ["SELECT", "INSERT", "UPDATE", "DELETE"]
_EXPECTED_SEQUENCE_PRIVS = ["USAGE", "SELECT", "UPDATE"]


def _pg_main_ctx(*, env: str = "staging", project_id: str = _PROJECT_ID) -> InfraContext:
    return InfraContext(
        env=env,
        stack_name="postgres_main",
        project_id=project_id,
        region="fr-par",
        zone="fr-par-1",
    )


def _mock_data_output(
    *,
    env: str = "staging",
    pg_main_private_host: str = "172.16.4.10",
    pg_main_port: Any = 5432,
    pg_main_db_name: str = "document_ia",
    pg_main_api_user: str | None = None,
    pg_main_worker_user: str | None = None,
) -> DataStackOutput:
    return cast(
        DataStackOutput,
        {
            "env": env,
            "network_boundary": env,
            "s3_bucket_name": f"docia-{env}-documents",
            "s3_endpoint_url": "https://s3.fr-par.scw.cloud",
            "s3_region": "fr-par",
            "pg_main_instance_id": f"fr-par/pg-main-documentia-{env}-id",
            "pg_main_private_host": pg_main_private_host,
            "pg_main_port": pg_main_port,
            "pg_main_db_name": pg_main_db_name,
            "pg_main_api_user": (
                f"docia_{env}_api" if pg_main_api_user is None else pg_main_api_user
            ),
            "pg_main_worker_user": (
                f"docia_{env}_worker" if pg_main_worker_user is None else pg_main_worker_user
            ),
            "pg_main_evals_db_name": "document_ia_evals",
            "pg_main_evals_user": f"docia_{env}_evals",
            "redis_cluster_id": f"fr-par-1/redis-documentia-{env}-id",
            "redis_private_host": "172.16.4.20",
            "redis_port": 6379,
            "redis_tls_enabled": True,
            "analytics_db_private_host": "172.16.0.10",
            "analytics_db_port": 5432,
            "analytics_db_name": "docia_analytics",
            "analytics_db_schema": f"data_{env}",
            "analytics_db_user": f"docia_{env}_analytics",
        },
    )


def _mock_data_secrets(*, api_password: Any = "mock-pg-main-api-secret") -> DataStackSecrets:
    return cast(
        DataStackSecrets,
        {
            "s3_iam_application_id": "11111111-2222-4333-8444-555555555555",
            "s3_access_key": "SCW" + "0" * 17,
            "s3_secret_key": "mock-s3-secret",
            "pg_main_api_password": api_password,
            "pg_main_worker_password": "mock-pg-main-worker-secret",
            "pg_main_evals_password": "mock-pg-main-evals-secret",
            "pg_ca_certificate": DEFAULT_MOCK_PG_CA_CERT,
            "redis_username": "default",
            "redis_password": "mock-redis-password",
            "redis_ca_cert": "mock-ca-cert",
        },
    )


def _write_executable(path: Path, content: str) -> None:
    path.write_text(content, encoding="utf-8")
    path.chmod(0o755)


# ===========================================================================
# 1. Validation & Configuration YAML
# ===========================================================================


@pytest.mark.parametrize("env", ["staging", "sandbox", "prod"])
def test_validate_postgres_main_config_nominal(env: str) -> None:
    validate_postgres_main_config(_pg_main_ctx(env=env), PostgresMainStackConfig())
    validate_postgres_main_config(
        _pg_main_ctx(env=env),
        PostgresMainStackConfig(schema_name="app_schema_1"),
    )


def test_validate_postgres_main_config_accepts_max_length_19_env_and_dns1123() -> None:
    ctx = _pg_main_ctx(env="a" * 19)
    validate_postgres_main_config(ctx, PostgresMainStackConfig())
    longest_name = ctx.resource_name("pg-default-priv-worker-sequences")
    assert len(longest_name) <= 63


def test_validate_postgres_main_config_rejects_shared_env() -> None:
    with pytest.raises(ValueError, match="env='shared' est interdit"):
        validate_postgres_main_config(_pg_main_ctx(env="shared"), PostgresMainStackConfig())


@pytest.mark.parametrize(
    "bad_env",
    ["", "Staging", "1staging", "-staging", "staging-", "staging_1", "bad/env", "a" * 20],
)
def test_validate_postgres_main_config_rejects_invalid_env_slug(bad_env: str) -> None:
    with pytest.raises(ValueError, match="Nom d'environnement invalide"):
        validate_postgres_main_config(_pg_main_ctx(env=bad_env), PostgresMainStackConfig())


@pytest.mark.parametrize(
    "bad_schema",
    ["", "Public", "1public", "my-schema", "public; DROP TABLE x;", "a" * 64],
)
def test_validate_postgres_main_config_rejects_invalid_schema_name(bad_schema: str) -> None:
    with pytest.raises(ValueError, match="Nom de schéma SQL invalide"):
        validate_postgres_main_config(
            _pg_main_ctx(env="staging"),
            PostgresMainStackConfig(schema_name=bad_schema),
        )


def test_postgres_main_pulumi_yaml_and_env_configs(monkeypatch: pytest.MonkeyPatch) -> None:
    stack_dir = _REPO_ROOT / "stacks" / "postgres_main"
    pulumi_yaml = yaml.safe_load((stack_dir / "Pulumi.yaml").read_text(encoding="utf-8"))
    assert pulumi_yaml["name"] == "postgres_main"
    assert pulumi_yaml["runtime"]["name"] == "python"
    assert pulumi_yaml["runtime"]["options"]["toolchain"] == "uv"
    assert pulumi_yaml["runtime"]["options"]["virtualenv"] == "../../.venv"
    assert pulumi_yaml["runtime"]["options"]["typechecker"] == "pyright"

    forbidden_secret_terms = ("password", "secret", "token", "api_key", "private_key")
    for env_name in ("staging", "sandbox", "prod"):
        raw_text = (stack_dir / f"Pulumi.{env_name}.yaml").read_text(encoding="utf-8")
        lower_text = raw_text.lower()
        for term in forbidden_secret_terms:
            assert term not in lower_text, f"Secret potentiel {term!r} dans Pulumi.{env_name}.yaml"

        env_yaml = yaml.safe_load(raw_text)
        assert env_yaml["config"] == {"postgres_main:schema_name": "public"}

        monkeypatch.setenv("PULUMI_CONFIG", json.dumps(env_yaml["config"]))
        mocks = DocumentIAMocks()

        def _check(target_env: str = env_name) -> None:
            cfg = load_postgres_main_config(pulumi.Config("postgres_main"))
            assert cfg.schema_name == "public"
            validate_postgres_main_config(_pg_main_ctx(env=target_env), cfg)

        run_with_pulumi_mocks(mocks, _check, project="postgres_main", stack=env_name)


# ===========================================================================
# 2. Ressources RBAC & Modes de Connexion (Tunnel vs Direct)
# ===========================================================================


@pytest.mark.parametrize("env_name", ["staging", "sandbox", "prod"])
def test_build_postgres_main_stack_tunnel_default_and_rbac(
    monkeypatch: pytest.MonkeyPatch,
    env_name: str,
) -> None:
    monkeypatch.delenv("MAIN_DB_DIRECT_CONNECT", raising=False)
    monkeypatch.delenv("MAIN_DB_TUNNEL_PORT", raising=False)
    mocks = DocumentIAMocks()

    async def _run() -> None:
        resources = build_postgres_main_stack(
            _pg_main_ctx(env=env_name),
            PostgresMainStackConfig(),
            pulumi.Output.from_input(_mock_data_output(env=env_name)),
            pulumi.Output.secret(_mock_data_secrets()),
        )

        data_out = await resolve_output(pulumi.Output.from_input(resources["stack_data"]))
        await resolve_output(resources["pg_provider"].id)
        await resolve_output(resources["default_privileges_tables"].id)
        await resolve_output(resources["default_privileges_sequences"].id)
        await resolve_output(resources["grant_tables"].id)
        await resolve_output(resources["grant_sequences"].id)

        # 1. Provider PostgreSQL en mode tunnel par défaut (127.0.0.1:15433, max_connections=1)
        pg_prov = mocks.find_resource(f"pg-main-provider-documentia-{env_name}")
        assert pg_prov is not None
        assert pg_prov.inputs["host"] == "127.0.0.1"
        assert int(pg_prov.inputs["port"]) == 15433
        assert pg_prov.inputs["database"] == "document_ia"
        assert pg_prov.inputs["username"] == f"docia_{env_name}_api"
        assert pg_prov.inputs["sslmode"] == "require"
        assert str(pg_prov.inputs["superuser"]).lower() == "false"
        assert pg_prov.inputs["expectedVersion"] == "16.0.0"
        assert int(pg_prov.inputs["maxConnections"]) == 1

        # 2. Exactement 2 DefaultPrivileges + 2 Grant (pas de grant_schema pour "public")
        assert resources["grant_schema"] is None
        defprivs = mocks.resources_by_type("postgresql:index/defaultPrivileges:DefaultPrivileges")
        grants = mocks.resources_by_type("postgresql:index/grant:Grant")
        assert len(defprivs) == 2
        assert len(grants) == 2

        defpriv_tables = mocks.find_resource(f"pg-default-priv-worker-tables-documentia-{env_name}")
        assert defpriv_tables is not None
        assert defpriv_tables.inputs["database"] == "document_ia"
        assert defpriv_tables.inputs["schema"] == "public"
        assert defpriv_tables.inputs["owner"] == f"docia_{env_name}_api"
        assert defpriv_tables.inputs["role"] == f"docia_{env_name}_worker"
        assert defpriv_tables.inputs["objectType"] == "table"
        assert defpriv_tables.inputs["privileges"] == _EXPECTED_TABLE_PRIVS
        assert defpriv_tables.provider is not None

        defpriv_seqs = mocks.find_resource(
            f"pg-default-priv-worker-sequences-documentia-{env_name}"
        )
        assert defpriv_seqs is not None
        assert defpriv_seqs.inputs["database"] == "document_ia"
        assert defpriv_seqs.inputs["schema"] == "public"
        assert defpriv_seqs.inputs["owner"] == f"docia_{env_name}_api"
        assert defpriv_seqs.inputs["role"] == f"docia_{env_name}_worker"
        assert defpriv_seqs.inputs["objectType"] == "sequence"
        assert defpriv_seqs.inputs["privileges"] == _EXPECTED_SEQUENCE_PRIVS
        assert defpriv_seqs.provider is not None

        grant_tables = mocks.find_resource(f"pg-grant-worker-tables-documentia-{env_name}")
        assert grant_tables is not None
        assert grant_tables.inputs["database"] == "document_ia"
        assert grant_tables.inputs["schema"] == "public"
        assert grant_tables.inputs["role"] == f"docia_{env_name}_worker"
        assert grant_tables.inputs["objectType"] == "table"
        assert grant_tables.inputs["privileges"] == _EXPECTED_TABLE_PRIVS
        assert grant_tables.provider is not None

        grant_seqs = mocks.find_resource(f"pg-grant-worker-sequences-documentia-{env_name}")
        assert grant_seqs is not None
        assert grant_seqs.inputs["database"] == "document_ia"
        assert grant_seqs.inputs["schema"] == "public"
        assert grant_seqs.inputs["role"] == f"docia_{env_name}_worker"
        assert grant_seqs.inputs["objectType"] == "sequence"
        assert grant_seqs.inputs["privileges"] == _EXPECTED_SEQUENCE_PRIVS
        assert grant_seqs.provider is not None

        # 3. Outputs exportés : 100 % non sensibles, zéro stack_secrets, non contaminé en [secret]
        assert set(data_out.keys()) == set(PostgresMainStackOutput.__annotations__)
        assert data_out == {
            "env": env_name,
            "database_name": "document_ia",
            "schema_name": "public",
            "api_role": f"docia_{env_name}_api",
            "worker_role": f"docia_{env_name}_worker",
        }
        exported = get_exported_outputs()
        assert STACK_DATA_KEY in exported
        assert STACK_SECRETS_KEY not in exported
        assert await is_output_secret(pulumi.Output.from_input(exported[STACK_DATA_KEY])) is False

    run_with_pulumi_mocks(mocks, _run, project="postgres_main", stack=env_name)


def test_build_postgres_main_stack_serializes_ddl_connections(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("MAIN_DB_DIRECT_CONNECT", raising=False)
    monkeypatch.delenv("MAIN_DB_TUNNEL_PORT", raising=False)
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

        resources = build_postgres_main_stack(
            _pg_main_ctx(env="staging"),
            PostgresMainStackConfig(),
            pulumi.Output.from_input(_mock_data_output(env="staging")),
            pulumi.Output.secret(_mock_data_secrets()),
        )
        await resolve_output(resources["pg_provider"].id)
        await resolve_output(resources["grant_sequences"].id)

        pg_prov = mocks.find_resource("pg-main-provider-documentia-staging")
        assert pg_prov is not None
        assert int(pg_prov.inputs["maxConnections"]) == 1

        assert recorded_depends_on.get("pg-default-priv-worker-tables-documentia-staging") == []
        assert recorded_depends_on.get("pg-default-priv-worker-sequences-documentia-staging") == [
            resources["default_privileges_tables"]
        ]
        assert recorded_depends_on.get("pg-grant-worker-tables-documentia-staging") == [
            resources["default_privileges_sequences"]
        ]
        assert recorded_depends_on.get("pg-grant-worker-sequences-documentia-staging") == [
            resources["grant_tables"]
        ]

    run_with_pulumi_mocks(mocks, _run, project="postgres_main", stack="staging")


def test_build_postgres_main_stack_custom_schema_grants_schema_usage(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("MAIN_DB_DIRECT_CONNECT", raising=False)
    monkeypatch.delenv("MAIN_DB_TUNNEL_PORT", raising=False)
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

        resources = build_postgres_main_stack(
            _pg_main_ctx(env="staging"),
            PostgresMainStackConfig(schema_name="app_schema_1"),
            pulumi.Output.from_input(_mock_data_output(env="staging")),
            pulumi.Output.secret(_mock_data_secrets()),
        )
        assert resources["grant_schema"] is not None
        await resolve_output(resources["grant_schema"].id)
        await resolve_output(resources["grant_sequences"].id)

        grants = mocks.resources_by_type("postgresql:index/grant:Grant")
        assert len(grants) == 3

        grant_schema = mocks.find_resource("pg-grant-worker-schema-documentia-staging")
        assert grant_schema is not None
        assert grant_schema.inputs["database"] == "document_ia"
        assert grant_schema.inputs["schema"] == "app_schema_1"
        assert grant_schema.inputs["role"] == "docia_staging_worker"
        assert grant_schema.inputs["objectType"] == "schema"
        assert grant_schema.inputs["privileges"] == ["USAGE"]
        assert grant_schema.provider is not None

        assert recorded_depends_on.get("pg-grant-worker-schema-documentia-staging") == []
        assert recorded_depends_on.get("pg-default-priv-worker-tables-documentia-staging") == [
            resources["grant_schema"]
        ]
        assert recorded_depends_on.get("pg-default-priv-worker-sequences-documentia-staging") == [
            resources["default_privileges_tables"]
        ]
        assert recorded_depends_on.get("pg-grant-worker-tables-documentia-staging") == [
            resources["default_privileges_sequences"]
        ]
        assert recorded_depends_on.get("pg-grant-worker-sequences-documentia-staging") == [
            resources["grant_tables"]
        ]

    run_with_pulumi_mocks(mocks, _run, project="postgres_main", stack="staging")


def test_build_postgres_main_stack_custom_tunnel_port(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("MAIN_DB_DIRECT_CONNECT", raising=False)
    monkeypatch.setenv("MAIN_DB_TUNNEL_PORT", "25433")
    mocks = DocumentIAMocks()

    async def _run() -> None:
        resources = build_postgres_main_stack(
            _pg_main_ctx(env="staging"),
            PostgresMainStackConfig(),
            pulumi.Output.from_input(_mock_data_output(env="staging")),
            pulumi.Output.secret(_mock_data_secrets()),
        )
        await resolve_output(resources["pg_provider"].id)
        pg_prov = mocks.find_resource("pg-main-provider-documentia-staging")
        assert pg_prov is not None
        assert pg_prov.inputs["host"] == "127.0.0.1"
        assert int(pg_prov.inputs["port"]) == 25433

    run_with_pulumi_mocks(mocks, _run, project="postgres_main", stack="staging")


def test_build_postgres_main_stack_direct_connect_mode(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MAIN_DB_DIRECT_CONNECT", "1")
    mocks = DocumentIAMocks()

    async def _run() -> None:
        resources = build_postgres_main_stack(
            _pg_main_ctx(env="prod"),
            PostgresMainStackConfig(),
            pulumi.Output.from_input(
                _mock_data_output(
                    env="prod",
                    pg_main_private_host="172.16.12.15",
                    pg_main_port=5432,
                )
            ),
            pulumi.Output.secret(_mock_data_secrets()),
        )
        await resolve_output(resources["pg_provider"].id)
        pg_prov = mocks.find_resource("pg-main-provider-documentia-prod")
        assert pg_prov is not None
        assert pg_prov.inputs["host"] == "172.16.12.15"
        assert int(pg_prov.inputs["port"]) == 5432

    run_with_pulumi_mocks(mocks, _run, project="postgres_main", stack="prod")


def test_build_postgres_main_stack_accepts_protobuf_float_port(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("MAIN_DB_DIRECT_CONNECT", "1")
    mocks = DocumentIAMocks()

    async def _run() -> None:
        resources = build_postgres_main_stack(
            _pg_main_ctx(env="staging"),
            PostgresMainStackConfig(),
            pulumi.Output.from_input(_mock_data_output(env="staging", pg_main_port=5432.0)),
            pulumi.Output.secret(_mock_data_secrets()),
        )
        await resolve_output(resources["pg_provider"].id)
        pg_prov = mocks.find_resource("pg-main-provider-documentia-staging")
        assert pg_prov is not None
        assert int(pg_prov.inputs["port"]) == 5432

    run_with_pulumi_mocks(mocks, _run, project="postgres_main", stack="staging")


def test_get_postgres_main_stack_output_helper() -> None:
    expected: PostgresMainStackOutput = {
        "env": "staging",
        "database_name": "document_ia",
        "schema_name": "public",
        "api_role": "docia_staging_api",
        "worker_role": "docia_staging_worker",
    }
    mocks = DocumentIAMocks(
        stack_outputs={"organization/postgres_main/staging": expected},
    )

    async def _run() -> None:
        out = await resolve_output(get_postgres_main_stack_output("staging"))
        assert out == expected

    run_with_pulumi_mocks(mocks, _run, project="apps", stack="staging")


# ===========================================================================
# 3. Rejets fail-closed (IP non RFC 1918, ports, identifiants SQL, secrets)
# ===========================================================================


@pytest.mark.parametrize("bad_host", ["198.51.100.10", "8.8.8.8", "not-an-ip", ""])
def test_build_postgres_main_stack_rejects_invalid_or_public_host(
    monkeypatch: pytest.MonkeyPatch,
    bad_host: str,
) -> None:
    monkeypatch.delenv("MAIN_DB_DIRECT_CONNECT", raising=False)
    mocks = DocumentIAMocks()

    def _run() -> None:
        build_postgres_main_stack(
            _pg_main_ctx(env="staging"),
            PostgresMainStackConfig(),
            pulumi.Output.from_input(_mock_data_output(pg_main_private_host=bad_host)),
            pulumi.Output.secret(_mock_data_secrets()),
        )

    with pytest.raises(ValueError, match=r"IPv4|RFC 1918|absent ou vide"):
        run_with_pulumi_mocks(mocks, _run, project="postgres_main", stack="staging")


@pytest.mark.parametrize(
    ("field_name", "bad_ident"),
    [
        ("pg_main_db_name", "Document_IA"),
        ("pg_main_db_name", "document_ia; DROP TABLE x;"),
        ("pg_main_db_name", "1db"),
        ("pg_main_api_user", "docia-staging-api"),
        ("pg_main_api_user", "api; --"),
        ("pg_main_worker_user", "WorkerRole"),
        ("pg_main_worker_user", "a" * 64),
    ],
)
def test_build_postgres_main_stack_rejects_invalid_sql_identifiers(
    monkeypatch: pytest.MonkeyPatch,
    field_name: str,
    bad_ident: str,
) -> None:
    monkeypatch.delenv("MAIN_DB_DIRECT_CONNECT", raising=False)
    mocks = DocumentIAMocks()
    overrides: dict[str, Any] = {field_name: bad_ident}

    def _run() -> None:
        build_postgres_main_stack(
            _pg_main_ctx(env="staging"),
            PostgresMainStackConfig(),
            pulumi.Output.from_input(_mock_data_output(**overrides)),
            pulumi.Output.secret(_mock_data_secrets()),
        )

    with pytest.raises(ValueError, match="Identifiant SQL invalide"):
        run_with_pulumi_mocks(mocks, _run, project="postgres_main", stack="staging")


def test_build_postgres_main_stack_rejects_identical_api_and_worker_roles(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("MAIN_DB_DIRECT_CONNECT", raising=False)
    mocks = DocumentIAMocks()

    def _run() -> None:
        build_postgres_main_stack(
            _pg_main_ctx(env="staging"),
            PostgresMainStackConfig(),
            pulumi.Output.from_input(
                _mock_data_output(
                    pg_main_api_user="docia_staging_api",
                    pg_main_worker_user="docia_staging_api",
                )
            ),
            pulumi.Output.secret(_mock_data_secrets()),
        )

    with pytest.raises(
        ValueError, match="pg_main_api_user et pg_main_worker_user doivent être distincts"
    ):
        run_with_pulumi_mocks(mocks, _run, project="postgres_main", stack="staging")


@pytest.mark.parametrize("bad_port", [0, -1, 65536, 5432.5, True, False, "5432", None])
def test_resolve_required_port_rejects_invalid_values(bad_port: object) -> None:
    with pytest.raises(ValueError, match="Port 'pg_main_port' invalide"):
        _resolve_required_port({"pg_main_port": bad_port}, "pg_main_port", "DataStackOutput")


def test_build_postgres_main_stack_rejects_fractional_float_port(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("MAIN_DB_DIRECT_CONNECT", "1")
    mocks = DocumentIAMocks()

    def _run() -> None:
        build_postgres_main_stack(
            _pg_main_ctx(env="staging"),
            PostgresMainStackConfig(),
            pulumi.Output.from_input(_mock_data_output(pg_main_port=5432.5)),
            pulumi.Output.secret(_mock_data_secrets()),
        )

    with pytest.raises(ValueError, match="Port 'pg_main_port' invalide"):
        run_with_pulumi_mocks(mocks, _run, project="postgres_main", stack="staging")


def test_resolve_required_str_preserves_secret_whitespace(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    secret_with_spaces = "  padded-secret-value  "
    assert (
        _resolve_required_str(
            {"pg_main_api_password": secret_with_spaces},
            "pg_main_api_password",
            "DataStackSecrets",
            redact_value=True,
        )
        == secret_with_spaces
    )
    assert (
        _resolve_required_str(
            {"pg_main_db_name": "  document_ia  "},
            "pg_main_db_name",
            "DataStackOutput",
            redact_value=False,
        )
        == "document_ia"
    )

    monkeypatch.delenv("MAIN_DB_DIRECT_CONNECT", raising=False)
    mocks = DocumentIAMocks()

    async def _run() -> None:
        resources = build_postgres_main_stack(
            _pg_main_ctx(env="staging"),
            PostgresMainStackConfig(),
            pulumi.Output.from_input(_mock_data_output(env="staging")),
            pulumi.Output.secret(_mock_data_secrets(api_password=secret_with_spaces)),
        )
        await resolve_output(resources["pg_provider"].id)
        pg_prov = mocks.find_resource("pg-main-provider-documentia-staging")
        assert pg_prov is not None
        raw_pw = pg_prov.inputs["password"]
        pw_value = raw_pw.get("value", raw_pw) if isinstance(raw_pw, dict) else raw_pw
        assert pw_value == secret_with_spaces

    run_with_pulumi_mocks(mocks, _run, project="postgres_main", stack="staging")


@pytest.mark.parametrize("bad_password", [None, "", "   ", 123456])
def test_resolve_required_str_redacts_secret_value_on_error(bad_password: object) -> None:
    with pytest.raises(ValueError) as exc_info:
        _resolve_required_str(
            {"pg_main_api_password": bad_password},
            "pg_main_api_password",
            "DataStackSecrets",
            redact_value=True,
        )
    message = str(exc_info.value)
    assert "pg_main_api_password" in message
    assert f"type={type(bad_password).__name__}" in message
    assert "reçu :" not in message
    if bad_password not in (None, ""):
        assert str(bad_password) not in message


def test_build_postgres_main_stack_rejects_empty_api_password_without_echo(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("MAIN_DB_DIRECT_CONNECT", raising=False)
    mocks = DocumentIAMocks()

    def _run() -> None:
        build_postgres_main_stack(
            _pg_main_ctx(env="staging"),
            PostgresMainStackConfig(),
            pulumi.Output.from_input(_mock_data_output()),
            pulumi.Output.secret(_mock_data_secrets(api_password="   ")),
        )

    with pytest.raises(ValueError) as exc_info:
        run_with_pulumi_mocks(mocks, _run, project="postgres_main", stack="staging")
    assert "pg_main_api_password" in str(exc_info.value)
    assert "reçu :" not in str(exc_info.value)


@pytest.mark.parametrize("raw_port", ["abc", "0", "-1", "70000"])
def test_resolve_tunnel_port_rejects_invalid_env_values(
    monkeypatch: pytest.MonkeyPatch,
    raw_port: str,
) -> None:
    monkeypatch.setenv("MAIN_DB_TUNNEL_PORT", raw_port)
    with pytest.raises(ValueError, match=r"MAIN_DB_TUNNEL_PORT (invalide|hors plage)"):
        _resolve_tunnel_port()


# ===========================================================================
# 4. Script `scripts/with_main_db_tunnel.sh` & `Makefile`
# ===========================================================================


def test_with_main_db_tunnel_script_syntax_and_executable() -> None:
    script_path = _REPO_ROOT / "scripts" / "with_main_db_tunnel.sh"
    assert script_path.is_file()
    mode = script_path.stat().st_mode
    assert mode & stat.S_IXUSR, "scripts/with_main_db_tunnel.sh doit être exécutable"
    res = subprocess.run(["bash", "-n", str(script_path)], capture_output=True, text=True)
    assert res.returncode == 0, res.stderr


def test_with_main_db_tunnel_rejects_shared_env() -> None:
    res = subprocess.run(
        ["bash", str(_REPO_ROOT / "scripts" / "with_main_db_tunnel.sh"), "preview", "shared"],
        capture_output=True,
        text=True,
    )
    assert res.returncode != 0
    assert "shared" in res.stderr


@pytest.mark.parametrize(
    ("args", "expected_error"),
    [
        ([], "Usage:"),
        (["preview"], "Usage:"),
        (["preview", "staging", "extra"], "Usage:"),
        (["apply", "staging"], "Commande Pulumi invalide"),
        (["preview", "a" * 20], "Nom d'environnement invalide"),
    ],
)
def test_with_main_db_tunnel_rejects_invalid_command_and_arg_count(
    args: list[str],
    expected_error: str,
) -> None:
    res = subprocess.run(
        ["bash", str(_REPO_ROOT / "scripts" / "with_main_db_tunnel.sh"), *args],
        capture_output=True,
        text=True,
    )
    assert res.returncode != 0
    assert expected_error in res.stderr


def test_with_main_db_tunnel_direct_connect_bypasses_ssh(tmp_path: Path) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    pulumi_log = tmp_path / "pulumi.log"

    _write_executable(
        bin_dir / "pulumi",
        f'#!/usr/bin/env bash\necho "$*" >> "{pulumi_log}"\nexit 0\n',
    )
    _write_executable(
        bin_dir / "ssh",
        '#!/usr/bin/env bash\necho "SSH_SHOULD_NOT_BE_CALLED" >&2\nexit 99\n',
    )

    env = dict(os.environ)
    env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
    env["MAIN_DB_DIRECT_CONNECT"] = "1"
    env["PROJECT_ROOT"] = str(_REPO_ROOT)

    res = subprocess.run(
        ["bash", str(_REPO_ROOT / "scripts" / "with_main_db_tunnel.sh"), "preview", "staging"],
        capture_output=True,
        text=True,
        env=env,
    )
    assert res.returncode == 0, res.stderr
    assert "SSH_SHOULD_NOT_BE_CALLED" not in res.stderr
    lines = pulumi_log.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2
    assert "stacks/postgres_main stack select staging --create" in lines[0]
    assert "stacks/postgres_main preview --stack staging --diff" in lines[1]


def test_with_main_db_tunnel_opens_ssh_tunnel_and_exports_port(tmp_path: Path) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    runtime_dir = tmp_path / "runtime"
    ssh_log = tmp_path / "ssh.log"
    pulumi_log = tmp_path / "pulumi.log"
    key_file = tmp_path / "id_ed25519_docia_bastion"
    key_file.write_text("dummy-private-key-placeholder\n", encoding="utf-8")
    key_file.chmod(0o600)

    data_payload = json.dumps(
        {
            "stack_data": {
                "network_boundary": "staging",
                "pg_main_private_host": "172.16.4.10",
                "pg_main_port": 5432,
            }
        }
    )
    network_payload = json.dumps(
        {
            "stack_data": {
                "pgw_public_ip": "198.51.100.10",
                "pgw_bastion_host_key": _SAMPLE_BASTION_HOST_KEY,
            }
        }
    )
    _write_executable(
        bin_dir / "pulumi",
        f"""#!/usr/bin/env bash
if [[ "$*" == *"stacks/data"* ]]; then
  echo '{data_payload}'
elif [[ "$*" == *"stacks/network"* ]]; then
  echo '{network_payload}'
else
  echo "PORT=${{MAIN_DB_TUNNEL_PORT:-}} ARGS=$*" >> "{pulumi_log}"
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
    env.pop("MAIN_DB_DIRECT_CONNECT", None)
    env.pop("MAIN_DB_TUNNEL_PORT", None)
    env.pop("MAIN_DB_SSH_KEY_FILE", None)
    env.pop("MAIN_DB_SSH_KNOWN_HOSTS_FILE", None)
    env["DOCIA_BASTION_SSH_KEY"] = str(key_file)
    env["DOCIA_INFRA_RUNTIME_DIR"] = str(runtime_dir)
    env["PROJECT_ROOT"] = str(_REPO_ROOT)

    res = subprocess.run(
        ["bash", str(_REPO_ROOT / "scripts" / "with_main_db_tunnel.sh"), "up", "staging"],
        capture_output=True,
        text=True,
        env=env,
    )
    assert res.returncode == 0, res.stderr

    ssh_calls = ssh_log.read_text(encoding="utf-8")
    assert "-M -S " in ssh_calls
    assert "-L 127.0.0.1:15433:172.16.4.10:5432" in ssh_calls
    assert f"-i {key_file}" in ssh_calls
    assert "-o IdentitiesOnly=yes" in ssh_calls
    assert "-o StrictHostKeyChecking=yes" in ssh_calls
    assert "accept-new" not in ssh_calls
    assert "-o UserKnownHostsFile=/tmp/docia-main-tun." in ssh_calls
    assert "-p 61000 -- bastion@198.51.100.10" in ssh_calls

    pulumi_calls = pulumi_log.read_text(encoding="utf-8").splitlines()
    assert len(pulumi_calls) == 2
    assert pulumi_calls[0].startswith("PORT=15433 ")
    assert "stacks/postgres_main up --stack staging" in pulumi_calls[1]


def test_with_main_db_tunnel_topology_b_network_boundary_and_bastion_override(
    tmp_path: Path,
) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    runtime_dir = tmp_path / "runtime"
    network_queries_log = tmp_path / "network_queries.log"
    ssh_log = tmp_path / "ssh.log"
    key_file = tmp_path / "id_ed25519_docia_bastion"
    key_file.write_text("dummy-private-key-placeholder\n", encoding="utf-8")
    key_file.chmod(0o600)

    data_payload = json.dumps(
        {
            "stack_data": {
                "network_boundary": "non-prod",
                "pg_main_private_host": "172.16.8.10",
                "pg_main_port": 5432,
            }
        }
    )
    sandbox_net = json.dumps(
        {
            "stack_data": {
                "pgw_public_ip": "198.51.100.30",
                "pgw_bastion_host_key": _SAMPLE_BASTION_HOST_KEY,
            }
        }
    )
    non_prod_net = json.dumps(
        {
            "stack_data": {
                "pgw_public_ip": "198.51.100.20",
                "pgw_bastion_host_key": _SAMPLE_BASTION_HOST_KEY,
            }
        }
    )
    _write_executable(
        bin_dir / "pulumi",
        f"""#!/usr/bin/env bash
if [[ "$*" == *"stacks/data"* ]]; then
  echo '{data_payload}'
elif [[ "$*" == *"stacks/network"* ]]; then
  echo "$*" >> "{network_queries_log}"
  if [[ "$*" == *"--stack sandbox"* ]]; then
    echo '{sandbox_net}'
  else
    echo '{non_prod_net}'
  fi
else
  exit 0
fi
""",
    )
    _write_executable(
        bin_dir / "ssh",
        f'#!/usr/bin/env bash\necho "$*" >> "{ssh_log}"\nexit 0\n',
    )

    base_env = dict(os.environ)
    base_env["PATH"] = f"{bin_dir}:{base_env.get('PATH', '')}"
    base_env.pop("MAIN_DB_DIRECT_CONNECT", None)
    base_env.pop("MAIN_DB_BASTION_ENV", None)
    base_env.pop("MAIN_DB_SSH_KEY_FILE", None)
    base_env.pop("MAIN_DB_SSH_KNOWN_HOSTS_FILE", None)
    base_env["DOCIA_BASTION_SSH_KEY"] = str(key_file)
    base_env["DOCIA_INFRA_RUNTIME_DIR"] = str(runtime_dir)
    base_env["PROJECT_ROOT"] = str(_REPO_ROOT)

    # 1. Par défaut : résout le Bastion via network_boundary="non-prod"
    res_default = subprocess.run(
        ["bash", str(_REPO_ROOT / "scripts" / "with_main_db_tunnel.sh"), "preview", "staging"],
        capture_output=True,
        text=True,
        env=base_env,
    )
    assert res_default.returncode == 0, res_default.stderr
    assert "--stack non-prod" in network_queries_log.read_text(encoding="utf-8")
    assert "bastion@198.51.100.20" in ssh_log.read_text(encoding="utf-8")

    # 2. Surcharge explicite MAIN_DB_BASTION_ENV="sandbox"
    override_env = dict(base_env)
    override_env["MAIN_DB_BASTION_ENV"] = "sandbox"
    res_override = subprocess.run(
        ["bash", str(_REPO_ROOT / "scripts" / "with_main_db_tunnel.sh"), "preview", "staging"],
        capture_output=True,
        text=True,
        env=override_env,
    )
    assert res_override.returncode == 0, res_override.stderr
    assert "--stack sandbox" in network_queries_log.read_text(encoding="utf-8")
    assert "bastion@198.51.100.30" in ssh_log.read_text(encoding="utf-8")


def test_with_main_db_tunnel_ignores_analytics_known_hosts_env_var(tmp_path: Path) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    runtime_dir = tmp_path / "runtime"
    analytics_known_hosts = tmp_path / "analytics_should_not_be_used_known_hosts"
    ssh_log = tmp_path / "ssh.log"
    key_file = tmp_path / "id_ed25519_docia_bastion"
    key_file.write_text("dummy-private-key-placeholder\n", encoding="utf-8")
    key_file.chmod(0o600)

    data_payload = json.dumps(
        {
            "stack_data": {
                "network_boundary": "staging",
                "pg_main_private_host": "172.16.4.10",
                "pg_main_port": 5432,
            }
        }
    )
    network_payload = json.dumps(
        {
            "stack_data": {
                "pgw_public_ip": "198.51.100.10",
                "pgw_bastion_host_key": _SAMPLE_BASTION_HOST_KEY,
            }
        }
    )
    _write_executable(
        bin_dir / "pulumi",
        f"""#!/usr/bin/env bash
if [[ "$*" == *"stacks/data"* ]]; then
  echo '{data_payload}'
elif [[ "$*" == *"stacks/network"* ]]; then
  echo '{network_payload}'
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
    env.pop("MAIN_DB_DIRECT_CONNECT", None)
    env.pop("MAIN_DB_SSH_KEY_FILE", None)
    env.pop("MAIN_DB_SSH_KNOWN_HOSTS_FILE", None)
    env["ANALYTICS_SSH_KNOWN_HOSTS_FILE"] = str(analytics_known_hosts)
    env["DOCIA_BASTION_SSH_KEY"] = str(key_file)
    env["DOCIA_INFRA_RUNTIME_DIR"] = str(runtime_dir)
    env["PROJECT_ROOT"] = str(_REPO_ROOT)

    res = subprocess.run(
        ["bash", str(_REPO_ROOT / "scripts" / "with_main_db_tunnel.sh"), "preview", "staging"],
        capture_output=True,
        text=True,
        env=env,
    )
    assert res.returncode == 0, res.stderr
    ssh_calls = ssh_log.read_text(encoding="utf-8")
    assert "-o StrictHostKeyChecking=yes" in ssh_calls
    assert "-o UserKnownHostsFile=/tmp/docia-main-tun." in ssh_calls
    assert str(analytics_known_hosts) not in ssh_calls
    assert not analytics_known_hosts.exists()


@pytest.mark.parametrize("pulumi_exit_code", [0, 42])
def test_with_main_db_tunnel_cleans_up_control_socket_on_exit(
    tmp_path: Path,
    pulumi_exit_code: int,
) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    runtime_dir = tmp_path / "runtime"
    ssh_log = tmp_path / "ssh.log"
    sock_path_log = tmp_path / "sock_path.txt"
    key_file = tmp_path / "id_ed25519_docia_bastion"
    key_file.write_text("dummy-private-key-placeholder\n", encoding="utf-8")
    key_file.chmod(0o600)

    data_payload = json.dumps(
        {
            "stack_data": {
                "network_boundary": "staging",
                "pg_main_private_host": "172.16.4.10",
                "pg_main_port": 5432,
            }
        }
    )
    network_payload = json.dumps(
        {
            "stack_data": {
                "pgw_public_ip": "198.51.100.10",
                "pgw_bastion_host_key": _SAMPLE_BASTION_HOST_KEY,
            }
        }
    )
    _write_executable(
        bin_dir / "pulumi",
        f"""#!/usr/bin/env bash
if [[ "$*" == *"stacks/data"* ]]; then
  echo '{data_payload}'
elif [[ "$*" == *"stacks/network"* ]]; then
  echo '{network_payload}'
else
  exit {pulumi_exit_code}
fi
""",
    )
    # Le mock ssh crée un vrai socket Unix lors de l'ouverture (-M -S <sock>)
    # afin d'exercer la branche `[ -S "$CTL_SOCK" ]` dans `cleanup()`.
    _write_executable(
        bin_dir / "ssh",
        f"""#!/usr/bin/env bash
echo "$*" >> "{ssh_log}"
if [ "$1" = "-M" ] && [ "$2" = "-S" ]; then
  sock="$3"
  printf '%s' "$sock" > "{sock_path_log}"
  "{sys.executable}" - "$sock" <<'PY'
import socket, sys
s = socket.socket(socket.AF_UNIX)
s.bind(sys.argv[1])
s.close()
PY
fi
exit 0
""",
    )

    env = dict(os.environ)
    env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
    env.pop("MAIN_DB_DIRECT_CONNECT", None)
    env.pop("MAIN_DB_SSH_KEY_FILE", None)
    env.pop("MAIN_DB_SSH_KNOWN_HOSTS_FILE", None)
    env["DOCIA_BASTION_SSH_KEY"] = str(key_file)
    env["DOCIA_INFRA_RUNTIME_DIR"] = str(runtime_dir)
    env["PROJECT_ROOT"] = str(_REPO_ROOT)

    res = subprocess.run(
        ["bash", str(_REPO_ROOT / "scripts" / "with_main_db_tunnel.sh"), "preview", "staging"],
        capture_output=True,
        text=True,
        env=env,
    )
    assert res.returncode == pulumi_exit_code

    sock_path = Path(sock_path_log.read_text(encoding="utf-8"))
    ssh_lines = ssh_log.read_text(encoding="utf-8").splitlines()
    assert len(ssh_lines) == 2
    assert ssh_lines[1] == f"-S {sock_path} -O exit -- bastion@198.51.100.10"
    assert not sock_path.parent.exists()


def test_with_main_db_tunnel_rejects_symlink_ssh_key_and_known_hosts(tmp_path: Path) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    real_key = tmp_path / "real_key"
    real_key.write_text("dummy-private-key-placeholder\n", encoding="utf-8")
    real_key.chmod(0o600)
    symlink_key = tmp_path / "symlink_key"
    symlink_key.symlink_to(real_key)

    real_known_hosts = tmp_path / "real_known_hosts"
    real_known_hosts.write_text("", encoding="utf-8")
    symlink_known_hosts = tmp_path / "symlink_known_hosts"
    symlink_known_hosts.symlink_to(real_known_hosts)

    data_payload = json.dumps(
        {
            "stack_data": {
                "network_boundary": "staging",
                "pg_main_private_host": "172.16.4.10",
                "pg_main_port": 5432,
            }
        }
    )
    network_payload = json.dumps(
        {
            "stack_data": {
                "pgw_public_ip": "198.51.100.10",
                "pgw_bastion_host_key": _SAMPLE_BASTION_HOST_KEY,
            }
        }
    )
    _write_executable(
        bin_dir / "pulumi",
        f"""#!/usr/bin/env bash
if [[ "$*" == *"stacks/data"* ]]; then
  echo '{data_payload}'
else
  echo '{network_payload}'
fi
""",
    )
    _write_executable(
        bin_dir / "ssh",
        '#!/usr/bin/env bash\necho "SSH_SHOULD_NOT_BE_CALLED" >&2\nexit 99\n',
    )

    # 1. Rejet symlink sur MAIN_DB_SSH_KEY_FILE
    env_key = dict(os.environ)
    env_key["PATH"] = f"{bin_dir}:{env_key.get('PATH', '')}"
    env_key.pop("MAIN_DB_DIRECT_CONNECT", None)
    env_key["MAIN_DB_SSH_KEY_FILE"] = str(symlink_key)
    env_key["PROJECT_ROOT"] = str(_REPO_ROOT)

    res_key = subprocess.run(
        ["bash", str(_REPO_ROOT / "scripts" / "with_main_db_tunnel.sh"), "preview", "staging"],
        capture_output=True,
        text=True,
        env=env_key,
    )
    assert res_key.returncode != 0
    assert "Clé SSH Bastion invalide" in res_key.stderr
    assert "SSH_SHOULD_NOT_BE_CALLED" not in res_key.stderr

    # 2. Rejet symlink sur MAIN_DB_SSH_KNOWN_HOSTS_FILE
    env_kh = dict(os.environ)
    env_kh["PATH"] = f"{bin_dir}:{env_kh.get('PATH', '')}"
    env_kh.pop("MAIN_DB_DIRECT_CONNECT", None)
    env_kh.pop("MAIN_DB_SSH_KEY_FILE", None)
    env_kh["DOCIA_BASTION_SSH_KEY"] = str(real_key)
    env_kh["MAIN_DB_SSH_KNOWN_HOSTS_FILE"] = str(symlink_known_hosts)
    env_kh["PROJECT_ROOT"] = str(_REPO_ROOT)

    res_kh = subprocess.run(
        ["bash", str(_REPO_ROOT / "scripts" / "with_main_db_tunnel.sh"), "preview", "staging"],
        capture_output=True,
        text=True,
        env=env_kh,
    )
    assert res_kh.returncode != 0
    assert "Fichier known_hosts invalide (lien symbolique refusé)" in res_kh.stderr
    assert "SSH_SHOULD_NOT_BE_CALLED" not in res_kh.stderr


def test_with_main_db_tunnel_rejects_malicious_bastion_ip(tmp_path: Path) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    key_file = tmp_path / "id_ed25519_docia_bastion"
    key_file.write_text("dummy-private-key-placeholder\n", encoding="utf-8")
    key_file.chmod(0o600)

    data_payload = json.dumps(
        {
            "stack_data": {
                "network_boundary": "staging",
                "pg_main_private_host": "172.16.4.10",
                "pg_main_port": 5432,
            }
        }
    )
    bad_network_payload = json.dumps({"stack_data": {"pgw_public_ip": "-oProxyCommand=evil"}})
    _write_executable(
        bin_dir / "pulumi",
        f"""#!/usr/bin/env bash
if [[ "$*" == *"stacks/data"* ]]; then
  echo '{data_payload}'
else
  echo '{bad_network_payload}'
fi
""",
    )
    _write_executable(
        bin_dir / "ssh",
        '#!/usr/bin/env bash\necho "SSH_SHOULD_NOT_BE_CALLED" >&2\nexit 99\n',
    )

    env = dict(os.environ)
    env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
    env.pop("MAIN_DB_DIRECT_CONNECT", None)
    env.pop("MAIN_DB_SSH_KEY_FILE", None)
    env["DOCIA_BASTION_SSH_KEY"] = str(key_file)
    env["PROJECT_ROOT"] = str(_REPO_ROOT)

    res = subprocess.run(
        ["bash", str(_REPO_ROOT / "scripts" / "with_main_db_tunnel.sh"), "preview", "staging"],
        capture_output=True,
        text=True,
        env=env,
    )
    assert res.returncode != 0
    assert "Adresse IPv4 invalide" in res.stderr
    assert "SSH_SHOULD_NOT_BE_CALLED" not in res.stderr


def test_with_main_db_tunnel_rejects_non_rfc1918_host(tmp_path: Path) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()

    bad_payload = json.dumps(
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
        f"#!/usr/bin/env bash\necho '{bad_payload}'\n",
    )
    _write_executable(
        bin_dir / "ssh",
        '#!/usr/bin/env bash\necho "SSH_SHOULD_NOT_BE_CALLED" >&2\nexit 99\n',
    )

    env = dict(os.environ)
    env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
    env.pop("MAIN_DB_DIRECT_CONNECT", None)
    env["PROJECT_ROOT"] = str(_REPO_ROOT)

    res = subprocess.run(
        ["bash", str(_REPO_ROOT / "scripts" / "with_main_db_tunnel.sh"), "preview", "staging"],
        capture_output=True,
        text=True,
        env=env,
    )
    assert res.returncode != 0
    assert "RFC 1918 requis" in res.stderr
    assert "SSH_SHOULD_NOT_BE_CALLED" not in res.stderr


def test_makefile_routes_postgres_main_to_tunnel_script() -> None:
    makefile_content = (_REPO_ROOT / "Makefile").read_text(encoding="utf-8")
    assert "else ifeq ($(stack),postgres_main)" in makefile_content
    for cmd in ("preview", "up", "refresh", "destroy"):
        assert f'@bash scripts/with_main_db_tunnel.sh {cmd} "$(env)"' in makefile_content
    assert (
        "Layer 2B (par env, SSH break-glass local / MAIN_DB_DIRECT_CONNECT=1 en CI in-VPC)"
        " : stacks/postgres_main" in makefile_content
    )


def test_with_main_db_tunnel_writes_ephemeral_pinned_known_hosts_and_cleans_up(
    tmp_path: Path,
) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    kh_check_log = tmp_path / "kh_check.json"
    key_file = tmp_path / "id_ed25519_docia_bastion"
    key_file.write_text("dummy-private-key-placeholder\n", encoding="utf-8")
    key_file.chmod(0o600)

    data_payload = json.dumps(
        {
            "stack_data": {
                "network_boundary": "staging",
                "pg_main_private_host": "172.16.4.10",
                "pg_main_port": 5432,
            }
        }
    )
    network_payload = json.dumps(
        {
            "stack_data": {
                "pgw_public_ip": "198.51.100.10",
                "pgw_bastion_host_key": _SAMPLE_BASTION_HOST_KEY,
            }
        }
    )
    _write_executable(
        bin_dir / "pulumi",
        f"""#!/usr/bin/env bash
if [[ "$*" == *"stacks/data"* ]]; then
  echo '{data_payload}'
elif [[ "$*" == *"stacks/network"* ]]; then
  echo '{network_payload}'
else
  exit 0
fi
""",
    )
    _write_executable(
        bin_dir / "ssh",
        f"""#!/usr/bin/env bash
"{sys.executable}" - "$@" <<'PY'
import json, os, stat, sys
kh_path = ""
for arg in sys.argv[1:]:
    if arg.startswith("UserKnownHostsFile="):
        kh_path = arg.split("=", 1)[1]
assert kh_path, f"UserKnownHostsFile missing in {{sys.argv}}"
mode = stat.S_IMODE(os.stat(kh_path).st_mode)
content = open(kh_path, encoding="utf-8").read()
with open("{kh_check_log}", "w", encoding="utf-8") as f:
    json.dump({{"path": kh_path, "mode": mode, "content": content}}, f)
PY
exit 0
""",
    )

    env = dict(os.environ)
    env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
    env.pop("MAIN_DB_DIRECT_CONNECT", None)
    env.pop("MAIN_DB_SSH_KEY_FILE", None)
    env.pop("MAIN_DB_SSH_KNOWN_HOSTS_FILE", None)
    env.pop("MAIN_DB_BASTION_HOST_KEY", None)
    env["DOCIA_BASTION_SSH_KEY"] = str(key_file)
    env["PROJECT_ROOT"] = str(_REPO_ROOT)

    res = subprocess.run(
        ["bash", str(_REPO_ROOT / "scripts" / "with_main_db_tunnel.sh"), "preview", "staging"],
        capture_output=True,
        text=True,
        env=env,
    )
    assert res.returncode == 0, res.stderr
    info = json.loads(kh_check_log.read_text(encoding="utf-8"))
    assert info["mode"] == 0o600
    assert info["content"] == f"[198.51.100.10]:61000 {_SAMPLE_BASTION_HOST_KEY}\n"
    assert not Path(info["path"]).exists()


def test_with_main_db_tunnel_uses_existing_non_empty_known_hosts_override(tmp_path: Path) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    ssh_log = tmp_path / "ssh.log"
    key_file = tmp_path / "id_ed25519_docia_bastion"
    key_file.write_text("dummy-private-key-placeholder\n", encoding="utf-8")
    key_file.chmod(0o600)
    custom_kh = tmp_path / "custom_known_hosts"
    custom_kh.write_text(f"[198.51.100.10]:61000 {_SAMPLE_BASTION_HOST_KEY}\n", encoding="utf-8")
    custom_kh.chmod(0o600)

    data_payload = json.dumps(
        {
            "stack_data": {
                "network_boundary": "staging",
                "pg_main_private_host": "172.16.4.10",
                "pg_main_port": 5432,
            }
        }
    )
    # pgw_bastion_host_key absent dans network : le fichier pré-rempli prend le relais
    network_payload = json.dumps({"stack_data": {"pgw_public_ip": "198.51.100.10"}})
    _write_executable(
        bin_dir / "pulumi",
        f"""#!/usr/bin/env bash
if [[ "$*" == *"stacks/data"* ]]; then
  echo '{data_payload}'
elif [[ "$*" == *"stacks/network"* ]]; then
  echo '{network_payload}'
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
    env.pop("MAIN_DB_DIRECT_CONNECT", None)
    env.pop("MAIN_DB_SSH_KEY_FILE", None)
    env.pop("MAIN_DB_BASTION_HOST_KEY", None)
    env["DOCIA_BASTION_SSH_KEY"] = str(key_file)
    env["MAIN_DB_SSH_KNOWN_HOSTS_FILE"] = str(custom_kh)
    env["PROJECT_ROOT"] = str(_REPO_ROOT)

    res = subprocess.run(
        ["bash", str(_REPO_ROOT / "scripts" / "with_main_db_tunnel.sh"), "preview", "staging"],
        capture_output=True,
        text=True,
        env=env,
    )
    assert res.returncode == 0, res.stderr
    ssh_calls = ssh_log.read_text(encoding="utf-8")
    assert "-o StrictHostKeyChecking=yes" in ssh_calls
    assert f"-o UserKnownHostsFile={custom_kh}" in ssh_calls


def test_with_main_db_tunnel_fails_closed_without_pinned_key_or_known_hosts(
    tmp_path: Path,
) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    key_file = tmp_path / "id_ed25519_docia_bastion"
    key_file.write_text("dummy-private-key-placeholder\n", encoding="utf-8")
    key_file.chmod(0o600)

    data_payload = json.dumps(
        {
            "stack_data": {
                "network_boundary": "staging",
                "pg_main_private_host": "172.16.4.10",
                "pg_main_port": 5432,
            }
        }
    )
    network_payload = json.dumps(
        {"stack_data": {"pgw_public_ip": "198.51.100.10", "pgw_bastion_host_key": None}}
    )
    _write_executable(
        bin_dir / "pulumi",
        f"""#!/usr/bin/env bash
if [[ "$*" == *"stacks/data"* ]]; then
  echo '{data_payload}'
else
  echo '{network_payload}'
fi
""",
    )
    _write_executable(
        bin_dir / "ssh",
        '#!/usr/bin/env bash\necho "SSH_SHOULD_NOT_BE_CALLED" >&2\nexit 99\n',
    )

    env = dict(os.environ)
    env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
    env.pop("MAIN_DB_DIRECT_CONNECT", None)
    env.pop("MAIN_DB_SSH_KEY_FILE", None)
    env.pop("MAIN_DB_SSH_KNOWN_HOSTS_FILE", None)
    env.pop("MAIN_DB_BASTION_HOST_KEY", None)
    env["DOCIA_BASTION_SSH_KEY"] = str(key_file)
    env["PROJECT_ROOT"] = str(_REPO_ROOT)

    res = subprocess.run(
        ["bash", str(_REPO_ROOT / "scripts" / "with_main_db_tunnel.sh"), "preview", "staging"],
        capture_output=True,
        text=True,
        env=env,
    )
    assert res.returncode != 0
    assert "non pinnée (mode fail-closed : StrictHostKeyChecking=yes)" in res.stderr
    assert "make up stack=network env=staging" in res.stderr
    assert "stack_data.pgw_bastion_host_key" in res.stderr
    assert "MAIN_DB_SSH_KNOWN_HOSTS_FILE" in res.stderr
    assert "SSH_SHOULD_NOT_BE_CALLED" not in res.stderr


@pytest.mark.parametrize("case", ["missing", "empty"])
def test_with_main_db_tunnel_rejects_missing_or_empty_known_hosts_override(
    tmp_path: Path,
    case: str,
) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    key_file = tmp_path / "id_ed25519_docia_bastion"
    key_file.write_text("dummy-private-key-placeholder\n", encoding="utf-8")
    key_file.chmod(0o600)

    kh_file = tmp_path / f"{case}_known_hosts"
    if case == "empty":
        kh_file.write_text("", encoding="utf-8")

    data_payload = json.dumps(
        {
            "stack_data": {
                "network_boundary": "staging",
                "pg_main_private_host": "172.16.4.10",
                "pg_main_port": 5432,
            }
        }
    )
    network_payload = json.dumps(
        {
            "stack_data": {
                "pgw_public_ip": "198.51.100.10",
                "pgw_bastion_host_key": _SAMPLE_BASTION_HOST_KEY,
            }
        }
    )
    _write_executable(
        bin_dir / "pulumi",
        f"""#!/usr/bin/env bash
if [[ "$*" == *"stacks/data"* ]]; then
  echo '{data_payload}'
else
  echo '{network_payload}'
fi
""",
    )
    _write_executable(
        bin_dir / "ssh",
        '#!/usr/bin/env bash\necho "SSH_SHOULD_NOT_BE_CALLED" >&2\nexit 99\n',
    )

    env = dict(os.environ)
    env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
    env.pop("MAIN_DB_DIRECT_CONNECT", None)
    env.pop("MAIN_DB_SSH_KEY_FILE", None)
    env["DOCIA_BASTION_SSH_KEY"] = str(key_file)
    env["MAIN_DB_SSH_KNOWN_HOSTS_FILE"] = str(kh_file)
    env["PROJECT_ROOT"] = str(_REPO_ROOT)

    res = subprocess.run(
        ["bash", str(_REPO_ROOT / "scripts" / "with_main_db_tunnel.sh"), "preview", "staging"],
        capture_output=True,
        text=True,
        env=env,
    )
    assert res.returncode != 0
    assert "Fichier known_hosts introuvable ou vide (MAIN_DB_SSH_KNOWN_HOSTS_FILE)" in res.stderr
    assert "SSH_SHOULD_NOT_BE_CALLED" not in res.stderr
    if case == "missing":
        assert not kh_file.exists()


@pytest.mark.parametrize(
    "bad_host_key",
    [
        "ssh-dss AAAAB3NzaC1kc3MAAACBAMockWeakDsaHostKey0123456789==",
        f"[198.51.100.10]:61000 {_SAMPLE_BASTION_HOST_KEY}",
        f"{_SAMPLE_BASTION_HOST_KEY} trailing-comment",
        f"{_SAMPLE_BASTION_HOST_KEY}\n* {_SAMPLE_BASTION_HOST_KEY}",
    ],
)
def test_with_main_db_tunnel_rejects_malformed_bastion_host_key(
    tmp_path: Path,
    bad_host_key: str,
) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    key_file = tmp_path / "id_ed25519_docia_bastion"
    key_file.write_text("dummy-private-key-placeholder\n", encoding="utf-8")
    key_file.chmod(0o600)

    data_payload = json.dumps(
        {
            "stack_data": {
                "network_boundary": "staging",
                "pg_main_private_host": "172.16.4.10",
                "pg_main_port": 5432,
            }
        }
    )
    network_payload = json.dumps(
        {"stack_data": {"pgw_public_ip": "198.51.100.10", "pgw_bastion_host_key": bad_host_key}}
    )
    _write_executable(
        bin_dir / "pulumi",
        f"""#!/usr/bin/env bash
if [[ "$*" == *"stacks/data"* ]]; then
  echo '{data_payload}'
else
  echo '{network_payload}'
fi
""",
    )
    _write_executable(
        bin_dir / "ssh",
        '#!/usr/bin/env bash\necho "SSH_SHOULD_NOT_BE_CALLED" >&2\nexit 99\n',
    )

    env = dict(os.environ)
    env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
    env.pop("MAIN_DB_DIRECT_CONNECT", None)
    env.pop("MAIN_DB_SSH_KEY_FILE", None)
    env.pop("MAIN_DB_SSH_KNOWN_HOSTS_FILE", None)
    env.pop("MAIN_DB_BASTION_HOST_KEY", None)
    env["DOCIA_BASTION_SSH_KEY"] = str(key_file)
    env["PROJECT_ROOT"] = str(_REPO_ROOT)

    res = subprocess.run(
        ["bash", str(_REPO_ROOT / "scripts" / "with_main_db_tunnel.sh"), "preview", "staging"],
        capture_output=True,
        text=True,
        env=env,
    )
    assert res.returncode != 0
    assert "Clé d'hôte SSH invalide" in res.stderr
    assert "SSH_SHOULD_NOT_BE_CALLED" not in res.stderr


@pytest.mark.parametrize("with_known_hosts_override", [False, True])
def test_with_main_db_tunnel_fails_fast_when_bastion_disabled(
    tmp_path: Path,
    with_known_hosts_override: bool,
) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    key_file = tmp_path / "id_ed25519_docia_bastion"
    key_file.write_text("dummy-private-key-placeholder\n", encoding="utf-8")
    key_file.chmod(0o600)

    data_payload = json.dumps(
        {
            "stack_data": {
                "network_boundary": "staging",
                "pg_main_private_host": "172.16.4.10",
                "pg_main_port": 5432,
            }
        }
    )
    network_payload = json.dumps(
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
if [[ "$*" == *"stacks/data"* ]]; then
  echo '{data_payload}'
else
  echo '{network_payload}'
fi
""",
    )
    _write_executable(
        bin_dir / "ssh",
        '#!/usr/bin/env bash\necho "SSH_SHOULD_NOT_BE_CALLED" >&2\nexit 99\n',
    )

    env = dict(os.environ)
    env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
    env.pop("MAIN_DB_DIRECT_CONNECT", None)
    env.pop("MAIN_DB_SSH_KEY_FILE", None)
    env.pop("MAIN_DB_BASTION_HOST_KEY", None)
    env["DOCIA_BASTION_SSH_KEY"] = str(key_file)
    env["PROJECT_ROOT"] = str(_REPO_ROOT)
    if with_known_hosts_override:
        custom_kh = tmp_path / "known_hosts"
        custom_kh.write_text(
            f"[198.51.100.10]:61000 {_SAMPLE_BASTION_HOST_KEY}\n", encoding="utf-8"
        )
        env["MAIN_DB_SSH_KNOWN_HOSTS_FILE"] = str(custom_kh)
    else:
        env.pop("MAIN_DB_SSH_KNOWN_HOSTS_FILE", None)

    res = subprocess.run(
        ["bash", str(_REPO_ROOT / "scripts" / "with_main_db_tunnel.sh"), "preview", "staging"],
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
    assert "SSH_SHOULD_NOT_BE_CALLED" not in res.stderr
