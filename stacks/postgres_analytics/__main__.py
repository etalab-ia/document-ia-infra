from __future__ import annotations

import os
import re
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, TypedDict

import pulumi
import pulumi_postgresql as postgresql
import pulumi_random as random

from infra_lib import InfraContext, export_stack_data, export_stack_secrets

_STACKS_DIR = str(Path(__file__).resolve().parent.parent)
if _STACKS_DIR not in sys.path:
    sys.path.append(_STACKS_DIR)

from analytics import (  # noqa: E402
    AnalyticsStackOutput,
    AnalyticsStackSecrets,
    get_analytics_stack_output,
    get_analytics_stack_secrets,
)
from base import BaseStackOutput, get_base_stack_output  # noqa: E402
from postgres_analytics.outputs import (  # noqa: E402
    AnalyticsEnvSchemaContract,
    PostgresAnalyticsStackOutput,
    PostgresAnalyticsStackSecrets,
)

_DEFAULT_BASE_ENV = "shared"
_DEFAULT_ANALYTICS_ENV = "shared"
_DEFAULT_TUNNEL_HOST = "127.0.0.1"
_DEFAULT_TUNNEL_PORT = 15432
_DEFAULT_ENVIRONMENTS: tuple[str, ...] = ("prod", "sandbox", "staging")

_DBT_DB_USER = "dbt"
_METABASE_DB_USER = "metabase"
_DBT_DEV_SCHEMA = "dbt_dev"
_DBT_PROD_SCHEMA = "dbt_prod"

_TABLE_RW_PRIVILEGES: tuple[str, ...] = (
    "SELECT",
    "INSERT",
    "UPDATE",
    "DELETE",
    "TRUNCATE",
    "REFERENCES",
    "TRIGGER",
)
_SEQUENCE_RW_PRIVILEGES: tuple[str, ...] = ("USAGE", "SELECT", "UPDATE")

_ENV_NAME_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?$")
_SQL_IDENT_ENV_RE = re.compile(r"^[a-z][a-z0-9_]{0,20}$")
_EXPECTED_OUTPUT_KEYS: frozenset[str] = frozenset(PostgresAnalyticsStackOutput.__annotations__)
_EXPECTED_SECRET_KEYS: frozenset[str] = frozenset(PostgresAnalyticsStackSecrets.__annotations__)


@dataclass(frozen=True, slots=True)
class PostgresAnalyticsStackConfig:
    """Configuration de la stack Layer 1B `postgres_analytics` (`env=shared`)."""

    base_env: str = _DEFAULT_BASE_ENV
    analytics_env: str = _DEFAULT_ANALYTICS_ENV
    environments: Sequence[str] = _DEFAULT_ENVIRONMENTS


class PostgresAnalyticsStackResources(TypedDict):
    """Ressources Pulumi et contrats exportés par `build_postgres_analytics_stack`."""

    pg_provider: postgresql.Provider
    database: postgresql.Database
    schemas: dict[str, postgresql.Schema]
    roles: dict[str, postgresql.Role]
    grant_roles: dict[str, postgresql.GrantRole]
    grants: list[postgresql.Grant]
    default_privileges: list[postgresql.DefaultPrivileges]
    stack_data: dict[str, Any]
    stack_secrets: dict[str, Any]


def load_postgres_analytics_config(config: pulumi.Config) -> PostgresAnalyticsStackConfig:
    """Charge la configuration typée de `stacks/postgres_analytics` depuis `pulumi.Config`."""
    raw_base_env = config.get("base_env")
    base_env = _DEFAULT_BASE_ENV if raw_base_env is None else raw_base_env.strip()

    raw_analytics_env = config.get("analytics_env")
    analytics_env = (
        _DEFAULT_ANALYTICS_ENV if raw_analytics_env is None else raw_analytics_env.strip()
    )

    raw_environments = config.get_object("environments")
    environments: tuple[str, ...]
    if raw_environments is None:
        environments = _DEFAULT_ENVIRONMENTS
    else:
        if not isinstance(raw_environments, list) or not all(
            isinstance(item, str) for item in raw_environments
        ):
            raise ValueError(
                "postgres_analytics:environments doit être une liste de noms d'environnements "
                "(list[str])."
            )
        environments = tuple(sorted(item.strip() for item in raw_environments))

    return PostgresAnalyticsStackConfig(
        base_env=base_env,
        analytics_env=analytics_env,
        environments=environments,
    )


def validate_postgres_analytics_config(
    ctx: InfraContext,
    cfg: PostgresAnalyticsStackConfig,
) -> tuple[str, ...]:
    """Valide les garde-fous plan-time de `stacks/postgres_analytics` et retourne les envs triés."""
    if ctx.env != "shared":
        raise ValueError(
            "La stack Layer 1B `postgres_analytics` est un singleton devant être déployé avec "
            f"env='shared' (reçu : {ctx.env!r})."
        )

    if not _ENV_NAME_RE.fullmatch(cfg.base_env):
        raise ValueError(
            f"Nom d'environnement base_env invalide : {cfg.base_env!r} "
            "(attendu : slug minuscule [a-z0-9-], 1 à 32 caractères)."
        )

    if not _ENV_NAME_RE.fullmatch(cfg.analytics_env):
        raise ValueError(
            f"Nom d'environnement analytics_env invalide : {cfg.analytics_env!r} "
            "(attendu : slug minuscule [a-z0-9-], 1 à 32 caractères)."
        )

    if isinstance(cfg.environments, str) or not cfg.environments:
        raise ValueError("environments doit être une séquence non vide de noms d'environnements.")

    normalized_envs: list[str] = []
    for env_name in cfg.environments:
        if not isinstance(env_name, str) or not _SQL_IDENT_ENV_RE.fullmatch(env_name):
            raise ValueError(
                f"Nom d'environnement SQL invalide dans environments : {env_name!r} "
                "(attendu : identifiant minuscule [a-z][a-z0-9_]*)."
            )
        normalized_envs.append(env_name)

    deduped_sorted = tuple(sorted(set(normalized_envs)))
    if len(deduped_sorted) != len(normalized_envs):
        raise ValueError(f"Doublon détecté dans environments : {list(cfg.environments)!r}.")
    return deduped_sorted


def _resolve_required_str(
    mapping: Mapping[str, object],
    key: str,
    source_name: str,
    *,
    redact_value: bool = False,
) -> str:
    """Résout un champ chaîne non vide depuis un output de stack amont."""
    value = mapping.get(key)
    if not isinstance(value, str) or not value.strip():
        detail = f"type={type(value).__name__}" if redact_value else f"reçu : {value!r}"
        raise ValueError(f"Champ {key!r} absent ou vide dans {source_name} ({detail}).")
    return value


def _resolve_required_port(mapping: Mapping[str, object], key: str, source_name: str) -> int:
    """Résout un port TCP valide depuis un output de stack amont."""
    value = mapping.get(key)
    if isinstance(value, bool):
        raise ValueError(f"Port {key!r} invalide dans {source_name} (reçu : {value!r}).")
    if isinstance(value, int):
        port = value
    elif isinstance(value, float) and value.is_integer():
        port = int(value)
    else:
        raise ValueError(f"Port {key!r} invalide dans {source_name} (reçu : {value!r}).")
    if port < 1 or port > 65535:
        raise ValueError(f"Port {key!r} invalide dans {source_name} (reçu : {value!r}).")
    return port


def _resolve_tunnel_port() -> int:
    """Lit et valide le port local du tunnel SSH depuis `ANALYTICS_TUNNEL_PORT`."""
    raw_port = os.environ.get("ANALYTICS_TUNNEL_PORT", str(_DEFAULT_TUNNEL_PORT)).strip()
    try:
        port = int(raw_port)
    except ValueError as exc:
        raise ValueError(
            f"ANALYTICS_TUNNEL_PORT invalide : {raw_port!r} (entier 1..65535 attendu)."
        ) from exc
    if port < 1 or port > 65535:
        raise ValueError(f"ANALYTICS_TUNNEL_PORT hors plage : {port!r} (entier 1..65535 attendu).")
    return port


def _validate_pg_ca_cert(raw_cert: object) -> str:
    """Valide que le certificat CA PostgreSQL analytics est un bloc PEM complet non vide."""
    begin_marker = "-----BEGIN CERTIFICATE-----"
    end_marker = "-----END CERTIFICATE-----"
    if not isinstance(raw_cert, str):
        raise ValueError(
            "Certificat CA PostgreSQL analytics absent ou invalide dans AnalyticsStackSecrets "
            f"(attendu un bloc PEM complet {begin_marker!r} ... {end_marker!r}, valeur masquée)."
        )
    begin_idx = raw_cert.find(begin_marker)
    end_idx = raw_cert.find(end_marker)
    if begin_idx == -1 or end_idx == -1 or begin_idx >= end_idx:
        raise ValueError(
            "Certificat CA PostgreSQL analytics absent ou invalide dans AnalyticsStackSecrets "
            f"(attendu un bloc PEM complet {begin_marker!r} ... {end_marker!r}, valeur masquée)."
        )
    body = raw_cert[begin_idx + len(begin_marker) : end_idx]
    if not body.strip():
        raise ValueError(
            "Certificat CA PostgreSQL analytics absent ou invalide dans AnalyticsStackSecrets "
            f"(corps PEM vide entre {begin_marker!r} et {end_marker!r}, valeur masquée)."
        )
    return raw_cert.strip()


def _validate_base_boundaries(
    base_output: Mapping[str, object],
    expected_envs: tuple[str, ...],
) -> tuple[str, ...]:
    """Vérifie la cohérence entre `base.boundary_subnet_cidrs` et les schémas SQL configurés."""
    raw_boundaries = base_output.get("boundary_subnet_cidrs")
    if not isinstance(raw_boundaries, Mapping) or not raw_boundaries:
        raise ValueError(
            "Champ 'boundary_subnet_cidrs' absent ou vide dans BaseStackOutput "
            f"(reçu : {raw_boundaries!r})."
        )
    actual_envs = tuple(sorted(str(name) for name in raw_boundaries))
    if actual_envs != expected_envs:
        raise ValueError(
            "Incohérence entre base.boundary_subnet_cidrs et postgres_analytics.environments : "
            f"base={list(actual_envs)}, postgres_analytics={list(expected_envs)}."
        )
    return actual_envs


def build_postgres_analytics_stack(
    ctx: InfraContext,
    cfg: PostgresAnalyticsStackConfig,
    base_output: pulumi.Output[BaseStackOutput],
    analytics_output: pulumi.Output[AnalyticsStackOutput],
    analytics_secrets: pulumi.Output[AnalyticsStackSecrets],
) -> PostgresAnalyticsStackResources:
    """Construit la stack `postgres_analytics` (schémas, rôles & RBAC PostgreSQL 16)."""
    environments = validate_postgres_analytics_config(ctx, cfg)
    ctx.require_project_id()

    validated_boundaries = base_output.apply(
        lambda out: _validate_base_boundaries(out, environments)
    )

    analytics_db_private_host = analytics_output.apply(
        lambda out: _resolve_required_str(out, "analytics_db_private_host", "AnalyticsStackOutput")
    )
    analytics_db_port = analytics_output.apply(
        lambda out: _resolve_required_port(out, "analytics_db_port", "AnalyticsStackOutput")
    )
    analytics_db_name = analytics_output.apply(
        lambda out: _resolve_required_str(out, "analytics_db_name", "AnalyticsStackOutput")
    )
    analytics_db_admin_user = analytics_output.apply(
        lambda out: _resolve_required_str(out, "analytics_db_admin_user", "AnalyticsStackOutput")
    )
    analytics_db_admin_password = analytics_secrets.apply(
        lambda sec: _resolve_required_str(
            sec,
            "analytics_db_admin_password",
            "AnalyticsStackSecrets",
            redact_value=True,
        )
    )
    pg_ca_certificate = pulumi.Output.secret(
        analytics_secrets.apply(lambda sec: _validate_pg_ca_cert(sec.get("pg_ca_certificate")))
    )

    direct_connect = os.environ.get("ANALYTICS_DIRECT_CONNECT") == "1"
    provider_host: pulumi.Input[str] = (
        analytics_db_private_host if direct_connect else _DEFAULT_TUNNEL_HOST
    )
    provider_port: pulumi.Input[int] = (
        analytics_db_port if direct_connect else _resolve_tunnel_port()
    )

    pg_provider = postgresql.Provider(
        ctx.resource_name("pg-analytics-provider"),
        host=provider_host,
        port=provider_port,
        database="rdb",
        username=analytics_db_admin_user,
        password=analytics_db_admin_password,
        sslmode="require",
        superuser=False,
    )
    pg_opts = pulumi.ResourceOptions(provider=pg_provider)

    # Création de docia_analytics via postgresql.Database (owner=docia_analytics_admin)
    # Sur Scaleway RDB, scaleway.databases.Database assigne _rdb_superadmin comme owner,
    # ce qui empêche docia_analytics_admin d'exécuter GRANT/REVOKE sur la base et public.
    pg_database = postgresql.Database(
        ctx.resource_name("pg-analytics-db"),
        name=analytics_db_name,
        owner=analytics_db_admin_user,
        opts=ctx.protect_options(protect=True, opts=pg_opts),
    )

    schemas: dict[str, postgresql.Schema] = {}
    roles: dict[str, postgresql.Role] = {}
    grant_roles: dict[str, postgresql.GrantRole] = {}
    grants: list[postgresql.Grant] = []
    default_privileges: list[postgresql.DefaultPrivileges] = []

    # 0. Révoquer les privilèges par défaut de PUBLIC sur docia_analytics et le schéma public
    public_revocations: list[postgresql.Grant] = [
        postgresql.Grant(
            ctx.resource_name("pg-revoke-public-db"),
            database=pg_database.name,
            role="public",
            object_type="database",
            privileges=[],
            opts=pulumi.ResourceOptions(provider=pg_provider, depends_on=[pg_database]),
        ),
        postgresql.Grant(
            ctx.resource_name("pg-revoke-public-schema"),
            database=pg_database.name,
            role="public",
            schema="public",
            object_type="schema",
            privileges=[],
            opts=pulumi.ResourceOptions(provider=pg_provider, depends_on=[pg_database]),
        ),
    ]
    grants.extend(public_revocations)

    # 1. Schémas applicatifs data_<env> et schémas dbt (protégés contre suppression accidentelle)
    for env_name in environments:
        schema_name = f"data_{env_name}"
        schemas[schema_name] = postgresql.Schema(
            ctx.resource_name(f"pg-schema-data-{env_name}"),
            name=schema_name,
            database=pg_database.name,
            owner=analytics_db_admin_user,
            opts=ctx.protect_options(protect=True, opts=pg_opts),
        )

    for dbt_schema_name in (_DBT_DEV_SCHEMA, _DBT_PROD_SCHEMA):
        schemas[dbt_schema_name] = postgresql.Schema(
            ctx.resource_name(f"pg-schema-{dbt_schema_name.replace('_', '-')}"),
            name=dbt_schema_name,
            database=pg_database.name,
            owner=analytics_db_admin_user,
            opts=ctx.protect_options(protect=True, opts=pg_opts),
        )

    # 2. Rôles applicatifs docia_<env>_analytics + mots de passe + RBAC exclusif sur data_<env>
    env_schemas_contract: dict[str, AnalyticsEnvSchemaContract] = {}
    env_db_passwords: dict[str, pulumi.Output[str]] = {}

    for env_name in environments:
        schema_name = f"data_{env_name}"
        role_name = f"docia_{env_name}_analytics"
        env_schema = schemas[schema_name]

        env_password = random.RandomPassword(
            ctx.resource_name(f"pg-pwd-{env_name}-analytics"),
            length=32,
            special=False,
        )
        env_db_passwords[env_name] = env_password.result
        env_schemas_contract[env_name] = {
            "schema_name": schema_name,
            "db_user": role_name,
        }

        env_role = postgresql.Role(
            ctx.resource_name(f"pg-role-{env_name}-analytics"),
            name=role_name,
            login=True,
            password=env_password.result,
            superuser=False,
            create_database=False,
            create_role=False,
            replication=False,
            search_paths=[schema_name],
            opts=pg_opts,
        )
        roles[role_name] = env_role

        # PostgreSQL 16 + superuser=False : membre requis pour ALTER DEFAULT PRIVILEGES FOR ROLE
        grant_roles[role_name] = postgresql.GrantRole(
            ctx.resource_name(f"pg-grant-role-admin-{env_name}"),
            role=analytics_db_admin_user,
            grant_role=env_role.name,
            opts=pulumi.ResourceOptions(provider=pg_provider, depends_on=[env_role]),
        )

        grants.extend(
            [
                postgresql.Grant(
                    ctx.resource_name(f"pg-grant-{env_name}-db-connect"),
                    database=pg_database.name,
                    role=env_role.name,
                    object_type="database",
                    privileges=["CONNECT"],
                    opts=pulumi.ResourceOptions(
                        provider=pg_provider,
                        depends_on=[*public_revocations, env_role],
                    ),
                ),
                postgresql.Grant(
                    ctx.resource_name(f"pg-grant-{env_name}-schema"),
                    database=pg_database.name,
                    role=env_role.name,
                    schema=env_schema.name,
                    object_type="schema",
                    privileges=["USAGE", "CREATE"],
                    opts=pulumi.ResourceOptions(
                        provider=pg_provider,
                        depends_on=[env_role, env_schema],
                    ),
                ),
                postgresql.Grant(
                    ctx.resource_name(f"pg-grant-{env_name}-tables"),
                    database=pg_database.name,
                    role=env_role.name,
                    schema=env_schema.name,
                    object_type="table",
                    privileges=list(_TABLE_RW_PRIVILEGES),
                    opts=pulumi.ResourceOptions(
                        provider=pg_provider,
                        depends_on=[env_role, grant_roles[role_name], env_schema],
                    ),
                ),
                postgresql.Grant(
                    ctx.resource_name(f"pg-grant-{env_name}-sequences"),
                    database=pg_database.name,
                    role=env_role.name,
                    schema=env_schema.name,
                    object_type="sequence",
                    privileges=list(_SEQUENCE_RW_PRIVILEGES),
                    opts=pulumi.ResourceOptions(
                        provider=pg_provider,
                        depends_on=[env_role, grant_roles[role_name], env_schema],
                    ),
                ),
            ]
        )

    # 3. Rôle dbt : RW sur dbt_dev & dbt_prod + RO sur data_<env> (zéro droit sur public)
    dbt_password = random.RandomPassword(
        ctx.resource_name("pg-pwd-dbt"),
        length=32,
        special=False,
    )
    dbt_role = postgresql.Role(
        ctx.resource_name("pg-role-dbt"),
        name=_DBT_DB_USER,
        login=True,
        password=dbt_password.result,
        superuser=False,
        create_database=False,
        create_role=False,
        replication=False,
        search_paths=[_DBT_DEV_SCHEMA, _DBT_PROD_SCHEMA],
        opts=pg_opts,
    )
    roles[_DBT_DB_USER] = dbt_role

    dbt_grant_role = postgresql.GrantRole(
        ctx.resource_name("pg-grant-role-admin-dbt"),
        role=analytics_db_admin_user,
        grant_role=dbt_role.name,
        opts=pulumi.ResourceOptions(provider=pg_provider, depends_on=[dbt_role]),
    )
    grant_roles[_DBT_DB_USER] = dbt_grant_role

    grants.append(
        postgresql.Grant(
            ctx.resource_name("pg-grant-dbt-db-connect"),
            database=pg_database.name,
            role=dbt_role.name,
            object_type="database",
            privileges=["CONNECT", "TEMPORARY"],
            opts=pulumi.ResourceOptions(
                provider=pg_provider,
                depends_on=[*public_revocations, dbt_role],
            ),
        )
    )

    for dbt_schema_name in (_DBT_DEV_SCHEMA, _DBT_PROD_SCHEMA):
        dbt_schema = schemas[dbt_schema_name]
        slug = dbt_schema_name.replace("_", "-")
        grants.extend(
            [
                postgresql.Grant(
                    ctx.resource_name(f"pg-grant-dbt-{slug}-schema"),
                    database=pg_database.name,
                    role=dbt_role.name,
                    schema=dbt_schema.name,
                    object_type="schema",
                    privileges=["USAGE", "CREATE"],
                    opts=pulumi.ResourceOptions(
                        provider=pg_provider,
                        depends_on=[dbt_role, dbt_schema],
                    ),
                ),
                postgresql.Grant(
                    ctx.resource_name(f"pg-grant-dbt-{slug}-tables"),
                    database=pg_database.name,
                    role=dbt_role.name,
                    schema=dbt_schema.name,
                    object_type="table",
                    privileges=list(_TABLE_RW_PRIVILEGES),
                    opts=pulumi.ResourceOptions(
                        provider=pg_provider,
                        depends_on=[dbt_role, dbt_grant_role, dbt_schema],
                    ),
                ),
                postgresql.Grant(
                    ctx.resource_name(f"pg-grant-dbt-{slug}-sequences"),
                    database=pg_database.name,
                    role=dbt_role.name,
                    schema=dbt_schema.name,
                    object_type="sequence",
                    privileges=list(_SEQUENCE_RW_PRIVILEGES),
                    opts=pulumi.ResourceOptions(
                        provider=pg_provider,
                        depends_on=[dbt_role, dbt_grant_role, dbt_schema],
                    ),
                ),
            ]
        )

    for env_name in environments:
        schema_name = f"data_{env_name}"
        owner_role_name = f"docia_{env_name}_analytics"
        env_schema = schemas[schema_name]
        owner_role = roles[owner_role_name]
        owner_grant_role = grant_roles[owner_role_name]

        grants.extend(
            [
                postgresql.Grant(
                    ctx.resource_name(f"pg-grant-dbt-data-{env_name}-schema"),
                    database=pg_database.name,
                    role=dbt_role.name,
                    schema=env_schema.name,
                    object_type="schema",
                    privileges=["USAGE"],
                    opts=pulumi.ResourceOptions(
                        provider=pg_provider,
                        depends_on=[dbt_role, env_schema],
                    ),
                ),
                postgresql.Grant(
                    ctx.resource_name(f"pg-grant-dbt-data-{env_name}-tables"),
                    database=pg_database.name,
                    role=dbt_role.name,
                    schema=env_schema.name,
                    object_type="table",
                    privileges=["SELECT"],
                    opts=pulumi.ResourceOptions(
                        provider=pg_provider,
                        depends_on=[dbt_role, env_schema],
                    ),
                ),
            ]
        )
        default_privileges.append(
            postgresql.DefaultPrivileges(
                ctx.resource_name(f"pg-defpriv-dbt-data-{env_name}-tables"),
                database=pg_database.name,
                owner=owner_role.name,
                role=dbt_role.name,
                schema=env_schema.name,
                object_type="table",
                privileges=["SELECT"],
                opts=pulumi.ResourceOptions(
                    provider=pg_provider,
                    depends_on=[owner_grant_role, env_schema, dbt_role],
                ),
            )
        )

    # 4. Rôle metabase : RW sur public + RO UNIQUEMENT sur dbt_prod (zéro droit dbt_dev / data_*)
    metabase_password = random.RandomPassword(
        ctx.resource_name("pg-pwd-metabase"),
        length=32,
        special=False,
    )
    metabase_role = postgresql.Role(
        ctx.resource_name("pg-role-metabase"),
        name=_METABASE_DB_USER,
        login=True,
        password=metabase_password.result,
        superuser=False,
        create_database=False,
        create_role=False,
        replication=False,
        opts=pg_opts,
    )
    roles[_METABASE_DB_USER] = metabase_role

    # PostgreSQL 16 + superuser=False : membre requis pour REVOKE/GRANT idempotents
    # sur les objets créés par Metabase (Liquibase) dans le schéma public
    metabase_grant_role = postgresql.GrantRole(
        ctx.resource_name("pg-grant-role-admin-metabase"),
        role=analytics_db_admin_user,
        grant_role=metabase_role.name,
        opts=pulumi.ResourceOptions(provider=pg_provider, depends_on=[metabase_role]),
    )
    grant_roles[_METABASE_DB_USER] = metabase_grant_role

    dbt_prod_schema = schemas[_DBT_PROD_SCHEMA]
    metabase_grants: list[postgresql.Grant] = [
        postgresql.Grant(
            ctx.resource_name("pg-grant-metabase-db-connect"),
            database=pg_database.name,
            role=metabase_role.name,
            object_type="database",
            privileges=["CONNECT", "TEMPORARY"],
            opts=pulumi.ResourceOptions(
                provider=pg_provider,
                depends_on=[*public_revocations, metabase_role],
            ),
        ),
        postgresql.Grant(
            ctx.resource_name("pg-grant-metabase-public-schema"),
            database=pg_database.name,
            role=metabase_role.name,
            schema="public",
            object_type="schema",
            privileges=["USAGE", "CREATE"],
            opts=pulumi.ResourceOptions(
                provider=pg_provider,
                depends_on=[*public_revocations, metabase_role],
            ),
        ),
        postgresql.Grant(
            ctx.resource_name("pg-grant-metabase-public-tables"),
            database=pg_database.name,
            role=metabase_role.name,
            schema="public",
            object_type="table",
            privileges=list(_TABLE_RW_PRIVILEGES),
            opts=pulumi.ResourceOptions(
                provider=pg_provider,
                depends_on=[*public_revocations, metabase_role, metabase_grant_role],
            ),
        ),
        postgresql.Grant(
            ctx.resource_name("pg-grant-metabase-public-sequences"),
            database=pg_database.name,
            role=metabase_role.name,
            schema="public",
            object_type="sequence",
            privileges=list(_SEQUENCE_RW_PRIVILEGES),
            opts=pulumi.ResourceOptions(
                provider=pg_provider,
                depends_on=[*public_revocations, metabase_role, metabase_grant_role],
            ),
        ),
        postgresql.Grant(
            ctx.resource_name("pg-grant-metabase-dbt-prod-schema"),
            database=pg_database.name,
            role=metabase_role.name,
            schema=dbt_prod_schema.name,
            object_type="schema",
            privileges=["USAGE"],
            opts=pulumi.ResourceOptions(
                provider=pg_provider,
                depends_on=[metabase_role, dbt_prod_schema],
            ),
        ),
        postgresql.Grant(
            ctx.resource_name("pg-grant-metabase-dbt-prod-tables"),
            database=pg_database.name,
            role=metabase_role.name,
            schema=dbt_prod_schema.name,
            object_type="table",
            privileges=["SELECT"],
            opts=pulumi.ResourceOptions(
                provider=pg_provider,
                depends_on=[metabase_role, dbt_prod_schema],
            ),
        ),
    ]
    grants.extend(metabase_grants)

    metabase_defpriv = postgresql.DefaultPrivileges(
        ctx.resource_name("pg-defpriv-metabase-dbt-prod-tables"),
        database=pg_database.name,
        owner=dbt_role.name,
        role=metabase_role.name,
        schema=dbt_prod_schema.name,
        object_type="table",
        privileges=["SELECT"],
        opts=pulumi.ResourceOptions(
            provider=pg_provider,
            depends_on=[dbt_grant_role, dbt_prod_schema, metabase_role],
        ),
    )
    default_privileges.append(metabase_defpriv)

    # Lier la validation des boundaries amont aux outputs exportés afin qu'une dérive échoue au plan
    validated_env_schemas = validated_boundaries.apply(lambda _: dict(env_schemas_contract))

    stack_data: dict[str, Any] = {
        "analytics_db_private_host": analytics_db_private_host,
        "analytics_db_port": analytics_db_port,
        "analytics_db_name": pg_database.name,
        "metabase_db_user": _METABASE_DB_USER,
        "dbt_db_user": _DBT_DB_USER,
        "dbt_schemas": {"dev": _DBT_DEV_SCHEMA, "prod": _DBT_PROD_SCHEMA},
        "env_schemas": validated_env_schemas,
    }
    if frozenset(stack_data) != _EXPECTED_OUTPUT_KEYS:
        raise RuntimeError(
            "Contrat PostgresAnalyticsStackOutput rompu : "
            f"attendu={sorted(_EXPECTED_OUTPUT_KEYS)}, obtenu={sorted(stack_data)}"
        )

    stack_secrets: dict[str, Any] = {
        "metabase_db_password": metabase_password.result,
        "dbt_db_password": dbt_password.result,
        "env_db_passwords": env_db_passwords,
        "pg_ca_certificate": pg_ca_certificate,
    }
    if frozenset(stack_secrets) != _EXPECTED_SECRET_KEYS:
        raise RuntimeError(
            "Contrat PostgresAnalyticsStackSecrets rompu : "
            f"attendu={sorted(_EXPECTED_SECRET_KEYS)}, obtenu={sorted(stack_secrets)}"
        )

    export_stack_data(stack_data)
    export_stack_secrets(stack_secrets)

    return {
        "pg_provider": pg_provider,
        "database": pg_database,
        "schemas": schemas,
        "roles": roles,
        "grant_roles": grant_roles,
        "grants": grants,
        "default_privileges": default_privileges,
        "stack_data": stack_data,
        "stack_secrets": stack_secrets,
    }


if __name__ == "__main__":
    _ctx = InfraContext.from_pulumi()
    _cfg = load_postgres_analytics_config(pulumi.Config())
    build_postgres_analytics_stack(
        _ctx,
        _cfg,
        get_base_stack_output(_cfg.base_env),
        get_analytics_stack_output(_cfg.analytics_env),
        get_analytics_stack_secrets(_cfg.analytics_env),
    )
