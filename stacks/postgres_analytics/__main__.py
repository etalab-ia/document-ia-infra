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
import pulumiverse_scaleway as scaleway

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
_DEFAULT_METABASE_MEMORY_LIMIT = 2048
_DEFAULT_ENVIRONMENTS: tuple[str, ...] = ("prod", "sandbox", "staging")
_ALLOWED_METABASE_MEMORY_LIMITS: frozenset[int] = frozenset({2048, 3072, 4096, 8192})

_METABASE_IMAGE_NAME = "metabase"
_METABASE_PORT = 3000
_METABASE_TIMEOUT_SECONDS = 300
_PLACEHOLDER_IMAGE_DIGEST = "sha256:" + "0" * 64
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
_METABASE_VERSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_IMAGE_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_FQDN_RE = re.compile(r"^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
_REGISTRY_ENDPOINT_RE = re.compile(r"^rg\.[a-z0-9-]+\.scw\.cloud/[a-z0-9][a-z0-9._-]*$")
_EXPECTED_OUTPUT_KEYS: frozenset[str] = frozenset(PostgresAnalyticsStackOutput.__annotations__)
_EXPECTED_SECRET_KEYS: frozenset[str] = frozenset(PostgresAnalyticsStackSecrets.__annotations__)


@dataclass(frozen=True, slots=True)
class PostgresAnalyticsStackConfig:
    """Configuration de la stack Layer 1B `postgres_analytics` (`env=shared`)."""

    metabase_version: str
    metabase_image_digest: str
    base_env: str = _DEFAULT_BASE_ENV
    analytics_env: str = _DEFAULT_ANALYTICS_ENV
    metabase_memory_limit: int = _DEFAULT_METABASE_MEMORY_LIMIT
    metabase_custom_domain: str | None = None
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
    metabase_namespace: scaleway.containers.Namespace
    metabase_encryption_key: random.RandomPassword
    metabase_container: scaleway.containers.Container
    metabase_domain: scaleway.containers.Domain | None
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

    metabase_version = config.require("metabase_version").strip()
    metabase_image_digest = config.require("metabase_image_digest").strip()

    raw_memory = config.get_int("metabase_memory_limit")
    metabase_memory_limit = _DEFAULT_METABASE_MEMORY_LIMIT if raw_memory is None else raw_memory

    raw_custom_domain = config.get("metabase_custom_domain")
    metabase_custom_domain: str | None = None
    if raw_custom_domain is not None and raw_custom_domain.strip():
        metabase_custom_domain = raw_custom_domain.strip()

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
        metabase_version=metabase_version,
        metabase_image_digest=metabase_image_digest,
        base_env=base_env,
        analytics_env=analytics_env,
        metabase_memory_limit=metabase_memory_limit,
        metabase_custom_domain=metabase_custom_domain,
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

    if (
        not cfg.metabase_version
        or cfg.metabase_version.lower() == "latest"
        or ":latest" in cfg.metabase_version.lower()
        or not _METABASE_VERSION_RE.fullmatch(cfg.metabase_version)
    ):
        raise ValueError(
            f"Version Metabase invalide : {cfg.metabase_version!r} "
            "(tag immuable attendu, ex. 'v0.54.5', ':latest' interdit)."
        )

    if not _IMAGE_DIGEST_RE.fullmatch(cfg.metabase_image_digest):
        raise ValueError(
            f"Digest d'image Metabase invalide : {cfg.metabase_image_digest!r} "
            "(attendu : motif ^sha256:[0-9a-f]{64}$)."
        )

    if (
        isinstance(cfg.metabase_memory_limit, bool)
        or not isinstance(cfg.metabase_memory_limit, int)
        or cfg.metabase_memory_limit not in _ALLOWED_METABASE_MEMORY_LIMITS
    ):
        raise ValueError(
            f"metabase_memory_limit invalide : {cfg.metabase_memory_limit!r} "
            f"(attendu parmi {sorted(_ALLOWED_METABASE_MEMORY_LIMITS)} Mo)."
        )

    if cfg.metabase_custom_domain is not None and not _FQDN_RE.fullmatch(
        cfg.metabase_custom_domain
    ):
        raise ValueError(
            f"metabase_custom_domain invalide : {cfg.metabase_custom_domain!r} "
            "(attendu : FQDN minuscule strict sans schéma ni port, ex. 'metabase.example.gouv.fr')."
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


def _verify_and_build_metabase_image(
    registry_endpoint: str,
    image_result: scaleway.registry.GetImageResult,
    tag_result: scaleway.registry.GetImageTagResult,
    *,
    expected_version: str,
    expected_digest: str,
) -> str:
    """Vérifie la présence du tag et l'intégrité exacte du digest dans le registry privé."""
    guidance = (
        f"Exécutez `make mirror-metabase version={expected_version}` "
        "et consultez `docs/STACK_ANALYTICS.md#mirroring-metabase-image`."
    )
    image_id = (image_result.image_id or image_result.id or "").strip()
    if not image_id:
        raise ValueError(
            f"Image '{_METABASE_IMAGE_NAME}' introuvable dans le registry privé "
            f"'{registry_endpoint}'. {guidance}"
        )

    tag_status = (tag_result.status or "").strip().lower()
    if tag_status and tag_status != "ready":
        raise ValueError(
            f"Tag '{expected_version}' non prêt (status={tag_status!r}) pour "
            f"'{_METABASE_IMAGE_NAME}' dans '{registry_endpoint}'. {guidance}"
        )

    actual_digest = (tag_result.digest or "").strip()
    if not actual_digest:
        raise ValueError(
            f"Tag '{expected_version}' introuvable ou sans digest pour '{_METABASE_IMAGE_NAME}' "
            f"dans '{registry_endpoint}'. {guidance}"
        )

    if actual_digest != expected_digest:
        raise ValueError(
            f"Digest incohérent pour '{_METABASE_IMAGE_NAME}:{expected_version}' dans "
            f"'{registry_endpoint}' : attendu={expected_digest!r}, trouvé={actual_digest!r}. "
            f"{guidance}"
        )

    clean_endpoint = registry_endpoint.strip().rstrip("/")
    if not _REGISTRY_ENDPOINT_RE.fullmatch(clean_endpoint) or ".." in clean_endpoint:
        raise ValueError(f"Endpoint de registry Scaleway invalide : {registry_endpoint!r}.")
    registry_image = f"{clean_endpoint}/{_METABASE_IMAGE_NAME}@{expected_digest}"
    if not registry_image.startswith(f"{clean_endpoint}/") or "@sha256:" not in registry_image:
        raise ValueError(f"Référence d'image registry invalide : {registry_image!r}.")
    return registry_image


def build_postgres_analytics_stack(
    ctx: InfraContext,
    cfg: PostgresAnalyticsStackConfig,
    base_output: pulumi.Output[BaseStackOutput],
    analytics_output: pulumi.Output[AnalyticsStackOutput],
    analytics_secrets: pulumi.Output[AnalyticsStackSecrets],
) -> PostgresAnalyticsStackResources:
    """Construit la stack `postgres_analytics` (RBAC SQL + Metabase Serverless Container)."""
    environments = validate_postgres_analytics_config(ctx, cfg)
    if cfg.metabase_image_digest == _PLACEHOLDER_IMAGE_DIGEST:
        raise ValueError(
            "Digest Metabase non initialisé (placeholder détecté). "
            f"Exécutez `make mirror-metabase version={cfg.metabase_version}` "
            "et consultez `docs/STACK_ANALYTICS.md#mirroring-metabase-image`."
        )
    project_id = ctx.require_project_id()

    registry_namespace_id = base_output.apply(
        lambda out: _resolve_required_str(out, "registry_namespace_id", "BaseStackOutput")
    )
    registry_endpoint = base_output.apply(
        lambda out: _resolve_required_str(out, "registry_endpoint", "BaseStackOutput")
    )
    validated_boundaries = base_output.apply(
        lambda out: _validate_base_boundaries(out, environments)
    )

    analytics_private_network_id = analytics_output.apply(
        lambda out: _resolve_required_str(
            out, "analytics_private_network_id", "AnalyticsStackOutput"
        )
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

    # 5. Vérification image Metabase dans registry-documentia-shared + digest SHA-256 immuable
    registry_image_info = scaleway.registry.get_image_output(
        name=_METABASE_IMAGE_NAME,
        namespace_id=registry_namespace_id,
        region=ctx.region,
        project_id=project_id,
    )
    registry_image_id = registry_image_info.apply(lambda img: img.image_id or img.id)
    registry_tag_info = scaleway.registry.get_image_tag_output(
        image_id=registry_image_id,
        name=cfg.metabase_version,
        region=ctx.region,
        project_id=project_id,
    )
    verified_registry_image = pulumi.Output.all(
        registry_endpoint,
        registry_image_info,
        registry_tag_info,
    ).apply(
        lambda values: _verify_and_build_metabase_image(
            values[0],
            values[1],
            values[2],
            expected_version=cfg.metabase_version,
            expected_digest=cfg.metabase_image_digest,
        )
    )

    # 6. Metabase Serverless Container connecté au Private Network analytics
    metabase_namespace = scaleway.containers.Namespace(
        ctx.resource_name("metabase-ns"),
        name=ctx.resource_name("metabase-ns"),
        project_id=project_id,
        region=ctx.region,
        tags=ctx.default_tags(),
    )

    metabase_encryption_key = random.RandomPassword(
        ctx.resource_name("metabase-encryption-key"),
        length=32,
        special=False,
        opts=ctx.protect_options(protect=True),
    )

    metabase_db_uri = pulumi.Output.all(
        analytics_db_private_host,
        analytics_db_port,
        pg_database.name,
    ).apply(lambda values: f"jdbc:postgresql://{values[0]}:{values[1]}/{values[2]}?sslmode=require")

    metabase_depends_on: list[pulumi.Resource] = [
        *public_revocations,
        metabase_role,
        metabase_grant_role,
        *metabase_grants,
        metabase_defpriv,
    ]
    metabase_container = scaleway.containers.Container(
        ctx.resource_name("metabase"),
        namespace_id=metabase_namespace.id,
        name=ctx.resource_name("metabase"),
        region=ctx.region,
        image=verified_registry_image,
        min_scale=1,
        max_scale=1,
        port=_METABASE_PORT,
        # L'API Scaleway Serverless Containers stocke la mémoire en MB décimaux (1_000_000 octets)
        # Ratio 1:2 mvCPU/MB toujours dans la contrainte Scaleway [cpu, 4 * cpu]
        cpu_limit=cfg.metabase_memory_limit // 2,
        memory_limit_bytes=cfg.metabase_memory_limit * 1_000_000,
        private_network_id=analytics_private_network_id,
        privacy="public",
        https_connections_only=True,
        timeout=_METABASE_TIMEOUT_SECONDS,
        environment_variables={
            "MB_DB_CONNECTION_URI": metabase_db_uri,
            "MB_DB_USER": _METABASE_DB_USER,
            "MB_ANON_TRACKING_ENABLED": "false",
            "MB_PASSWORD_COMPLEXITY": "strong",
            "MB_PASSWORD_LENGTH": "12",
        },
        secret_environment_variables={
            "MB_DB_PASS": metabase_password.result,
            "MB_ENCRYPTION_SECRET_KEY": metabase_encryption_key.result,
        },
        tags=ctx.default_tags(),
        opts=pulumi.ResourceOptions(depends_on=metabase_depends_on),
    )

    metabase_cname_target = metabase_container.public_endpoint.apply(
        lambda endpoint: endpoint.removeprefix("https://").removeprefix("http://").rstrip("/")
    )

    metabase_domain: scaleway.containers.Domain | None = None
    if cfg.metabase_custom_domain is not None:
        metabase_domain = scaleway.containers.Domain(
            ctx.resource_name("metabase-domain"),
            container_id=metabase_container.id,
            hostname=cfg.metabase_custom_domain,
            region=ctx.region,
        )
        metabase_url: pulumi.Output[str] = pulumi.Output.from_input(
            f"https://{cfg.metabase_custom_domain}"
        )
    else:
        metabase_url = metabase_container.public_endpoint

    # Lier la validation des boundaries amont aux outputs exportés afin qu'une dérive échoue au plan
    validated_env_schemas = validated_boundaries.apply(lambda _: dict(env_schemas_contract))

    stack_data: dict[str, Any] = {
        "analytics_db_private_host": analytics_db_private_host,
        "analytics_db_port": analytics_db_port,
        "analytics_db_name": pg_database.name,
        "metabase_cname_target": metabase_cname_target,
        "metabase_url": metabase_url,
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
        "metabase_namespace": metabase_namespace,
        "metabase_encryption_key": metabase_encryption_key,
        "metabase_container": metabase_container,
        "metabase_domain": metabase_domain,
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
