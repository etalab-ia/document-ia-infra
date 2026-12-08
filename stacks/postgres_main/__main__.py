from __future__ import annotations

import ipaddress
import os
import re
import sys
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, TypedDict

import pulumi
import pulumi_postgresql as postgresql

from infra_lib import InfraContext, export_stack_data

_STACKS_DIR = str(Path(__file__).resolve().parent.parent)
if _STACKS_DIR not in sys.path:
    sys.path.append(_STACKS_DIR)

from data import (  # noqa: E402
    DataStackOutput,
    DataStackSecrets,
    get_data_stack_output,
    get_data_stack_secrets,
)
from postgres_main.outputs import PostgresMainStackOutput  # noqa: E402

_DEFAULT_SCHEMA_NAME = "public"
_DEFAULT_TUNNEL_HOST = "127.0.0.1"
_DEFAULT_TUNNEL_PORT = 15433
_EXPECTED_PG_VERSION = "16.0.0"

_WORKER_TABLE_PRIVILEGES: tuple[str, ...] = ("SELECT", "INSERT", "UPDATE", "DELETE")
_WORKER_SEQUENCE_PRIVILEGES: tuple[str, ...] = ("USAGE", "SELECT", "UPDATE")

_ENV_SLUG_RE = re.compile(r"^[a-z](?:[a-z0-9-]{0,17}[a-z0-9])?$")
_SQL_IDENT_RE = re.compile(r"^[a-z][a-z0-9_]{0,62}$")

_RFC1918_NETWORKS: tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
)

_EXPECTED_OUTPUT_KEYS: frozenset[str] = frozenset(PostgresMainStackOutput.__annotations__)


@dataclass(frozen=True, slots=True)
class PostgresMainStackConfig:
    """Configuration de la stack Layer 2B `postgres_main` (`staging`, `sandbox`, `prod`)."""

    schema_name: str = _DEFAULT_SCHEMA_NAME


class PostgresMainStackResources(TypedDict):
    """Ressources Pulumi et contrat exporté par `build_postgres_main_stack`."""

    pg_provider: postgresql.Provider
    grant_schema: postgresql.Grant | None
    default_privileges_tables: postgresql.DefaultPrivileges
    default_privileges_sequences: postgresql.DefaultPrivileges
    grant_tables: postgresql.Grant
    grant_sequences: postgresql.Grant
    stack_data: dict[str, Any]


def load_postgres_main_config(config: pulumi.Config) -> PostgresMainStackConfig:
    """Charge la configuration typée de `stacks/postgres_main` depuis `pulumi.Config`."""
    raw_schema_name = config.get("schema_name")
    schema_name = _DEFAULT_SCHEMA_NAME if raw_schema_name is None else raw_schema_name.strip()
    return PostgresMainStackConfig(schema_name=schema_name)


def validate_postgres_main_config(
    ctx: InfraContext,
    cfg: PostgresMainStackConfig,
) -> None:
    """Valide les garde-fous plan-time de `stacks/postgres_main`."""
    if ctx.env == "shared":
        raise ValueError(
            "La stack Layer 2B `postgres_main` est déployée par environnement applicatif "
            "(staging, sandbox, prod) : env='shared' est interdit."
        )

    if not _ENV_SLUG_RE.fullmatch(ctx.env):
        raise ValueError(
            f"Nom d'environnement invalide pour `postgres_main` : {ctx.env!r} "
            "(attendu : slug minuscule [a-z][a-z0-9-]*, 1 à 19 caractères, "
            "ne terminant pas par '-')."
        )

    if not _SQL_IDENT_RE.fullmatch(cfg.schema_name):
        raise ValueError(
            f"Nom de schéma SQL invalide pour `postgres_main` : {cfg.schema_name!r} "
            "(attendu : identifiant minuscule sûr ^[a-z][a-z0-9_]{0,62}$)."
        )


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
    return value if redact_value else value.strip()


def _resolve_required_sql_ident(
    mapping: Mapping[str, object],
    key: str,
    source_name: str,
) -> str:
    """Résout et valide un identifiant SQL PostgreSQL sûr depuis un output amont."""
    value = _resolve_required_str(mapping, key, source_name)
    if not _SQL_IDENT_RE.fullmatch(value):
        raise ValueError(
            f"Identifiant SQL invalide pour {key!r} dans {source_name} (reçu : {value!r}, "
            "attendu : ^[a-z][a-z0-9_]{0,62}$)."
        )
    return value


def _ensure_distinct_roles(api_role: str, worker_role: str) -> str:
    """Garantit que les rôles API (owner) et Worker (grantee) sont distincts."""
    if api_role == worker_role:
        raise ValueError(
            f"pg_main_api_user et pg_main_worker_user doivent être distincts (reçu : {api_role!r})."
        )
    return worker_role


def _resolve_required_private_ipv4(
    mapping: Mapping[str, object],
    key: str,
    source_name: str,
) -> str:
    """Résout et valide une adresse IPv4 privée (RFC 1918) depuis un output de stack amont."""
    raw_host = _resolve_required_str(mapping, key, source_name)
    try:
        addr = ipaddress.IPv4Address(raw_host)
    except ipaddress.AddressValueError as exc:
        raise ValueError(
            f"Adresse IPv4 privée invalide pour {key!r} dans {source_name} (reçu : {raw_host!r})."
        ) from exc
    if not any(addr in network for network in _RFC1918_NETWORKS):
        raise ValueError(
            f"L'adresse {key!r} dans {source_name} doit être privée (RFC 1918) "
            f"(reçu : {raw_host!r})."
        )
    return str(addr)


def _resolve_required_port(mapping: Mapping[str, object], key: str, source_name: str) -> int:
    """Résout un port TCP valide depuis un output de stack amont (tolère float entier Protobuf)."""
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
    """Lit et valide le port local du tunnel SSH depuis `MAIN_DB_TUNNEL_PORT`."""
    raw_port = os.environ.get("MAIN_DB_TUNNEL_PORT", str(_DEFAULT_TUNNEL_PORT)).strip()
    try:
        port = int(raw_port)
    except ValueError as exc:
        raise ValueError(
            f"MAIN_DB_TUNNEL_PORT invalide : {raw_port!r} (entier 1..65535 attendu)."
        ) from exc
    if port < 1 or port > 65535:
        raise ValueError(f"MAIN_DB_TUNNEL_PORT hors plage : {port!r} (entier 1..65535 attendu).")
    return port


def build_postgres_main_stack(
    ctx: InfraContext,
    cfg: PostgresMainStackConfig,
    data_output: pulumi.Output[DataStackOutput],
    data_secrets: pulumi.Output[DataStackSecrets],
) -> PostgresMainStackResources:
    """Construit la stack Layer 2B `postgres_main` (RBAC SQL worker sur objets api)."""
    validate_postgres_main_config(ctx, cfg)

    pg_main_private_host = data_output.apply(
        lambda out: _resolve_required_private_ipv4(out, "pg_main_private_host", "DataStackOutput")
    )
    pg_main_port = data_output.apply(
        lambda out: _resolve_required_port(out, "pg_main_port", "DataStackOutput")
    )
    pg_main_db_name = data_output.apply(
        lambda out: _resolve_required_sql_ident(out, "pg_main_db_name", "DataStackOutput")
    )
    pg_main_api_user = data_output.apply(
        lambda out: _resolve_required_sql_ident(out, "pg_main_api_user", "DataStackOutput")
    )
    pg_main_worker_user = data_output.apply(
        lambda out: _resolve_required_sql_ident(out, "pg_main_worker_user", "DataStackOutput")
    )
    validated_worker_user = pulumi.Output.all(
        pg_main_api_user,
        pg_main_worker_user,
    ).apply(lambda values: _ensure_distinct_roles(values[0], values[1]))
    pg_main_api_password = data_secrets.apply(
        lambda sec: _resolve_required_str(
            sec,
            "pg_main_api_password",
            "DataStackSecrets",
            redact_value=True,
        )
    )

    direct_connect = os.environ.get("MAIN_DB_DIRECT_CONNECT") == "1"
    provider_host: pulumi.Input[str] = (
        pg_main_private_host if direct_connect else _DEFAULT_TUNNEL_HOST
    )
    provider_port: pulumi.Input[int] = pg_main_port if direct_connect else _resolve_tunnel_port()

    # Intentionally discard values[1] (pg_main_private_host) and values[2] (pg_main_port)
    # when returning values[0] (pg_main_db_name). This forces Pulumi to evaluate and validate
    # both upstream DataStackOutput fields at plan time even in SSH tunnel mode (where
    # provider_host/provider_port point to 127.0.0.1:<tunnel_port>) — do not simplify away.
    validated_db_name = pulumi.Output.all(
        pg_main_db_name,
        pg_main_private_host,
        pg_main_port,
    ).apply(lambda values: values[0])

    pg_provider = postgresql.Provider(
        ctx.resource_name("pg-main-provider"),
        host=provider_host,
        port=provider_port,
        database=validated_db_name,
        username=pg_main_api_user,
        password=pulumi.Output.secret(pg_main_api_password),
        sslmode="require",
        superuser=False,
        expected_version=_EXPECTED_PG_VERSION,
        max_connections=1,
    )

    # 0. (Optionnel) Pour un schéma personnalisé (!= public), accorder USAGE sur le schéma.
    # Ne PAS exécuter sur "public" : docia_<env>_api ne possède pas `public` sur Scaleway RDB
    # et PUBLIC dispose déjà de USAGE par défaut sur PostgreSQL 16.
    grant_schema: postgresql.Grant | None = None
    if cfg.schema_name != _DEFAULT_SCHEMA_NAME:
        grant_schema = postgresql.Grant(
            ctx.resource_name("pg-grant-worker-schema"),
            database=validated_db_name,
            schema=cfg.schema_name,
            role=validated_worker_user,
            object_type="schema",
            privileges=["USAGE"],
            opts=pulumi.ResourceOptions(provider=pg_provider),
        )

    # 1. Privilèges par défaut sur les futures tables créées par docia_<env>_api (Alembic)
    default_privileges_tables = postgresql.DefaultPrivileges(
        ctx.resource_name("pg-default-priv-worker-tables"),
        database=validated_db_name,
        schema=cfg.schema_name,
        owner=pg_main_api_user,
        role=validated_worker_user,
        object_type="table",
        privileges=list(_WORKER_TABLE_PRIVILEGES),
        opts=(
            pulumi.ResourceOptions(provider=pg_provider, depends_on=[grant_schema])
            if grant_schema is not None
            else pulumi.ResourceOptions(provider=pg_provider)
        ),
    )

    # 2. Privilèges par défaut sur les futures séquences créées par docia_<env>_api (Alembic)
    default_privileges_sequences = postgresql.DefaultPrivileges(
        ctx.resource_name("pg-default-priv-worker-sequences"),
        database=validated_db_name,
        schema=cfg.schema_name,
        owner=pg_main_api_user,
        role=validated_worker_user,
        object_type="sequence",
        privileges=list(_WORKER_SEQUENCE_PRIVILEGES),
        opts=pulumi.ResourceOptions(
            provider=pg_provider,
            depends_on=[default_privileges_tables],
        ),
    )

    # 3. Privilèges sur les tables déjà existantes dans le schéma cible
    grant_tables = postgresql.Grant(
        ctx.resource_name("pg-grant-worker-tables"),
        database=validated_db_name,
        schema=cfg.schema_name,
        role=validated_worker_user,
        object_type="table",
        privileges=list(_WORKER_TABLE_PRIVILEGES),
        opts=pulumi.ResourceOptions(
            provider=pg_provider,
            depends_on=[default_privileges_sequences],
        ),
    )

    # 4. Privilèges sur les séquences déjà existantes dans le schéma cible
    grant_sequences = postgresql.Grant(
        ctx.resource_name("pg-grant-worker-sequences"),
        database=validated_db_name,
        schema=cfg.schema_name,
        role=validated_worker_user,
        object_type="sequence",
        privileges=list(_WORKER_SEQUENCE_PRIVILEGES),
        opts=pulumi.ResourceOptions(
            provider=pg_provider,
            depends_on=[grant_tables],
        ),
    )

    stack_data: dict[str, Any] = {
        "env": ctx.env,
        "database_name": validated_db_name,
        "schema_name": cfg.schema_name,
        "api_role": pg_main_api_user,
        "worker_role": validated_worker_user,
    }
    if frozenset(stack_data) != _EXPECTED_OUTPUT_KEYS:
        raise RuntimeError(
            "Contrat PostgresMainStackOutput rompu : "
            f"attendu={sorted(_EXPECTED_OUTPUT_KEYS)}, obtenu={sorted(stack_data)}"
        )

    export_stack_data(stack_data)

    return {
        "pg_provider": pg_provider,
        "grant_schema": grant_schema,
        "default_privileges_tables": default_privileges_tables,
        "default_privileges_sequences": default_privileges_sequences,
        "grant_tables": grant_tables,
        "grant_sequences": grant_sequences,
        "stack_data": stack_data,
    }


if __name__ == "__main__":
    _ctx = InfraContext.from_pulumi()
    _cfg = load_postgres_main_config(pulumi.Config())
    build_postgres_main_stack(
        _ctx,
        _cfg,
        get_data_stack_output(_ctx.env),
        get_data_stack_secrets(_ctx.env),
    )
