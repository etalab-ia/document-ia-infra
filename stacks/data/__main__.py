from __future__ import annotations

import ipaddress
import json
import re
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, TypedDict, TypeIs

import pulumi
import pulumi_random as random
import pulumiverse_scaleway as scaleway

from infra_lib import (
    InfraContext,
    S3BucketServerSideEncryption,
    export_stack_data,
    export_stack_secrets,
)

_STACKS_DIR = str(Path(__file__).resolve().parent.parent)
if _STACKS_DIR not in sys.path:
    sys.path.append(_STACKS_DIR)

from data.outputs import DataStackOutput, DataStackSecrets  # noqa: E402
from network import NetworkStackOutput, get_network_stack_output  # noqa: E402
from postgres_analytics import (  # noqa: E402
    PostgresAnalyticsStackOutput,
    get_postgres_analytics_stack_output,
)

MAIN_DB_NAME = "document_ia"
EVALS_DB_NAME = "document_ia_evals"

_DEFAULT_POSTGRES_ANALYTICS_ENV = "shared"
_DEFAULT_S3_LIFECYCLE_EXPIRATION_DAYS = 7
_DEFAULT_S3_ABORT_MULTIPART_DAYS = 1
_MIN_S3_LIFECYCLE_DAYS = 1
_MAX_S3_LIFECYCLE_DAYS = 7

_DEFAULT_PG_ENGINE = "PostgreSQL-16"
_MIN_PG_MAJOR_VERSION = 16
_DEFAULT_PG_NODE_TYPE_NON_PROD = "DB-DEV-S"
_DEFAULT_PG_NODE_TYPE_PROD = "RDB-DEDICATED3-2C-8G"
_DEFAULT_PG_VOLUME_TYPE = "sbs_5k"
_DEFAULT_PG_VOLUME_SIZE_NON_PROD = 20
_DEFAULT_PG_VOLUME_SIZE_PROD = 50
_MIN_PG_VOLUME_SIZE_GB = 5
_MAX_PG_VOLUME_SIZE_GB = 10000
_DEFAULT_PG_BACKUP_FREQ_NON_PROD = 24
_DEFAULT_PG_BACKUP_FREQ_PROD = 6
_MIN_PG_BACKUP_FREQ_HOURS = 1
_MAX_PG_BACKUP_FREQ_HOURS = 24
_MAX_PG_BACKUP_FREQ_PROD_HOURS = 12
_DEFAULT_PG_BACKUP_RETENTION_DAYS = 7
_MIN_PG_BACKUP_RETENTION_DAYS = 1
_MAX_PG_BACKUP_RETENTION_DAYS = 7
_DEFAULT_PG_PORT = 5432
_REQUIRED_PG_SETTINGS: dict[str, str] = {
    "log_connections": "on",
    "log_disconnections": "on",
}

_DEFAULT_REDIS_VERSION = "8.6.6"
_MIN_REDIS_MAJOR_VERSION = 7
_DEFAULT_REDIS_NODE_TYPE_NON_PROD = "RED1-micro"
_DEFAULT_REDIS_NODE_TYPE_PROD = "RED1-2XS"
_DEFAULT_REDIS_CLUSTER_SIZE_NON_PROD = 1
_DEFAULT_REDIS_CLUSTER_SIZE_PROD = 2
_ALLOWED_REDIS_CLUSTER_SIZES: frozenset[int] = frozenset({1, 2})
_REQUIRED_REDIS_MAXMEMORY_POLICY = "noeviction"
_DEFAULT_REDIS_PORT = 6379

_PASSWORD_LENGTH = 32
_PASSWORD_OVERRIDE_SPECIAL = "-_=+!*()."
# Caractères RFC 3986 unreserved (jamais encodés en %XX par urllib.parse.quote(pwd, safe=""))
# et conformes ISO-27001 Scaleway : garantit l'absence de "%" dans POSTGRESQL_URL pour
# Alembic configparser (`config.set_main_option` dans `document-ia-evals`).
_EVALS_PASSWORD_OVERRIDE_SPECIAL = "-_."
_NIL_UUID = "00000000-0000-0000-0000-000000000000"

_UUID_RFC4122_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"
)
_SCW_ACCESS_KEY_RE = re.compile(r"^SCW[A-Z0-9]{17}$")
_SQL_ENV_SLUG_RE = re.compile(r"^[a-z][a-z0-9_]{0,20}$")
_BOUNDARY_NAME_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?$")
_PG_ENGINE_RE = re.compile(r"^PostgreSQL-(\d+)$")
_PG_NODE_TYPE_RE = re.compile(
    r"^(?:DB-(?:DEV|PRO2|GP|PLAY2|POP2)-[A-Z0-9-]+|RDB-DEDICATED3-[A-Z0-9-]+)$",
    re.IGNORECASE,
)
_ALLOWED_PG_VOLUME_TYPES: frozenset[str] = frozenset({"bssd", "lssd", "sbs_5k", "sbs_15k"})
_REDIS_VERSION_RE = re.compile(r"^(\d+)\.(\d+)\.(\d+)$")
_REDIS_NODE_TYPE_RE = re.compile(r"^RED1-(micro|2XS|XS|S|M|L|XL)$")

_RFC1918_NETWORKS: tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
)

_EXPECTED_OUTPUT_KEYS: frozenset[str] = frozenset(DataStackOutput.__annotations__)
_EXPECTED_SECRET_KEYS: frozenset[str] = frozenset(DataStackSecrets.__annotations__)


@dataclass(frozen=True, slots=True)
class DataStackConfig:
    """Configuration de la stack Layer 2 `data` (`staging`, `sandbox`, `prod`)."""

    s3_iam_application_id: str | pulumi.Output[str] = field(repr=False)
    s3_access_key: str | pulumi.Output[str] = field(repr=False)
    s3_secret_key: str | pulumi.Output[str] = field(repr=False)
    network_env: str = "staging"
    postgres_analytics_env: str = _DEFAULT_POSTGRES_ANALYTICS_ENV
    s3_lifecycle_expiration_days: int = _DEFAULT_S3_LIFECYCLE_EXPIRATION_DAYS
    s3_abort_multipart_days: int = _DEFAULT_S3_ABORT_MULTIPART_DAYS
    pg_engine: str = _DEFAULT_PG_ENGINE
    pg_node_type: str = _DEFAULT_PG_NODE_TYPE_NON_PROD
    pg_is_ha_cluster: bool = False
    pg_volume_type: str = _DEFAULT_PG_VOLUME_TYPE
    pg_volume_size_in_gb: int = _DEFAULT_PG_VOLUME_SIZE_NON_PROD
    pg_encryption_at_rest: bool = True
    pg_backup_schedule_frequency: int = _DEFAULT_PG_BACKUP_FREQ_NON_PROD
    pg_backup_schedule_retention: int = _DEFAULT_PG_BACKUP_RETENTION_DAYS
    redis_version: str = _DEFAULT_REDIS_VERSION
    redis_node_type: str = _DEFAULT_REDIS_NODE_TYPE_NON_PROD
    redis_cluster_size: int = _DEFAULT_REDIS_CLUSTER_SIZE_NON_PROD
    redis_tls_enabled: bool = True
    redis_maxmemory_policy: str = _REQUIRED_REDIS_MAXMEMORY_POLICY


class DataStackResources(TypedDict):
    """Ressources Pulumi et contrats exportés retournés par `build_data_stack`."""

    s3_bucket: scaleway.object.Bucket
    s3_bucket_acl: scaleway.object.BucketAcl
    s3_bucket_sse: S3BucketServerSideEncryption
    s3_bucket_policy: scaleway.object.BucketPolicy
    pg_admin_password: random.RandomPassword
    pg_api_password: random.RandomPassword
    pg_worker_password: random.RandomPassword
    pg_evals_password: random.RandomPassword
    pg_instance: scaleway.databases.Instance
    pg_acl: scaleway.databases.Acl
    pg_database: scaleway.databases.Database
    pg_database_evals: scaleway.databases.Database
    pg_user_api: scaleway.databases.User
    pg_user_worker: scaleway.databases.User
    pg_user_evals: scaleway.databases.User
    pg_privilege_api: scaleway.databases.Privilege
    pg_privilege_worker: scaleway.databases.Privilege
    pg_privilege_evals: scaleway.databases.Privilege
    redis_password: random.RandomPassword
    redis_cluster: scaleway.redis.Cluster
    stack_data: dict[str, Any]
    stack_secrets: dict[str, Any]


def load_data_config(
    config: pulumi.Config,
    *,
    env: str,
    is_prod: bool = False,
) -> DataStackConfig:
    """Charge la configuration typée de `stacks/data` depuis `pulumi.Config`."""
    network_env = (config.get("network_env") or env).strip()
    postgres_analytics_env = (
        config.get("postgres_analytics_env") or _DEFAULT_POSTGRES_ANALYTICS_ENV
    ).strip()

    s3_iam_application_id = config.require_secret("s3_iam_application_id")
    s3_access_key = config.require_secret("s3_access_key")
    s3_secret_key = config.require_secret("s3_secret_key")

    raw_s3_exp = config.get_int("s3_lifecycle_expiration_days")
    s3_lifecycle_expiration_days = (
        _DEFAULT_S3_LIFECYCLE_EXPIRATION_DAYS if raw_s3_exp is None else raw_s3_exp
    )
    raw_s3_mp = config.get_int("s3_abort_multipart_days")
    s3_abort_multipart_days = _DEFAULT_S3_ABORT_MULTIPART_DAYS if raw_s3_mp is None else raw_s3_mp

    raw_pg_engine = config.get("pg_engine")
    pg_engine = _DEFAULT_PG_ENGINE if raw_pg_engine is None else raw_pg_engine.strip()

    default_pg_node = _DEFAULT_PG_NODE_TYPE_PROD if is_prod else _DEFAULT_PG_NODE_TYPE_NON_PROD
    raw_pg_node = config.get("pg_node_type")
    pg_node_type = default_pg_node if raw_pg_node is None else raw_pg_node.strip()

    raw_pg_ha = config.get_bool("pg_is_ha_cluster")
    pg_is_ha_cluster = is_prod if raw_pg_ha is None else raw_pg_ha

    raw_pg_vol_type = config.get("pg_volume_type")
    pg_volume_type = _DEFAULT_PG_VOLUME_TYPE if raw_pg_vol_type is None else raw_pg_vol_type.strip()

    default_pg_vol_size = (
        _DEFAULT_PG_VOLUME_SIZE_PROD if is_prod else _DEFAULT_PG_VOLUME_SIZE_NON_PROD
    )
    raw_pg_vol_size = config.get_int("pg_volume_size_in_gb")
    pg_volume_size_in_gb = default_pg_vol_size if raw_pg_vol_size is None else raw_pg_vol_size

    raw_pg_enc = config.get_bool("pg_encryption_at_rest")
    pg_encryption_at_rest = True if raw_pg_enc is None else raw_pg_enc

    default_pg_freq = _DEFAULT_PG_BACKUP_FREQ_PROD if is_prod else _DEFAULT_PG_BACKUP_FREQ_NON_PROD
    raw_pg_freq = config.get_int("pg_backup_schedule_frequency")
    pg_backup_schedule_frequency = default_pg_freq if raw_pg_freq is None else raw_pg_freq

    raw_pg_ret = config.get_int("pg_backup_schedule_retention")
    pg_backup_schedule_retention = (
        _DEFAULT_PG_BACKUP_RETENTION_DAYS if raw_pg_ret is None else raw_pg_ret
    )

    raw_redis_ver = config.get("redis_version")
    redis_version = _DEFAULT_REDIS_VERSION if raw_redis_ver is None else raw_redis_ver.strip()

    default_redis_node = (
        _DEFAULT_REDIS_NODE_TYPE_PROD if is_prod else _DEFAULT_REDIS_NODE_TYPE_NON_PROD
    )
    raw_redis_node = config.get("redis_node_type")
    redis_node_type = default_redis_node if raw_redis_node is None else raw_redis_node.strip()

    default_redis_size = (
        _DEFAULT_REDIS_CLUSTER_SIZE_PROD if is_prod else _DEFAULT_REDIS_CLUSTER_SIZE_NON_PROD
    )
    raw_redis_size = config.get_int("redis_cluster_size")
    redis_cluster_size = default_redis_size if raw_redis_size is None else raw_redis_size

    raw_redis_tls = config.get_bool("redis_tls_enabled")
    redis_tls_enabled = True if raw_redis_tls is None else raw_redis_tls

    raw_redis_policy = config.get("redis_maxmemory_policy")
    redis_maxmemory_policy = (
        _REQUIRED_REDIS_MAXMEMORY_POLICY if raw_redis_policy is None else raw_redis_policy.strip()
    )

    return DataStackConfig(
        s3_iam_application_id=s3_iam_application_id,
        s3_access_key=s3_access_key,
        s3_secret_key=s3_secret_key,
        network_env=network_env,
        postgres_analytics_env=postgres_analytics_env,
        s3_lifecycle_expiration_days=s3_lifecycle_expiration_days,
        s3_abort_multipart_days=s3_abort_multipart_days,
        pg_engine=pg_engine,
        pg_node_type=pg_node_type,
        pg_is_ha_cluster=pg_is_ha_cluster,
        pg_volume_type=pg_volume_type,
        pg_volume_size_in_gb=pg_volume_size_in_gb,
        pg_encryption_at_rest=pg_encryption_at_rest,
        pg_backup_schedule_frequency=pg_backup_schedule_frequency,
        pg_backup_schedule_retention=pg_backup_schedule_retention,
        redis_version=redis_version,
        redis_node_type=redis_node_type,
        redis_cluster_size=redis_cluster_size,
        redis_tls_enabled=redis_tls_enabled,
        redis_maxmemory_policy=redis_maxmemory_policy,
    )


def _validate_rfc4122_uuid_secret(value: object, field_name: str) -> str:
    """Valide un UUID RFC 4122 strict non nul sans jamais exposer la valeur dans l'erreur."""
    if not isinstance(value, str):
        raise ValueError(
            f"{field_name} invalide : attendu un UUID RFC 4122 non vide (valeur masquée)."
        )
    normalized = value.strip().lower()
    if not normalized:
        raise ValueError(
            f"{field_name} invalide : valeur vide interdite (attendu un UUID RFC 4122, "
            "valeur masquée)."
        )
    if normalized == _NIL_UUID:
        raise ValueError(
            f"{field_name} invalide : le placeholder UUID nul est interdit (valeur masquée)."
        )
    if not _UUID_RFC4122_RE.fullmatch(normalized):
        raise ValueError(
            f"{field_name} invalide : format UUID RFC 4122 strict requis (valeur masquée)."
        )
    return normalized


def _validate_s3_access_key(value: object) -> str:
    """Valide une clé d'accès Scaleway (`^SCW[A-Z0-9]{17}$`) sans exposer sa valeur."""
    if not isinstance(value, str):
        raise ValueError(
            "s3_access_key invalide : attendu une chaîne au motif ^SCW[A-Z0-9]{17}$ "
            "(valeur masquée)."
        )
    stripped = value.strip()
    if not _SCW_ACCESS_KEY_RE.fullmatch(stripped):
        raise ValueError(
            "s3_access_key invalide : doit respecter le motif Scaleway ^SCW[A-Z0-9]{17}$ "
            "(valeur masquée)."
        )
    return stripped


def _is_strict_int(value: object) -> TypeIs[int]:
    """Retourne True uniquement pour les vrais entiers (exclut les booléens)."""
    return isinstance(value, int) and not isinstance(value, bool)


def validate_data_config(ctx: InfraContext, cfg: DataStackConfig) -> None:
    """Valide l'ensemble des garde-fous plan-time de `stacks/data` avant tout appel API."""
    if ctx.env == "shared":
        raise ValueError(
            "La stack Layer 2 `data` ne peut pas être déployée avec env='shared' "
            "(attendu : un environnement applicatif tel que 'staging', 'sandbox' ou 'prod')."
        )
    if not _SQL_ENV_SLUG_RE.fullmatch(ctx.env):
        raise ValueError(
            f"Nom d'environnement SQL-safe invalide pour `stacks/data` : {ctx.env!r} "
            "(attendu : ^[a-z][a-z0-9_]{{0,20}}$)."
        )

    if not _BOUNDARY_NAME_RE.fullmatch(cfg.network_env):
        raise ValueError(
            f"Nom d'environnement network_env invalide : {cfg.network_env!r} "
            "(attendu : slug minuscule [a-z0-9-], 1 à 32 caractères)."
        )

    if not _BOUNDARY_NAME_RE.fullmatch(cfg.postgres_analytics_env):
        raise ValueError(
            f"Nom d'environnement postgres_analytics_env invalide : "
            f"{cfg.postgres_analytics_env!r} (attendu : slug minuscule [a-z0-9-], 1 à 32 car.)."
        )

    # Validation synchrone des secrets S3 lorsqu'ils sont fournis en str (les Output sont
    # validés dans `build_data_stack` via `.apply(...)` pendant preview/up).
    if isinstance(cfg.s3_iam_application_id, str):
        _validate_rfc4122_uuid_secret(cfg.s3_iam_application_id, "s3_iam_application_id")
    if isinstance(cfg.s3_access_key, str):
        _validate_s3_access_key(cfg.s3_access_key)
    if isinstance(cfg.s3_secret_key, str):
        _validate_rfc4122_uuid_secret(cfg.s3_secret_key, "s3_secret_key")

    # Garde-fous RGPD S3
    if (
        not _is_strict_int(cfg.s3_lifecycle_expiration_days)
        or cfg.s3_lifecycle_expiration_days < _MIN_S3_LIFECYCLE_DAYS
        or cfg.s3_lifecycle_expiration_days > _MAX_S3_LIFECYCLE_DAYS
    ):
        raise ValueError(
            "s3_lifecycle_expiration_days doit être un entier compris entre "
            f"{_MIN_S3_LIFECYCLE_DAYS} et {_MAX_S3_LIFECYCLE_DAYS} jours (RGPD 7j, "
            f"reçu : {cfg.s3_lifecycle_expiration_days!r})."
        )
    if (
        not _is_strict_int(cfg.s3_abort_multipart_days)
        or cfg.s3_abort_multipart_days < _MIN_S3_LIFECYCLE_DAYS
        or cfg.s3_abort_multipart_days > _MAX_S3_LIFECYCLE_DAYS
    ):
        raise ValueError(
            "s3_abort_multipart_days doit être un entier compris entre "
            f"{_MIN_S3_LIFECYCLE_DAYS} et {_MAX_S3_LIFECYCLE_DAYS} jours "
            f"(reçu : {cfg.s3_abort_multipart_days!r})."
        )

    # Garde-fous PostgreSQL Main
    pg_engine_match = _PG_ENGINE_RE.fullmatch(cfg.pg_engine)
    if pg_engine_match is None or int(pg_engine_match.group(1)) < _MIN_PG_MAJOR_VERSION:
        raise ValueError(
            f"Moteur PostgreSQL invalide : {cfg.pg_engine!r} "
            f"(attendu : PostgreSQL-{_MIN_PG_MAJOR_VERSION} ou majeur >= {_MIN_PG_MAJOR_VERSION})."
        )

    if not _PG_NODE_TYPE_RE.fullmatch(cfg.pg_node_type):
        raise ValueError(
            f"Type de nœud PostgreSQL Scaleway invalide : {cfg.pg_node_type!r} "
            "(attendu : DB-(DEV|PRO2|GP|PLAY2|POP2)-* ou RDB-DEDICATED3-*)."
        )

    if not isinstance(cfg.pg_is_ha_cluster, bool):
        raise ValueError(
            f"pg_is_ha_cluster doit être un booléen (reçu : {cfg.pg_is_ha_cluster!r})."
        )
    if ctx.is_prod and not cfg.pg_is_ha_cluster:
        raise ValueError(
            "Garde-fou production : pg_is_ha_cluster doit être True en environnement 'prod'."
        )

    if cfg.pg_volume_type not in _ALLOWED_PG_VOLUME_TYPES:
        raise ValueError(
            f"Type de volume PostgreSQL invalide : {cfg.pg_volume_type!r} "
            f"(attendu parmi {sorted(_ALLOWED_PG_VOLUME_TYPES)})."
        )

    if (
        not _is_strict_int(cfg.pg_volume_size_in_gb)
        or cfg.pg_volume_size_in_gb < _MIN_PG_VOLUME_SIZE_GB
        or cfg.pg_volume_size_in_gb > _MAX_PG_VOLUME_SIZE_GB
    ):
        raise ValueError(
            f"pg_volume_size_in_gb doit être un entier compris entre {_MIN_PG_VOLUME_SIZE_GB} et "
            f"{_MAX_PG_VOLUME_SIZE_GB} (reçu : {cfg.pg_volume_size_in_gb!r})."
        )

    if not isinstance(cfg.pg_encryption_at_rest, bool) or not cfg.pg_encryption_at_rest:
        raise ValueError(
            "pg_encryption_at_rest doit être activé (True) pour PostgreSQL Main "
            f"(reçu : {cfg.pg_encryption_at_rest!r})."
        )

    max_freq = _MAX_PG_BACKUP_FREQ_PROD_HOURS if ctx.is_prod else _MAX_PG_BACKUP_FREQ_HOURS
    if (
        not _is_strict_int(cfg.pg_backup_schedule_frequency)
        or cfg.pg_backup_schedule_frequency < _MIN_PG_BACKUP_FREQ_HOURS
        or cfg.pg_backup_schedule_frequency > max_freq
    ):
        raise ValueError(
            "pg_backup_schedule_frequency doit être un entier compris entre "
            f"{_MIN_PG_BACKUP_FREQ_HOURS} et {max_freq} heures "
            f"(reçu : {cfg.pg_backup_schedule_frequency!r})."
        )

    if (
        not _is_strict_int(cfg.pg_backup_schedule_retention)
        or cfg.pg_backup_schedule_retention < _MIN_PG_BACKUP_RETENTION_DAYS
        or cfg.pg_backup_schedule_retention > _MAX_PG_BACKUP_RETENTION_DAYS
    ):
        raise ValueError(
            "pg_backup_schedule_retention doit être un entier compris entre "
            f"{_MIN_PG_BACKUP_RETENTION_DAYS} et {_MAX_PG_BACKUP_RETENTION_DAYS} jours "
            f"(conformité RGPD 7j, reçu : {cfg.pg_backup_schedule_retention!r})."
        )

    # Garde-fous Managed Redis
    redis_ver_match = _REDIS_VERSION_RE.fullmatch(cfg.redis_version)
    if redis_ver_match is None or int(redis_ver_match.group(1)) < _MIN_REDIS_MAJOR_VERSION:
        raise ValueError(
            f"Version Redis invalide : {cfg.redis_version!r} "
            f"(attendu : SemVer X.Y.Z avec version majeure >= {_MIN_REDIS_MAJOR_VERSION})."
        )

    if not _REDIS_NODE_TYPE_RE.fullmatch(cfg.redis_node_type):
        raise ValueError(
            f"Type de nœud Redis Scaleway invalide : {cfg.redis_node_type!r} "
            "(attendu : ^RED1-(micro|2XS|XS|S|M|L|XL)$)."
        )

    if (
        not _is_strict_int(cfg.redis_cluster_size)
        or cfg.redis_cluster_size not in _ALLOWED_REDIS_CLUSTER_SIZES
    ):
        raise ValueError(
            f"redis_cluster_size invalide : {cfg.redis_cluster_size!r} "
            "(autorisé : 1 en standalone ou 2 en HA primary+standby ; sharding >= 3 interdit)."
        )
    if ctx.is_prod and cfg.redis_cluster_size != _DEFAULT_REDIS_CLUSTER_SIZE_PROD:
        raise ValueError(
            "Garde-fou production : redis_cluster_size doit être égal à 2 (HA) en 'prod' "
            f"(reçu : {cfg.redis_cluster_size!r})."
        )

    if not isinstance(cfg.redis_tls_enabled, bool) or not cfg.redis_tls_enabled:
        raise ValueError(
            "redis_tls_enabled doit être activé (True) pour Managed Redis "
            f"(reçu : {cfg.redis_tls_enabled!r})."
        )

    if cfg.redis_maxmemory_policy != _REQUIRED_REDIS_MAXMEMORY_POLICY:
        raise ValueError(
            f"redis_maxmemory_policy invalide : {cfg.redis_maxmemory_policy!r} "
            f"(imposé : {_REQUIRED_REDIS_MAXMEMORY_POLICY!r} pour préserver streams/idempotence)."
        )


def _validate_rfc1918_ip(raw_ip: object, label: str) -> str:
    """Valide une adresse IPv4 strictement privée (RFC 1918)."""
    if not isinstance(raw_ip, str) or not raw_ip.strip():
        raise ValueError(f"Adresse IPv4 privée absente ou vide pour {label} (reçu : {raw_ip!r}).")
    try:
        ipv4 = ipaddress.IPv4Address(raw_ip.strip())
    except (ipaddress.AddressValueError, ValueError) as exc:
        raise ValueError(f"Adresse IPv4 privée invalide pour {label} : {raw_ip!r}.") from exc
    if not any(ipv4 in rfc1918 for rfc1918 in _RFC1918_NETWORKS):
        raise ValueError(f"L'adresse IP de {label} doit être privée (RFC 1918) : {ipv4}.")
    return str(ipv4)


def _validate_tcp_port(raw_port: object, label: str) -> int:
    """Valide un port TCP entier compris entre 1 et 65535 (tolère float entier StackReference)."""
    if isinstance(raw_port, bool):
        raise ValueError(f"Port TCP invalide pour {label} : {raw_port!r}.")
    if isinstance(raw_port, int):
        port = raw_port
    elif isinstance(raw_port, float) and raw_port.is_integer():
        port = int(raw_port)
    else:
        raise ValueError(f"Port TCP invalide pour {label} : {raw_port!r}.")
    if port < 1 or port > 65535:
        raise ValueError(f"Port TCP hors plage [1..65535] pour {label} : {raw_port!r}.")
    return port


def _resolve_required_str(mapping: Mapping[str, object], key: str, source: str) -> str:
    """Résout un champ chaîne non vide depuis un output de stack amont."""
    value = mapping.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"Champ {key!r} absent ou vide dans {source} (reçu : {value!r}).")
    return value.strip()


def _resolve_analytics_env_schema(
    pg_analytics_output: Mapping[str, object],
    env: str,
) -> tuple[str, str]:
    """Résout `(schema_name, db_user)` pour `env` depuis `PostgresAnalyticsStackOutput`."""
    raw_schemas = pg_analytics_output.get("env_schemas")
    if not isinstance(raw_schemas, Mapping) or env not in raw_schemas:
        available = sorted(raw_schemas) if isinstance(raw_schemas, Mapping) else []
        raise ValueError(
            f"L'environnement {env!r} est absent de postgres_analytics.env_schemas "
            f"(disponibles : {available})."
        )
    env_entry = raw_schemas[env]
    if not isinstance(env_entry, Mapping):
        raise ValueError(
            f"Entrée env_schemas[{env!r}] invalide dans PostgresAnalyticsStackOutput : "
            f"{env_entry!r}."
        )
    schema_name = _resolve_required_str(
        env_entry, "schema_name", f"PostgresAnalyticsStackOutput.env_schemas[{env!r}]"
    )
    db_user = _resolve_required_str(
        env_entry, "db_user", f"PostgresAnalyticsStackOutput.env_schemas[{env!r}]"
    )
    return schema_name, db_user


def _extract_pg_private_ip(
    private_network: scaleway.databases.outputs.InstancePrivateNetwork | None,
) -> str:
    """Extrait et valide l'IPv4 privée IPAM de l'instance PostgreSQL Main."""
    if private_network is None:
        raise ValueError(
            "Private Network absent sur l'instance PostgreSQL Main (private_network=None)."
        )
    return _validate_rfc1918_ip(private_network.ip, "l'instance PostgreSQL Main")


def _extract_pg_private_port(
    private_network: scaleway.databases.outputs.InstancePrivateNetwork | None,
) -> int:
    """Extrait le port PostgreSQL Main depuis `private_network` (défaut 5432)."""
    if private_network is None or private_network.port is None:
        return _DEFAULT_PG_PORT
    return _validate_tcp_port(private_network.port, "l'instance PostgreSQL Main")


def _extract_redis_private_host(
    private_networks: Sequence[scaleway.redis.outputs.ClusterPrivateNetwork | Mapping[str, Any]]
    | None,
    private_ips: Sequence[scaleway.redis.outputs.ClusterPrivateIp | Mapping[str, Any]] | None,
) -> str:
    """Extrait et valide l'IPv4 RFC 1918 du cluster Redis (private_networks puis fallback)."""
    candidate_ip: object = None
    if private_networks:
        first_pn = private_networks[0]
        ips = first_pn.get("ips") if isinstance(first_pn, Mapping) else first_pn.ips
        if isinstance(ips, Sequence) and not isinstance(ips, str) and ips:
            candidate_ip = ips[0]
    if not candidate_ip and private_ips:
        first_ip = private_ips[0]
        candidate_ip = (
            first_ip.get("address") if isinstance(first_ip, Mapping) else first_ip.address
        )
    return _validate_rfc1918_ip(candidate_ip, "le cluster Redis")


def _extract_redis_port(
    private_networks: Sequence[scaleway.redis.outputs.ClusterPrivateNetwork | Mapping[str, Any]]
    | None,
) -> int:
    """Extrait le port du cluster Redis depuis `private_networks[0].port` (défaut 6379)."""
    if not private_networks:
        return _DEFAULT_REDIS_PORT
    first_pn = private_networks[0]
    raw_port = first_pn.get("port") if isinstance(first_pn, Mapping) else first_pn.port
    if raw_port is None:
        return _DEFAULT_REDIS_PORT
    return _validate_tcp_port(raw_port, "le cluster Redis")


def _validate_pem_ca_cert(raw_cert: object, label: str) -> str:
    """Valide qu'un certificat CA est un bloc PEM complet non vide (valeur masquée en erreur)."""
    begin_marker = "-----BEGIN CERTIFICATE-----"
    end_marker = "-----END CERTIFICATE-----"
    if not isinstance(raw_cert, str):
        raise ValueError(
            f"Certificat CA {label} absent ou invalide (attendu un bloc PEM complet "
            f"{begin_marker!r} ... {end_marker!r}, valeur masquée)."
        )
    begin_idx = raw_cert.find(begin_marker)
    end_idx = raw_cert.find(end_marker)
    if begin_idx == -1 or end_idx == -1 or begin_idx >= end_idx:
        raise ValueError(
            f"Certificat CA {label} absent ou invalide (attendu un bloc PEM complet "
            f"{begin_marker!r} ... {end_marker!r}, valeur masquée)."
        )
    body = raw_cert[begin_idx + len(begin_marker) : end_idx]
    if not body.strip():
        raise ValueError(
            f"Certificat CA {label} absent ou invalide (corps PEM vide entre "
            f"{begin_marker!r} et {end_marker!r}, valeur masquée)."
        )
    return raw_cert.strip()


def _validate_redis_ca_cert(raw_cert: object) -> str:
    """Valide que le certificat CA TLS Redis est un bloc PEM complet non vide."""
    return _validate_pem_ca_cert(raw_cert, "TLS Redis")


def _build_bucket_policy_json(env: str, bucket_name: str, application_id: str) -> str:
    """Génère la BucketPolicy Scaleway S3 d'isolation stricte per-bucket (zéro Deny générique)."""
    policy = {
        "Version": "2023-04-17",
        "Id": f"docia-{env}-documents-isolation",
        "Statement": [
            {
                "Sid": "AllowEnvAppBucketAccess",
                "Effect": "Allow",
                "Principal": {
                    "SCW": [f"application_id:{application_id}"],
                },
                "Action": [
                    "s3:ListBucket",
                    "s3:GetObject",
                    "s3:PutObject",
                    "s3:DeleteObject",
                    "s3:AbortMultipartUpload",
                ],
                "Resource": [
                    bucket_name,
                    f"{bucket_name}/*",
                ],
            }
        ],
    }
    return json.dumps(policy, indent=2)


def _create_url_safe_password(
    ctx: InfraContext,
    component: str,
    *,
    override_special: str = _PASSWORD_OVERRIDE_SPECIAL,
) -> random.RandomPassword:
    """Crée un mot de passe aléatoire de 32 caractères URL-safe (sans `#`)."""
    return random.RandomPassword(
        ctx.resource_name(component),
        length=_PASSWORD_LENGTH,
        special=True,
        override_special=override_special,
        min_lower=1,
        min_upper=1,
        min_numeric=1,
        min_special=1,
        opts=ctx.protect_options(),
    )


def build_data_stack(
    ctx: InfraContext,
    cfg: DataStackConfig,
    network_output: pulumi.Output[NetworkStackOutput],
    postgres_analytics_output: pulumi.Output[PostgresAnalyticsStackOutput],
) -> DataStackResources:
    """Construit la stack Layer 2 `data` et exporte `stack_data` et `stack_secrets`."""
    validate_data_config(ctx, cfg)
    project_id = ctx.require_project_id()

    # Validation et encapsulation systématique en secret des identifiants S3 IAM DINUM
    s3_iam_app_id_out = pulumi.Output.secret(cfg.s3_iam_application_id).apply(
        lambda val: _validate_rfc4122_uuid_secret(val, "s3_iam_application_id")
    )
    s3_access_key_out = pulumi.Output.secret(cfg.s3_access_key).apply(_validate_s3_access_key)
    s3_secret_key_out = pulumi.Output.secret(cfg.s3_secret_key).apply(
        lambda val: _validate_rfc4122_uuid_secret(val, "s3_secret_key")
    )

    # Consommation des contrats amont
    private_network_id = network_output.apply(
        lambda out: _resolve_required_str(out, "private_network_id", "NetworkStackOutput")
    )
    analytics_db_private_host = postgres_analytics_output.apply(
        lambda out: _validate_rfc1918_ip(
            _resolve_required_str(out, "analytics_db_private_host", "PostgresAnalyticsStackOutput"),
            "PostgresAnalyticsStackOutput.analytics_db_private_host",
        )
    )
    analytics_db_port = postgres_analytics_output.apply(
        lambda out: _validate_tcp_port(
            out.get("analytics_db_port"), "PostgresAnalyticsStackOutput.analytics_db_port"
        )
    )
    analytics_db_name = postgres_analytics_output.apply(
        lambda out: _resolve_required_str(out, "analytics_db_name", "PostgresAnalyticsStackOutput")
    )
    analytics_env_schema = postgres_analytics_output.apply(
        lambda out: _resolve_analytics_env_schema(out, ctx.env)
    )
    analytics_db_schema = analytics_env_schema.apply(lambda pair: pair[0])
    analytics_db_user = analytics_env_schema.apply(lambda pair: pair[1])

    # 1. S3 Documents — Isolation stricte per-bucket (ZERO scaleway.iam.*)
    bucket_name = ctx.resource_name("documents")
    s3_bucket = scaleway.object.Bucket(
        bucket_name,
        name=bucket_name,
        region=ctx.region,
        project_id=project_id,
        tags=ctx.tags_as_dict(),
        force_destroy=False,
        lifecycle_rules=[
            scaleway.object.BucketLifecycleRuleArgs(
                id="expire-documents-rgpd-7d",
                enabled=True,
                expiration=scaleway.object.BucketLifecycleRuleExpirationArgs(
                    days=cfg.s3_lifecycle_expiration_days,
                ),
                abort_incomplete_multipart_upload_days=cfg.s3_abort_multipart_days,
            )
        ],
        opts=ctx.protect_options(),
    )

    s3_bucket_acl = scaleway.object.BucketAcl(
        ctx.resource_name("documents-acl"),
        bucket=s3_bucket.id,
        acl="private",
        project_id=project_id,
        region=ctx.region,
    )

    s3_bucket_sse = S3BucketServerSideEncryption(
        ctx.resource_name("documents-sse"),
        bucket_name=s3_bucket.name,
        region=ctx.region,
        sse_algorithm="AES256",
        opts=pulumi.ResourceOptions(depends_on=[s3_bucket]),
    )

    bucket_policy_json = pulumi.Output.all(s3_bucket.name, s3_iam_app_id_out).apply(
        lambda values: _build_bucket_policy_json(ctx.env, values[0], values[1])
    )
    # Sur Scaleway Object Storage, la BucketPolicy restreint immédiatement l'accès
    # opérateur au bucket : elle doit donc être appliquée en dernier (après ACL et SSE).
    s3_bucket_policy = scaleway.object.BucketPolicy(
        ctx.resource_name("documents-policy"),
        bucket=s3_bucket.id,
        policy=bucket_policy_json,
        project_id=project_id,
        region=ctx.region,
        opts=pulumi.ResourceOptions(depends_on=[s3_bucket_acl, s3_bucket_sse]),
    )

    # 2. Main PostgreSQL 16 (100% privé, IPAM, RGPD 7j, Option 5B : admin + api + worker + evals)
    pg_admin_user = f"docia_{ctx.env}_admin"
    pg_api_user_name = f"docia_{ctx.env}_api"
    pg_worker_user_name = f"docia_{ctx.env}_worker"
    pg_evals_user_name = f"docia_{ctx.env}_evals"

    pg_admin_password = _create_url_safe_password(ctx, "pg-main-admin-pwd")
    pg_api_password = _create_url_safe_password(ctx, "pg-main-api-pwd")
    pg_worker_password = _create_url_safe_password(ctx, "pg-main-worker-pwd")
    pg_evals_password = _create_url_safe_password(
        ctx, "pg-main-evals-pwd", override_special=_EVALS_PASSWORD_OVERRIDE_SPECIAL
    )

    pg_instance = scaleway.databases.Instance(
        ctx.resource_name("pg-main"),
        name=ctx.resource_name("pg-main"),
        engine=cfg.pg_engine,
        node_type=cfg.pg_node_type,
        is_ha_cluster=cfg.pg_is_ha_cluster,
        volume_type=cfg.pg_volume_type,
        volume_size_in_gb=cfg.pg_volume_size_in_gb,
        encryption_at_rest=cfg.pg_encryption_at_rest,
        user_name=pg_admin_user,
        password=pg_admin_password.result,
        private_network=scaleway.databases.InstancePrivateNetworkArgs(
            pn_id=private_network_id,
            enable_ipam=True,
        ),
        disable_backup=False,
        backup_same_region=True,
        backup_schedule_frequency=cfg.pg_backup_schedule_frequency,
        backup_schedule_retention=cfg.pg_backup_schedule_retention,
        settings=dict(_REQUIRED_PG_SETTINGS),
        project_id=project_id,
        region=ctx.region,
        tags=ctx.default_tags(),
        opts=ctx.protect_options(),
    )

    pg_acl = scaleway.databases.Acl(
        ctx.resource_name("pg-main-acl"),
        instance_id=pg_instance.id,
        acl_rules=[],
        region=ctx.region,
    )

    pg_database = scaleway.databases.Database(
        ctx.resource_name("pg-main-db"),
        instance_id=pg_instance.id,
        name=MAIN_DB_NAME,
        region=ctx.region,
        opts=ctx.protect_options(),
    )

    # SEC-05 (moindre privilège PostgreSQL Main) :
    # - Aucun rôle applicatif ne reçoit `is_admin=True` (pas d'appartenance au groupe `rdb`,
    #   zéro `CREATEROLE` / `CREATEDB` et isolation vis-à-vis de `document_ia_evals`).
    # - `docia_<env>_api` conserve `permission="all"` sur `document_ia` (DDL Alembic +
    #   administration des grants/DefaultPrivileges via `stacks/postgres_main`).
    # - `docia_<env>_worker` est limité à `permission="readwrite"` (0 downtime, `CONNECT`
    #   préservé, `CREATE` révoqué) ; `stacks/postgres_main` resserre ensuite ses privilèges
    #   au DML strict (`SELECT/INSERT/UPDATE/DELETE`) sans `TRUNCATE`.
    pg_user_api = scaleway.databases.User(
        ctx.resource_name("pg-main-user-api"),
        instance_id=pg_instance.id,
        name=pg_api_user_name,
        password=pg_api_password.result,
        is_admin=False,
        region=ctx.region,
        opts=ctx.protect_options(),
    )

    pg_user_worker = scaleway.databases.User(
        ctx.resource_name("pg-main-user-worker"),
        instance_id=pg_instance.id,
        name=pg_worker_user_name,
        password=pg_worker_password.result,
        is_admin=False,
        region=ctx.region,
        opts=ctx.protect_options(),
    )

    pg_privilege_api = scaleway.databases.Privilege(
        ctx.resource_name("pg-main-priv-api"),
        instance_id=pg_instance.id,
        user_name=pg_user_api.name,
        database_name=pg_database.name,
        permission="all",
        region=ctx.region,
        opts=pulumi.ResourceOptions(depends_on=[pg_database, pg_user_api]),
    )

    pg_privilege_worker = scaleway.databases.Privilege(
        ctx.resource_name("pg-main-priv-worker"),
        instance_id=pg_instance.id,
        user_name=pg_user_worker.name,
        database_name=pg_database.name,
        permission="readwrite",
        region=ctx.region,
        opts=pulumi.ResourceOptions(depends_on=[pg_database, pg_user_worker]),
    )

    # Base & rôle dédiés à la console d'évaluation (`document_ia_evals`, moindre privilège)
    pg_database_evals = scaleway.databases.Database(
        ctx.resource_name("pg-main-db-evals"),
        instance_id=pg_instance.id,
        name=EVALS_DB_NAME,
        region=ctx.region,
        opts=ctx.protect_options(),
    )

    pg_user_evals = scaleway.databases.User(
        ctx.resource_name("pg-main-user-evals"),
        instance_id=pg_instance.id,
        name=pg_evals_user_name,
        password=pg_evals_password.result,
        is_admin=False,
        region=ctx.region,
        opts=ctx.protect_options(),
    )

    pg_privilege_evals = scaleway.databases.Privilege(
        ctx.resource_name("pg-main-priv-evals"),
        instance_id=pg_instance.id,
        user_name=pg_user_evals.name,
        database_name=pg_database_evals.name,
        permission="all",
        region=ctx.region,
        opts=pulumi.ResourceOptions(depends_on=[pg_database_evals, pg_user_evals]),
    )

    pg_main_private_host = pg_instance.private_network.apply(_extract_pg_private_ip)
    pg_main_port = pg_instance.private_network.apply(_extract_pg_private_port)
    pg_ca_certificate = pulumi.Output.secret(
        pg_instance.certificate.apply(lambda cert: _validate_pem_ca_cert(cert, "PostgreSQL Main"))
    )

    # 3. Managed Redis 8.6.6 (>= 7.0, 100% privé, TLS & noeviction)
    redis_username = f"docia_{ctx.env}_redis"
    redis_password = _create_url_safe_password(ctx, "redis-pwd")

    redis_cluster = scaleway.redis.Cluster(
        ctx.resource_name("redis"),
        name=ctx.resource_name("redis"),
        version=cfg.redis_version,
        node_type=cfg.redis_node_type,
        cluster_size=cfg.redis_cluster_size,
        user_name=redis_username,
        password=redis_password.result,
        tls_enabled=cfg.redis_tls_enabled,
        settings={"maxmemory-policy": cfg.redis_maxmemory_policy},
        private_networks=[
            scaleway.redis.ClusterPrivateNetworkArgs(id=private_network_id),
        ],
        project_id=project_id,
        zone=ctx.zone,
        tags=ctx.default_tags(),
        opts=ctx.protect_options(),
    )

    redis_private_host = pulumi.Output.all(
        redis_cluster.private_networks,
        redis_cluster.private_ips,
    ).apply(lambda values: _extract_redis_private_host(values[0], values[1]))
    redis_port = redis_cluster.private_networks.apply(_extract_redis_port)
    redis_ca_cert = redis_cluster.certificate.apply(_validate_redis_ca_cert)

    # 4. Export des contrats typés `stack_data` (22 clés non sensibles) & `stack_secrets` (10 clés)
    stack_data: dict[str, Any] = {
        "env": ctx.env,
        "network_boundary": cfg.network_env,
        "s3_bucket_name": s3_bucket.name,
        "s3_endpoint_url": f"https://s3.{ctx.region}.scw.cloud",
        "s3_region": ctx.region,
        "pg_main_instance_id": pg_instance.id,
        "pg_main_private_host": pg_main_private_host,
        "pg_main_port": pg_main_port,
        "pg_main_db_name": MAIN_DB_NAME,
        "pg_main_api_user": pg_api_user_name,
        "pg_main_worker_user": pg_worker_user_name,
        "pg_main_evals_db_name": EVALS_DB_NAME,
        "pg_main_evals_user": pg_evals_user_name,
        "redis_cluster_id": redis_cluster.id,
        "redis_private_host": redis_private_host,
        "redis_port": redis_port,
        "redis_tls_enabled": cfg.redis_tls_enabled,
        "analytics_db_private_host": analytics_db_private_host,
        "analytics_db_port": analytics_db_port,
        "analytics_db_name": analytics_db_name,
        "analytics_db_schema": analytics_db_schema,
        "analytics_db_user": analytics_db_user,
    }
    if frozenset(stack_data) != _EXPECTED_OUTPUT_KEYS:
        raise RuntimeError(
            "Contrat DataStackOutput rompu : "
            f"attendu={sorted(_EXPECTED_OUTPUT_KEYS)}, obtenu={sorted(stack_data)}"
        )

    stack_secrets: dict[str, Any] = {
        "s3_iam_application_id": s3_iam_app_id_out,
        "s3_access_key": s3_access_key_out,
        "s3_secret_key": s3_secret_key_out,
        "pg_main_api_password": pg_api_password.result,
        "pg_main_worker_password": pg_worker_password.result,
        "pg_main_evals_password": pg_evals_password.result,
        "pg_ca_certificate": pg_ca_certificate,
        "redis_username": redis_username,
        "redis_password": redis_password.result,
        "redis_ca_cert": redis_ca_cert,
    }
    if frozenset(stack_secrets) != _EXPECTED_SECRET_KEYS:
        raise RuntimeError(
            "Contrat DataStackSecrets rompu : "
            f"attendu={sorted(_EXPECTED_SECRET_KEYS)}, obtenu={sorted(stack_secrets)}"
        )

    export_stack_data(stack_data)
    export_stack_secrets(stack_secrets)

    return {
        "s3_bucket": s3_bucket,
        "s3_bucket_acl": s3_bucket_acl,
        "s3_bucket_sse": s3_bucket_sse,
        "s3_bucket_policy": s3_bucket_policy,
        "pg_admin_password": pg_admin_password,
        "pg_api_password": pg_api_password,
        "pg_worker_password": pg_worker_password,
        "pg_evals_password": pg_evals_password,
        "pg_instance": pg_instance,
        "pg_acl": pg_acl,
        "pg_database": pg_database,
        "pg_database_evals": pg_database_evals,
        "pg_user_api": pg_user_api,
        "pg_user_worker": pg_user_worker,
        "pg_user_evals": pg_user_evals,
        "pg_privilege_api": pg_privilege_api,
        "pg_privilege_worker": pg_privilege_worker,
        "pg_privilege_evals": pg_privilege_evals,
        "redis_password": redis_password,
        "redis_cluster": redis_cluster,
        "stack_data": stack_data,
        "stack_secrets": stack_secrets,
    }


if __name__ == "__main__":
    _ctx = InfraContext.from_pulumi()
    _cfg = load_data_config(pulumi.Config(), env=_ctx.env, is_prod=_ctx.is_prod)
    build_data_stack(
        _ctx,
        _cfg,
        get_network_stack_output(_cfg.network_env),
        get_postgres_analytics_stack_output(_cfg.postgres_analytics_env),
    )
