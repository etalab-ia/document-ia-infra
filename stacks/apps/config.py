from __future__ import annotations

import base64
import hmac
import ipaddress
import math
import re
from dataclasses import dataclass, field
from decimal import Decimal
from typing import TypeIs
from urllib.parse import urlparse

import pulumi

from infra_lib import (
    InfraContext,
)
from infra_lib import (
    validate_pem_certificate as validate_pem_certificate,
)

DEFAULT_BASE_ENV = "shared"
DEFAULT_POSTGRES_ANALYTICS_ENV = "shared"
DEFAULT_APP_IMAGE_VERSION = "v1.1.1"
DEFAULT_BASE_DOMAIN = "document-ia.beta.gouv.fr"
DEFAULT_EVENT_CONSUMER_GROUP = "document-ia-worker-workflow"
DEFAULT_REGISTRY_PULL_USERNAME = "nologin"
DEFAULT_OPENAI_BASE_URL = "https://albert.api.etalab.gouv.fr/v1"

DEFAULT_API_REPLICAS_NON_PROD = 1
DEFAULT_API_REPLICAS_PROD = 1
DEFAULT_WEB_CONCURRENCY_NON_PROD = 1
DEFAULT_WEB_CONCURRENCY_PROD = 2
DEFAULT_MAX_FILE_SIZE = 26_214_400
DEFAULT_RATE_LIMIT_PER_MINUTE_NON_PROD = 100
DEFAULT_RATE_LIMIT_PER_MINUTE_PROD = 300
DEFAULT_RATE_LIMIT_PER_DAY_NON_PROD = 1000
DEFAULT_RATE_LIMIT_PER_DAY_PROD = 5000
DEFAULT_REDIS_WORKER_NUMBER = 10
DEFAULT_WORKER_DB_MAX_CONNECTIONS = 5
DEFAULT_WORKER_CPU_REQUEST = "1500m"
DEFAULT_WORKER_OMP_NUM_THREADS = 2
DEFAULT_WORKER_OMP_THREAD_LIMIT = 2
MIN_WORKER_CPU_REQUEST_MILLICORES = 100
MAX_WORKER_CPU_REQUEST_MILLICORES = 64_000
MAX_WORKER_CPU_THREADS = 16
DEFAULT_QRDET_MODEL_SIZE = "s"
DEFAULT_WORKER_DRAIN_TIMEOUT_S = 150.0
DEFAULT_WORKER_SHUTDOWN_TIMEOUT_S = 170.0
MAX_WORKER_TIMEOUT_S = 300.0
DEFAULT_KEDA_MIN_REPLICAS_NON_PROD = 1
DEFAULT_KEDA_MIN_REPLICAS_PROD = 2
DEFAULT_KEDA_MAX_REPLICAS_NON_PROD = 3
DEFAULT_KEDA_MAX_REPLICAS_PROD = 5
DEFAULT_KEDA_LAG_COUNT = 10
DEFAULT_KEDA_POLLING_INTERVAL = 30
DEFAULT_PPI_RETENTION_DAYS = 7
DEFAULT_PPI_BATCH_SIZE = 1000
DEFAULT_ANALYTICS_EVENT_BATCH_SIZE = 2000

MIN_PEPPER_LENGTH = 32
MIN_KEDA_POLLING_INTERVAL = 5
MIN_PPI_RETENTION_DAYS = 1
MAX_PPI_RETENTION_DAYS = 7
FERNET_KEY_LENGTH = 44
FERNET_KEY_RAW_BYTES = 32

# SEC-06 : vérification CA PostgreSQL obligatoire en fail-closed (CA privée Scaleway RDB
# montée en lecture seule sous `/etc/ssl/postgres/{main,analytics}/ca.crt`).
DEFAULT_PG_SSL_MODE = "verify-ca"
ALLOWED_PG_SSL_MODES: frozenset[str] = frozenset({"verify-ca", "verify-full"})

# `document-ia` ne bundle que `qrdet-s.pt` et lève `ModelArtifactIntegrityError` au démarrage
# pour toute autre taille de modèle.
ALLOWED_QRDET_MODEL_SIZES: frozenset[str] = frozenset({"s"})

_DISALLOWED_PEPPER_VALUES: frozenset[str] = frozenset(
    {"default_pepper_hash_value", "default_pepper_chk_value"}
)
_DISALLOWED_DOMAINS: frozenset[str] = frozenset(
    {"example.com", "example.org", "example.net", "localhost", "invalid", "test", "local"}
)
_RFC1918_NETWORKS: tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
)

_BOUNDARY_NAME_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?$")
_ENV_SLUG_RE = re.compile(r"^[a-z](?:[a-z0-9-]{0,19}[a-z0-9])?$")
_OCI_TAG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_OCI_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_PLACEHOLDER_IMAGE_DIGEST = "sha256:" + "0" * 64
_OCI_REPO_RE = re.compile(r"^[a-z0-9][a-z0-9._/-]*(?::[0-9]+)?(?:/[a-z0-9._-]+)*$")
_CONSUMER_GROUP_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_FQDN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_API_KEY_PART_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_API_KEY_EDGE_PART_RE = re.compile(r"^[A-Za-z0-9-]+$")
_K8S_CPU_MILLICORES_RE = re.compile(r"^[1-9][0-9]*m$")
_K8S_CPU_CORES_RE = re.compile(r"^(?:0|[1-9][0-9]*)(?:\.[0-9]+)?$")


@dataclass(frozen=True, slots=True)
class AppsStackConfig:
    """Configuration typée de la stack Layer 4 `apps` (`staging`, `sandbox`, `prod`)."""

    # Secrets applicatifs & registry (jamais affichés dans repr())
    openai_api_key: str | pulumi.Output[str] = field(repr=False)
    api_key_pepper_hash: str | pulumi.Output[str] = field(repr=False)
    api_key_pepper_chk: str | pulumi.Output[str] = field(repr=False)
    webhook_secret_encryption_key: str | pulumi.Output[str] = field(repr=False)
    document_ia_api_key: str | pulumi.Output[str] = field(repr=False)
    registry_pull_password: str | pulumi.Output[str] = field(repr=False)

    # Références stacks amont & identifiant APP_ENV applicatif
    app_env: str = ""
    base_env: str = DEFAULT_BASE_ENV
    network_env: str = "staging"
    cluster_env: str = "staging"
    postgres_analytics_env: str = DEFAULT_POSTGRES_ANALYTICS_ENV

    # Images OCI & Registry Scaleway
    app_image_version: str = DEFAULT_APP_IMAGE_VERSION
    registry_pull_username: str = DEFAULT_REGISTRY_PULL_USERNAME
    api_image: str | None = None
    worker_image: str | None = None
    remove_ppi_image: str | None = None
    replicate_analytics_image: str | None = None
    api_image_digest: str | None = None
    worker_image_digest: str | None = None
    remove_ppi_image_digest: str | None = None
    replicate_analytics_image_digest: str | None = None

    # DNS, URL publique API & Ingress
    base_domain: str = DEFAULT_BASE_DOMAIN
    api_hostname: str | None = None
    base_url: str | None = None
    ingress_enabled: bool = True

    # Redis Streams & PostgreSQL SSL
    event_consumer_group: str = DEFAULT_EVENT_CONSUMER_GROUP
    pg_ssl_mode: str = DEFAULT_PG_SSL_MODE

    # Dimensionnement API
    api_replicas: int = DEFAULT_API_REPLICAS_NON_PROD
    web_concurrency: int = DEFAULT_WEB_CONCURRENCY_NON_PROD
    api_key_allow_v1: bool = False
    max_file_size: int = DEFAULT_MAX_FILE_SIZE
    rate_limit_requests_per_minute: int = DEFAULT_RATE_LIMIT_PER_MINUTE_NON_PROD
    rate_limit_requests_per_day: int = DEFAULT_RATE_LIMIT_PER_DAY_NON_PROD

    # Dimensionnement Worker & KEDA
    redis_worker_number: int = DEFAULT_REDIS_WORKER_NUMBER
    worker_db_max_connections: int = DEFAULT_WORKER_DB_MAX_CONNECTIONS
    worker_cpu_request: str = DEFAULT_WORKER_CPU_REQUEST
    worker_omp_num_threads: int = DEFAULT_WORKER_OMP_NUM_THREADS
    worker_omp_thread_limit: int = DEFAULT_WORKER_OMP_THREAD_LIMIT
    qrdet_model_size: str = DEFAULT_QRDET_MODEL_SIZE
    worker_drain_timeout_s: float = DEFAULT_WORKER_DRAIN_TIMEOUT_S
    worker_shutdown_timeout_s: float = DEFAULT_WORKER_SHUTDOWN_TIMEOUT_S
    openai_base_url: str = DEFAULT_OPENAI_BASE_URL
    keda_min_replicas: int = DEFAULT_KEDA_MIN_REPLICAS_NON_PROD
    keda_max_replicas: int = DEFAULT_KEDA_MAX_REPLICAS_NON_PROD
    keda_lag_count: int = DEFAULT_KEDA_LAG_COUNT
    keda_polling_interval: int = DEFAULT_KEDA_POLLING_INTERVAL

    # CronJobs RGPD / Analytics
    ppi_retention_days: int = DEFAULT_PPI_RETENTION_DAYS
    ppi_batch_size: int = DEFAULT_PPI_BATCH_SIZE
    analytics_event_batch_size: int = DEFAULT_ANALYTICS_EVENT_BATCH_SIZE


def _is_strict_int(value: object) -> TypeIs[int]:
    """Retourne True uniquement pour les vrais entiers (exclut les booléens)."""
    return isinstance(value, int) and not isinstance(value, bool)


def _is_strict_number(value: object) -> TypeIs[int | float]:
    """Retourne True uniquement pour les vrais nombres int/float (exclut les booléens)."""
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _get_optional_stripped(config: pulumi.Config, key: str) -> str | None:
    raw = config.get(key)
    if raw is None:
        return None
    stripped = raw.strip()
    return stripped if stripped else None


def load_apps_config(
    config: pulumi.Config,
    *,
    env: str,
    is_prod: bool = False,
) -> AppsStackConfig:
    """Charge la configuration typée de `stacks/apps` depuis `pulumi.Config`."""
    raw_app_env = config.get("app_env")
    app_env = env.strip() if raw_app_env is None else raw_app_env.strip()

    raw_base_env = config.get("base_env")
    base_env = DEFAULT_BASE_ENV if raw_base_env is None else raw_base_env.strip()

    raw_network_env = config.get("network_env")
    network_env = env.strip() if raw_network_env is None else raw_network_env.strip()

    raw_cluster_env = config.get("cluster_env")
    cluster_env = env.strip() if raw_cluster_env is None else raw_cluster_env.strip()

    raw_pg_ana_env = config.get("postgres_analytics_env")
    postgres_analytics_env = (
        DEFAULT_POSTGRES_ANALYTICS_ENV if raw_pg_ana_env is None else raw_pg_ana_env.strip()
    )

    raw_version = config.get("app_image_version")
    app_image_version = DEFAULT_APP_IMAGE_VERSION if raw_version is None else raw_version.strip()

    raw_reg_user = config.get("registry_pull_username")
    registry_pull_username = (
        DEFAULT_REGISTRY_PULL_USERNAME if raw_reg_user is None else raw_reg_user.strip()
    )

    raw_base_domain = config.get("base_domain")
    base_domain = DEFAULT_BASE_DOMAIN if raw_base_domain is None else raw_base_domain.strip()

    raw_ingress_enabled = config.get_bool("ingress_enabled")
    ingress_enabled = True if raw_ingress_enabled is None else raw_ingress_enabled

    raw_consumer_group = config.get("event_consumer_group")
    event_consumer_group = (
        DEFAULT_EVENT_CONSUMER_GROUP if raw_consumer_group is None else raw_consumer_group.strip()
    )

    raw_pg_ssl_mode = config.get("pg_ssl_mode")
    pg_ssl_mode = DEFAULT_PG_SSL_MODE if raw_pg_ssl_mode is None else raw_pg_ssl_mode.strip()

    default_api_replicas = DEFAULT_API_REPLICAS_PROD if is_prod else DEFAULT_API_REPLICAS_NON_PROD
    raw_api_replicas = config.get_int("api_replicas")
    api_replicas = default_api_replicas if raw_api_replicas is None else raw_api_replicas

    default_web_concurrency = (
        DEFAULT_WEB_CONCURRENCY_PROD if is_prod else DEFAULT_WEB_CONCURRENCY_NON_PROD
    )
    raw_web_concurrency = config.get_int("web_concurrency")
    web_concurrency = (
        default_web_concurrency if raw_web_concurrency is None else raw_web_concurrency
    )

    raw_allow_v1 = config.get_bool("api_key_allow_v1")
    api_key_allow_v1 = False if raw_allow_v1 is None else raw_allow_v1

    raw_max_file_size = config.get_int("max_file_size")
    max_file_size = DEFAULT_MAX_FILE_SIZE if raw_max_file_size is None else raw_max_file_size

    default_rpm = (
        DEFAULT_RATE_LIMIT_PER_MINUTE_PROD if is_prod else DEFAULT_RATE_LIMIT_PER_MINUTE_NON_PROD
    )
    raw_rpm = config.get_int("rate_limit_requests_per_minute")
    rate_limit_requests_per_minute = default_rpm if raw_rpm is None else raw_rpm

    default_rpd = (
        DEFAULT_RATE_LIMIT_PER_DAY_PROD if is_prod else DEFAULT_RATE_LIMIT_PER_DAY_NON_PROD
    )
    raw_rpd = config.get_int("rate_limit_requests_per_day")
    rate_limit_requests_per_day = default_rpd if raw_rpd is None else raw_rpd

    raw_worker_num = config.get_int("redis_worker_number")
    redis_worker_number = DEFAULT_REDIS_WORKER_NUMBER if raw_worker_num is None else raw_worker_num

    raw_worker_db_conn = config.get_int("worker_db_max_connections")
    worker_db_max_connections = (
        DEFAULT_WORKER_DB_MAX_CONNECTIONS if raw_worker_db_conn is None else raw_worker_db_conn
    )

    raw_worker_cpu = config.get("worker_cpu_request")
    worker_cpu_request = (
        DEFAULT_WORKER_CPU_REQUEST if raw_worker_cpu is None else raw_worker_cpu.strip()
    )

    raw_worker_omp_threads = config.get_int("worker_omp_num_threads")
    worker_omp_num_threads = (
        DEFAULT_WORKER_OMP_NUM_THREADS if raw_worker_omp_threads is None else raw_worker_omp_threads
    )

    raw_worker_omp_limit = config.get_int("worker_omp_thread_limit")
    worker_omp_thread_limit = (
        DEFAULT_WORKER_OMP_THREAD_LIMIT if raw_worker_omp_limit is None else raw_worker_omp_limit
    )

    raw_qrdet = config.get("qrdet_model_size")
    qrdet_model_size = DEFAULT_QRDET_MODEL_SIZE if raw_qrdet is None else raw_qrdet.strip()

    raw_drain = config.get_float("worker_drain_timeout_s")
    worker_drain_timeout_s = DEFAULT_WORKER_DRAIN_TIMEOUT_S if raw_drain is None else raw_drain

    raw_shutdown = config.get_float("worker_shutdown_timeout_s")
    worker_shutdown_timeout_s = (
        DEFAULT_WORKER_SHUTDOWN_TIMEOUT_S if raw_shutdown is None else raw_shutdown
    )

    raw_openai_base = config.get("openai_base_url")
    openai_base_url = (
        DEFAULT_OPENAI_BASE_URL if raw_openai_base is None else raw_openai_base.strip()
    )

    default_keda_min = (
        DEFAULT_KEDA_MIN_REPLICAS_PROD if is_prod else DEFAULT_KEDA_MIN_REPLICAS_NON_PROD
    )
    raw_keda_min = config.get_int("keda_min_replicas")
    keda_min_replicas = default_keda_min if raw_keda_min is None else raw_keda_min

    default_keda_max = (
        DEFAULT_KEDA_MAX_REPLICAS_PROD if is_prod else DEFAULT_KEDA_MAX_REPLICAS_NON_PROD
    )
    raw_keda_max = config.get_int("keda_max_replicas")
    keda_max_replicas = default_keda_max if raw_keda_max is None else raw_keda_max

    raw_keda_lag = config.get_int("keda_lag_count")
    keda_lag_count = DEFAULT_KEDA_LAG_COUNT if raw_keda_lag is None else raw_keda_lag

    raw_keda_poll = config.get_int("keda_polling_interval")
    keda_polling_interval = (
        DEFAULT_KEDA_POLLING_INTERVAL if raw_keda_poll is None else raw_keda_poll
    )

    raw_ppi_ret = config.get_int("ppi_retention_days")
    ppi_retention_days = DEFAULT_PPI_RETENTION_DAYS if raw_ppi_ret is None else raw_ppi_ret

    raw_ppi_batch = config.get_int("ppi_batch_size")
    ppi_batch_size = DEFAULT_PPI_BATCH_SIZE if raw_ppi_batch is None else raw_ppi_batch

    raw_ana_batch = config.get_int("analytics_event_batch_size")
    analytics_event_batch_size = (
        DEFAULT_ANALYTICS_EVENT_BATCH_SIZE if raw_ana_batch is None else raw_ana_batch
    )

    # Secrets requis
    openai_api_key = config.require_secret("openai_api_key")
    api_key_pepper_hash = config.require_secret("api_key_pepper_hash")
    api_key_pepper_chk = config.require_secret("api_key_pepper_chk")
    webhook_secret_encryption_key = config.require_secret("webhook_secret_encryption_key")
    document_ia_api_key = config.require_secret("document_ia_api_key")
    registry_pull_password = config.require_secret("registry_pull_password")

    return AppsStackConfig(
        openai_api_key=openai_api_key,
        api_key_pepper_hash=api_key_pepper_hash,
        api_key_pepper_chk=api_key_pepper_chk,
        webhook_secret_encryption_key=webhook_secret_encryption_key,
        document_ia_api_key=document_ia_api_key,
        registry_pull_password=registry_pull_password,
        app_env=app_env,
        base_env=base_env,
        network_env=network_env,
        cluster_env=cluster_env,
        postgres_analytics_env=postgres_analytics_env,
        app_image_version=app_image_version,
        registry_pull_username=registry_pull_username,
        api_image=_get_optional_stripped(config, "api_image"),
        worker_image=_get_optional_stripped(config, "worker_image"),
        remove_ppi_image=_get_optional_stripped(config, "remove_ppi_image"),
        replicate_analytics_image=_get_optional_stripped(config, "replicate_analytics_image"),
        api_image_digest=_get_optional_stripped(config, "api_image_digest"),
        worker_image_digest=_get_optional_stripped(config, "worker_image_digest"),
        remove_ppi_image_digest=_get_optional_stripped(config, "remove_ppi_image_digest"),
        replicate_analytics_image_digest=_get_optional_stripped(
            config, "replicate_analytics_image_digest"
        ),
        base_domain=base_domain,
        api_hostname=_get_optional_stripped(config, "api_hostname"),
        base_url=_get_optional_stripped(config, "base_url"),
        ingress_enabled=ingress_enabled,
        event_consumer_group=event_consumer_group,
        pg_ssl_mode=pg_ssl_mode,
        api_replicas=api_replicas,
        web_concurrency=web_concurrency,
        api_key_allow_v1=api_key_allow_v1,
        max_file_size=max_file_size,
        rate_limit_requests_per_minute=rate_limit_requests_per_minute,
        rate_limit_requests_per_day=rate_limit_requests_per_day,
        redis_worker_number=redis_worker_number,
        worker_db_max_connections=worker_db_max_connections,
        worker_cpu_request=worker_cpu_request,
        worker_omp_num_threads=worker_omp_num_threads,
        worker_omp_thread_limit=worker_omp_thread_limit,
        qrdet_model_size=qrdet_model_size,
        worker_drain_timeout_s=worker_drain_timeout_s,
        worker_shutdown_timeout_s=worker_shutdown_timeout_s,
        openai_base_url=openai_base_url,
        keda_min_replicas=keda_min_replicas,
        keda_max_replicas=keda_max_replicas,
        keda_lag_count=keda_lag_count,
        keda_polling_interval=keda_polling_interval,
        ppi_retention_days=ppi_retention_days,
        ppi_batch_size=ppi_batch_size,
        analytics_event_batch_size=analytics_event_batch_size,
    )


def validate_non_empty_secret(value: object, field_name: str) -> str:
    """Valide qu'un secret est une chaîne non vide sans jamais l'exposer dans l'erreur."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError(
            f"{field_name} invalide : valeur secrète non vide requise (valeur masquée)."
        )
    return value.strip()


def validate_pepper_secret(value: object, field_name: str) -> str:
    """Valide un pepper HMAC (`>= 32` caractères, valeurs par défaut interdites, sans écho)."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError(
            f"{field_name} invalide : valeur non vide requise (>= {MIN_PEPPER_LENGTH} car., "
            "valeur masquée)."
        )
    stripped = value.strip()
    if stripped.lower() in _DISALLOWED_PEPPER_VALUES:
        raise ValueError(
            f"{field_name} invalide : valeur par défaut interdite en environnement déployé "
            "(valeur masquée)."
        )
    if len(stripped) < MIN_PEPPER_LENGTH:
        raise ValueError(
            f"{field_name} invalide : longueur minimale de {MIN_PEPPER_LENGTH} caractères "
            "requise (valeur masquée)."
        )
    return stripped


def validate_distinct_peppers(pepper_hash: str, pepper_chk: str) -> None:
    """Impose la séparation de domaine cryptographique entre hash et chk (sans écho)."""
    if hmac.compare_digest(pepper_hash, pepper_chk):
        raise ValueError(
            "api_key_pepper_hash et api_key_pepper_chk doivent être strictement distincts "
            "(valeur masquée)."
        )


def validate_fernet_key(value: object, field_name: str = "webhook_secret_encryption_key") -> str:
    """Valide une clé Fernet (44 car. urlsafe-base64 décodant exactement 32 octets, sans écho)."""
    if not isinstance(value, str):
        raise ValueError(
            f"{field_name} invalide : clé Fernet urlsafe-base64 de {FERNET_KEY_LENGTH} car. "
            "requise (valeur masquée)."
        )
    stripped = value.strip()
    if len(stripped) != FERNET_KEY_LENGTH:
        raise ValueError(
            f"{field_name} invalide : attendu une clé Fernet de {FERNET_KEY_LENGTH} caractères "
            "urlsafe-base64 (valeur masquée)."
        )
    try:
        raw_bytes = base64.urlsafe_b64decode(stripped.encode("ascii"))
    except (ValueError, UnicodeEncodeError) as exc:
        raise ValueError(
            f"{field_name} invalide : encodage urlsafe-base64 Fernet invalide (valeur masquée)."
        ) from exc
    if (
        len(raw_bytes) != FERNET_KEY_RAW_BYTES
        or base64.urlsafe_b64encode(raw_bytes).decode("ascii") != stripped
    ):
        raise ValueError(
            f"{field_name} invalide : la clé Fernet doit décoder exactement "
            f"{FERNET_KEY_RAW_BYTES} octets en urlsafe-base64 canonique (valeur masquée)."
        )
    return stripped


def validate_document_ia_api_key(value: object, env: str) -> str:
    """Valide `DOCUMENT_IA_API_KEY` (`dia_<env>_<1|2>_<prefix>_<body>_<chk>`) sans écho."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError(
            "document_ia_api_key invalide : clé API non vide requise (valeur masquée)."
        )
    stripped = value.strip()
    expected_prefix = f"dia_{env}_"
    if not stripped.startswith(expected_prefix):
        raise ValueError(
            f"document_ia_api_key invalide : doit commencer par 'dia_{env}_' pour "
            f"l'environnement {env!r} (valeur masquée)."
        )
    remainder = stripped.removeprefix(expected_prefix)
    version, sep_ver, rest = remainder.partition("_")
    if version not in {"1", "2"} or sep_ver != "_":
        raise ValueError(
            f"document_ia_api_key invalide : format attendu "
            f"'dia_{env}_<1|2>_<prefix>_<body>_<chk>' (valeur masquée)."
        )
    key_prefix, sep_prefix, body_and_chk = rest.partition("_")
    body, sep_chk, chk = body_and_chk.rpartition("_")
    if (
        sep_prefix != "_"
        or sep_chk != "_"
        or not key_prefix
        or not body
        or not chk
        or not _API_KEY_EDGE_PART_RE.fullmatch(key_prefix)
        or not _API_KEY_PART_RE.fullmatch(body)
        or not _API_KEY_EDGE_PART_RE.fullmatch(chk)
    ):
        raise ValueError(
            f"document_ia_api_key invalide : structure 'dia_{env}_<1|2>_<prefix>_<body>_<chk>' "
            "incomplète ou malformée (valeur masquée)."
        )
    return stripped


def validate_rfc1918_host(raw_ip: object, label: str) -> str:
    """Valide une adresse IPv4 stricte appartenant à une plage RFC 1918."""
    if not isinstance(raw_ip, str) or not raw_ip.strip():
        raise ValueError(f"Adresse IPv4 privée absente ou vide pour {label} (reçu : {raw_ip!r}).")
    try:
        addr = ipaddress.IPv4Address(raw_ip.strip())
    except (ipaddress.AddressValueError, ValueError) as exc:
        raise ValueError(f"Adresse IPv4 invalide pour {label} : {raw_ip!r}.") from exc
    if not any(addr in net for net in _RFC1918_NETWORKS):
        raise ValueError(f"Adresse IPv4 non privée pour {label} : {addr} (plage RFC 1918 requise).")
    return str(addr)


def validate_tcp_port(raw_port: object, label: str) -> int:
    """Valide un port TCP dans `1..65535` (accepte les `float` entiers de `StackReference`)."""
    if _is_strict_int(raw_port):
        port = raw_port
    elif isinstance(raw_port, float) and math.isfinite(raw_port) and raw_port.is_integer():
        port = int(raw_port)
    else:
        raise ValueError(f"Port TCP invalide pour {label} : {raw_port!r} (attendu 1..65535).")
    if not (1 <= port <= 65535):
        raise ValueError(f"Port TCP invalide pour {label} : {raw_port!r} (attendu 1..65535).")
    return port


def _validate_fqdn(value: str, field_name: str) -> str:
    """Valide un nom de domaine FQDN strict et rejette tout domaine placeholder."""
    if not isinstance(value, str):
        raise ValueError(f"{field_name} invalide : FQDN requis (reçu : {value!r}).")
    cleaned = value.strip().lower().rstrip(".")
    if not cleaned or len(cleaned) > 253 or "." not in cleaned:
        raise ValueError(f"{field_name} invalide : FQDN complet requis (reçu : {value!r}).")
    labels = cleaned.split(".")
    if any(not _FQDN_LABEL_RE.fullmatch(label) for label in labels):
        raise ValueError(f"{field_name} invalide : syntaxe DNS FQDN non conforme ({value!r}).")
    if cleaned in _DISALLOWED_DOMAINS or any(
        cleaned.endswith(f".{disallowed}") for disallowed in _DISALLOWED_DOMAINS
    ):
        raise ValueError(
            f"{field_name} invalide : domaine placeholder ou local interdit ({cleaned!r})."
        )
    return cleaned


def validate_https_url(value: object, field_name: str) -> str:
    """Valide une URL HTTPS publique (rejette HTTP, credentials embarqués et IPs non globales)."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field_name} invalide : URL HTTPS non vide requise.")
    cleaned = value.strip()
    parsed = urlparse(cleaned)
    if parsed.username is not None or parsed.password is not None:
        raise ValueError(
            f"{field_name} invalide : les identifiants embarqués dans l'URL sont interdits "
            "(valeur masquée)."
        )
    if parsed.scheme != "https" or not parsed.hostname:
        raise ValueError(
            f"{field_name} invalide : URL en 'https://' avec hôte valide requise ({value!r})."
        )
    host = parsed.hostname.lower()
    if host in _DISALLOWED_DOMAINS or any(
        host.endswith(f".{disallowed}") for disallowed in _DISALLOWED_DOMAINS
    ):
        raise ValueError(f"{field_name} invalide : hôte local ou placeholder interdit ({host!r}).")
    try:
        ip_obj = ipaddress.ip_address(host)
    except ValueError:
        _validate_fqdn(host, field_name)
    else:
        if not ip_obj.is_global:
            raise ValueError(
                f"{field_name} invalide : adresse IP non publique/globale interdite ({host!r})."
            )
    return cleaned


def _validate_app_image_version(version: str) -> str:
    """Valide un tag de version applicatif (interdit vide et 'latest')."""
    if not isinstance(version, str) or not version.strip():
        raise ValueError("app_image_version invalide : tag versionné non vide requis.")
    cleaned = version.strip()
    if cleaned.lower() == "latest":
        raise ValueError(
            "app_image_version invalide : le tag mutable 'latest' est strictement interdit "
            "(utilisez un tag versionné explicite, ex. 'v1.1.1')."
        )
    if not _OCI_TAG_RE.fullmatch(cleaned):
        raise ValueError(
            f"app_image_version invalide : {version!r} "
            "(attendu : tag OCI valide sans espaces ni '/', ex. 'v1.1.1')."
        )
    return cleaned


def _validate_image_digest(digest: str, field_name: str) -> str:
    """Valide un digest OCI immuable `sha256:<64 hex>` (rejette le placeholder tout-zéro)."""
    if not isinstance(digest, str) or not digest.strip():
        raise ValueError(f"{field_name} invalide : digest OCI au format 'sha256:<64 hex>' requis.")
    cleaned = digest.strip()
    if not _OCI_DIGEST_RE.fullmatch(cleaned):
        raise ValueError(
            f"{field_name} invalide : digest OCI attendu au format 'sha256:<64 hex>' "
            f"(reçu : {digest!r})."
        )
    if cleaned == _PLACEHOLDER_IMAGE_DIGEST:
        raise ValueError(
            f"{field_name} invalide : le digest placeholder tout-zéro est interdit "
            "(résolvez les digests réels via `make resolve-app-digests version=<tag>`)."
        )
    return cleaned


def _validate_image_override(image: str, field_name: str) -> str:
    """Valide une référence d'image OCI complète (tag pinné != latest ou @sha256:...)."""
    if not isinstance(image, str) or not image.strip():
        raise ValueError(f"{field_name} invalide : référence d'image OCI non vide requise.")
    cleaned = image.strip()
    if any(ch.isspace() for ch in cleaned):
        raise ValueError(f"{field_name} invalide : espaces interdits dans {image!r}.")

    if "@" in cleaned:
        repo_and_opt_tag, digest_part = cleaned.split("@", 1)
        if not repo_and_opt_tag or not _OCI_DIGEST_RE.fullmatch(digest_part):
            raise ValueError(
                f"{field_name} invalide : digest OCI attendu au format '@sha256:<64 hex>' "
                f"(reçu : {image!r})."
            )
        if digest_part == _PLACEHOLDER_IMAGE_DIGEST:
            raise ValueError(
                f"{field_name} invalide : le digest placeholder tout-zéro est interdit ({image!r})."
            )
        last_slash = repo_and_opt_tag.rfind("/")
        tail = repo_and_opt_tag[last_slash + 1 :]
        if ":" in tail:
            repo_part, tag = repo_and_opt_tag.rsplit(":", 1)
            if tag.lower() == "latest" or not _OCI_TAG_RE.fullmatch(tag):
                raise ValueError(
                    f"{field_name} invalide : tag OCI invalide ou ':latest' interdit ({image!r})."
                )
        else:
            repo_part = repo_and_opt_tag
        if not repo_part or not _OCI_REPO_RE.fullmatch(repo_part):
            raise ValueError(f"{field_name} invalide : nom de dépôt OCI invalide ({image!r}).")
        return cleaned

    last_slash = cleaned.rfind("/")
    tail = cleaned[last_slash + 1 :]
    if ":" not in tail:
        raise ValueError(
            f"{field_name} invalide : tag explicite ou digest '@sha256:...' requis "
            f"(reçu : {image!r})."
        )
    repo_part, tag = cleaned.rsplit(":", 1)
    if not repo_part or not _OCI_REPO_RE.fullmatch(repo_part):
        raise ValueError(f"{field_name} invalide : nom de dépôt OCI invalide ({image!r}).")
    if tag.lower() == "latest" or not _OCI_TAG_RE.fullmatch(tag):
        raise ValueError(
            f"{field_name} invalide : tag OCI invalide ou ':latest' interdit ({image!r})."
        )
    return cleaned


def resolve_api_hostname(env: str, cfg: AppsStackConfig) -> str:
    """Résout `api_hostname` selon `env`, `base_domain` et override éventuel."""
    base_domain = _validate_fqdn(cfg.base_domain, "base_domain")
    is_prod = env.strip().lower() == "prod"
    default_api = f"api.{base_domain}" if is_prod else f"api.{env}.{base_domain}"

    return (
        _validate_fqdn(cfg.api_hostname, "api_hostname")
        if cfg.api_hostname is not None
        else _validate_fqdn(default_api, "api_hostname")
    )


def resolve_workload_image(
    registry_endpoint: str,
    image_name: str,
    app_image_version: str,
    override: str | None,
    image_digest: str | None = None,
    *,
    require_digest: bool = False,
) -> str:
    """Résout la référence OCI finale pour un workload (override ou registry + version + digest)."""
    if override is not None:
        if require_digest:
            raise ValueError(
                f"Override d'image interdit pour {image_name!r} lorsque require_digest=True "
                "(en production, utilisez app_image_version et *_image_digest)."
            )
        if image_digest is not None:
            raise ValueError(
                f"Conflit de configuration pour {image_name!r} : override d'image et "
                "'image_digest' sont mutuellement exclusifs."
            )
        return _validate_image_override(override, image_name)
    clean_registry = registry_endpoint.strip().rstrip("/")
    if (
        not clean_registry
        or any(ch.isspace() for ch in clean_registry)
        or "://" in clean_registry
        or "//" in clean_registry
        or ".." in clean_registry
        or "@" in clean_registry
        or not _OCI_REPO_RE.fullmatch(clean_registry)
    ):
        raise ValueError(f"BaseStackOutput.registry_endpoint invalide : {registry_endpoint!r}.")
    clean_version = _validate_app_image_version(app_image_version)
    if image_digest is not None:
        clean_digest = _validate_image_digest(image_digest, f"{image_name}_digest")
        return f"{clean_registry}/{image_name}:{clean_version}@{clean_digest}"
    if require_digest:
        raise ValueError(
            f"Digest OCI '@sha256:...' obligatoire pour {image_name!r} lorsque require_digest=True "
            "(résolvez les digests via `make resolve-app-digests version=<tag>`)."
        )
    return f"{clean_registry}/{image_name}:{clean_version}"


def _validate_k8s_cpu_quantity(value: object, field_name: str) -> str:
    """Valide une quantité CPU Kubernetes stricte (100m..64000m, chiffres ASCII uniquement)."""
    if not isinstance(value, str) or not value or any(ch.isspace() for ch in value):
        raise ValueError(
            f"{field_name} invalide : quantité CPU Kubernetes positive sans espaces requise "
            f"(ex. '1500m' ou '1.5', reçu : {value!r})."
        )
    if _K8S_CPU_MILLICORES_RE.fullmatch(value):
        millicores = Decimal(value[:-1])
    elif _K8S_CPU_CORES_RE.fullmatch(value):
        millicores = Decimal(value) * Decimal(1000)
    else:
        raise ValueError(
            f"{field_name} invalide : quantité CPU Kubernetes attendue (entier/décimal positif "
            f"ou millicores '^[1-9][0-9]*m$', reçu : {value!r})."
        )
    if not (MIN_WORKER_CPU_REQUEST_MILLICORES <= millicores <= MAX_WORKER_CPU_REQUEST_MILLICORES):
        raise ValueError(
            f"{field_name} invalide : quantité CPU attendue entre "
            f"{MIN_WORKER_CPU_REQUEST_MILLICORES}m et {MAX_WORKER_CPU_REQUEST_MILLICORES}m "
            f"(reçu : {value!r})."
        )
    return value


def validate_apps_config(ctx: InfraContext, cfg: AppsStackConfig) -> str:
    """Valide les garde-fous plan-time fail-closed de `stacks/apps`.

    Retourne `api_hostname` normalisé.
    """
    if ctx.env == "shared":
        raise ValueError(
            "La stack Layer 4 `apps` ne peut pas être déployée avec env='shared' "
            "(attendu : un environnement applicatif tel que 'staging', 'sandbox' ou 'prod')."
        )
    if not _ENV_SLUG_RE.fullmatch(ctx.env):
        raise ValueError(
            f"Nom d'environnement invalide pour `stacks/apps` : {ctx.env!r} "
            "(attendu : slug DNS-1123 minuscule ^[a-z](?:[a-z0-9-]{0,19}[a-z0-9])?$)."
        )

    if not isinstance(cfg.app_env, str):
        raise ValueError(f"app_env doit être une chaîne (reçu : {cfg.app_env!r}).")
    if cfg.app_env and (cfg.app_env == "shared" or not _ENV_SLUG_RE.fullmatch(cfg.app_env)):
        raise ValueError(
            f"app_env invalide : {cfg.app_env!r} "
            "(attendu : slug DNS-1123 minuscule différent de 'shared')."
        )
    effective_app_env = cfg.app_env or ctx.env

    for slug_field, slug_val, allow_shared in (
        ("base_env", cfg.base_env, True),
        ("postgres_analytics_env", cfg.postgres_analytics_env, True),
        ("network_env", cfg.network_env, False),
        ("cluster_env", cfg.cluster_env, False),
    ):
        if (not allow_shared and slug_val == "shared") or not _BOUNDARY_NAME_RE.fullmatch(slug_val):
            raise ValueError(
                f"Nom d'environnement {slug_field} invalide : {slug_val!r} "
                "(attendu : slug minuscule [a-z0-9-], 1 à 32 caractères"
                + ("" if allow_shared else ", différent de 'shared'")
                + ")."
            )

    # Booleans stricts
    for bool_field, bool_val in (
        ("ingress_enabled", cfg.ingress_enabled),
        ("api_key_allow_v1", cfg.api_key_allow_v1),
    ):
        if not isinstance(bool_val, bool):
            raise ValueError(f"{bool_field} doit être un booléen (reçu : {bool_val!r}).")

    # Images OCI & credentials pull (SEC-10 : digests immuables obligatoires en prod)
    _validate_app_image_version(cfg.app_image_version)
    for img_field, img_val, digest_field, digest_val in (
        ("api_image", cfg.api_image, "api_image_digest", cfg.api_image_digest),
        ("worker_image", cfg.worker_image, "worker_image_digest", cfg.worker_image_digest),
        (
            "remove_ppi_image",
            cfg.remove_ppi_image,
            "remove_ppi_image_digest",
            cfg.remove_ppi_image_digest,
        ),
        (
            "replicate_analytics_image",
            cfg.replicate_analytics_image,
            "replicate_analytics_image_digest",
            cfg.replicate_analytics_image_digest,
        ),
    ):
        if img_val is not None:
            if ctx.is_prod:
                raise ValueError(
                    f"{img_field} invalide : les overrides '*_image' sont interdits en production "
                    f"(utilisez 'app_image_version' avec '{digest_field}')."
                )
            if digest_val is not None:
                raise ValueError(
                    f"{img_field} et {digest_field} sont mutuellement exclusifs : "
                    f"utilisez soit l'override '{img_field}', soit 'app_image_version' "
                    f"avec '{digest_field}'."
                )
            _validate_image_override(img_val, img_field)
        if digest_val is not None:
            _validate_image_digest(digest_val, digest_field)
        if ctx.is_prod and digest_val is None:
            raise ValueError(
                f"{digest_field} manquant : un digest OCI immuable 'sha256:<64 hex>' est "
                "obligatoire en production (SEC-10). Résolvez les 4 digests avec "
                "`make resolve-app-digests version=<tag>` (ou `scripts/resolve_app_digests.sh`)."
            )

    if (
        not isinstance(cfg.registry_pull_username, str)
        or not cfg.registry_pull_username.strip()
        or ":" in cfg.registry_pull_username
        or any(ch.isspace() for ch in cfg.registry_pull_username)
    ):
        raise ValueError(
            f"registry_pull_username invalide : {cfg.registry_pull_username!r} "
            "(chaîne non vide sans espaces ni ':')."
        )

    # DNS, URL publique API & Hostname
    api_hostname = resolve_api_hostname(ctx.env, cfg)
    if cfg.base_url is not None:
        validate_https_url(cfg.base_url, "base_url")

    # Redis Streams & PostgreSQL SSL
    if not isinstance(cfg.event_consumer_group, str) or not _CONSUMER_GROUP_RE.fullmatch(
        cfg.event_consumer_group.strip()
    ):
        raise ValueError(
            f"event_consumer_group invalide : {cfg.event_consumer_group!r} "
            "(attendu : identifiant alphanumérique [A-Za-z0-9._-])."
        )

    if not isinstance(cfg.pg_ssl_mode, str) or cfg.pg_ssl_mode not in ALLOWED_PG_SSL_MODES:
        raise ValueError(
            f"pg_ssl_mode invalide : {cfg.pg_ssl_mode!r} "
            f"(attendu parmi {sorted(ALLOWED_PG_SSL_MODES)} ; les modes sans vérification CA "
            "tels que 'disable', 'allow', 'prefer', 'require', None ou vide sont interdits)."
        )

    # Sizing API (migrations sérialisées par initContainer `migrate` + `pg_advisory_lock`)
    if not _is_strict_int(cfg.api_replicas) or cfg.api_replicas < 1:
        raise ValueError(f"api_replicas invalide : {cfg.api_replicas!r} (attendu entier >= 1).")
    if not _is_strict_int(cfg.web_concurrency) or cfg.web_concurrency < 1:
        raise ValueError(
            f"web_concurrency invalide : {cfg.web_concurrency!r} (attendu entier >= 1)."
        )
    if not _is_strict_int(cfg.max_file_size) or cfg.max_file_size <= 0:
        raise ValueError(f"max_file_size invalide : {cfg.max_file_size!r} (attendu entier > 0).")
    if (
        not _is_strict_int(cfg.rate_limit_requests_per_minute)
        or cfg.rate_limit_requests_per_minute <= 0
    ):
        raise ValueError(
            f"rate_limit_requests_per_minute invalide : {cfg.rate_limit_requests_per_minute!r} "
            "(attendu entier > 0)."
        )
    if not _is_strict_int(cfg.rate_limit_requests_per_day) or cfg.rate_limit_requests_per_day <= 0:
        raise ValueError(
            f"rate_limit_requests_per_day invalide : {cfg.rate_limit_requests_per_day!r} "
            "(attendu entier > 0)."
        )

    # Worker & KEDA
    if not _is_strict_int(cfg.redis_worker_number) or cfg.redis_worker_number < 1:
        raise ValueError(
            f"redis_worker_number invalide : {cfg.redis_worker_number!r} (attendu entier >= 1)."
        )
    if not _is_strict_int(cfg.worker_db_max_connections) or cfg.worker_db_max_connections < 1:
        raise ValueError(
            f"worker_db_max_connections invalide : {cfg.worker_db_max_connections!r} "
            "(attendu entier >= 1)."
        )
    _validate_k8s_cpu_quantity(cfg.worker_cpu_request, "worker_cpu_request")
    if not _is_strict_int(cfg.worker_omp_num_threads) or not (
        1 <= cfg.worker_omp_num_threads <= MAX_WORKER_CPU_THREADS
    ):
        raise ValueError(
            f"worker_omp_num_threads invalide : {cfg.worker_omp_num_threads!r} "
            f"(attendu entier entre 1 et {MAX_WORKER_CPU_THREADS})."
        )
    if not _is_strict_int(cfg.worker_omp_thread_limit) or not (
        1 <= cfg.worker_omp_thread_limit <= MAX_WORKER_CPU_THREADS
    ):
        raise ValueError(
            f"worker_omp_thread_limit invalide : {cfg.worker_omp_thread_limit!r} "
            f"(attendu entier entre 1 et {MAX_WORKER_CPU_THREADS})."
        )
    if (
        not isinstance(cfg.qrdet_model_size, str)
        or cfg.qrdet_model_size not in ALLOWED_QRDET_MODEL_SIZES
    ):
        raise ValueError(
            f"qrdet_model_size invalide : {cfg.qrdet_model_size!r} "
            f"(attendu parmi {sorted(ALLOWED_QRDET_MODEL_SIZES)} ; "
            "`document-ia` ne bundle que `qrdet-s.pt`)."
        )
    if (
        not _is_strict_number(cfg.worker_drain_timeout_s)
        or not math.isfinite(cfg.worker_drain_timeout_s)
        or not (0.0 <= cfg.worker_drain_timeout_s <= MAX_WORKER_TIMEOUT_S)
    ):
        raise ValueError(
            f"worker_drain_timeout_s invalide : {cfg.worker_drain_timeout_s!r} "
            f"(attendu nombre fini entre 0.0 et {MAX_WORKER_TIMEOUT_S})."
        )
    if (
        not _is_strict_number(cfg.worker_shutdown_timeout_s)
        or not math.isfinite(cfg.worker_shutdown_timeout_s)
        or not (1.0 <= cfg.worker_shutdown_timeout_s <= MAX_WORKER_TIMEOUT_S)
    ):
        raise ValueError(
            f"worker_shutdown_timeout_s invalide : {cfg.worker_shutdown_timeout_s!r} "
            f"(attendu nombre fini entre 1.0 et {MAX_WORKER_TIMEOUT_S})."
        )
    if cfg.worker_shutdown_timeout_s < cfg.worker_drain_timeout_s:
        raise ValueError(
            "worker_shutdown_timeout_s doit être >= worker_drain_timeout_s "
            f"(reçu shutdown={cfg.worker_shutdown_timeout_s!r} < "
            f"drain={cfg.worker_drain_timeout_s!r})."
        )
    validate_https_url(cfg.openai_base_url, "openai_base_url")

    min_keda_replicas = DEFAULT_KEDA_MIN_REPLICAS_PROD if ctx.is_prod else 1
    if not _is_strict_int(cfg.keda_min_replicas) or cfg.keda_min_replicas < min_keda_replicas:
        raise ValueError(
            f"keda_min_replicas invalide : {cfg.keda_min_replicas!r} "
            f"(minimum {min_keda_replicas} requis pour l'environnement {ctx.env!r})."
        )
    if not _is_strict_int(cfg.keda_max_replicas) or cfg.keda_max_replicas < cfg.keda_min_replicas:
        raise ValueError(
            f"keda_max_replicas invalide : {cfg.keda_max_replicas!r} "
            f"(doit être >= keda_min_replicas={cfg.keda_min_replicas})."
        )
    if not _is_strict_int(cfg.keda_lag_count) or cfg.keda_lag_count < 1:
        raise ValueError(f"keda_lag_count invalide : {cfg.keda_lag_count!r} (attendu entier >= 1).")
    if (
        not _is_strict_int(cfg.keda_polling_interval)
        or cfg.keda_polling_interval < MIN_KEDA_POLLING_INTERVAL
    ):
        raise ValueError(
            f"keda_polling_interval invalide : {cfg.keda_polling_interval!r} "
            f"(attendu entier >= {MIN_KEDA_POLLING_INTERVAL}s)."
        )

    # CronJobs RGPD / Analytics
    if not _is_strict_int(cfg.ppi_retention_days) or not (
        MIN_PPI_RETENTION_DAYS <= cfg.ppi_retention_days <= MAX_PPI_RETENTION_DAYS
    ):
        raise ValueError(
            f"ppi_retention_days invalide : {cfg.ppi_retention_days!r} "
            f"(attendu entier entre {MIN_PPI_RETENTION_DAYS} et {MAX_PPI_RETENTION_DAYS}, RGPD)."
        )
    if not _is_strict_int(cfg.ppi_batch_size) or cfg.ppi_batch_size < 1:
        raise ValueError(f"ppi_batch_size invalide : {cfg.ppi_batch_size!r} (attendu entier >= 1).")
    if not _is_strict_int(cfg.analytics_event_batch_size) or cfg.analytics_event_batch_size < 1:
        raise ValueError(
            f"analytics_event_batch_size invalide : {cfg.analytics_event_batch_size!r} "
            "(attendu entier >= 1)."
        )

    # Validation synchrone des secrets déjà matérialisés en `str` (les `pulumi.Output[str]`
    # sont validés via `.apply(...)` dans `build_apps_stack` pendant preview/up).
    if isinstance(cfg.openai_api_key, str):
        validate_non_empty_secret(cfg.openai_api_key, "openai_api_key")
    validated_pepper_hash: str | None = None
    validated_pepper_chk: str | None = None
    if isinstance(cfg.api_key_pepper_hash, str):
        validated_pepper_hash = validate_pepper_secret(
            cfg.api_key_pepper_hash, "api_key_pepper_hash"
        )
    if isinstance(cfg.api_key_pepper_chk, str):
        validated_pepper_chk = validate_pepper_secret(cfg.api_key_pepper_chk, "api_key_pepper_chk")
    if validated_pepper_hash is not None and validated_pepper_chk is not None:
        validate_distinct_peppers(validated_pepper_hash, validated_pepper_chk)
    if isinstance(cfg.webhook_secret_encryption_key, str):
        validate_fernet_key(cfg.webhook_secret_encryption_key, "webhook_secret_encryption_key")
    if isinstance(cfg.document_ia_api_key, str):
        validate_document_ia_api_key(cfg.document_ia_api_key, effective_app_env)
    if isinstance(cfg.registry_pull_password, str):
        validate_non_empty_secret(cfg.registry_pull_password, "registry_pull_password")

    return api_hostname
