from __future__ import annotations

import base64
import hashlib
import json
import urllib.parse
from collections.abc import Mapping
from dataclasses import dataclass, field

import pulumi
import pulumi_kubernetes as k8s

from infra_lib import InfraContext

REDIS_CA_MOUNT_DIR = "/etc/ssl/redis"
REDIS_CA_MOUNT_PATH = f"{REDIS_CA_MOUNT_DIR}/ca.crt"
PG_MAIN_CA_MOUNT_DIR = "/etc/ssl/postgres/main"
PG_MAIN_CA_MOUNT_PATH = f"{PG_MAIN_CA_MOUNT_DIR}/ca.crt"
PG_ANALYTICS_CA_MOUNT_DIR = "/etc/ssl/postgres/analytics"
PG_ANALYTICS_CA_MOUNT_PATH = f"{PG_ANALYTICS_CA_MOUNT_DIR}/ca.crt"
REGISTRY_PULL_SECRET_NAME = "docia-registry-pull-secret"

SECRET_NAMES: dict[str, str] = {
    "api": "docia-api-secret",
    "worker": "docia-worker-secret",
    "redis-ca": "docia-redis-ca-secret",
    "pg-main-ca": "docia-pg-main-ca-secret",
    "pg-analytics-ca": "docia-pg-analytics-ca-secret",
    "cron-ppi": "docia-cron-ppi-secret",
    "cron-analytics": "docia-cron-analytics-secret",
    "keda-redis": "docia-keda-redis-secret",
}

# Matrice déclarative stricte des clés autorisées par rôle (moindre privilège §5.9).
# Notes :
# - `dbt-transform` est isolé hors de cette stack (suivi dans #28).
# - `redis-ca.crt` est isolé dans `docia-redis-ca-secret` (monté uniquement en volume
#   `/etc/ssl/redis/ca.crt`, jamais via `envFrom`) afin d'éviter toute injection multiligne
#   dans `os.environ` des pods API et Worker.
SECRET_ALLOWED_KEYS: dict[str, frozenset[str]] = {
    "api": frozenset(
        {
            "POSTGRESQL_URL",
            "REDIS_URL",
            "S3_ACCESS_KEY_ID",
            "S3_SECRET_ACCESS_KEY",
            "API_KEY_PEPPER_HASH",
            "API_KEY_PEPPER_CHK",
            "WEBHOOK_SECRET_ENCRYPTION_KEY",
            "DOCUMENT_IA_API_KEY",
            "LOKI_BEARER_TOKEN",
        }
    ),
    "worker": frozenset(
        {
            "POSTGRESQL_URL",
            "REDIS_URL",
            "S3_ACCESS_KEY_ID",
            "S3_SECRET_ACCESS_KEY",
            "OPENAI_API_KEY",
            # Arbitrage validé Q1 : requis par WebHookRepository.list_webhooks_by_organization()
            "WEBHOOK_SECRET_ENCRYPTION_KEY",
            "LOKI_BEARER_TOKEN",
        }
    ),
    "redis-ca": frozenset({"redis-ca.crt"}),
    "pg-main-ca": frozenset({"pg-main-ca.crt"}),
    "pg-analytics-ca": frozenset({"pg-analytics-ca.crt"}),
    "cron-ppi": frozenset(
        {
            "POSTGRESQL_URL",
            "LOKI_BEARER_TOKEN",
        }
    ),
    "cron-analytics": frozenset(
        {
            "POSTGRESQL_URL",
            "ANALYTICS_POSTGRESQL_URL",
            "LOKI_BEARER_TOKEN",
        }
    ),
    "keda-redis": frozenset(
        {
            "username",
            "password",
            "ca",
        }
    ),
}

# Matrice déclarative stricte des clés explicitement interdites par rôle (fail-closed).
_ALL_CREDENTIAL_SECRET_KEYS: frozenset[str] = frozenset(
    {
        "POSTGRESQL_URL",
        "ANALYTICS_POSTGRESQL_URL",
        "REDIS_URL",
        "S3_ACCESS_KEY_ID",
        "S3_SECRET_ACCESS_KEY",
        "OPENAI_API_KEY",
        "API_KEY_PEPPER_HASH",
        "API_KEY_PEPPER_CHK",
        "WEBHOOK_SECRET_ENCRYPTION_KEY",
        "DOCUMENT_IA_API_KEY",
        "LOKI_BEARER_TOKEN",
        "DBT_PASSWORD",
        "DBT_PG_PASSWORD",
    }
)

SECRET_FORBIDDEN_KEYS: dict[str, frozenset[str]] = {
    "api": frozenset(
        {
            "ANALYTICS_POSTGRESQL_URL",
            "OPENAI_API_KEY",
            "redis-ca.crt",
            "pg-main-ca.crt",
            "pg-analytics-ca.crt",
            "DBT_PASSWORD",
            "DBT_PG_PASSWORD",
        }
    ),
    "worker": frozenset(
        {
            "API_KEY_PEPPER_HASH",
            "API_KEY_PEPPER_CHK",
            "DOCUMENT_IA_API_KEY",
            "ANALYTICS_POSTGRESQL_URL",
            "redis-ca.crt",
            "pg-main-ca.crt",
            "pg-analytics-ca.crt",
            "DBT_PASSWORD",
            "DBT_PG_PASSWORD",
        }
    ),
    "redis-ca": _ALL_CREDENTIAL_SECRET_KEYS | frozenset({"pg-main-ca.crt", "pg-analytics-ca.crt"}),
    "pg-main-ca": _ALL_CREDENTIAL_SECRET_KEYS | frozenset({"redis-ca.crt", "pg-analytics-ca.crt"}),
    "pg-analytics-ca": _ALL_CREDENTIAL_SECRET_KEYS | frozenset({"redis-ca.crt", "pg-main-ca.crt"}),
    "cron-ppi": frozenset(
        {
            "REDIS_URL",
            "redis-ca.crt",
            "pg-main-ca.crt",
            "pg-analytics-ca.crt",
            "S3_ACCESS_KEY_ID",
            "S3_SECRET_ACCESS_KEY",
            "ANALYTICS_POSTGRESQL_URL",
            "OPENAI_API_KEY",
            "API_KEY_PEPPER_HASH",
            "API_KEY_PEPPER_CHK",
            "WEBHOOK_SECRET_ENCRYPTION_KEY",
            "DOCUMENT_IA_API_KEY",
            "DBT_PASSWORD",
            "DBT_PG_PASSWORD",
        }
    ),
    "cron-analytics": frozenset(
        {
            "REDIS_URL",
            "redis-ca.crt",
            "pg-main-ca.crt",
            "pg-analytics-ca.crt",
            "S3_ACCESS_KEY_ID",
            "S3_SECRET_ACCESS_KEY",
            "OPENAI_API_KEY",
            "API_KEY_PEPPER_HASH",
            "API_KEY_PEPPER_CHK",
            "WEBHOOK_SECRET_ENCRYPTION_KEY",
            "DOCUMENT_IA_API_KEY",
            "DBT_PASSWORD",
            "DBT_PG_PASSWORD",
        }
    ),
    "keda-redis": _ALL_CREDENTIAL_SECRET_KEYS
    | frozenset({"redis-ca.crt", "pg-main-ca.crt", "pg-analytics-ca.crt"}),
}

# Clés sensibles qui ne doivent jamais apparaître en clair dans `container.env`.
SENSITIVE_ENV_KEY_NAMES: frozenset[str] = frozenset(
    {
        "POSTGRESQL_URL",
        "ANALYTICS_POSTGRESQL_URL",
        "REDIS_URL",
        "S3_ACCESS_KEY_ID",
        "S3_SECRET_ACCESS_KEY",
        "API_KEY_PEPPER_HASH",
        "API_KEY_PEPPER_CHK",
        "WEBHOOK_SECRET_ENCRYPTION_KEY",
        "DOCUMENT_IA_API_KEY",
        "OPENAI_API_KEY",
        "LOKI_BEARER_TOKEN",
        "DBT_PASSWORD",
        "DBT_PG_PASSWORD",
    }
)


@dataclass(frozen=True, slots=True)
class AppSecretsInputs:
    """Entrées résolues nécessaires à la construction des Secrets Kubernetes par rôle."""

    pg_main_host: pulumi.Output[str]
    pg_main_port: pulumi.Output[int]
    pg_main_db_name: pulumi.Output[str]
    pg_main_api_user: pulumi.Output[str]
    pg_main_api_password: pulumi.Output[str] = field(repr=False)
    pg_main_worker_user: pulumi.Output[str]
    pg_main_worker_password: pulumi.Output[str] = field(repr=False)
    analytics_db_host: pulumi.Output[str]
    analytics_db_port: pulumi.Output[int]
    analytics_db_name: pulumi.Output[str]
    analytics_db_user: pulumi.Output[str]
    analytics_db_password: pulumi.Output[str] = field(repr=False)
    redis_host: pulumi.Output[str]
    redis_port: pulumi.Output[int]
    redis_username: pulumi.Output[str] = field(repr=False)
    redis_password: pulumi.Output[str] = field(repr=False)
    redis_ca_cert: pulumi.Output[str] = field(repr=False)
    pg_main_ca_cert: pulumi.Output[str] = field(repr=False)
    pg_analytics_ca_cert: pulumi.Output[str] = field(repr=False)
    s3_access_key: pulumi.Output[str] = field(repr=False)
    s3_secret_key: pulumi.Output[str] = field(repr=False)
    loki_bearer_token: pulumi.Output[str] = field(repr=False)
    openai_api_key: pulumi.Output[str] = field(repr=False)
    api_key_pepper_hash: pulumi.Output[str] = field(repr=False)
    api_key_pepper_chk: pulumi.Output[str] = field(repr=False)
    webhook_secret_encryption_key: pulumi.Output[str] = field(repr=False)
    document_ia_api_key: pulumi.Output[str] = field(repr=False)
    registry_endpoint: pulumi.Output[str]
    registry_pull_username: str
    registry_pull_password: pulumi.Output[str] = field(repr=False)


@dataclass(frozen=True, slots=True)
class AppSecretsBundle:
    """Secrets Kubernetes matérialisés par rôle + checksums SHA-256 non sensibles de rollout."""

    api_secret: k8s.core.v1.Secret
    worker_secret: k8s.core.v1.Secret
    redis_ca_secret: k8s.core.v1.Secret
    pg_main_ca_secret: k8s.core.v1.Secret
    pg_analytics_ca_secret: k8s.core.v1.Secret
    cron_ppi_secret: k8s.core.v1.Secret
    cron_analytics_secret: k8s.core.v1.Secret
    keda_redis_secret: k8s.core.v1.Secret
    registry_pull_secret: k8s.core.v1.Secret
    checksums: dict[str, pulumi.Output[str]]

    def all_secrets(self) -> list[k8s.core.v1.Secret]:
        return [
            self.api_secret,
            self.worker_secret,
            self.redis_ca_secret,
            self.pg_main_ca_secret,
            self.pg_analytics_ca_secret,
            self.cron_ppi_secret,
            self.cron_analytics_secret,
            self.keda_redis_secret,
            self.registry_pull_secret,
        ]


def build_postgresql_url(
    *,
    user: str,
    password: str,
    host: str,
    port: int,
    database: str,
) -> str:
    """Construit une URI PostgreSQL avec encodage percent strict des identifiants et de la base."""
    encoded_user = urllib.parse.quote(user, safe="")
    encoded_password = urllib.parse.quote(password, safe="")
    encoded_database = urllib.parse.quote(database, safe="")
    return f"postgresql://{encoded_user}:{encoded_password}@{host}:{port}/{encoded_database}"


def build_redis_tls_url(
    *,
    username: str,
    password: str,
    host: str,
    port: int,
) -> str:
    """Construit une URI `rediss://` validant le certificat CA Scaleway et le SAN IP privé."""
    encoded_user = urllib.parse.quote(username, safe="")
    encoded_password = urllib.parse.quote(password, safe="")
    return (
        f"rediss://{encoded_user}:{encoded_password}@{host}:{port}/0"
        f"?ssl_ca_certs={REDIS_CA_MOUNT_PATH}&ssl_cert_reqs=required&ssl_check_hostname=true"
    )


def build_dockerconfigjson(
    *,
    registry_endpoint: str,
    username: str,
    password: str,
) -> str:
    """Construit le JSON `.dockerconfigjson` pour le pull privé Scaleway Container Registry."""
    cleaned_endpoint = registry_endpoint.strip()
    if not cleaned_endpoint or "://" in cleaned_endpoint:
        raise ValueError(
            "registry_endpoint invalide pour .dockerconfigjson "
            "(attendu : hôte OCI sans schéma '://', ex. 'rg.fr-par.scw.cloud/ns')."
        )
    registry_host = cleaned_endpoint.split("/", 1)[0]
    if not registry_host or any(ch.isspace() for ch in registry_host):
        raise ValueError("Hôte de registry OCI absent ou invalide dans registry_endpoint.")
    clean_username = username.strip()
    if not clean_username or ":" in clean_username or any(ch.isspace() for ch in clean_username):
        raise ValueError("registry_pull_username invalide pour .dockerconfigjson.")
    if not isinstance(password, str) or not password.strip():
        raise ValueError("registry_pull_password invalide pour .dockerconfigjson (valeur masquée).")
    auth_token = base64.b64encode(f"{clean_username}:{password}".encode()).decode("ascii")
    payload = {
        "auths": {
            registry_host: {
                "username": clean_username,
                "password": password,
                "auth": auth_token,
            }
        }
    }
    return json.dumps(payload, separators=(",", ":"), sort_keys=True)


def validate_secret_payload(role: str, data: Mapping[str, str]) -> dict[str, str]:
    """Valide fail-closed un payload de Secret K8s face à la matrice autorisée/interdite."""
    if role not in SECRET_ALLOWED_KEYS or role not in SECRET_FORBIDDEN_KEYS:
        raise ValueError(f"Rôle de secret inconnu : {role!r}.")

    allowed = SECRET_ALLOWED_KEYS[role]
    forbidden = SECRET_FORBIDDEN_KEYS[role]
    present = frozenset(data.keys())

    forbidden_found = present & forbidden
    if forbidden_found:
        raise ValueError(
            f"Violation moindre privilège sur le secret {role!r} : "
            f"clés interdites détectées ({sorted(forbidden_found)})."
        )

    unexpected = present - allowed
    if unexpected:
        raise ValueError(
            f"Violation matrice de secrets sur {role!r} : "
            f"clés non autorisées ({sorted(unexpected)})."
        )

    missing = allowed - present
    if missing:
        raise ValueError(
            f"Payload de secret incomplet pour {role!r} : clés manquantes ({sorted(missing)})."
        )

    validated: dict[str, str] = {}
    for key, value in data.items():
        if not isinstance(value, str) or not value.strip():
            raise ValueError(
                f"Valeur secrète absente ou vide pour {role!r}.{key} (valeur masquée)."
            )
        validated[key] = value
    return validated


def compute_secret_checksum(secret_data: Mapping[str, str]) -> str:
    """Calcule un digest SHA-256 déterministe (non secret) pour déclencher un rollout propre."""
    canonical = {"secret": {k: secret_data[k] for k in sorted(secret_data)}}
    serialized = json.dumps(canonical, separators=(",", ":"), ensure_ascii=False, sort_keys=True)
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


def _create_role_secret(
    ctx: InfraContext,
    *,
    role: str,
    namespace: pulumi.Input[str],
    payload: pulumi.Output[dict[str, str]],
    k8s_provider: k8s.Provider,
) -> tuple[k8s.core.v1.Secret, pulumi.Output[str]]:
    validated_payload = pulumi.Output.secret(
        payload.apply(lambda data: validate_secret_payload(role, data))
    )
    # Le SHA-256 est un digest à sens unique non sensible, utilisable en annotation de rollout.
    checksum = pulumi.Output.unsecret(validated_payload.apply(compute_secret_checksum))
    secret_name = SECRET_NAMES[role]
    secret_res = k8s.core.v1.Secret(
        ctx.resource_name("secret", role),
        metadata=k8s.meta.v1.ObjectMetaArgs(
            name=secret_name,
            namespace=namespace,
            labels=ctx.k8s_labels(f"secret-{role}"),
        ),
        type="Opaque",
        string_data=validated_payload,
        opts=pulumi.ResourceOptions(provider=k8s_provider),
    )
    return secret_res, checksum


def create_app_secrets(
    ctx: InfraContext,
    *,
    namespace: pulumi.Input[str],
    inputs: AppSecretsInputs,
    k8s_provider: k8s.Provider,
) -> AppSecretsBundle:
    """Crée les 5 Secrets K8s par rôle + 3 Secrets CA volume seul
    (`docia-redis-ca-secret`, `docia-pg-main-ca-secret`, `docia-pg-analytics-ca-secret`)
    + pull secret OCI (9 Secrets au total).
    """
    pg_api_url = pulumi.Output.secret(
        pulumi.Output.all(
            inputs.pg_main_api_user,
            inputs.pg_main_api_password,
            inputs.pg_main_host,
            inputs.pg_main_port,
            inputs.pg_main_db_name,
        ).apply(
            lambda v: build_postgresql_url(
                user=v[0],
                password=v[1],
                host=v[2],
                port=v[3],
                database=v[4],
            )
        )
    )

    pg_worker_url = pulumi.Output.secret(
        pulumi.Output.all(
            inputs.pg_main_worker_user,
            inputs.pg_main_worker_password,
            inputs.pg_main_host,
            inputs.pg_main_port,
            inputs.pg_main_db_name,
        ).apply(
            lambda v: build_postgresql_url(
                user=v[0],
                password=v[1],
                host=v[2],
                port=v[3],
                database=v[4],
            )
        )
    )

    pg_analytics_url = pulumi.Output.secret(
        pulumi.Output.all(
            inputs.analytics_db_user,
            inputs.analytics_db_password,
            inputs.analytics_db_host,
            inputs.analytics_db_port,
            inputs.analytics_db_name,
        ).apply(
            lambda v: build_postgresql_url(
                user=v[0],
                password=v[1],
                host=v[2],
                port=v[3],
                database=v[4],
            )
        )
    )

    redis_url = pulumi.Output.secret(
        pulumi.Output.all(
            inputs.redis_username,
            inputs.redis_password,
            inputs.redis_host,
            inputs.redis_port,
        ).apply(
            lambda v: build_redis_tls_url(
                username=v[0],
                password=v[1],
                host=v[2],
                port=v[3],
            )
        )
    )

    checksums: dict[str, pulumi.Output[str]] = {}

    # 1. docia-api-secret (ZERO ANALYTICS_POSTGRESQL_URL, ZERO OPENAI_API_KEY, ZERO redis-ca.crt)
    api_payload = pulumi.Output.all(
        pg_api_url,
        redis_url,
        inputs.s3_access_key,
        inputs.s3_secret_key,
        inputs.api_key_pepper_hash,
        inputs.api_key_pepper_chk,
        inputs.webhook_secret_encryption_key,
        inputs.document_ia_api_key,
        inputs.loki_bearer_token,
    ).apply(
        lambda v: {
            "POSTGRESQL_URL": v[0],
            "REDIS_URL": v[1],
            "S3_ACCESS_KEY_ID": v[2],
            "S3_SECRET_ACCESS_KEY": v[3],
            "API_KEY_PEPPER_HASH": v[4],
            "API_KEY_PEPPER_CHK": v[5],
            "WEBHOOK_SECRET_ENCRYPTION_KEY": v[6],
            "DOCUMENT_IA_API_KEY": v[7],
            "LOKI_BEARER_TOKEN": v[8],
        }
    )
    api_secret, checksums["api"] = _create_role_secret(
        ctx,
        role="api",
        namespace=namespace,
        payload=api_payload,
        k8s_provider=k8s_provider,
    )

    # 2. docia-worker-secret (INCLUT WEBHOOK_SECRET_ENCRYPTION_KEY ; ZERO PEPPERS / API_KEY / CA)
    worker_payload = pulumi.Output.all(
        pg_worker_url,
        redis_url,
        inputs.s3_access_key,
        inputs.s3_secret_key,
        inputs.openai_api_key,
        inputs.webhook_secret_encryption_key,
        inputs.loki_bearer_token,
    ).apply(
        lambda v: {
            "POSTGRESQL_URL": v[0],
            "REDIS_URL": v[1],
            "S3_ACCESS_KEY_ID": v[2],
            "S3_SECRET_ACCESS_KEY": v[3],
            "OPENAI_API_KEY": v[4],
            "WEBHOOK_SECRET_ENCRYPTION_KEY": v[5],
            "LOKI_BEARER_TOKEN": v[6],
        }
    )
    worker_secret, checksums["worker"] = _create_role_secret(
        ctx,
        role="worker",
        namespace=namespace,
        payload=worker_payload,
        k8s_provider=k8s_provider,
    )

    # 3. docia-redis-ca-secret (certificat CA Redis monté en volume RO uniquement, hors envFrom)
    redis_ca_payload = inputs.redis_ca_cert.apply(lambda cert: {"redis-ca.crt": cert})
    redis_ca_secret, checksums["redis-ca"] = _create_role_secret(
        ctx,
        role="redis-ca",
        namespace=namespace,
        payload=redis_ca_payload,
        k8s_provider=k8s_provider,
    )

    # 3b. docia-pg-main-ca-secret (CA PostgreSQL Main monté en volume RO uniquement, hors envFrom)
    pg_main_ca_payload = inputs.pg_main_ca_cert.apply(lambda cert: {"pg-main-ca.crt": cert})
    pg_main_ca_secret, checksums["pg-main-ca"] = _create_role_secret(
        ctx,
        role="pg-main-ca",
        namespace=namespace,
        payload=pg_main_ca_payload,
        k8s_provider=k8s_provider,
    )

    # 3c. docia-pg-analytics-ca-secret (CA PG Analytics monté uniquement sur replicate-analytics)
    pg_analytics_ca_payload = inputs.pg_analytics_ca_cert.apply(
        lambda cert: {"pg-analytics-ca.crt": cert}
    )
    pg_analytics_ca_secret, checksums["pg-analytics-ca"] = _create_role_secret(
        ctx,
        role="pg-analytics-ca",
        namespace=namespace,
        payload=pg_analytics_ca_payload,
        k8s_provider=k8s_provider,
    )

    # 4. docia-cron-ppi-secret (PG Main worker + Loki uniquement)
    cron_ppi_payload = pulumi.Output.all(
        pg_worker_url,
        inputs.loki_bearer_token,
    ).apply(
        lambda v: {
            "POSTGRESQL_URL": v[0],
            "LOKI_BEARER_TOKEN": v[1],
        }
    )
    cron_ppi_secret, checksums["cron-ppi"] = _create_role_secret(
        ctx,
        role="cron-ppi",
        namespace=namespace,
        payload=cron_ppi_payload,
        k8s_provider=k8s_provider,
    )

    # 5. docia-cron-analytics-secret (PG Main worker + PG Analytics + Loki uniquement)
    cron_analytics_payload = pulumi.Output.all(
        pg_worker_url,
        pg_analytics_url,
        inputs.loki_bearer_token,
    ).apply(
        lambda v: {
            "POSTGRESQL_URL": v[0],
            "ANALYTICS_POSTGRESQL_URL": v[1],
            "LOKI_BEARER_TOKEN": v[2],
        }
    )
    cron_analytics_secret, checksums["cron-analytics"] = _create_role_secret(
        ctx,
        role="cron-analytics",
        namespace=namespace,
        payload=cron_analytics_payload,
        k8s_provider=k8s_provider,
    )

    # 6. docia-keda-redis-secret (credentials Redis TLS + CA uniquement pour KEDA)
    keda_redis_payload = pulumi.Output.all(
        inputs.redis_username,
        inputs.redis_password,
        inputs.redis_ca_cert,
    ).apply(
        lambda v: {
            "username": v[0],
            "password": v[1],
            "ca": v[2],
        }
    )
    keda_redis_secret, checksums["keda-redis"] = _create_role_secret(
        ctx,
        role="keda-redis",
        namespace=namespace,
        payload=keda_redis_payload,
        k8s_provider=k8s_provider,
    )

    # 7. docia-registry-pull-secret (kubernetes.io/dockerconfigjson pour Scaleway Registry privé)
    dockerconfig_payload = pulumi.Output.secret(
        pulumi.Output.all(
            inputs.registry_endpoint,
            inputs.registry_pull_password,
        ).apply(
            lambda v: {
                ".dockerconfigjson": build_dockerconfigjson(
                    registry_endpoint=v[0],
                    username=inputs.registry_pull_username,
                    password=v[1],
                )
            }
        )
    )
    registry_pull_secret = k8s.core.v1.Secret(
        ctx.resource_name("secret", "registry-pull"),
        metadata=k8s.meta.v1.ObjectMetaArgs(
            name=REGISTRY_PULL_SECRET_NAME,
            namespace=namespace,
            labels=ctx.k8s_labels("registry-pull-secret"),
        ),
        type="kubernetes.io/dockerconfigjson",
        string_data=dockerconfig_payload,
        opts=pulumi.ResourceOptions(provider=k8s_provider),
    )

    return AppSecretsBundle(
        api_secret=api_secret,
        worker_secret=worker_secret,
        redis_ca_secret=redis_ca_secret,
        pg_main_ca_secret=pg_main_ca_secret,
        pg_analytics_ca_secret=pg_analytics_ca_secret,
        cron_ppi_secret=cron_ppi_secret,
        cron_analytics_secret=cron_analytics_secret,
        keda_redis_secret=keda_redis_secret,
        registry_pull_secret=registry_pull_secret,
        checksums=checksums,
    )
