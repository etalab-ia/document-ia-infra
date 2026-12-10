from __future__ import annotations

import base64
import hashlib
import json
from collections.abc import Mapping
from dataclasses import dataclass

import pulumi
import pulumi_kubernetes as k8s

from infra_lib import InfraContext

CRON_DBT_SECRET_NAME = "docia-cron-dbt-secret"
REGISTRY_PULL_SECRET_NAME = "docia-registry-pull-secret"

# Matrice déclarative stricte des clés autorisées pour `docia-cron-dbt-secret`.
DBT_SECRET_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "DBT_PASSWORD",
        "LOKI_BEARER_TOKEN",
    }
)

# Matrice déclarative stricte des clés explicitement interdites (fail-closed).
DBT_SECRET_FORBIDDEN_KEYS: frozenset[str] = frozenset(
    {
        "POSTGRESQL_URL",
        "ANALYTICS_POSTGRESQL_URL",
        "REDIS_URL",
        "redis-ca.crt",
        "S3_ACCESS_KEY_ID",
        "S3_SECRET_ACCESS_KEY",
        "OPENAI_API_KEY",
        "API_KEY_PEPPER_HASH",
        "API_KEY_PEPPER_CHK",
        "WEBHOOK_SECRET_ENCRYPTION_KEY",
        "DOCUMENT_IA_API_KEY",
        "PROCONNECT_CLIENT_SECRET",
        "PROCONNECT_COOKIE_SECRET",
        "DBT_PG_PASSWORD",
    }
)

# Clés sensibles qui ne doivent jamais apparaître en clair dans `container.env`.
SENSITIVE_ENV_KEY_NAMES: frozenset[str] = DBT_SECRET_ALLOWED_KEYS | DBT_SECRET_FORBIDDEN_KEYS


@dataclass(frozen=True, slots=True)
class DbtSecretsBundle:
    """Secrets Kubernetes matérialisés dans `docia-dbt` + checksum SHA-256 non secret."""

    cron_dbt_secret: k8s.core.v1.Secret
    registry_pull_secret: k8s.core.v1.Secret
    cron_dbt_checksum: pulumi.Output[str]


def validate_dbt_secret_payload(data: Mapping[str, str]) -> dict[str, str]:
    """Valide fail-closed le payload de `docia-cron-dbt-secret`."""
    present = frozenset(data.keys())

    forbidden_found = present & DBT_SECRET_FORBIDDEN_KEYS
    if forbidden_found:
        raise ValueError(
            "Violation moindre privilège sur docia-cron-dbt-secret : "
            f"clés interdites détectées ({sorted(forbidden_found)})."
        )

    unexpected = present - DBT_SECRET_ALLOWED_KEYS
    if unexpected:
        raise ValueError(
            "Violation matrice de secrets sur docia-cron-dbt-secret : "
            f"clés non autorisées ({sorted(unexpected)})."
        )

    missing = DBT_SECRET_ALLOWED_KEYS - present
    if missing:
        raise ValueError(
            "Payload de secret incomplet pour docia-cron-dbt-secret : "
            f"clés manquantes ({sorted(missing)})."
        )

    validated: dict[str, str] = {}
    for key, value in data.items():
        if not isinstance(value, str) or not value.strip():
            raise ValueError(
                f"Valeur secrète absente ou vide pour cron-dbt.{key} (valeur masquée)."
            )
        validated[key] = value
    return validated


def compute_secret_checksum(secret_data: Mapping[str, str]) -> str:
    """Calcule un digest SHA-256 déterministe (non secret) pour annotation de rollout."""
    canonical = {"secret": {k: secret_data[k] for k in sorted(secret_data)}}
    serialized = json.dumps(canonical, separators=(",", ":"), ensure_ascii=False, sort_keys=True)
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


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


def create_dbt_secrets(
    ctx: InfraContext,
    *,
    namespace: str,
    namespace_resource: k8s.core.v1.Namespace,
    dbt_db_password: pulumi.Output[str],
    loki_bearer_token: pulumi.Output[str],
    registry_endpoint: pulumi.Output[str],
    registry_pull_username: str,
    registry_pull_password: pulumi.Output[str],
    k8s_provider: k8s.Provider,
) -> DbtSecretsBundle:
    """Provisionne `docia-cron-dbt-secret` et `docia-registry-pull-secret` dans `docia-dbt`."""
    secret_opts = pulumi.ResourceOptions(
        provider=k8s_provider,
        depends_on=[namespace_resource],
    )

    raw_payload = pulumi.Output.all(dbt_db_password, loki_bearer_token).apply(
        lambda v: {
            "DBT_PASSWORD": v[0],
            "LOKI_BEARER_TOKEN": v[1],
        }
    )
    validated_payload = pulumi.Output.secret(raw_payload.apply(validate_dbt_secret_payload))
    # Le SHA-256 est un digest à sens unique non sensible, utilisable en annotation de rollout.
    cron_dbt_checksum = pulumi.Output.unsecret(validated_payload.apply(compute_secret_checksum))

    cron_dbt_secret = k8s.core.v1.Secret(
        ctx.resource_name("secret", "cron-dbt"),
        metadata=k8s.meta.v1.ObjectMetaArgs(
            name=CRON_DBT_SECRET_NAME,
            namespace=namespace,
            labels=ctx.k8s_labels("secret-cron-dbt"),
        ),
        type="Opaque",
        string_data=validated_payload,
        opts=secret_opts,
    )

    dockerconfig_payload = pulumi.Output.secret(
        pulumi.Output.all(registry_endpoint, registry_pull_password).apply(
            lambda v: {
                ".dockerconfigjson": build_dockerconfigjson(
                    registry_endpoint=v[0],
                    username=registry_pull_username,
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
        opts=secret_opts,
    )

    return DbtSecretsBundle(
        cron_dbt_secret=cron_dbt_secret,
        registry_pull_secret=registry_pull_secret,
        cron_dbt_checksum=cron_dbt_checksum,
    )
