from __future__ import annotations

import base64
import hashlib
import json
import urllib.parse
from collections.abc import Mapping
from dataclasses import dataclass

import pulumi
import pulumi_kubernetes as k8s

from infra_lib import InfraContext

EVALS_SECRET_NAME = "docia-evals-secret"
REGISTRY_PULL_SECRET_NAME = "docia-registry-pull-secret"

# Matrice déclarative stricte des clés autorisées pour `docia-evals-secret`.
EVALS_SECRET_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "POSTGRESQL_URL",
        "PROCONNECT_CLIENT_ID",
        "PROCONNECT_CLIENT_SECRET",
        "PROCONNECT_COOKIE_SECRET",
        "DOCUMENT_IA_API_KEY",
        "LOKI_BEARER_TOKEN",
    }
)

# Matrice déclarative stricte des clés explicitement interdites (fail-closed).
EVALS_SECRET_FORBIDDEN_KEYS: frozenset[str] = frozenset(
    {
        "ANALYTICS_POSTGRESQL_URL",
        "DBT_PASSWORD",
        "REDIS_URL",
        "redis-ca.crt",
        "OPENAI_API_KEY",
        "API_KEY_PEPPER_HASH",
        "API_KEY_PEPPER_CHK",
        "WEBHOOK_SECRET_ENCRYPTION_KEY",
        "S3_ACCESS_KEY_ID",
        "S3_SECRET_ACCESS_KEY",
        "S3_ACCESS_KEY",
        "S3_SECRET_KEY",
        "LABEL_STUDIO_API_KEY",
    }
)

# Clés sensibles qui ne doivent jamais apparaître en clair dans `container.env`.
SENSITIVE_ENV_KEY_NAMES: frozenset[str] = EVALS_SECRET_ALLOWED_KEYS | EVALS_SECRET_FORBIDDEN_KEYS


@dataclass(frozen=True, slots=True)
class EvalsSecretsBundle:
    """Secrets Kubernetes matérialisés dans `docia-evals` + checksum SHA-256 non secret."""

    evals_secret: k8s.core.v1.Secret
    registry_pull_secret: k8s.core.v1.Secret
    evals_secret_checksum: pulumi.Output[str]


def build_postgresql_url(
    *,
    user: str,
    password: str,
    host: str,
    port: int,
    database: str,
    ssl_mode: str = "require",
) -> str:
    """Construit une URI PostgreSQL avec encodage percent strict et `?sslmode=<ssl_mode>`."""
    encoded_user = urllib.parse.quote(user, safe="")
    encoded_password = urllib.parse.quote(password, safe="")
    encoded_database = urllib.parse.quote(database, safe="")
    encoded_ssl_mode = urllib.parse.quote(ssl_mode, safe="")
    return (
        f"postgresql://{encoded_user}:{encoded_password}@{host}:{port}/{encoded_database}"
        f"?sslmode={encoded_ssl_mode}"
    )


def validate_evals_secret_payload(data: Mapping[str, str]) -> dict[str, str]:
    """Valide fail-closed le payload de `docia-evals-secret`."""
    present = frozenset(data.keys())

    forbidden_found = present & EVALS_SECRET_FORBIDDEN_KEYS
    if forbidden_found:
        raise ValueError(
            "Violation moindre privilège sur docia-evals-secret : "
            f"clés interdites détectées ({sorted(forbidden_found)})."
        )

    unexpected = present - EVALS_SECRET_ALLOWED_KEYS
    if unexpected:
        raise ValueError(
            "Violation matrice de secrets sur docia-evals-secret : "
            f"clés non autorisées ({sorted(unexpected)})."
        )

    missing = EVALS_SECRET_ALLOWED_KEYS - present
    if missing:
        raise ValueError(
            "Payload de secret incomplet pour docia-evals-secret : "
            f"clés manquantes ({sorted(missing)})."
        )

    validated: dict[str, str] = {}
    for key, value in data.items():
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"Valeur secrète absente ou vide pour evals.{key} (valeur masquée).")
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


def create_evals_secrets(
    ctx: InfraContext,
    *,
    namespace: str,
    namespace_resource: k8s.core.v1.Namespace,
    pg_main_host: pulumi.Output[str],
    pg_main_port: pulumi.Output[int],
    pg_evals_db_name: pulumi.Output[str],
    pg_evals_user: pulumi.Output[str],
    pg_evals_password: pulumi.Output[str],
    pg_ssl_mode: str,
    proconnect_client_id: pulumi.Output[str],
    proconnect_client_secret: pulumi.Output[str],
    proconnect_cookie_secret: pulumi.Output[str],
    document_ia_api_key: pulumi.Output[str],
    loki_bearer_token: pulumi.Output[str],
    registry_endpoint: pulumi.Output[str],
    registry_pull_username: str,
    registry_pull_password: pulumi.Output[str],
    k8s_provider: k8s.Provider,
) -> EvalsSecretsBundle:
    """Provisionne `docia-evals-secret` et `docia-registry-pull-secret` dans `docia-evals`."""
    secret_opts = pulumi.ResourceOptions(
        provider=k8s_provider,
        depends_on=[namespace_resource],
    )

    postgresql_url = pulumi.Output.secret(
        pulumi.Output.all(
            pg_evals_user,
            pg_evals_password,
            pg_main_host,
            pg_main_port,
            pg_evals_db_name,
        ).apply(
            lambda v: build_postgresql_url(
                user=v[0],
                password=v[1],
                host=v[2],
                port=v[3],
                database=v[4],
                ssl_mode=pg_ssl_mode,
            )
        )
    )

    raw_payload = pulumi.Output.all(
        postgresql_url,
        proconnect_client_id,
        proconnect_client_secret,
        proconnect_cookie_secret,
        document_ia_api_key,
        loki_bearer_token,
    ).apply(
        lambda v: {
            "POSTGRESQL_URL": v[0],
            "PROCONNECT_CLIENT_ID": v[1],
            "PROCONNECT_CLIENT_SECRET": v[2],
            "PROCONNECT_COOKIE_SECRET": v[3],
            "DOCUMENT_IA_API_KEY": v[4],
            "LOKI_BEARER_TOKEN": v[5],
        }
    )
    validated_payload = pulumi.Output.secret(raw_payload.apply(validate_evals_secret_payload))
    # Le SHA-256 est un digest à sens unique non sensible, utilisable en annotation de rollout.
    evals_secret_checksum = pulumi.Output.unsecret(validated_payload.apply(compute_secret_checksum))

    evals_secret = k8s.core.v1.Secret(
        ctx.resource_name("secret", "evals"),
        metadata=k8s.meta.v1.ObjectMetaArgs(
            name=EVALS_SECRET_NAME,
            namespace=namespace,
            labels=ctx.k8s_labels("secret-evals"),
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

    return EvalsSecretsBundle(
        evals_secret=evals_secret,
        registry_pull_secret=registry_pull_secret,
        evals_secret_checksum=evals_secret_checksum,
    )
