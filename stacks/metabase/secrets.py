from __future__ import annotations

import base64
import hashlib
import html
import json
from collections.abc import Mapping
from dataclasses import dataclass
from urllib.parse import urlencode

import pulumi
import pulumi_kubernetes as k8s
import pulumi_random as random

from infra_lib import InfraContext

REGISTRY_PULL_SECRET_NAME = "docia-metabase-registry-pull"
METABASE_SECRET_NAME = "docia-metabase-secret"
OAUTH2_PROXY_SECRET_NAME = "docia-oauth2-proxy-secret"

# Matrice déclarative stricte des clés autorisées pour `docia-metabase-secret`.
METABASE_SECRET_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "MB_DB_PASS",
        "MB_ENCRYPTION_SECRET_KEY",
        "MB_SESSION_SECRET_KEY",
    }
)

# Matrice déclarative stricte des clés autorisées pour `docia-oauth2-proxy-secret`.
OAUTH2_PROXY_SECRET_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "OAUTH2_PROXY_CLIENT_ID",
        "OAUTH2_PROXY_CLIENT_SECRET",
        "OAUTH2_PROXY_COOKIE_SECRET",
        "OAUTH2_PROXY_FOOTER",
    }
)

# Clés explicitement interdites sur `docia-metabase-secret` (isolation OAuth2 + autres stacks).
METABASE_SECRET_FORBIDDEN_KEYS: frozenset[str] = OAUTH2_PROXY_SECRET_ALLOWED_KEYS | frozenset(
    {
        "DBT_PASSWORD",
        "POSTGRESQL_URL",
        "REDIS_URL",
        "OPENAI_API_KEY",
        "S3_ACCESS_KEY",
        "S3_SECRET_KEY",
        "DOCUMENT_IA_API_KEY",
        "LOKI_BEARER_TOKEN",
    }
)

# Clés explicitement interdites sur `docia-oauth2-proxy-secret` (isolation DB + autres stacks).
OAUTH2_PROXY_SECRET_FORBIDDEN_KEYS: frozenset[str] = METABASE_SECRET_ALLOWED_KEYS | frozenset(
    {
        "DBT_PASSWORD",
        "POSTGRESQL_URL",
        "REDIS_URL",
        "OPENAI_API_KEY",
        "S3_ACCESS_KEY",
        "S3_SECRET_KEY",
        "DOCUMENT_IA_API_KEY",
        "LOKI_BEARER_TOKEN",
    }
)

# Clés sensibles qui ne doivent jamais apparaître en clair dans `container.env`.
SENSITIVE_ENV_KEY_NAMES: frozenset[str] = (
    METABASE_SECRET_ALLOWED_KEYS
    | OAUTH2_PROXY_SECRET_ALLOWED_KEYS
    | METABASE_SECRET_FORBIDDEN_KEYS
    | OAUTH2_PROXY_SECRET_FORBIDDEN_KEYS
)


@dataclass(frozen=True, slots=True)
class MetabaseSecretsBundle:
    """Secrets Kubernetes least-privilege dans `docia-metabase` + checksums de rollout."""

    registry_pull_secret: k8s.core.v1.Secret
    metabase_encryption_key: random.RandomPassword
    metabase_session_key: random.RandomPassword
    metabase_secret: k8s.core.v1.Secret
    oauth2_proxy_secret: k8s.core.v1.Secret
    metabase_secret_checksum: pulumi.Output[str]
    oauth2_proxy_secret_checksum: pulumi.Output[str]


def _validate_secret_payload(
    data: Mapping[str, str],
    *,
    secret_name: str,
    allowed_keys: frozenset[str],
    forbidden_keys: frozenset[str],
) -> dict[str, str]:
    present = frozenset(data.keys())

    forbidden_found = present & forbidden_keys
    if forbidden_found:
        raise ValueError(
            f"Violation moindre privilège sur {secret_name} : "
            f"clés interdites détectées ({sorted(forbidden_found)})."
        )

    unexpected = present - allowed_keys
    if unexpected:
        raise ValueError(
            f"Violation matrice de secrets sur {secret_name} : "
            f"clés non autorisées ({sorted(unexpected)})."
        )

    missing = allowed_keys - present
    if missing:
        raise ValueError(
            f"Payload de secret incomplet pour {secret_name} : clés manquantes ({sorted(missing)})."
        )

    validated: dict[str, str] = {}
    for key, value in data.items():
        if not isinstance(value, str) or not value.strip():
            raise ValueError(
                f"Valeur secrète absente ou vide pour {secret_name}.{key} (valeur masquée)."
            )
        validated[key] = value
    return validated


def validate_metabase_secret_payload(data: Mapping[str, str]) -> dict[str, str]:
    """Valide fail-closed le payload de `docia-metabase-secret`."""
    return _validate_secret_payload(
        data,
        secret_name=METABASE_SECRET_NAME,
        allowed_keys=METABASE_SECRET_ALLOWED_KEYS,
        forbidden_keys=METABASE_SECRET_FORBIDDEN_KEYS,
    )


def validate_oauth2_proxy_secret_payload(data: Mapping[str, str]) -> dict[str, str]:
    """Valide fail-closed le payload de `docia-oauth2-proxy-secret`."""
    return _validate_secret_payload(
        data,
        secret_name=OAUTH2_PROXY_SECRET_NAME,
        allowed_keys=OAUTH2_PROXY_SECRET_ALLOWED_KEYS,
        forbidden_keys=OAUTH2_PROXY_SECRET_FORBIDDEN_KEYS,
    )


def compute_secret_checksum(secret_data: Mapping[str, str]) -> str:
    """Calcule un digest SHA-256 déterministe (non secret) pour annotation de rollout."""
    canonical = {"secret": {k: secret_data[k] for k in sorted(secret_data)}}
    serialized = json.dumps(canonical, separators=(",", ":"), ensure_ascii=False, sort_keys=True)
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


def build_oauth2_proxy_footer(
    *,
    issuer_url: str,
    client_id: str,
    metabase_hostname: str,
) -> str:
    """Construit le lien HTML de déconnexion ProConnect SSO (`/session/end`)."""
    post_logout_uri = f"https://{metabase_hostname}/oauth2/sign_out"
    end_session_query = urlencode(
        {
            "client_id": client_id,
            "post_logout_redirect_uri": post_logout_uri,
        }
    )
    end_session_url = f"{issuer_url.rstrip('/')}/session/end?{end_session_query}"
    sign_out_href = f"/oauth2/sign_out?{urlencode({'rd': end_session_url})}"
    return f'<a href="{html.escape(sign_out_href, quote=True)}">Se déconnecter</a>'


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


def create_metabase_secrets(
    ctx: InfraContext,
    *,
    namespace: str,
    namespace_resource: k8s.core.v1.Namespace,
    metabase_db_password: pulumi.Output[str],
    proconnect_issuer_url: str,
    metabase_hostname: str,
    proconnect_client_id: pulumi.Output[str],
    proconnect_client_secret: pulumi.Output[str],
    oauth2_proxy_cookie_secret: pulumi.Output[str],
    registry_endpoint: pulumi.Output[str],
    registry_pull_username: str,
    registry_pull_password: pulumi.Output[str],
    k8s_provider: k8s.Provider,
) -> MetabaseSecretsBundle:
    """Provisionne les 3 Secrets Kubernetes isolés dans `docia-metabase`."""
    secret_opts = pulumi.ResourceOptions(
        provider=k8s_provider,
        depends_on=[namespace_resource],
    )

    # 1. Clés cryptographiques Metabase protégées contre toute suppression accidentelle
    metabase_encryption_key = random.RandomPassword(
        ctx.resource_name("metabase-encryption-key"),
        length=32,
        special=False,
        opts=ctx.protect_options(protect=True),
    )
    metabase_session_key = random.RandomPassword(
        ctx.resource_name("metabase-session-key"),
        length=32,
        special=False,
        opts=ctx.protect_options(protect=True),
    )

    # 2. Secret Metabase (`MB_DB_PASS`, `MB_ENCRYPTION_SECRET_KEY`, `MB_SESSION_SECRET_KEY`)
    raw_metabase_payload = pulumi.Output.all(
        metabase_db_password,
        metabase_encryption_key.result,
        metabase_session_key.result,
    ).apply(
        lambda v: {
            "MB_DB_PASS": v[0],
            "MB_ENCRYPTION_SECRET_KEY": v[1],
            "MB_SESSION_SECRET_KEY": v[2],
        }
    )
    validated_metabase_payload = pulumi.Output.secret(
        raw_metabase_payload.apply(validate_metabase_secret_payload)
    )
    metabase_secret_checksum = pulumi.Output.unsecret(
        validated_metabase_payload.apply(compute_secret_checksum)
    )
    metabase_secret = k8s.core.v1.Secret(
        ctx.resource_name("secret", "metabase"),
        metadata=k8s.meta.v1.ObjectMetaArgs(
            name=METABASE_SECRET_NAME,
            namespace=namespace,
            labels=ctx.k8s_labels("secret-metabase"),
        ),
        type="Opaque",
        string_data=validated_metabase_payload,
        opts=secret_opts,
    )

    # 3. Secret oauth2-proxy (`CLIENT_ID`, `CLIENT_SECRET`, `COOKIE_SECRET`, `FOOTER`)
    raw_oauth2_payload = pulumi.Output.all(
        proconnect_client_id,
        proconnect_client_secret,
        oauth2_proxy_cookie_secret,
    ).apply(
        lambda v: {
            "OAUTH2_PROXY_CLIENT_ID": v[0],
            "OAUTH2_PROXY_CLIENT_SECRET": v[1],
            "OAUTH2_PROXY_COOKIE_SECRET": v[2],
            "OAUTH2_PROXY_FOOTER": build_oauth2_proxy_footer(
                issuer_url=proconnect_issuer_url,
                client_id=v[0],
                metabase_hostname=metabase_hostname,
            ),
        }
    )
    validated_oauth2_payload = pulumi.Output.secret(
        raw_oauth2_payload.apply(validate_oauth2_proxy_secret_payload)
    )
    oauth2_proxy_secret_checksum = pulumi.Output.unsecret(
        validated_oauth2_payload.apply(compute_secret_checksum)
    )
    oauth2_proxy_secret = k8s.core.v1.Secret(
        ctx.resource_name("secret", "oauth2-proxy"),
        metadata=k8s.meta.v1.ObjectMetaArgs(
            name=OAUTH2_PROXY_SECRET_NAME,
            namespace=namespace,
            labels=ctx.k8s_labels("secret-oauth2-proxy"),
        ),
        type="Opaque",
        string_data=validated_oauth2_payload,
        opts=secret_opts,
    )

    # 4. Pull secret Scaleway Container Registry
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

    return MetabaseSecretsBundle(
        registry_pull_secret=registry_pull_secret,
        metabase_encryption_key=metabase_encryption_key,
        metabase_session_key=metabase_session_key,
        metabase_secret=metabase_secret,
        oauth2_proxy_secret=oauth2_proxy_secret,
        metabase_secret_checksum=metabase_secret_checksum,
        oauth2_proxy_secret_checksum=oauth2_proxy_secret_checksum,
    )
