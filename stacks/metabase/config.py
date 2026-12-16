from __future__ import annotations

import base64
import binascii
import ipaddress
import math
import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import TypeIs
from urllib.parse import urlparse

import pulumi

from infra_lib import InfraContext

DEFAULT_BASE_ENV = "shared"
DEFAULT_CLUSTER_ENV = "prod"
DEFAULT_NETWORK_ENV = "prod"
DEFAULT_POSTGRES_ANALYTICS_ENV = "shared"
DEFAULT_NAMESPACE_NAME = "docia-metabase"
DEFAULT_METABASE_HOSTNAME = "metabase.document-ia.beta.gouv.fr"
DEFAULT_INGRESS_ENABLED = True
DEFAULT_PUBLIC_DASHBOARDS_ENABLED = True
DEFAULT_METABASE_VERSION = "v0.65.7"
DEFAULT_OAUTH2_PROXY_VERSION = "v7.15.5"
DEFAULT_PROCONNECT_ISSUER_URL = "https://auth.agentconnect.gouv.fr/api/v2"
DEFAULT_PROCONNECT_SCOPES = "openid email profile"
DEFAULT_PROCONNECT_EMAIL_DOMAINS: tuple[str, ...] = ("beta.gouv.fr", "numerique.gouv.fr")
DEFAULT_REGISTRY_PULL_USERNAME = "nologin"
PLACEHOLDER_IMAGE_DIGEST = "sha256:" + "0" * 64
REQUIRED_OAUTH2_PROXY_COOKIE_SECRET_BYTES = 32

_DISALLOWED_DOMAINS: frozenset[str] = frozenset(
    {"example.com", "example.org", "example.net", "localhost", "invalid", "test", "local"}
)
_RFC1918_NETWORKS: tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
)

_BOUNDARY_NAME_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?$")
_DNS_1123_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_OCI_TAG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_OCI_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_OCI_HOST_RE = (
    r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    r"(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*(?::[0-9]{1,5})?"
)
_OCI_PATH_SEG_RE = r"[a-z0-9]+(?:(?:[._]|__|[-]+)[a-z0-9]+)*"
_OCI_REPO_RE = re.compile(rf"^(?:{_OCI_HOST_RE}/)?{_OCI_PATH_SEG_RE}(?:/{_OCI_PATH_SEG_RE})*$")
_FQDN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


@dataclass(frozen=True, slots=True)
class MetabaseStackConfig:
    """Configuration typée de la stack singleton Layer 4D `metabase` (`env=shared`)."""

    # Secrets applicatifs & registry (jamais affichés dans repr())
    proconnect_client_id: str | pulumi.Output[str] = field(repr=False)
    proconnect_client_secret: str | pulumi.Output[str] = field(repr=False)
    oauth2_proxy_cookie_secret: str | pulumi.Output[str] = field(repr=False)
    registry_pull_password: str | pulumi.Output[str] = field(repr=False)

    # Références stacks amont & namespace dédié
    cluster_env: str = DEFAULT_CLUSTER_ENV
    network_env: str = DEFAULT_NETWORK_ENV
    base_env: str = DEFAULT_BASE_ENV
    postgres_analytics_env: str = DEFAULT_POSTGRES_ANALYTICS_ENV
    namespace_name: str = DEFAULT_NAMESPACE_NAME

    # Images OCI pinnées par digest immuable dans `registry-documentia-shared`
    metabase_version: str = DEFAULT_METABASE_VERSION
    metabase_image_digest: str = PLACEHOLDER_IMAGE_DIGEST
    metabase_image: str | None = None
    oauth2_proxy_version: str = DEFAULT_OAUTH2_PROXY_VERSION
    oauth2_proxy_image_digest: str = PLACEHOLDER_IMAGE_DIGEST
    oauth2_proxy_image: str | None = None
    registry_pull_username: str = DEFAULT_REGISTRY_PULL_USERNAME

    # Exposition HTTPS Traefik ForwardAuth & dashboards publics
    metabase_hostname: str = DEFAULT_METABASE_HOSTNAME
    ingress_enabled: bool = DEFAULT_INGRESS_ENABLED
    public_dashboards_enabled: bool = DEFAULT_PUBLIC_DASHBOARDS_ENABLED

    # Paramètres ProConnect OIDC non sensibles
    proconnect_issuer_url: str = DEFAULT_PROCONNECT_ISSUER_URL
    proconnect_scopes: str = DEFAULT_PROCONNECT_SCOPES
    proconnect_email_domains: tuple[str, ...] = DEFAULT_PROCONNECT_EMAIL_DOMAINS


def _is_strict_int(value: object) -> TypeIs[int]:
    """Retourne True uniquement pour les vrais entiers (exclut les booléens)."""
    return isinstance(value, int) and not isinstance(value, bool)


def _get_optional_stripped(config: pulumi.Config, key: str) -> str | None:
    raw = config.get(key)
    if raw is None:
        return None
    stripped = raw.strip()
    return stripped if stripped else None


def load_metabase_config(config: pulumi.Config) -> MetabaseStackConfig:
    """Charge la configuration typée de `stacks/metabase` depuis `pulumi.Config`."""
    raw_cluster_env = config.get("cluster_env")
    cluster_env = DEFAULT_CLUSTER_ENV if raw_cluster_env is None else raw_cluster_env.strip()

    raw_network_env = config.get("network_env")
    network_env = cluster_env if raw_network_env is None else raw_network_env.strip()

    raw_base_env = config.get("base_env")
    base_env = DEFAULT_BASE_ENV if raw_base_env is None else raw_base_env.strip()

    raw_pg_analytics_env = config.get("postgres_analytics_env")
    postgres_analytics_env = (
        DEFAULT_POSTGRES_ANALYTICS_ENV
        if raw_pg_analytics_env is None
        else raw_pg_analytics_env.strip()
    )

    raw_namespace = config.get("namespace_name")
    namespace_name = DEFAULT_NAMESPACE_NAME if raw_namespace is None else raw_namespace.strip()

    raw_mb_version = config.get("metabase_version")
    metabase_version = (
        DEFAULT_METABASE_VERSION if raw_mb_version is None else raw_mb_version.strip()
    )
    metabase_image_digest = (
        _get_optional_stripped(config, "metabase_image_digest") or PLACEHOLDER_IMAGE_DIGEST
    )

    raw_o2p_version = config.get("oauth2_proxy_version")
    oauth2_proxy_version = (
        DEFAULT_OAUTH2_PROXY_VERSION if raw_o2p_version is None else raw_o2p_version.strip()
    )
    oauth2_proxy_image_digest = (
        _get_optional_stripped(config, "oauth2_proxy_image_digest") or PLACEHOLDER_IMAGE_DIGEST
    )

    raw_reg_user = config.get("registry_pull_username")
    registry_pull_username = (
        DEFAULT_REGISTRY_PULL_USERNAME if raw_reg_user is None else raw_reg_user.strip()
    )

    raw_hostname = config.get("metabase_hostname")
    metabase_hostname = DEFAULT_METABASE_HOSTNAME if raw_hostname is None else raw_hostname.strip()

    raw_ingress_enabled = config.get_bool("ingress_enabled")
    ingress_enabled = (
        DEFAULT_INGRESS_ENABLED if raw_ingress_enabled is None else raw_ingress_enabled
    )

    raw_public_dashboards = config.get_bool("public_dashboards_enabled")
    public_dashboards_enabled = (
        DEFAULT_PUBLIC_DASHBOARDS_ENABLED
        if raw_public_dashboards is None
        else raw_public_dashboards
    )

    raw_issuer_url = config.get("proconnect_issuer_url")
    proconnect_issuer_url = (
        DEFAULT_PROCONNECT_ISSUER_URL if raw_issuer_url is None else raw_issuer_url.strip()
    )

    raw_scopes = config.get("proconnect_scopes")
    proconnect_scopes = DEFAULT_PROCONNECT_SCOPES if raw_scopes is None else raw_scopes.strip()

    raw_domains = config.get_object("proconnect_email_domains")
    proconnect_email_domains: tuple[str, ...]
    if raw_domains is None:
        proconnect_email_domains = DEFAULT_PROCONNECT_EMAIL_DOMAINS
    else:
        if not isinstance(raw_domains, list) or not all(
            isinstance(item, str) for item in raw_domains
        ):
            raise ValueError(
                "metabase:proconnect_email_domains doit être une liste de domaines (list[str])."
            )
        proconnect_email_domains = tuple(item.strip() for item in raw_domains)

    proconnect_client_id = config.require_secret("proconnect_client_id")
    proconnect_client_secret = config.require_secret("proconnect_client_secret")
    oauth2_proxy_cookie_secret = config.require_secret("oauth2_proxy_cookie_secret")
    registry_pull_password = config.require_secret("registry_pull_password")

    return MetabaseStackConfig(
        proconnect_client_id=proconnect_client_id,
        proconnect_client_secret=proconnect_client_secret,
        oauth2_proxy_cookie_secret=oauth2_proxy_cookie_secret,
        registry_pull_password=registry_pull_password,
        cluster_env=cluster_env,
        network_env=network_env,
        base_env=base_env,
        postgres_analytics_env=postgres_analytics_env,
        namespace_name=namespace_name,
        metabase_version=metabase_version,
        metabase_image_digest=metabase_image_digest,
        metabase_image=_get_optional_stripped(config, "metabase_image"),
        oauth2_proxy_version=oauth2_proxy_version,
        oauth2_proxy_image_digest=oauth2_proxy_image_digest,
        oauth2_proxy_image=_get_optional_stripped(config, "oauth2_proxy_image"),
        registry_pull_username=registry_pull_username,
        metabase_hostname=metabase_hostname,
        ingress_enabled=ingress_enabled,
        public_dashboards_enabled=public_dashboards_enabled,
        proconnect_issuer_url=proconnect_issuer_url,
        proconnect_scopes=proconnect_scopes,
        proconnect_email_domains=proconnect_email_domains,
    )


def validate_non_empty_secret(value: object, field_name: str) -> str:
    """Valide qu'un secret est une chaîne non vide sans jamais l'exposer dans l'erreur."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError(
            f"{field_name} invalide : valeur secrète non vide requise (valeur masquée)."
        )
    return value.strip()


def validate_oauth2_proxy_cookie_secret(value: object) -> str:
    """Valide `oauth2_proxy_cookie_secret` pour AES-256 (32 octets bruts ou base64/base64url).

    `oauth2-proxy` accepte soit une chaîne brute de 32 octets (AES-256), soit une chaîne encodée
    en base64 / base64url (avec ou sans padding `=`) se décodant sur exactement 32 octets.
    La valeur secrète n'est jamais exposée dans les messages d'erreur.
    """
    cleaned = validate_non_empty_secret(value, "oauth2_proxy_cookie_secret")
    raw_bytes = cleaned.encode("utf-8")
    if len(raw_bytes) == REQUIRED_OAUTH2_PROXY_COOKIE_SECRET_BYTES:
        return cleaned

    # Tenter un décodage base64url / base64 standard strict (`validate=True`)
    if len(cleaned) % 4 != 1:
        padded = cleaned + ("=" * ((4 - len(cleaned) % 4) % 4))
        for altchars in (b"-_", None):
            try:
                decoded = base64.b64decode(
                    padded.encode("ascii"),
                    altchars=altchars,
                    validate=True,
                )
            except ValueError, binascii.Error, UnicodeEncodeError:
                continue
            if len(decoded) == REQUIRED_OAUTH2_PROXY_COOKIE_SECRET_BYTES:
                return cleaned

    raise ValueError(
        "oauth2_proxy_cookie_secret invalide : 32 octets exacts (AES-256) requis en clair "
        "ou encodés en base64/base64url ("
        "ex. `python3 -c 'import os,base64; "
        "print(base64.urlsafe_b64encode(os.urandom(32)).decode())'`) "
        "(valeur masquée)."
    )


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


def validate_fqdn(value: object, field_name: str) -> str:
    """Valide un nom de domaine FQDN strict et rejette tout domaine placeholder ou wildcard."""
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
    if any(ord(ch) < 32 for ch in value) or any(ch.isspace() or ord(ch) < 32 for ch in cleaned):
        raise ValueError(f"{field_name} invalide : espaces et caractères de contrôle interdits.")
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
        validate_fqdn(host, field_name)
    else:
        if not ip_obj.is_global:
            raise ValueError(
                f"{field_name} invalide : adresse IP non publique/globale interdite ({host!r})."
            )
    return cleaned


def validate_proconnect_email_domains(domains: Sequence[str]) -> tuple[str, ...]:
    """Valide la liste blanche des domaines email ProConnect (interdit `*` et doublons)."""
    if isinstance(domains, str) or not domains:
        raise ValueError(
            "proconnect_email_domains invalide : liste non vide de domaines autorisés requise "
            "(ex. ['beta.gouv.fr', 'numerique.gouv.fr'])."
        )
    normalized: list[str] = []
    for raw_domain in domains:
        if not isinstance(raw_domain, str) or not raw_domain.strip():
            raise ValueError(
                "proconnect_email_domains invalide : entrée vide ou non textuelle "
                f"({raw_domain!r})."
            )
        candidate = raw_domain.strip()
        if "*" in candidate:
            raise ValueError(
                "proconnect_email_domains invalide : le wildcard '*' est strictement interdit "
                "(spécifiez une liste blanche explicite de domaines, ex. 'beta.gouv.fr')."
            )
        normalized.append(validate_fqdn(candidate, "proconnect_email_domains"))

    if len(set(normalized)) != len(normalized):
        raise ValueError(f"Doublon détecté dans proconnect_email_domains : {list(domains)!r}.")
    return tuple(normalized)


def _validate_image_version(version: str, field_name: str) -> str:
    """Valide un tag de version OCI (interdit vide et 'latest')."""
    if not isinstance(version, str) or not version.strip():
        raise ValueError(f"{field_name} invalide : tag versionné non vide requis.")
    cleaned = version.strip()
    if cleaned.lower() == "latest" or ":latest" in cleaned.lower():
        raise ValueError(
            f"{field_name} invalide : le tag mutable 'latest' est strictement interdit."
        )
    if not _OCI_TAG_RE.fullmatch(cleaned):
        raise ValueError(
            f"{field_name} invalide : {version!r} (attendu : tag OCI valide sans espaces ni '/')."
        )
    return cleaned


def _validate_image_digest(
    digest: str,
    *,
    field_name: str,
    mirror_command: str,
) -> str:
    """Valide un digest OCI SHA-256 strict et rejette le placeholder tout-zéro."""
    if not isinstance(digest, str) or not digest.strip():
        raise ValueError(
            f"{field_name} invalide : digest OCI non vide attendu au format 'sha256:<64 hex>'."
        )
    cleaned = digest.strip()
    if not _OCI_DIGEST_RE.fullmatch(cleaned):
        raise ValueError(
            f"{field_name} invalide : {digest!r} "
            "(attendu : digest SHA-256 minuscule au format 'sha256:<64 hex>')."
        )
    if cleaned == PLACEHOLDER_IMAGE_DIGEST:
        raise ValueError(
            f"{field_name} non initialisé (placeholder tout-zéro détecté). "
            f"Exécutez `{mirror_command}` avant de déployer."
        )
    return cleaned


def _validate_image_override(image: str, field_name: str) -> str:
    """Valide une référence d'image OCI complète (digest `@sha256:...` obligatoire)."""
    if not isinstance(image, str) or not image.strip():
        raise ValueError(f"{field_name} invalide : référence d'image OCI non vide requise.")
    cleaned = image.strip()
    if any(ch.isspace() for ch in cleaned):
        raise ValueError(f"{field_name} invalide : espaces interdits dans {image!r}.")
    if "@" not in cleaned:
        raise ValueError(
            f"{field_name} invalide : digest immuable '@sha256:<64 hex>' obligatoire "
            f"(reçu : {image!r})."
        )
    repo_and_opt_tag, digest_part = cleaned.split("@", 1)
    if not repo_and_opt_tag or not _OCI_DIGEST_RE.fullmatch(digest_part):
        raise ValueError(
            f"{field_name} invalide : digest OCI attendu au format '@sha256:<64 hex>' "
            f"(reçu : {image!r})."
        )
    if digest_part == PLACEHOLDER_IMAGE_DIGEST:
        raise ValueError(
            f"{field_name} invalide : le digest placeholder tout-zéro est interdit "
            "(renseignez un digest SHA-256 réel)."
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


def _resolve_pinned_registry_image(
    *,
    registry_endpoint: str,
    image_name: str,
    version: str,
    version_field: str,
    digest: str,
    digest_field: str,
    mirror_command: str,
    override: str | None,
    override_field: str,
) -> str:
    if override is not None:
        return _validate_image_override(override, override_field)
    clean_registry = registry_endpoint.strip().rstrip("/")
    if (
        not clean_registry
        or any(ch.isspace() for ch in clean_registry)
        or "://" in clean_registry
        or "@" in clean_registry
        or ".." in clean_registry
        or not _OCI_REPO_RE.fullmatch(clean_registry)
    ):
        raise ValueError(f"BaseStackOutput.registry_endpoint invalide : {registry_endpoint!r}.")
    clean_version = _validate_image_version(version, version_field)
    clean_digest = _validate_image_digest(
        digest,
        field_name=digest_field,
        mirror_command=mirror_command,
    )
    return f"{clean_registry}/{image_name}:{clean_version}@{clean_digest}"


def resolve_metabase_image(
    registry_endpoint: str,
    metabase_version: str,
    metabase_image_digest: str,
    override: str | None = None,
) -> str:
    """Résout la référence OCI immuable (`@sha256:`) de Metabase dans le registry privé."""
    return _resolve_pinned_registry_image(
        registry_endpoint=registry_endpoint,
        image_name="metabase",
        version=metabase_version,
        version_field="metabase_version",
        digest=metabase_image_digest,
        digest_field="metabase_image_digest",
        mirror_command=f"make mirror-metabase version={metabase_version}",
        override=override,
        override_field="metabase_image",
    )


def resolve_oauth2_proxy_image(
    registry_endpoint: str,
    oauth2_proxy_version: str,
    oauth2_proxy_image_digest: str,
    override: str | None = None,
) -> str:
    """Résout la référence OCI immuable (`@sha256:`) d'`oauth2-proxy` dans le registry privé."""
    return _resolve_pinned_registry_image(
        registry_endpoint=registry_endpoint,
        image_name="oauth2-proxy",
        version=oauth2_proxy_version,
        version_field="oauth2_proxy_version",
        digest=oauth2_proxy_image_digest,
        digest_field="oauth2_proxy_image_digest",
        mirror_command=f"make mirror-oauth2-proxy version={oauth2_proxy_version}",
        override=override,
        override_field="oauth2_proxy_image",
    )


def validate_metabase_config(ctx: InfraContext, cfg: MetabaseStackConfig) -> tuple[str, ...]:
    """Valide les garde-fous plan-time fail-closed de `stacks/metabase` et retourne les domaines."""
    if ctx.env != "shared":
        raise ValueError(
            "La stack singleton Layer 4D `metabase` doit impérativement être déployée avec "
            f"env='shared' (reçu : {ctx.env!r})."
        )

    for slug_field, slug_val, allow_shared in (
        ("base_env", cfg.base_env, True),
        ("postgres_analytics_env", cfg.postgres_analytics_env, True),
        ("cluster_env", cfg.cluster_env, False),
        ("network_env", cfg.network_env, False),
    ):
        if (
            not isinstance(slug_val, str)
            or (not allow_shared and slug_val == "shared")
            or not _BOUNDARY_NAME_RE.fullmatch(slug_val)
        ):
            raise ValueError(
                f"Nom d'environnement {slug_field} invalide : {slug_val!r} "
                "(attendu : slug minuscule [a-z0-9-], 1 à 32 caractères"
                + ("" if allow_shared else ", différent de 'shared'")
                + ")."
            )

    if cfg.network_env != cfg.cluster_env:
        raise ValueError(
            "Incohérence réseau fail-closed : network_env doit être égal à cluster_env "
            f"(reçu : network_env={cfg.network_env!r}, cluster_env={cfg.cluster_env!r})."
        )

    if not isinstance(cfg.namespace_name, str) or not _DNS_1123_LABEL_RE.fullmatch(
        cfg.namespace_name
    ):
        raise ValueError(
            f"namespace_name invalide : {cfg.namespace_name!r} "
            "(attendu : slug DNS-1123 minuscule 1..63 caractères, ex. 'docia-metabase')."
        )

    # Validation des images OCI & digests immuables (rejet du placeholder sha256:000...)
    _validate_image_version(cfg.metabase_version, "metabase_version")
    if cfg.metabase_image is not None:
        _validate_image_override(cfg.metabase_image, "metabase_image")
    else:
        _validate_image_digest(
            cfg.metabase_image_digest,
            field_name="metabase_image_digest",
            mirror_command=f"make mirror-metabase version={cfg.metabase_version}",
        )

    _validate_image_version(cfg.oauth2_proxy_version, "oauth2_proxy_version")
    if cfg.oauth2_proxy_image is not None:
        _validate_image_override(cfg.oauth2_proxy_image, "oauth2_proxy_image")
    else:
        _validate_image_digest(
            cfg.oauth2_proxy_image_digest,
            field_name="oauth2_proxy_image_digest",
            mirror_command=f"make mirror-oauth2-proxy version={cfg.oauth2_proxy_version}",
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

    if not isinstance(cfg.ingress_enabled, bool):
        raise ValueError(
            f"ingress_enabled doit être un booléen strict (reçu : {cfg.ingress_enabled!r})."
        )
    if not isinstance(cfg.public_dashboards_enabled, bool):
        raise ValueError(
            "public_dashboards_enabled doit être un booléen strict "
            f"(reçu : {cfg.public_dashboards_enabled!r})."
        )

    validate_fqdn(cfg.metabase_hostname, "metabase_hostname")
    validate_https_url(cfg.proconnect_issuer_url, "proconnect_issuer_url")

    if not isinstance(cfg.proconnect_scopes, str) or not cfg.proconnect_scopes.strip():
        raise ValueError(
            f"proconnect_scopes invalide : chaîne non vide requise (reçu : "
            f"{cfg.proconnect_scopes!r})."
        )
    if any(ord(ch) < 32 for ch in cfg.proconnect_scopes):
        raise ValueError(
            "proconnect_scopes invalide : caractères de contrôle interdits "
            f"(reçu : {cfg.proconnect_scopes!r})."
        )
    scopes = set(cfg.proconnect_scopes.split())
    if "openid" not in scopes or "email" not in scopes:
        raise ValueError(
            "proconnect_scopes invalide : les scopes 'openid' et 'email' sont obligatoires "
            f"(reçu : {cfg.proconnect_scopes!r})."
        )

    validated_domains = validate_proconnect_email_domains(cfg.proconnect_email_domains)

    # Validation synchrone des secrets fournis en `str` (les `Output` sont validés dans `__main__`).
    if not isinstance(cfg.proconnect_client_id, pulumi.Output):
        validate_non_empty_secret(cfg.proconnect_client_id, "proconnect_client_id")
    if not isinstance(cfg.proconnect_client_secret, pulumi.Output):
        validate_non_empty_secret(cfg.proconnect_client_secret, "proconnect_client_secret")
    if not isinstance(cfg.oauth2_proxy_cookie_secret, pulumi.Output):
        validate_oauth2_proxy_cookie_secret(cfg.oauth2_proxy_cookie_secret)
    if not isinstance(cfg.registry_pull_password, pulumi.Output):
        validate_non_empty_secret(cfg.registry_pull_password, "registry_pull_password")

    return validated_domains
