from __future__ import annotations

import ipaddress
import math
import re
from dataclasses import dataclass, field
from typing import TypeIs
from urllib.parse import urlparse

import pulumi

from infra_lib import InfraContext

DEFAULT_BASE_ENV = "shared"
DEFAULT_CLUSTER_ENV = "staging"
DEFAULT_NAMESPACE_NAME = "docia-evals"
DEFAULT_IMAGE_VERSION = "v1.1.1"
DEFAULT_REGISTRY_PULL_USERNAME = "nologin"
DEFAULT_ENABLE_EVALS = False
DEFAULT_INGRESS_ENABLED = True
DEFAULT_CONSOLE_HOSTNAME = "scw.console.document-ia.beta.gouv.fr"
DEFAULT_DOCUMENT_IA_BASE_URL = "https://scw.staging.api.document-ia.beta.gouv.fr/"
DEFAULT_PG_SSL_MODE = "require"
DEFAULT_PROCONNECT_METADATA_URL = (
    "https://fca.integ01.dev-agentconnect.fr/api/v2/.well-known/openid-configuration"
)
DEFAULT_PROCONNECT_SCOPES = "openid email profile"
MIN_PROCONNECT_COOKIE_SECRET_LENGTH = 32

# Seul "require" est autorisé : chiffrement TLS obligatoire (zéro repli clair
# "disable"/"allow"/"prefer"), et la CA Scaleway RDB n'est pas encore
# exportée/montée dans le pod (PGSSLROOTCERT absent).
ALLOWED_PG_SSL_MODES: frozenset[str] = frozenset({"require"})
_UNSUPPORTED_PG_SSL_MODES: frozenset[str] = frozenset({"verify-ca", "verify-full"})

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
_PLACEHOLDER_IMAGE_DIGEST = "sha256:" + "0" * 64
_OCI_HOST_RE = (
    r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    r"(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*(?::[0-9]{1,5})?"
)
_OCI_PATH_SEG_RE = r"[a-z0-9]+(?:(?:[._]|__|[-]+)[a-z0-9]+)*"
_OCI_REPO_RE = re.compile(rf"^(?:{_OCI_HOST_RE}/)?{_OCI_PATH_SEG_RE}(?:/{_OCI_PATH_SEG_RE})*$")
_FQDN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


@dataclass(frozen=True, slots=True)
class EvalsStackConfig:
    """Configuration typée de la stack singleton Layer 4C `evals` (`env=shared`)."""

    # Secrets applicatifs & registry (jamais affichés dans repr())
    proconnect_client_id: str | pulumi.Output[str] = field(repr=False)
    proconnect_client_secret: str | pulumi.Output[str] = field(repr=False)
    proconnect_cookie_secret: str | pulumi.Output[str] = field(repr=False)
    document_ia_api_key: str | pulumi.Output[str] = field(repr=False)
    registry_pull_password: str | pulumi.Output[str] = field(repr=False)

    # Références stacks amont & namespace dédié
    cluster_env: str = DEFAULT_CLUSTER_ENV
    network_env: str = DEFAULT_CLUSTER_ENV
    data_env: str = DEFAULT_CLUSTER_ENV
    base_env: str = DEFAULT_BASE_ENV
    namespace_name: str = DEFAULT_NAMESPACE_NAME

    # Image OCI `document-ia-evals` & pull Scaleway Registry
    image_version: str = DEFAULT_IMAGE_VERSION
    image_digest: str | None = None
    image: str | None = None
    registry_pull_username: str = DEFAULT_REGISTRY_PULL_USERNAME

    # Comportement applicatif & exposition console
    enable_evals: bool = DEFAULT_ENABLE_EVALS
    console_hostname: str = DEFAULT_CONSOLE_HOSTNAME
    ingress_enabled: bool = DEFAULT_INGRESS_ENABLED
    document_ia_base_url: str = DEFAULT_DOCUMENT_IA_BASE_URL
    pg_ssl_mode: str = DEFAULT_PG_SSL_MODE

    # Paramètres ProConnect OIDC non sensibles
    proconnect_metadata_url: str = DEFAULT_PROCONNECT_METADATA_URL
    proconnect_scopes: str = DEFAULT_PROCONNECT_SCOPES


def _is_strict_int(value: object) -> TypeIs[int]:
    """Retourne True uniquement pour les vrais entiers (exclut les booléens)."""
    return isinstance(value, int) and not isinstance(value, bool)


def _get_optional_stripped(config: pulumi.Config, key: str) -> str | None:
    raw = config.get(key)
    if raw is None:
        return None
    stripped = raw.strip()
    return stripped if stripped else None


def load_evals_config(config: pulumi.Config) -> EvalsStackConfig:
    """Charge la configuration typée de `stacks/evals` depuis `pulumi.Config`."""
    raw_cluster_env = config.get("cluster_env")
    cluster_env = DEFAULT_CLUSTER_ENV if raw_cluster_env is None else raw_cluster_env.strip()

    raw_network_env = config.get("network_env")
    network_env = cluster_env if raw_network_env is None else raw_network_env.strip()

    raw_data_env = config.get("data_env")
    data_env = cluster_env if raw_data_env is None else raw_data_env.strip()

    raw_base_env = config.get("base_env")
    base_env = DEFAULT_BASE_ENV if raw_base_env is None else raw_base_env.strip()

    raw_namespace = config.get("namespace_name")
    namespace_name = DEFAULT_NAMESPACE_NAME if raw_namespace is None else raw_namespace.strip()

    raw_version = config.get("image_version")
    image_version = DEFAULT_IMAGE_VERSION if raw_version is None else raw_version.strip()

    raw_reg_user = config.get("registry_pull_username")
    registry_pull_username = (
        DEFAULT_REGISTRY_PULL_USERNAME if raw_reg_user is None else raw_reg_user.strip()
    )

    raw_enable_evals = config.get_bool("enable_evals")
    enable_evals = DEFAULT_ENABLE_EVALS if raw_enable_evals is None else raw_enable_evals

    raw_hostname = config.get("console_hostname")
    console_hostname = DEFAULT_CONSOLE_HOSTNAME if raw_hostname is None else raw_hostname.strip()

    raw_ingress_enabled = config.get_bool("ingress_enabled")
    ingress_enabled = (
        DEFAULT_INGRESS_ENABLED if raw_ingress_enabled is None else raw_ingress_enabled
    )

    raw_api_base_url = config.get("document_ia_base_url")
    document_ia_base_url = (
        DEFAULT_DOCUMENT_IA_BASE_URL if raw_api_base_url is None else raw_api_base_url.strip()
    )

    raw_ssl_mode = config.get("pg_ssl_mode")
    pg_ssl_mode = DEFAULT_PG_SSL_MODE if raw_ssl_mode is None else raw_ssl_mode.strip()

    raw_metadata_url = config.get("proconnect_metadata_url")
    proconnect_metadata_url = (
        DEFAULT_PROCONNECT_METADATA_URL if raw_metadata_url is None else raw_metadata_url.strip()
    )

    raw_scopes = config.get("proconnect_scopes")
    proconnect_scopes = DEFAULT_PROCONNECT_SCOPES if raw_scopes is None else raw_scopes.strip()

    proconnect_client_id = config.require_secret("proconnect_client_id")
    proconnect_client_secret = config.require_secret("proconnect_client_secret")
    proconnect_cookie_secret = config.require_secret("proconnect_cookie_secret")
    document_ia_api_key = config.require_secret("document_ia_api_key")
    registry_pull_password = config.require_secret("registry_pull_password")

    return EvalsStackConfig(
        proconnect_client_id=proconnect_client_id,
        proconnect_client_secret=proconnect_client_secret,
        proconnect_cookie_secret=proconnect_cookie_secret,
        document_ia_api_key=document_ia_api_key,
        registry_pull_password=registry_pull_password,
        cluster_env=cluster_env,
        network_env=network_env,
        data_env=data_env,
        base_env=base_env,
        namespace_name=namespace_name,
        image_version=image_version,
        image_digest=_get_optional_stripped(config, "image_digest"),
        image=_get_optional_stripped(config, "image"),
        registry_pull_username=registry_pull_username,
        enable_evals=enable_evals,
        console_hostname=console_hostname,
        ingress_enabled=ingress_enabled,
        document_ia_base_url=document_ia_base_url,
        pg_ssl_mode=pg_ssl_mode,
        proconnect_metadata_url=proconnect_metadata_url,
        proconnect_scopes=proconnect_scopes,
    )


def validate_non_empty_secret(value: object, field_name: str) -> str:
    """Valide qu'un secret est une chaîne non vide sans jamais l'exposer dans l'erreur."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError(
            f"{field_name} invalide : valeur secrète non vide requise (valeur masquée)."
        )
    return value.strip()


def validate_proconnect_cookie_secret(value: object) -> str:
    """Valide `proconnect_cookie_secret` (au moins 32 caractères, valeur jamais exposée)."""
    cleaned = validate_non_empty_secret(value, "proconnect_cookie_secret")
    if len(cleaned) < MIN_PROCONNECT_COOKIE_SECRET_LENGTH:
        raise ValueError(
            "proconnect_cookie_secret invalide : longueur minimale de "
            f"{MIN_PROCONNECT_COOKIE_SECRET_LENGTH} caractères requise (valeur masquée)."
        )
    return cleaned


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
        validate_fqdn(host, field_name)
    else:
        if not ip_obj.is_global:
            raise ValueError(
                f"{field_name} invalide : adresse IP non publique/globale interdite ({host!r})."
            )
    return cleaned


def _validate_image_version(version: str) -> str:
    """Valide un tag de version OCI pour `document-ia-evals` (interdit vide et 'latest')."""
    if not isinstance(version, str) or not version.strip():
        raise ValueError("image_version invalide : tag versionné non vide requis.")
    cleaned = version.strip()
    if cleaned.lower() == "latest":
        raise ValueError(
            "image_version invalide : le tag mutable 'latest' est strictement interdit "
            "(utilisez un tag versionné explicite, ex. 'v1.1.1')."
        )
    if not _OCI_TAG_RE.fullmatch(cleaned):
        raise ValueError(
            f"image_version invalide : {version!r} "
            "(attendu : tag OCI valide sans espaces ni '/', ex. 'v1.1.1')."
        )
    return cleaned


def _validate_image_digest(digest: str) -> str:
    """Valide un digest OCI SHA-256 strict et rejette le placeholder tout-zéro."""
    if not isinstance(digest, str) or not digest.strip():
        raise ValueError(
            "image_digest invalide : digest OCI non vide attendu au format 'sha256:<64 hex>'."
        )
    cleaned = digest.strip()
    if not _OCI_DIGEST_RE.fullmatch(cleaned):
        raise ValueError(
            f"image_digest invalide : {digest!r} "
            "(attendu : digest SHA-256 minuscule au format 'sha256:<64 hex>')."
        )
    if cleaned == _PLACEHOLDER_IMAGE_DIGEST:
        raise ValueError(
            "image_digest invalide : le digest placeholder tout-zéro est interdit "
            "(renseignez le digest SHA-256 publié par la release etalab-ia/document-ia)."
        )
    return cleaned


def _validate_image_override(image: str, field_name: str = "image") -> str:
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


def resolve_evals_image(
    registry_endpoint: str,
    image_version: str,
    override: str | None,
    image_digest: str | None = None,
) -> str:
    """Résout la référence OCI finale pour `document-ia-evals` (override ou registry + tag)."""
    if override is not None:
        return _validate_image_override(override, "image")
    clean_registry = registry_endpoint.strip().rstrip("/")
    if (
        not clean_registry
        or any(ch.isspace() for ch in clean_registry)
        or "://" in clean_registry
        or "@" in clean_registry
        or not _OCI_REPO_RE.fullmatch(clean_registry)
    ):
        raise ValueError(f"BaseStackOutput.registry_endpoint invalide : {registry_endpoint!r}.")
    clean_version = _validate_image_version(image_version)
    if image_digest is not None:
        clean_digest = _validate_image_digest(image_digest)
        return f"{clean_registry}/document-ia-evals:{clean_version}@{clean_digest}"
    return f"{clean_registry}/document-ia-evals:{clean_version}"


def validate_evals_config(ctx: InfraContext, cfg: EvalsStackConfig) -> None:
    """Valide les garde-fous plan-time fail-closed de la stack singleton `stacks/evals`."""
    if ctx.env != "shared":
        raise ValueError(
            f"La stack singleton Layer 4C `evals` doit impérativement être déployée avec "
            f"env='shared' (reçu : {ctx.env!r})."
        )

    for slug_field, slug_val, allow_shared in (
        ("base_env", cfg.base_env, True),
        ("cluster_env", cfg.cluster_env, False),
        ("network_env", cfg.network_env, False),
        ("data_env", cfg.data_env, False),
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

    # Garde-fou réseau fail-closed : `pg-main` réside dans le Private Network du boundary
    # `data_env`, et les VPC ACL interdisent tout trafic inter-Private-Networks.
    if cfg.data_env != cfg.cluster_env:
        raise ValueError(
            "Incohérence réseau fail-closed : data_env doit être égal à cluster_env "
            f"(reçu : data_env={cfg.data_env!r}, cluster_env={cfg.cluster_env!r}) car "
            "pg-main réside dans le Private Network du cluster hôte."
        )

    if not isinstance(cfg.namespace_name, str) or not _DNS_1123_LABEL_RE.fullmatch(
        cfg.namespace_name
    ):
        raise ValueError(
            f"namespace_name invalide : {cfg.namespace_name!r} "
            "(attendu : slug DNS-1123 minuscule 1..63 caractères, ex. 'docia-evals')."
        )

    _validate_image_version(cfg.image_version)
    if cfg.image_digest is not None:
        _validate_image_digest(cfg.image_digest)
    if cfg.image is not None:
        _validate_image_override(cfg.image, "image")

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

    if not isinstance(cfg.enable_evals, bool):
        raise ValueError(f"enable_evals doit être un booléen strict (reçu : {cfg.enable_evals!r}).")

    if not isinstance(cfg.ingress_enabled, bool):
        raise ValueError(
            f"ingress_enabled doit être un booléen strict (reçu : {cfg.ingress_enabled!r})."
        )

    validate_fqdn(cfg.console_hostname, "console_hostname")
    validate_https_url(cfg.document_ia_base_url, "document_ia_base_url")
    validate_https_url(cfg.proconnect_metadata_url, "proconnect_metadata_url")

    if not isinstance(cfg.proconnect_scopes, str) or not cfg.proconnect_scopes.strip():
        raise ValueError(
            f"proconnect_scopes invalide : chaîne non vide requise (reçu : "
            f"{cfg.proconnect_scopes!r})."
        )
    if "openid" not in cfg.proconnect_scopes.split():
        raise ValueError(
            f"proconnect_scopes invalide : le scope 'openid' est obligatoire "
            f"(reçu : {cfg.proconnect_scopes!r})."
        )

    if isinstance(cfg.pg_ssl_mode, str) and cfg.pg_ssl_mode in _UNSUPPORTED_PG_SSL_MODES:
        raise ValueError(
            f"pg_ssl_mode non supporté : {cfg.pg_ssl_mode!r} "
            "(la CA Scaleway RDB n'est pas encore exportée/montée dans le pod : "
            "PGSSLROOTCERT absent ; utilisez 'require')."
        )

    if not isinstance(cfg.pg_ssl_mode, str) or cfg.pg_ssl_mode not in ALLOWED_PG_SSL_MODES:
        raise ValueError(
            f"pg_ssl_mode invalide : {cfg.pg_ssl_mode!r} "
            f"(autorisés : {sorted(ALLOWED_PG_SSL_MODES)} ; "
            "'disable', 'allow' et 'prefer' sont interdits)."
        )

    # Validation synchrone des secrets fournis en `str` (les `Output` sont validés dans `__main__`).
    if not isinstance(cfg.proconnect_client_id, pulumi.Output):
        validate_non_empty_secret(cfg.proconnect_client_id, "proconnect_client_id")
    if not isinstance(cfg.proconnect_client_secret, pulumi.Output):
        validate_non_empty_secret(cfg.proconnect_client_secret, "proconnect_client_secret")
    if not isinstance(cfg.proconnect_cookie_secret, pulumi.Output):
        validate_proconnect_cookie_secret(cfg.proconnect_cookie_secret)
    if not isinstance(cfg.document_ia_api_key, pulumi.Output):
        validate_non_empty_secret(cfg.document_ia_api_key, "document_ia_api_key")
    if not isinstance(cfg.registry_pull_password, pulumi.Output):
        validate_non_empty_secret(cfg.registry_pull_password, "registry_pull_password")
