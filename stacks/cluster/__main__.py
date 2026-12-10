from __future__ import annotations

import ipaddress
import re
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, TypedDict, TypeIs

import pulumi
import pulumi_kubernetes as k8s
import pulumiverse_scaleway as scaleway

from infra_lib import InfraContext, export_stack_data, export_stack_secrets
from infra_lib.cockpit_api import validate_cockpit_endpoint_url

_STACKS_DIR = str(Path(__file__).resolve().parent.parent)
if _STACKS_DIR not in sys.path:
    sys.path.append(_STACKS_DIR)

from cluster.arc import (  # noqa: E402
    ArcConfig,
    ArcResourcesBundle,
    create_arc_resources,
    load_arc_config,
    validate_arc_config,
)
from cluster.outputs import ClusterStackOutput, ClusterStackSecrets  # noqa: E402
from network import (  # noqa: E402
    NetworkStackOutput,
    NetworkStackSecrets,
    get_network_stack_output,
    get_network_stack_secrets,
)

_FIXED_CNI = "cilium"
_FIXED_DELETE_ADDITIONAL_RESOURCES = False
_INGRESS_CLASS_NAME = "traefik"
_CERT_MANAGER_ISSUER_PROD = "letsencrypt-prod"
_CERT_MANAGER_ISSUER_STAGING = "letsencrypt-staging"

_ACME_SERVER_PROD = "https://acme-v02.api.letsencrypt.org/directory"
_ACME_SERVER_STAGING = "https://acme-staging-v02.api.letsencrypt.org/directory"

_TRAEFIK_HELM_REPO = "https://traefik.github.io/charts"
_CERT_MANAGER_HELM_REPO = "https://charts.jetstack.io"
_KEDA_HELM_REPO = "https://kedacore.github.io/charts"
_GRAFANA_HELM_REPO = "https://grafana.github.io/helm-charts"
_MONITORING_NAMESPACE = "monitoring"
_COCKPIT_METRICS_SECRET_NAME = "cockpit-metrics-push-secret"
_HELM_TIMEOUT_SECONDS = 600

_DEFAULT_KAPSULE_VERSION = "1.37.2"
_MIN_KAPSULE_MAJOR = 1
_MIN_KAPSULE_MINOR = 30

_DEFAULT_POOL_ZONE_NON_PROD = "fr-par-1"
_DEFAULT_POOL_ZONE_PROD = "fr-par-2"
_DEFAULT_NODE_TYPE_NON_PROD = "DEV1-M"
_DEFAULT_NODE_TYPE_PROD = "PRO2-XXS"
_DEFAULT_API_SYSTEM_SIZE_NON_PROD = 1
_DEFAULT_API_SYSTEM_SIZE_PROD = 2
_DEFAULT_WORKERS_SIZE = 1
_DEFAULT_WORKERS_MIN_SIZE = 1
_DEFAULT_WORKERS_MAX_SIZE_NON_PROD = 3
_DEFAULT_WORKERS_MAX_SIZE_PROD = 5

_DEFAULT_LB_TYPE_NON_PROD = "LB-S"
_DEFAULT_LB_TYPE_PROD = "LB-GP-M"
_ALLOWED_LB_TYPES: frozenset[str] = frozenset({"LB-S", "LB-GP-M", "LB-GP-L", "LB-GP-XL"})
_DEFAULT_LB_TIMEOUT_SERVER = "120s"
_MIN_LB_TIMEOUT_SECONDS = 1
_MAX_LB_TIMEOUT_SECONDS = 3600

_DEFAULT_TRAEFIK_REPLICAS_NON_PROD = 1
_DEFAULT_TRAEFIK_REPLICAS_PROD = 2
_DEFAULT_TRAEFIK_CHART_VERSION = "43.0.0"
_DEFAULT_CERT_MANAGER_CHART_VERSION = "v1.21.3"
_DEFAULT_KEDA_CHART_VERSION = "2.21.1"
_DEFAULT_K8S_MONITORING_CHART_VERSION = "4.6.2"
_DEFAULT_ACME_EMAIL = "document.ia.admin@beta.gouv.fr"

_NIL_UUID = "00000000-0000-0000-0000-000000000000"
_UUID_RFC4122_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"
)
_BOUNDARY_NAME_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?$")
_KAPSULE_VERSION_RE = re.compile(r"^(\d+)\.(\d+)\.(\d+)$")
_HELM_VERSION_RE = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)(?:-[0-9A-Za-z.-]+)?$")
_SCW_ZONE_RE = re.compile(r"^[a-z]{2}-[a-z]{3}-\d+$")
_SCW_NODE_TYPE_RE = re.compile(r"^[A-Z0-9]+(?:-[A-Z0-9]+)+$")
_TIMEOUT_SECONDS_RE = re.compile(r"^(\d+)s$")
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_DISALLOWED_EMAIL_DOMAINS: frozenset[str] = frozenset(
    {"example.com", "example.org", "example.net", "localhost", "invalid", "test"}
)

_RFC1918_NETWORKS: tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
)

_EXPECTED_OUTPUT_KEYS: frozenset[str] = frozenset(ClusterStackOutput.__annotations__)
_EXPECTED_SECRET_KEYS: frozenset[str] = frozenset(ClusterStackSecrets.__annotations__)


@dataclass(frozen=True, slots=True)
class ClusterStackConfig:
    """Configuration de la stack Layer 3 `cluster` (`staging`, `sandbox`, `prod`)."""

    network_env: str = "staging"
    kapsule_version: str = _DEFAULT_KAPSULE_VERSION
    pool_zone: str = _DEFAULT_POOL_ZONE_NON_PROD
    api_system_node_type: str = _DEFAULT_NODE_TYPE_NON_PROD
    api_system_size: int = _DEFAULT_API_SYSTEM_SIZE_NON_PROD
    workers_node_type: str = _DEFAULT_NODE_TYPE_NON_PROD
    workers_size: int = _DEFAULT_WORKERS_SIZE
    workers_min_size: int = _DEFAULT_WORKERS_MIN_SIZE
    workers_max_size: int = _DEFAULT_WORKERS_MAX_SIZE_NON_PROD
    lb_type: str = _DEFAULT_LB_TYPE_NON_PROD
    lb_timeout_server: str = _DEFAULT_LB_TIMEOUT_SERVER
    traefik_replicas: int = _DEFAULT_TRAEFIK_REPLICAS_NON_PROD
    traefik_chart_version: str = _DEFAULT_TRAEFIK_CHART_VERSION
    cert_manager_chart_version: str = _DEFAULT_CERT_MANAGER_CHART_VERSION
    cert_manager_enable_staging_issuer: bool = False
    acme_email: str = _DEFAULT_ACME_EMAIL
    keda_chart_version: str = _DEFAULT_KEDA_CHART_VERSION
    metrics_enabled: bool = True
    k8s_monitoring_chart_version: str = _DEFAULT_K8S_MONITORING_CHART_VERSION
    target_envs: Sequence[str] | None = None
    arc: ArcConfig = ArcConfig()


class ClusterStackResources(TypedDict):
    """Ressources Pulumi et contrats exportés retournés par `build_cluster_stack`."""

    kapsule_cluster: scaleway.kubernetes.Cluster
    api_system_pool: scaleway.kubernetes.Pool
    workers_pool: scaleway.kubernetes.Pool
    k8s_provider: k8s.Provider
    namespaces: dict[str, k8s.core.v1.Namespace]
    traefik_release: k8s.helm.v3.Release
    cert_manager_release: k8s.helm.v3.Release
    cluster_issuer_prod: k8s.apiextensions.CustomResource
    cluster_issuer_staging: k8s.apiextensions.CustomResource | None
    keda_release: k8s.helm.v3.Release
    monitoring_namespace: k8s.core.v1.Namespace | None
    cockpit_metrics_secret: k8s.core.v1.Secret | None
    k8s_monitoring_release: k8s.helm.v3.Release | None
    arc: ArcResourcesBundle | None
    stack_data: dict[str, Any]
    stack_secrets: dict[str, Any]


def _is_strict_int(value: object) -> TypeIs[int]:
    """Retourne True uniquement pour les vrais entiers (exclut les booléens)."""
    return isinstance(value, int) and not isinstance(value, bool)


def load_cluster_config(
    config: pulumi.Config,
    *,
    env: str,
    is_prod: bool = False,
) -> ClusterStackConfig:
    """Charge la configuration typée de `stacks/cluster` depuis `pulumi.Config`."""
    raw_network_env = config.get("network_env")
    network_env = env.strip() if raw_network_env is None else raw_network_env.strip()

    raw_kapsule_version = config.get("kapsule_version")
    kapsule_version = (
        _DEFAULT_KAPSULE_VERSION if raw_kapsule_version is None else raw_kapsule_version.strip()
    )

    default_pool_zone = _DEFAULT_POOL_ZONE_PROD if is_prod else _DEFAULT_POOL_ZONE_NON_PROD
    raw_pool_zone = config.get("pool_zone")
    pool_zone = default_pool_zone if raw_pool_zone is None else raw_pool_zone.strip()

    default_node_type = _DEFAULT_NODE_TYPE_PROD if is_prod else _DEFAULT_NODE_TYPE_NON_PROD
    raw_api_node_type = config.get("api_system_node_type")
    api_system_node_type = (
        default_node_type if raw_api_node_type is None else raw_api_node_type.strip()
    )

    default_api_size = (
        _DEFAULT_API_SYSTEM_SIZE_PROD if is_prod else _DEFAULT_API_SYSTEM_SIZE_NON_PROD
    )
    raw_api_size = config.get_int("api_system_size")
    api_system_size = default_api_size if raw_api_size is None else raw_api_size

    raw_workers_node_type = config.get("workers_node_type")
    workers_node_type = (
        default_node_type if raw_workers_node_type is None else raw_workers_node_type.strip()
    )

    raw_workers_size = config.get_int("workers_size")
    workers_size = _DEFAULT_WORKERS_SIZE if raw_workers_size is None else raw_workers_size

    raw_workers_min = config.get_int("workers_min_size")
    workers_min_size = _DEFAULT_WORKERS_MIN_SIZE if raw_workers_min is None else raw_workers_min

    default_workers_max = (
        _DEFAULT_WORKERS_MAX_SIZE_PROD if is_prod else _DEFAULT_WORKERS_MAX_SIZE_NON_PROD
    )
    raw_workers_max = config.get_int("workers_max_size")
    workers_max_size = default_workers_max if raw_workers_max is None else raw_workers_max

    default_lb_type = _DEFAULT_LB_TYPE_PROD if is_prod else _DEFAULT_LB_TYPE_NON_PROD
    raw_lb_type = config.get("lb_type")
    lb_type = default_lb_type if raw_lb_type is None else raw_lb_type.strip()

    raw_lb_timeout = config.get("lb_timeout_server")
    lb_timeout_server = (
        _DEFAULT_LB_TIMEOUT_SERVER if raw_lb_timeout is None else raw_lb_timeout.strip()
    )

    default_traefik_replicas = (
        _DEFAULT_TRAEFIK_REPLICAS_PROD if is_prod else _DEFAULT_TRAEFIK_REPLICAS_NON_PROD
    )
    raw_traefik_replicas = config.get_int("traefik_replicas")
    traefik_replicas = (
        default_traefik_replicas if raw_traefik_replicas is None else raw_traefik_replicas
    )

    raw_traefik_ver = config.get("traefik_chart_version")
    traefik_chart_version = (
        _DEFAULT_TRAEFIK_CHART_VERSION if raw_traefik_ver is None else raw_traefik_ver.strip()
    )

    raw_cm_ver = config.get("cert_manager_chart_version")
    cert_manager_chart_version = (
        _DEFAULT_CERT_MANAGER_CHART_VERSION if raw_cm_ver is None else raw_cm_ver.strip()
    )

    raw_cm_staging = config.get_bool("cert_manager_enable_staging_issuer")
    cert_manager_enable_staging_issuer = False if raw_cm_staging is None else raw_cm_staging

    raw_acme_email = config.get("acme_email")
    acme_email = _DEFAULT_ACME_EMAIL if raw_acme_email is None else raw_acme_email.strip()

    raw_keda_ver = config.get("keda_chart_version")
    keda_chart_version = (
        _DEFAULT_KEDA_CHART_VERSION if raw_keda_ver is None else raw_keda_ver.strip()
    )

    raw_metrics_enabled = config.get_bool("metrics_enabled")
    metrics_enabled = True if raw_metrics_enabled is None else raw_metrics_enabled

    raw_k8s_monitoring_ver = config.get("k8s_monitoring_chart_version")
    k8s_monitoring_chart_version = (
        _DEFAULT_K8S_MONITORING_CHART_VERSION
        if raw_k8s_monitoring_ver is None
        else raw_k8s_monitoring_ver.strip()
    )

    raw_target_envs = config.get_object("target_envs")
    target_envs: tuple[str, ...] | None
    if raw_target_envs is None:
        target_envs = None
    else:
        if not isinstance(raw_target_envs, list):
            raise ValueError(
                "cluster:target_envs doit être une liste de noms d'environnements (list[str])."
            )
        parsed_envs: list[str] = []
        for entry in raw_target_envs:
            if not isinstance(entry, str):
                raise ValueError(
                    "cluster:target_envs doit contenir uniquement des chaînes de type str."
                )
            parsed_envs.append(entry.strip())
        target_envs = tuple(parsed_envs)

    arc = load_arc_config(config)

    return ClusterStackConfig(
        network_env=network_env,
        kapsule_version=kapsule_version,
        pool_zone=pool_zone,
        api_system_node_type=api_system_node_type,
        api_system_size=api_system_size,
        workers_node_type=workers_node_type,
        workers_size=workers_size,
        workers_min_size=workers_min_size,
        workers_max_size=workers_max_size,
        lb_type=lb_type,
        lb_timeout_server=lb_timeout_server,
        traefik_replicas=traefik_replicas,
        traefik_chart_version=traefik_chart_version,
        cert_manager_chart_version=cert_manager_chart_version,
        cert_manager_enable_staging_issuer=cert_manager_enable_staging_issuer,
        acme_email=acme_email,
        keda_chart_version=keda_chart_version,
        metrics_enabled=metrics_enabled,
        k8s_monitoring_chart_version=k8s_monitoring_chart_version,
        target_envs=target_envs,
        arc=arc,
    )


def _validate_helm_version(version: str, chart_name: str) -> None:
    """Valide qu'une version de chart Helm est pinnée en SemVer (jamais 'latest' ni vide)."""
    if not isinstance(version, str) or not _HELM_VERSION_RE.fullmatch(version.strip()):
        raise ValueError(
            f"Version Helm invalide pour {chart_name!r} : {version!r} "
            "(attendu : version SemVer explicite pinnée, ex. '43.0.0' ou 'v1.21.3')."
        )


def validate_cluster_config(ctx: InfraContext, cfg: ClusterStackConfig) -> tuple[str, ...]:
    """Valide les garde-fous plan-time fail-closed de `stacks/cluster`.

    Retourne le tuple normalisé des environnements cibles pour les namespaces Kubernetes.
    """
    if ctx.env == "shared":
        raise ValueError(
            "La stack Layer 3 `cluster` ne peut pas être déployée avec env='shared' "
            "(attendu : un boundary applicatif tel que 'staging', 'sandbox' ou 'prod')."
        )
    if not _BOUNDARY_NAME_RE.fullmatch(ctx.env):
        raise ValueError(
            f"Nom d'environnement invalide pour `stacks/cluster` : {ctx.env!r} "
            "(attendu : slug minuscule [a-z0-9-], 1 à 32 caractères)."
        )

    if cfg.network_env == "shared" or not _BOUNDARY_NAME_RE.fullmatch(cfg.network_env):
        raise ValueError(
            f"Nom d'environnement network_env invalide : {cfg.network_env!r} "
            "(attendu : slug minuscule [a-z0-9-] différent de 'shared', 1 à 32 caractères)."
        )

    k8s_ver_match = _KAPSULE_VERSION_RE.fullmatch(cfg.kapsule_version)
    if (
        k8s_ver_match is None
        or int(k8s_ver_match.group(1)) < _MIN_KAPSULE_MAJOR
        or (
            int(k8s_ver_match.group(1)) == _MIN_KAPSULE_MAJOR
            and int(k8s_ver_match.group(2)) < _MIN_KAPSULE_MINOR
        )
    ):
        raise ValueError(
            f"Version Kubernetes Kapsule invalide : {cfg.kapsule_version!r} "
            f"(attendu : SemVer X.Y.Z pinnée >= {_MIN_KAPSULE_MAJOR}.{_MIN_KAPSULE_MINOR}.0, "
            "'latest' interdit)."
        )

    if not _SCW_ZONE_RE.fullmatch(cfg.pool_zone) or not cfg.pool_zone.startswith(f"{ctx.region}-"):
        raise ValueError(
            f"Zone de node pool invalide : {cfg.pool_zone!r} "
            f"(attendu : zone Scaleway appartenant à la région {ctx.region!r}, "
            f"ex. '{ctx.region}-1')."
        )

    if not _SCW_NODE_TYPE_RE.fullmatch(cfg.api_system_node_type):
        raise ValueError(
            f"Type de nœud api-system invalide : {cfg.api_system_node_type!r} "
            "(attendu : type d'instance Scaleway, ex. 'DEV1-M' ou 'PRO2-XXS')."
        )
    if not _SCW_NODE_TYPE_RE.fullmatch(cfg.workers_node_type):
        raise ValueError(
            f"Type de nœud workers invalide : {cfg.workers_node_type!r} "
            "(attendu : type d'instance Scaleway, ex. 'DEV1-M' ou 'PRO2-XXS')."
        )

    min_api_size = _DEFAULT_API_SYSTEM_SIZE_PROD if ctx.is_prod else 1
    if not _is_strict_int(cfg.api_system_size) or cfg.api_system_size < min_api_size:
        raise ValueError(
            f"api_system_size invalide : {cfg.api_system_size!r} "
            f"(minimum {min_api_size} requis pour l'environnement {ctx.env!r})."
        )

    if (
        not _is_strict_int(cfg.workers_min_size)
        or not _is_strict_int(cfg.workers_size)
        or not _is_strict_int(cfg.workers_max_size)
        or cfg.workers_min_size < 1
        or not (cfg.workers_min_size <= cfg.workers_size <= cfg.workers_max_size)
    ):
        raise ValueError(
            "Dimensionnement du pool workers invalide : attendu "
            "1 <= workers_min_size <= workers_size <= workers_max_size "
            f"(reçu : min={cfg.workers_min_size!r}, size={cfg.workers_size!r}, "
            f"max={cfg.workers_max_size!r})."
        )

    if cfg.lb_type not in _ALLOWED_LB_TYPES:
        raise ValueError(
            f"Type de Load Balancer Scaleway invalide : {cfg.lb_type!r} "
            f"(attendu parmi {sorted(_ALLOWED_LB_TYPES)})."
        )
    if ctx.is_prod and cfg.lb_type == "LB-S":
        raise ValueError(
            "Garde-fou production : lb_type='LB-S' est interdit en 'prod' "
            "(utilisez 'LB-GP-M', 'LB-GP-L' ou 'LB-GP-XL')."
        )

    timeout_match = _TIMEOUT_SECONDS_RE.fullmatch(cfg.lb_timeout_server)
    if timeout_match is None or not (
        _MIN_LB_TIMEOUT_SECONDS <= int(timeout_match.group(1)) <= _MAX_LB_TIMEOUT_SECONDS
    ):
        raise ValueError(
            f"lb_timeout_server invalide : {cfg.lb_timeout_server!r} "
            f"(attendu : durée en secondes '<N>s' entre {_MIN_LB_TIMEOUT_SECONDS}s "
            f"et {_MAX_LB_TIMEOUT_SECONDS}s, ex. '120s')."
        )

    min_traefik_replicas = _DEFAULT_TRAEFIK_REPLICAS_PROD if ctx.is_prod else 1
    if not _is_strict_int(cfg.traefik_replicas) or cfg.traefik_replicas < min_traefik_replicas:
        raise ValueError(
            f"traefik_replicas invalide : {cfg.traefik_replicas!r} "
            f"(minimum {min_traefik_replicas} requis pour l'environnement {ctx.env!r})."
        )

    _validate_helm_version(cfg.traefik_chart_version, "traefik")
    _validate_helm_version(cfg.cert_manager_chart_version, "cert-manager")
    _validate_helm_version(cfg.keda_chart_version, "keda")

    if not isinstance(cfg.metrics_enabled, bool):
        raise ValueError(f"metrics_enabled doit être un booléen (reçu : {cfg.metrics_enabled!r}).")
    _validate_helm_version(cfg.k8s_monitoring_chart_version, "k8s-monitoring")

    if not isinstance(cfg.cert_manager_enable_staging_issuer, bool):
        raise ValueError(
            "cert_manager_enable_staging_issuer doit être un booléen "
            f"(reçu : {cfg.cert_manager_enable_staging_issuer!r})."
        )

    if not isinstance(cfg.acme_email, str) or not _EMAIL_RE.fullmatch(cfg.acme_email.strip()):
        raise ValueError(
            f"acme_email invalide : {cfg.acme_email!r} (attendu : adresse email ACME valide)."
        )
    email_domain = cfg.acme_email.strip().rsplit("@", 1)[1].lower()
    if email_domain in _DISALLOWED_EMAIL_DOMAINS or any(
        email_domain.endswith(f".{disallowed}") for disallowed in _DISALLOWED_EMAIL_DOMAINS
    ):
        raise ValueError(f"acme_email invalide : domaine placeholder interdit ({email_domain!r}).")

    validate_arc_config(ctx, cfg.arc)

    if cfg.target_envs is None:
        return (ctx.env,)
    if isinstance(cfg.target_envs, str) or len(cfg.target_envs) == 0:
        raise ValueError(
            "target_envs doit être une séquence non vide d'environnements applicatifs."
        )
    normalized_envs: list[str] = []
    for target_env in cfg.target_envs:
        if not isinstance(target_env, str):
            raise ValueError(f"Entrée target_envs invalide (attendu str) : {target_env!r}.")
        slug = target_env.strip()
        if slug == "shared" or not _BOUNDARY_NAME_RE.fullmatch(slug):
            raise ValueError(
                f"Nom d'environnement cible invalide dans target_envs : {target_env!r} "
                "(attendu : slug minuscule [a-z0-9-] différent de 'shared')."
            )
        normalized_envs.append(slug)
    return tuple(dict.fromkeys(normalized_envs))


def _resolve_required_str(mapping: Mapping[str, object], key: str, source: str) -> str:
    """Résout un champ chaîne non vide depuis un output de stack amont."""
    value = mapping.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"Champ {key!r} absent ou vide dans {source} (reçu : {value!r}).")
    return value.strip()


def _parse_lb_reserved_ip_id(
    raw_id: object,
    default_zone: str,
    *,
    region: str | None = None,
) -> tuple[str, str]:
    """Parse `lb_reserved_ip_id` (`<zone>/<uuid>` ou `<uuid>`) en `(lb_zone, lb_ip_uuid)`.

    Le Scaleway Cloud Controller Manager (`scw-loadbalancer-ip-ids`) attend un UUID RFC 4122 nu
    (sans préfixe `<zone>/`), accompagné de `scw-loadbalancer-zone`.
    """
    if not isinstance(raw_id, str) or not raw_id.strip():
        raise ValueError(
            f"lb_reserved_ip_id absent ou vide dans NetworkStackOutput (reçu : {raw_id!r})."
        )
    cleaned = raw_id.strip()
    if "/" in cleaned:
        parts = cleaned.split("/")
        if len(parts) != 2:
            raise ValueError(
                f"Format lb_reserved_ip_id invalide : {raw_id!r} "
                "(attendu : '<zone>/<uuid>' ou '<uuid>')."
            )
        zone, raw_uuid = parts[0].strip(), parts[1].strip().lower()
    else:
        zone, raw_uuid = default_zone.strip(), cleaned.lower()

    if not _SCW_ZONE_RE.fullmatch(zone):
        raise ValueError(
            f"Zone extraite de lb_reserved_ip_id invalide : {zone!r} "
            "(attendu : zone Scaleway telle que 'fr-par-1')."
        )
    if region is not None and not zone.startswith(f"{region}-"):
        raise ValueError(
            f"Zone extraite de lb_reserved_ip_id ({zone!r}) incohérente avec la région "
            f"du cluster ({region!r})."
        )
    if raw_uuid == _NIL_UUID or not _UUID_RFC4122_RE.fullmatch(raw_uuid):
        raise ValueError(
            f"UUID extrait de lb_reserved_ip_id invalide : {raw_id!r} "
            "(attendu : UUID RFC 4122 non nul)."
        )
    return zone, raw_uuid


def _validate_rfc1918_cidr(raw_cidr: object) -> str:
    """Valide un CIDR IPv4 strict appartenant à une plage RFC 1918 (Private Network)."""
    if not isinstance(raw_cidr, str) or not raw_cidr.strip() or "/" not in raw_cidr:
        raise ValueError(
            f"private_subnet_cidr invalide dans NetworkStackOutput : {raw_cidr!r} "
            "(attendu : CIDR IPv4 RFC 1918 strict)."
        )
    try:
        network = ipaddress.IPv4Network(raw_cidr.strip(), strict=True)
    except (ipaddress.AddressValueError, ipaddress.NetmaskValueError, ValueError) as exc:
        raise ValueError(
            f"private_subnet_cidr invalide dans NetworkStackOutput : {raw_cidr!r}."
        ) from exc
    if not any(network.subnet_of(rfc1918) for rfc1918 in _RFC1918_NETWORKS):
        raise ValueError(f"private_subnet_cidr doit appartenir à une plage RFC 1918 : {network}.")
    return str(network)


def _validate_ipv4_address(raw_ip: object, label: str) -> str:
    """Valide une adresse IPv4 non vide (ex. `lb_public_ip`)."""
    if not isinstance(raw_ip, str) or not raw_ip.strip():
        raise ValueError(f"Adresse IPv4 absente ou vide pour {label} (reçu : {raw_ip!r}).")
    try:
        return str(ipaddress.IPv4Address(raw_ip.strip()))
    except (ipaddress.AddressValueError, ValueError) as exc:
        raise ValueError(f"Adresse IPv4 invalide pour {label} : {raw_ip!r}.") from exc


def _extract_kubeconfig(
    kubeconfigs: Sequence[scaleway.kubernetes.outputs.ClusterKubeconfig | Mapping[str, Any]] | None,
) -> str:
    """Extrait le kubeconfig YAML brut depuis `Cluster.kubeconfigs` sans exposer son contenu."""
    if not kubeconfigs:
        raise ValueError(
            "Le cluster Kapsule n'a retourné aucun kubeconfig (cluster.kubeconfigs est vide)."
        )
    first = kubeconfigs[0]
    if isinstance(first, Mapping):
        config_file = first.get("config_file") or first.get("configFile")
    else:
        config_file = first.config_file
    if not isinstance(config_file, str) or not config_file.strip():
        raise ValueError(
            "Le champ config_file du kubeconfig Kapsule est absent ou vide (valeur masquée)."
        )
    return config_file


def _build_traefik_values(
    cfg: ClusterStackConfig,
    lb_zone: str,
    lb_ip_uuid: str,
    private_subnet_cidr: str,
) -> dict[str, Any]:
    """Construit les values Helm Traefik v3 avec annotations Scaleway CCM et Proxy Protocol v2."""
    values: dict[str, Any] = {
        "deployment": {"replicas": cfg.traefik_replicas},
        "nodeSelector": {"workload": "api-system"},
        "api": {"dashboard": False},
        "ingressClass": {
            "enabled": True,
            "isDefaultClass": True,
            "name": _INGRESS_CLASS_NAME,
        },
        "core": {"strictTLSOptions": True},
        "service": {
            "spec": {"externalTrafficPolicy": "Local"},
            "annotations": {
                "service.beta.kubernetes.io/scw-loadbalancer-zone": lb_zone,
                "service.beta.kubernetes.io/scw-loadbalancer-ip-ids": lb_ip_uuid,
                "service.beta.kubernetes.io/scw-loadbalancer-type": cfg.lb_type,
                "service.beta.kubernetes.io/scw-loadbalancer-proxy-protocol-v2": "true",
                "service.beta.kubernetes.io/scw-loadbalancer-use-hostname": "true",
                "service.beta.kubernetes.io/scw-loadbalancer-timeout-server": cfg.lb_timeout_server,
                "service.beta.kubernetes.io/scw-loadbalancer-target-node-labels": (
                    "workload=api-system"
                ),
            },
        },
        "ports": {
            "web": {
                "proxyProtocol": {
                    "trustedIPs": [private_subnet_cidr],
                    "insecure": False,
                },
                "http": {
                    "redirections": {
                        "entryPoint": {
                            "to": "websecure",
                            "scheme": "https",
                            "permanent": True,
                            # Priorité 1 obligatoire pour ne jamais intercepter le solver
                            # HTTP-01 de cert-manager (/.well-known/acme-challenge/*).
                            "priority": 1,
                        }
                    }
                },
            },
            "websecure": {
                "proxyProtocol": {
                    "trustedIPs": [private_subnet_cidr],
                    "insecure": False,
                },
            },
        },
    }
    if cfg.traefik_replicas >= 2:
        values["podDisruptionBudget"] = {"enabled": True, "minAvailable": 1}
        values["topologySpreadConstraints"] = [
            {
                "maxSkew": 1,
                "topologyKey": "kubernetes.io/hostname",
                "whenUnsatisfiable": "DoNotSchedule",
                "labelSelector": {
                    "matchLabels": {
                        "app.kubernetes.io/name": "traefik",
                    }
                },
            }
        ]
    return values


def _validate_cockpit_metrics_url(raw_url: object, *, region: str) -> str:
    """Valide `cockpit_metrics_url` (HTTPS strict + allowlist régionale + `/api/v1/push`)."""
    if not isinstance(raw_url, str) or not raw_url.strip():
        raise ValueError(
            "NetworkStackOutput.cockpit_metrics_url invalide : URL HTTPS Cockpit non vide requise."
        )
    validated = validate_cockpit_endpoint_url(
        raw_url.strip(),
        region,
        field_name="NetworkStackOutput.cockpit_metrics_url",
    )
    if not validated.endswith("/api/v1/push"):
        raise ValueError(
            "NetworkStackOutput.cockpit_metrics_url doit pointer vers le endpoint "
            "Prometheus remote-write '/api/v1/push'."
        )
    return validated


def _resolve_required_secret(mapping: Mapping[str, object], key: str, source: str) -> str:
    """Résout un champ secret non vide depuis un output amont sans jamais exposer sa valeur."""
    value = mapping.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"Secret {key!r} absent ou vide dans {source} (valeur masquée).")
    return value.strip()


def _build_k8s_monitoring_values(env: str, cockpit_metrics_url: str) -> dict[str, Any]:
    """Construit les values Helm `grafana/k8s-monitoring` v4.x (clusterMetrics only, 0 secret)."""
    return {
        "cluster": {"name": f"docia-{env}"},
        "global": {"scrapeInterval": "60s"},
        "destinations": {
            "cockpitMetrics": {
                "type": "prometheus",
                "url": cockpit_metrics_url,
                "auth": {
                    "type": "bearerToken",
                    "bearerTokenKey": "bearerToken",
                },
                "secret": {
                    "create": False,
                    "name": _COCKPIT_METRICS_SECRET_NAME,
                    "namespace": _MONITORING_NAMESPACE,
                },
                "extraLabels": {"env": env},
            }
        },
        "clusterMetrics": {
            "enabled": True,
            "collector": "alloy-metrics",
        },
        "collectors": {
            "alloy-metrics": {
                "presets": ["clustered", "statefulset"],
                "alloy": {
                    "resources": {
                        "requests": {"cpu": "50m", "memory": "128Mi"},
                        "limits": {"cpu": "500m", "memory": "512Mi"},
                    },
                },
                "controller": {
                    "nodeSelector": {"workload": "api-system"},
                },
            }
        },
        "telemetryServices": {
            "kube-state-metrics": {
                "deploy": True,
                "nodeSelector": {"workload": "api-system"},
                "resources": {
                    "requests": {"cpu": "25m", "memory": "64Mi"},
                    "limits": {"cpu": "200m", "memory": "256Mi"},
                },
            },
            "node-exporter": {"deploy": False},
            "windows-exporter": {"deploy": False},
            "opencost": {"deploy": False},
            "kepler": {"deploy": False},
        },
        "alloy-operator": {
            "deploy": True,
            "nodeSelector": {"workload": "api-system"},
            "resources": {
                "requests": {"cpu": "25m", "memory": "64Mi"},
                "limits": {"cpu": "200m", "memory": "256Mi"},
            },
            "waitForAlloyRemoval": {
                "nodeSelector": {
                    "kubernetes.io/os": "linux",
                    "workload": "api-system",
                },
            },
        },
        "hostMetrics": {"enabled": False},
        "costMetrics": {"enabled": False},
        "podLogsViaLoki": {"enabled": False},
        "podLogsViaOpenTelemetry": {"enabled": False},
        "podLogsViaKubernetesApi": {"enabled": False},
        "podLogsObjects": {"enabled": False},
        "clusterEvents": {"enabled": False},
        "applicationObservability": {"enabled": False},
        "autoInstrumentation": {"enabled": False},
    }


def _build_cluster_issuer_spec(server: str, email: str, account_key_secret: str) -> dict[str, Any]:
    """Construit la spec ACME HTTP-01 d'un `ClusterIssuer` cert-manager via Traefik."""
    return {
        "acme": {
            "server": server,
            "email": email,
            "privateKeySecretRef": {"name": account_key_secret},
            "solvers": [
                {
                    "http01": {
                        "ingress": {
                            "ingressClassName": _INGRESS_CLASS_NAME,
                        }
                    }
                }
            ],
        }
    }


def build_cluster_stack(
    ctx: InfraContext,
    cfg: ClusterStackConfig,
    network_output: pulumi.Output[NetworkStackOutput],
    *,
    network_secrets: pulumi.Output[NetworkStackSecrets] | None = None,
) -> ClusterStackResources:
    """Construit la stack Layer 3 `cluster` et exporte `stack_data` et `stack_secrets`."""
    normalized_target_envs = validate_cluster_config(ctx, cfg)
    resolved_network_secrets: pulumi.Output[NetworkStackSecrets] | None = None
    if cfg.metrics_enabled:
        if network_secrets is None:
            raise ValueError(
                "network_secrets est requis lorsque metrics_enabled=True (fail-closed : "
                "le token Cockpit Metrics est nécessaire pour déployer k8s-monitoring)."
            )
        resolved_network_secrets = network_secrets
    project_id = ctx.require_project_id()

    # 1. Consommation & validation stricte du contrat amont `stacks/network`
    private_network_id = network_output.apply(
        lambda out: _resolve_required_str(out, "private_network_id", "NetworkStackOutput")
    )
    private_subnet_cidr = network_output.apply(
        lambda out: _validate_rfc1918_cidr(out.get("private_subnet_cidr"))
    )
    load_balancer_ip = network_output.apply(
        lambda out: _validate_ipv4_address(
            out.get("lb_public_ip"), "NetworkStackOutput.lb_public_ip"
        )
    )
    lb_zone_and_uuid = network_output.apply(
        lambda out: _parse_lb_reserved_ip_id(
            out.get("lb_reserved_ip_id"), ctx.zone, region=ctx.region
        )
    )
    lb_zone = lb_zone_and_uuid.apply(lambda pair: pair[0])
    lb_ip_uuid = lb_zone_and_uuid.apply(lambda pair: pair[1])

    # 2. Cluster Kapsule (CNI Cilium figé, 100 % Private Network, auto_upgrade désactivé)
    cluster_name = ctx.resource_name("k8s")
    kapsule_cluster = scaleway.kubernetes.Cluster(
        cluster_name,
        name=cluster_name,
        version=cfg.kapsule_version,
        cni=_FIXED_CNI,
        private_network_id=private_network_id,
        delete_additional_resources=_FIXED_DELETE_ADDITIONAL_RESOURCES,
        upgrade_pools=False,
        auto_upgrade=scaleway.kubernetes.ClusterAutoUpgradeArgs(
            enable=False,
            maintenance_window_day="any",
            maintenance_window_start_hour=0,
        ),
        project_id=project_id,
        region=ctx.region,
        tags=ctx.default_tags(),
        opts=ctx.protect_options(),
    )

    # 3. Node Pools 100 % privés (`public_ip_disabled=True`)
    api_system_pool = scaleway.kubernetes.Pool(
        ctx.resource_name("pool-api-system"),
        name="api-system",
        cluster_id=kapsule_cluster.id,
        version=cfg.kapsule_version,
        node_type=cfg.api_system_node_type,
        size=cfg.api_system_size,
        autoscaling=False,
        autohealing=True,
        public_ip_disabled=True,
        wait_for_pool_ready=True,
        zone=cfg.pool_zone,
        region=ctx.region,
        tags=ctx.default_tags(),
        labels={"workload": "api-system"},
        opts=ctx.protect_options(),
    )

    workers_pool = scaleway.kubernetes.Pool(
        ctx.resource_name("pool-workers"),
        name="workers",
        cluster_id=kapsule_cluster.id,
        version=cfg.kapsule_version,
        node_type=cfg.workers_node_type,
        size=cfg.workers_size,
        min_size=cfg.workers_min_size,
        max_size=cfg.workers_max_size,
        autoscaling=True,
        autohealing=True,
        public_ip_disabled=True,
        wait_for_pool_ready=True,
        zone=cfg.pool_zone,
        region=ctx.region,
        tags=ctx.default_tags(),
        labels={"workload": "worker"},
        taints=[
            scaleway.kubernetes.PoolTaintArgs(
                key="workload",
                value="worker",
                effect="NoSchedule",
            )
        ],
        opts=ctx.protect_options(opts=pulumi.ResourceOptions(ignore_changes=["size"])),
    )

    # 4. Provider Kubernetes alimenté par le kubeconfig chiffré du cluster
    kubeconfig_secret = pulumi.Output.secret(kapsule_cluster.kubeconfigs.apply(_extract_kubeconfig))
    k8s_provider = k8s.Provider(
        ctx.resource_name("k8s-provider"),
        kubeconfig=kubeconfig_secret,
        opts=pulumi.ResourceOptions(depends_on=[api_system_pool, workers_pool]),
    )

    # 5. Namespaces applicatifs (`docia-<env>`)
    namespaces: dict[str, k8s.core.v1.Namespace] = {}
    namespace_outputs: dict[str, pulumi.Output[str]] = {}
    for target_env in normalized_target_envs:
        ns_name = f"docia-{target_env}"
        ns_labels = dict(ctx.k8s_labels("namespace"))
        ns_labels["docia.beta.gouv.fr/env"] = target_env
        ns_resource = k8s.core.v1.Namespace(
            ctx.resource_name("ns", target_env),
            metadata=k8s.meta.v1.ObjectMetaArgs(
                name=ns_name,
                labels=ns_labels,
            ),
            opts=ctx.protect_options(opts=pulumi.ResourceOptions(provider=k8s_provider)),
        )
        namespaces[target_env] = ns_resource
        namespace_outputs[target_env] = ns_resource.id.apply(lambda _, n=ns_name: n)

    # 6. Opérateur Ingress : Traefik v3 (IP LB réservée + Proxy Protocol v2 + redirect priority=1)
    traefik_values = pulumi.Output.all(lb_zone, lb_ip_uuid, private_subnet_cidr).apply(
        lambda vals: _build_traefik_values(cfg, vals[0], vals[1], vals[2])
    )
    traefik_release = k8s.helm.v3.Release(
        ctx.resource_name("traefik"),
        name="traefik",
        chart="traefik",
        version=cfg.traefik_chart_version,
        namespace="traefik",
        create_namespace=True,
        atomic=True,
        cleanup_on_fail=True,
        timeout=_HELM_TIMEOUT_SECONDS,
        repository_opts=k8s.helm.v3.RepositoryOptsArgs(repo=_TRAEFIK_HELM_REPO),
        values=traefik_values,
        opts=ctx.protect_options(opts=pulumi.ResourceOptions(provider=k8s_provider)),
    )

    # 7. Opérateur TLS : cert-manager + ClusterIssuer Let's Encrypt HTTP-01
    cert_manager_release = k8s.helm.v3.Release(
        ctx.resource_name("cert-manager"),
        name="cert-manager",
        chart="cert-manager",
        version=cfg.cert_manager_chart_version,
        namespace="cert-manager",
        create_namespace=True,
        atomic=True,
        cleanup_on_fail=True,
        timeout=_HELM_TIMEOUT_SECONDS,
        repository_opts=k8s.helm.v3.RepositoryOptsArgs(repo=_CERT_MANAGER_HELM_REPO),
        values={
            "crds": {"enabled": True, "keep": True},
            "global": {"nodeSelector": {"workload": "api-system"}},
        },
        opts=ctx.protect_options(opts=pulumi.ResourceOptions(provider=k8s_provider)),
    )

    cluster_issuer_prod = k8s.apiextensions.CustomResource(
        ctx.resource_name("issuer-prod"),
        api_version="cert-manager.io/v1",
        kind="ClusterIssuer",
        metadata=k8s.meta.v1.ObjectMetaArgs(
            name=_CERT_MANAGER_ISSUER_PROD,
            labels=ctx.k8s_labels("cert-manager"),
        ),
        spec=_build_cluster_issuer_spec(
            _ACME_SERVER_PROD,
            cfg.acme_email.strip(),
            "letsencrypt-prod-account-key",
        ),
        opts=ctx.protect_options(
            opts=pulumi.ResourceOptions(
                provider=k8s_provider,
                depends_on=[cert_manager_release],
            )
        ),
    )

    cluster_issuer_staging: k8s.apiextensions.CustomResource | None = None
    if cfg.cert_manager_enable_staging_issuer:
        cluster_issuer_staging = k8s.apiextensions.CustomResource(
            ctx.resource_name("issuer-staging"),
            api_version="cert-manager.io/v1",
            kind="ClusterIssuer",
            metadata=k8s.meta.v1.ObjectMetaArgs(
                name=_CERT_MANAGER_ISSUER_STAGING,
                labels=ctx.k8s_labels("cert-manager"),
            ),
            spec=_build_cluster_issuer_spec(
                _ACME_SERVER_STAGING,
                cfg.acme_email.strip(),
                "letsencrypt-staging-account-key",
            ),
            opts=ctx.protect_options(
                protect=False,
                opts=pulumi.ResourceOptions(
                    provider=k8s_provider,
                    depends_on=[cert_manager_release],
                ),
            ),
        )

    # 8. Opérateur Autoscaling : KEDA (CRDs ScaledObject & TriggerAuthentication)
    keda_release = k8s.helm.v3.Release(
        ctx.resource_name("keda"),
        name="keda",
        chart="keda",
        version=cfg.keda_chart_version,
        namespace="keda",
        create_namespace=True,
        atomic=True,
        cleanup_on_fail=True,
        timeout=_HELM_TIMEOUT_SECONDS,
        repository_opts=k8s.helm.v3.RepositoryOptsArgs(repo=_KEDA_HELM_REPO),
        values={"nodeSelector": {"workload": "api-system"}},
        opts=ctx.protect_options(opts=pulumi.ResourceOptions(provider=k8s_provider)),
    )

    # 8b. Collecte des métriques Kubernetes (Kapsule -> Scaleway Cockpit Metrics via Alloy)
    monitoring_namespace: k8s.core.v1.Namespace | None = None
    cockpit_metrics_secret: k8s.core.v1.Secret | None = None
    k8s_monitoring_release: k8s.helm.v3.Release | None = None
    if resolved_network_secrets is not None:
        cockpit_metrics_url = network_output.apply(
            lambda out: _validate_cockpit_metrics_url(
                out.get("cockpit_metrics_url"),
                region=ctx.region,
            )
        )
        cockpit_metrics_token = pulumi.Output.secret(
            resolved_network_secrets.apply(
                lambda sec: _resolve_required_secret(
                    sec,
                    "cockpit_metrics_token",
                    "NetworkStackSecrets",
                )
            )
        )

        monitoring_namespace = k8s.core.v1.Namespace(
            ctx.resource_name("ns", _MONITORING_NAMESPACE),
            metadata=k8s.meta.v1.ObjectMetaArgs(
                name=_MONITORING_NAMESPACE,
                labels=ctx.k8s_labels("monitoring"),
            ),
            opts=ctx.protect_options(opts=pulumi.ResourceOptions(provider=k8s_provider)),
        )

        cockpit_metrics_secret = k8s.core.v1.Secret(
            ctx.resource_name("cockpit-metrics-secret"),
            metadata=k8s.meta.v1.ObjectMetaArgs(
                name=_COCKPIT_METRICS_SECRET_NAME,
                namespace=_MONITORING_NAMESPACE,
                labels=ctx.k8s_labels("monitoring"),
            ),
            type="Opaque",
            string_data=pulumi.Output.secret({"bearerToken": cockpit_metrics_token}),
            opts=ctx.protect_options(
                protect=False,
                opts=pulumi.ResourceOptions(
                    provider=k8s_provider,
                    depends_on=[monitoring_namespace],
                ),
            ),
        )

        k8s_monitoring_values = cockpit_metrics_url.apply(
            lambda url: _build_k8s_monitoring_values(ctx.env, url)
        )
        k8s_monitoring_release = k8s.helm.v3.Release(
            ctx.resource_name("k8s-monitoring"),
            name="k8s-monitoring",
            chart="k8s-monitoring",
            version=cfg.k8s_monitoring_chart_version,
            namespace=_MONITORING_NAMESPACE,
            create_namespace=False,
            atomic=True,
            cleanup_on_fail=True,
            timeout=_HELM_TIMEOUT_SECONDS,
            repository_opts=k8s.helm.v3.RepositoryOptsArgs(repo=_GRAFANA_HELM_REPO),
            values=k8s_monitoring_values,
            opts=ctx.protect_options(
                opts=pulumi.ResourceOptions(
                    provider=k8s_provider,
                    depends_on=[monitoring_namespace, cockpit_metrics_secret],
                )
            ),
        )

    # 8c. Runners GitHub Actions éphémères (ARC scale-to-zero)
    arc_resources: ArcResourcesBundle | None = None
    if cfg.arc.enabled:
        arc_resources = create_arc_resources(
            ctx,
            cfg.arc,
            private_subnet_cidr=private_subnet_cidr,
            k8s_provider=k8s_provider,
        )

    # 9. Contrats typés exportés (`stack_data` 100 % non sensible, `stack_secrets` chiffré)
    stack_data: dict[str, Any] = {
        "boundary": ctx.env,
        "kapsule_cluster_id": kapsule_cluster.id,
        "kapsule_version": cfg.kapsule_version,
        "api_system_pool_id": api_system_pool.id,
        "workers_pool_id": workers_pool.id,
        "ingress_class_name": _INGRESS_CLASS_NAME,
        "cert_manager_issuer_name": _CERT_MANAGER_ISSUER_PROD,
        "load_balancer_ip": load_balancer_ip,
        "namespaces": pulumi.Output.all(**namespace_outputs),
        "arc_runner_scale_set_name": (
            arc_resources.runner_scale_set_name if arc_resources is not None else None
        ),
    }
    if "kubeconfig" in stack_data:
        raise RuntimeError(
            "Violation sécurité : 'kubeconfig' ne doit jamais figurer dans stack_data."
        )
    if frozenset(stack_data) != _EXPECTED_OUTPUT_KEYS:
        raise RuntimeError(
            "Contrat ClusterStackOutput rompu : "
            f"attendu={sorted(_EXPECTED_OUTPUT_KEYS)}, obtenu={sorted(stack_data)}"
        )

    stack_secrets: dict[str, Any] = {
        "kubeconfig": kubeconfig_secret,
    }
    if frozenset(stack_secrets) != _EXPECTED_SECRET_KEYS:
        raise RuntimeError(
            "Contrat ClusterStackSecrets rompu : "
            f"attendu={sorted(_EXPECTED_SECRET_KEYS)}, obtenu={sorted(stack_secrets)}"
        )

    export_stack_data(stack_data)
    export_stack_secrets(stack_secrets)

    return {
        "kapsule_cluster": kapsule_cluster,
        "api_system_pool": api_system_pool,
        "workers_pool": workers_pool,
        "k8s_provider": k8s_provider,
        "namespaces": namespaces,
        "traefik_release": traefik_release,
        "cert_manager_release": cert_manager_release,
        "cluster_issuer_prod": cluster_issuer_prod,
        "cluster_issuer_staging": cluster_issuer_staging,
        "keda_release": keda_release,
        "monitoring_namespace": monitoring_namespace,
        "cockpit_metrics_secret": cockpit_metrics_secret,
        "k8s_monitoring_release": k8s_monitoring_release,
        "arc": arc_resources,
        "stack_data": stack_data,
        "stack_secrets": stack_secrets,
    }


if __name__ == "__main__":
    _ctx = InfraContext.from_pulumi()
    _cfg = load_cluster_config(pulumi.Config(), env=_ctx.env, is_prod=_ctx.is_prod)
    build_cluster_stack(
        _ctx,
        _cfg,
        get_network_stack_output(_cfg.network_env),
        network_secrets=(
            get_network_stack_secrets(_cfg.network_env) if _cfg.metrics_enabled else None
        ),
    )
