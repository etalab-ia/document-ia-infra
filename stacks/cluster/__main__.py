from __future__ import annotations

import re
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, TypedDict, TypeIs

import pulumi
import pulumiverse_scaleway as scaleway

from infra_lib import (
    InfraContext,
    export_stack_data,
    export_stack_secrets,
    load_cidr_list_config,
    validate_kapsule_apiserver_url,
    validate_public_ipv4_cidrs,
)

_STACKS_DIR = str(Path(__file__).resolve().parent.parent)
if _STACKS_DIR not in sys.path:
    sys.path.append(_STACKS_DIR)

from cluster.outputs import ClusterStackOutput, ClusterStackSecrets  # noqa: E402
from network import NetworkStackOutput, get_network_stack_output  # noqa: E402

_FIXED_CNI = "cilium"
_FIXED_DELETE_ADDITIONAL_RESOURCES = False

_DEFAULT_KAPSULE_VERSION = "1.37"
_MIN_KAPSULE_MAJOR = 1
_MIN_KAPSULE_MINOR = 30
_AUTO_UPGRADE_DAY_NON_PROD = "saturday"
_AUTO_UPGRADE_DAY_PROD = "sunday"
_AUTO_UPGRADE_START_HOUR = 3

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

_BOUNDARY_NAME_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?$")
_KAPSULE_VERSION_RE = re.compile(r"^(\d+)\.(\d+)$")
_SCW_ZONE_RE = re.compile(r"^[a-z]{2}-[a-z]{3}-\d+$")
_SCW_NODE_TYPE_RE = re.compile(r"^[A-Z0-9]+(?:-[A-Z0-9]+)+$")

_EXPECTED_OUTPUT_KEYS: frozenset[str] = frozenset(ClusterStackOutput.__annotations__)
_EXPECTED_SECRET_KEYS: frozenset[str] = frozenset(ClusterStackSecrets.__annotations__)


@dataclass(frozen=True, slots=True)
class ClusterStackConfig:
    """Configuration de la stack Layer 3A `cluster` (`staging`, `sandbox`, `prod`)."""

    network_env: str = "staging"
    kapsule_version: str = _DEFAULT_KAPSULE_VERSION
    pool_zone: str = _DEFAULT_POOL_ZONE_NON_PROD
    api_system_node_type: str = _DEFAULT_NODE_TYPE_NON_PROD
    api_system_size: int = _DEFAULT_API_SYSTEM_SIZE_NON_PROD
    workers_node_type: str = _DEFAULT_NODE_TYPE_NON_PROD
    workers_size: int = _DEFAULT_WORKERS_SIZE
    workers_min_size: int = _DEFAULT_WORKERS_MIN_SIZE
    workers_max_size: int = _DEFAULT_WORKERS_MAX_SIZE_NON_PROD
    k8s_api_allowed_cidrs: Sequence[str] | None = None


class ClusterStackResources(TypedDict):
    """Ressources Pulumi et contrats exportés retournés par `build_cluster_stack`."""

    kapsule_cluster: scaleway.kubernetes.Cluster
    api_system_pool: scaleway.kubernetes.Pool
    workers_pool: scaleway.kubernetes.Pool
    kapsule_acl: scaleway.kubernetes.Acl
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

    k8s_api_allowed_cidrs = load_cidr_list_config(
        config,
        "k8s_api_allowed_cidrs",
        field_name="cluster:k8s_api_allowed_cidrs",
    )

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
        k8s_api_allowed_cidrs=k8s_api_allowed_cidrs,
    )


def validate_cluster_config(ctx: InfraContext, cfg: ClusterStackConfig) -> tuple[str, ...]:
    """Valide les garde-fous plan-time fail-closed de `stacks/cluster`.

    Retourne le tuple normalisé et dédupliqué des CIDRs IPv4 break-glass autorisés sur l'ACL.
    """
    if ctx.env == "shared":
        raise ValueError(
            "La stack Layer 3A `cluster` ne peut pas être déployée avec env='shared' "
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
            f"(attendu : format mineur X.Y >= {_MIN_KAPSULE_MAJOR}.{_MIN_KAPSULE_MINOR} "
            "requis avec auto_upgrade=True ; patch X.Y.Z, préfixe 'v' et 'latest' interdits)."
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

    return validate_public_ipv4_cidrs(
        cfg.k8s_api_allowed_cidrs,
        field_name="k8s_api_allowed_cidrs",
        require_non_empty=False,
    )


def _resolve_required_str(mapping: Mapping[str, object], key: str, source: str) -> str:
    """Résout un champ chaîne non vide depuis un output de stack amont."""
    value = mapping.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"Champ {key!r} absent ou vide dans {source} (reçu : {value!r}).")
    return value.strip()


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


def build_cluster_stack(
    ctx: InfraContext,
    cfg: ClusterStackConfig,
    network_output: pulumi.Output[NetworkStackOutput],
) -> ClusterStackResources:
    """Construit la stack Layer 3A `cluster` (100 % Scaleway API) et exporte ses contrats."""
    normalized_allowed_cidrs = validate_cluster_config(ctx, cfg)
    project_id = ctx.require_project_id()

    # 1. Consommation & validation stricte du contrat amont `stacks/network`
    private_network_id = network_output.apply(
        lambda out: _resolve_required_str(out, "private_network_id", "NetworkStackOutput")
    )

    # 2. Cluster Kapsule (CNI Cilium figé, 100 % Private Network, auto_upgrade activé — SEC-11)
    cluster_name = ctx.resource_name("k8s")
    kapsule_cluster = scaleway.kubernetes.Cluster(
        cluster_name,
        name=cluster_name,
        version=cfg.kapsule_version,
        cni=_FIXED_CNI,
        private_network_id=private_network_id,
        delete_additional_resources=_FIXED_DELETE_ADDITIONAL_RESOURCES,
        upgrade_pools=True,
        auto_upgrade=scaleway.kubernetes.ClusterAutoUpgradeArgs(
            enable=True,
            maintenance_window_day=(
                _AUTO_UPGRADE_DAY_PROD if ctx.is_prod else _AUTO_UPGRADE_DAY_NON_PROD
            ),
            maintenance_window_start_hour=_AUTO_UPGRADE_START_HOUR,
        ),
        project_id=project_id,
        region=ctx.region,
        tags=ctx.default_tags(),
        opts=ctx.protect_options(),
    )

    # 3. Node Pools 100 % privés (`public_ip_disabled=True`)
    # La version des pools est héritée du cluster (`upgrade_pools=True`) et ignorée côté Pulumi
    # pour éviter tout drift lors des montées de patch automatiques (`1.37.x -> 1.37.y`).
    api_system_pool = scaleway.kubernetes.Pool(
        ctx.resource_name("pool-api-system"),
        name="api-system",
        cluster_id=kapsule_cluster.id,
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
        opts=ctx.protect_options(opts=pulumi.ResourceOptions(ignore_changes=["version"])),
    )

    workers_pool = scaleway.kubernetes.Pool(
        ctx.resource_name("pool-workers"),
        name="workers",
        cluster_id=kapsule_cluster.id,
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
        opts=ctx.protect_options(opts=pulumi.ResourceOptions(ignore_changes=["size", "version"])),
    )

    # 4. ACL API Server Kapsule (SEC-04) — protégée sur tous les environnements (`protect=True`)
    acl_rules: list[scaleway.kubernetes.AclAclRuleArgs] = [
        scaleway.kubernetes.AclAclRuleArgs(
            scaleway_ranges=True,
            description="Allow Scaleway managed services and in-VPC traffic (ARC runners)",
        ),
        *(
            scaleway.kubernetes.AclAclRuleArgs(
                ip=cidr,
                description=f"Allow authorized admin break-glass CIDR {cidr}",
            )
            for cidr in normalized_allowed_cidrs
        ),
    ]
    kapsule_acl = scaleway.kubernetes.Acl(
        ctx.resource_name("k8s-acl"),
        cluster_id=kapsule_cluster.id,
        region=ctx.region,
        acl_rules=acl_rules,
        opts=ctx.protect_options(protect=True),
    )

    # 5. Contrats typés exportés (`stack_data` 100 % non sensible, `stack_secrets` chiffré)
    apiserver_url = kapsule_cluster.apiserver_url.apply(validate_kapsule_apiserver_url)
    kubeconfig_secret = pulumi.Output.secret(kapsule_cluster.kubeconfigs.apply(_extract_kubeconfig))

    stack_data: dict[str, Any] = {
        "boundary": ctx.env,
        "kapsule_cluster_id": kapsule_cluster.id,
        "kapsule_version": cfg.kapsule_version,
        "apiserver_url": apiserver_url,
        "api_system_pool_id": api_system_pool.id,
        "workers_pool_id": workers_pool.id,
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
        "kapsule_acl": kapsule_acl,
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
    )
