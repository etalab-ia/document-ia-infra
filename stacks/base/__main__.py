from __future__ import annotations

import ipaddress
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Protocol, TypedDict

import pulumi
import pulumiverse_scaleway as scaleway

from infra_lib import InfraContext, export_stack_data

try:
    from base.outputs import BaseStackOutput
except ModuleNotFoundError:
    from outputs import BaseStackOutput

_RFC1918_NETWORKS: tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
)

_MIN_COCKPIT_LOGS_RETENTION_DAYS = 90
_DEFAULT_COCKPIT_LOGS_RETENTION_DAYS = 90
_DEFAULT_COCKPIT_METRICS_RETENTION_DAYS = 30
_BOUNDARY_NAME_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?$")
_EXPECTED_OUTPUT_KEYS: frozenset[str] = frozenset(BaseStackOutput.__annotations__)


class _RetentionBounds(Protocol):
    """Protocole minimal des bornes de rétention retournées par Cockpit `get_config`."""

    @property
    def min_days(self) -> int: ...

    @property
    def max_days(self) -> int: ...


@dataclass(frozen=True, slots=True)
class BaseStackConfig:
    """Configuration IPAM et observabilité de la stack Layer 0 `base`."""

    analytics_subnet_cidr: str
    boundary_subnet_cidrs: Mapping[str, str]
    cockpit_logs_retention_days: int = _DEFAULT_COCKPIT_LOGS_RETENTION_DAYS
    cockpit_metrics_retention_days: int = _DEFAULT_COCKPIT_METRICS_RETENTION_DAYS


class BaseStackResources(TypedDict):
    """Ressources Pulumi et contrat exporté retournés par `build_base_stack`."""

    vpc: scaleway.network.Vpc
    grafana: pulumi.Output[scaleway.observability.GetGrafanaResult]
    logs_source: scaleway.observability.Source
    metrics_source: scaleway.observability.Source
    registry: scaleway.registry.Namespace
    stack_data: dict[str, Any]


def load_base_config(config: pulumi.Config) -> BaseStackConfig:
    """Charge la configuration typée de `stacks/base` depuis `pulumi.Config`."""
    analytics_subnet_cidr = config.require("analytics_subnet_cidr")
    raw_boundaries = config.require_object("boundary_subnet_cidrs")
    if not isinstance(raw_boundaries, dict):
        raise ValueError("base:boundary_subnet_cidrs doit être un mapping {env: cidr}.")

    boundary_subnet_cidrs: dict[str, str] = {}
    for key, value in raw_boundaries.items():
        if not isinstance(key, str) or not isinstance(value, str):
            raise ValueError(
                "base:boundary_subnet_cidrs doit contenir uniquement des clés et CIDRs de type str."
            )
        boundary_subnet_cidrs[key] = value

    raw_logs_retention = config.get_int("cockpit_logs_retention_days")
    cockpit_logs_retention_days = (
        _DEFAULT_COCKPIT_LOGS_RETENTION_DAYS if raw_logs_retention is None else raw_logs_retention
    )

    raw_metrics_retention = config.get_int("cockpit_metrics_retention_days")
    cockpit_metrics_retention_days = (
        _DEFAULT_COCKPIT_METRICS_RETENTION_DAYS
        if raw_metrics_retention is None
        else raw_metrics_retention
    )

    return BaseStackConfig(
        analytics_subnet_cidr=analytics_subnet_cidr,
        boundary_subnet_cidrs=boundary_subnet_cidrs,
        cockpit_logs_retention_days=cockpit_logs_retention_days,
        cockpit_metrics_retention_days=cockpit_metrics_retention_days,
    )


def _parse_private_ipv4_network(cidr: str, field_name: str) -> ipaddress.IPv4Network:
    """Valide qu'un CIDR est un réseau IPv4 strict appartenant aux plages privées RFC 1918."""
    try:
        network = ipaddress.IPv4Network(cidr, strict=True)
    except (ipaddress.AddressValueError, ipaddress.NetmaskValueError, ValueError) as exc:
        raise ValueError(f"CIDR IPv4 strict invalide pour {field_name} : {cidr!r}") from exc

    if not any(network.subnet_of(rfc1918) for rfc1918 in _RFC1918_NETWORKS):
        raise ValueError(
            f"Le CIDR pour {field_name} ({cidr!r}) doit appartenir à une plage privée RFC 1918."
        )
    return network


def validate_ipam_config(cfg: BaseStackConfig) -> None:
    """Valide strictement le plan d'adressage IPAM et les rétentions Cockpit de `stacks/base`."""
    analytics_net = _parse_private_ipv4_network(cfg.analytics_subnet_cidr, "analytics_subnet_cidr")

    if not cfg.boundary_subnet_cidrs:
        raise ValueError("boundary_subnet_cidrs ne peut pas être vide.")

    all_networks: list[tuple[str, ipaddress.IPv4Network]] = [
        ("analytics_subnet_cidr", analytics_net),
    ]
    for boundary_name, boundary_cidr in cfg.boundary_subnet_cidrs.items():
        if not _BOUNDARY_NAME_RE.fullmatch(boundary_name):
            raise ValueError(
                f"Nom d'environnement invalide dans boundary_subnet_cidrs : {boundary_name!r} "
                "(attendu : slug minuscule [a-z0-9-], 1 à 32 caractères)."
            )
        boundary_net = _parse_private_ipv4_network(
            boundary_cidr,
            f"boundary_subnet_cidrs[{boundary_name!r}]",
        )
        all_networks.append((f"boundary:{boundary_name}", boundary_net))

    for index, (name_a, net_a) in enumerate(all_networks):
        for name_b, net_b in all_networks[index + 1 :]:
            if net_a.overlaps(net_b):
                raise ValueError(
                    f"Chevauchement IPAM détecté entre {name_a} ({net_a}) et {name_b} ({net_b})."
                )

    if (
        isinstance(cfg.cockpit_logs_retention_days, bool)
        or not isinstance(cfg.cockpit_logs_retention_days, int)
        or cfg.cockpit_logs_retention_days < _MIN_COCKPIT_LOGS_RETENTION_DAYS
    ):
        raise ValueError(
            "cockpit_logs_retention_days doit être un entier supérieur ou égal à "
            f"{_MIN_COCKPIT_LOGS_RETENTION_DAYS} jours (conformité CNIL >= 3 mois, "
            f"reçu : {cfg.cockpit_logs_retention_days!r})."
        )

    if (
        isinstance(cfg.cockpit_metrics_retention_days, bool)
        or not isinstance(cfg.cockpit_metrics_retention_days, int)
        or cfg.cockpit_metrics_retention_days < 1
    ):
        raise ValueError(
            "cockpit_metrics_retention_days doit être un entier strictement positif "
            f"(>= 1, reçu : {cfg.cockpit_metrics_retention_days!r})."
        )


def _validate_cockpit_retention(
    retention_days: int,
    retentions: Sequence[_RetentionBounds],
    *,
    field_name: str,
    bounds_name: str,
) -> int:
    """Valide `retention_days` contre les bornes dynamiques Cockpit (`get_config_output`)."""
    if not retentions:
        raise ValueError(
            "La configuration Scaleway Cockpit ne retourne aucune borne "
            f"`{bounds_name}` pour valider `{field_name}`."
        )
    bounds = retentions[0]
    if retention_days < bounds.min_days or retention_days > bounds.max_days:
        raise ValueError(
            f"{field_name} doit être compris entre "
            f"{bounds.min_days} et {bounds.max_days} jours selon la configuration "
            f"Scaleway Cockpit (reçu : {retention_days!r})."
        )
    return retention_days


def build_base_stack(ctx: InfraContext, cfg: BaseStackConfig) -> BaseStackResources:
    """Construit la stack Layer 0 `base` (`env=shared`) et exporte `stack_data` non sensible."""
    if ctx.env != "shared":
        raise ValueError(
            "La stack Layer 0 `base` est un singleton devant être déployé avec env='shared' "
            f"(reçu : {ctx.env!r})."
        )

    validate_ipam_config(cfg)
    project_id = ctx.require_project_id()

    vpc = scaleway.network.Vpc(
        ctx.resource_name("vpc"),
        name=ctx.resource_name("vpc"),
        enable_transitivity=False,
        project_id=project_id,
        region=ctx.region,
        tags=ctx.default_tags(),
        opts=ctx.protect_options(protect=True),
    )

    grafana = scaleway.observability.get_grafana_output(project_id=project_id)
    cockpit_config = scaleway.observability.get_config_output(region=ctx.region)
    validated_logs_retention_days = cockpit_config.custom_logs_retentions.apply(
        lambda retentions: _validate_cockpit_retention(
            cfg.cockpit_logs_retention_days,
            retentions,
            field_name="cockpit_logs_retention_days",
            bounds_name="custom_logs_retentions",
        )
    )
    validated_metrics_retention_days = cockpit_config.custom_metrics_retentions.apply(
        lambda retentions: _validate_cockpit_retention(
            cfg.cockpit_metrics_retention_days,
            retentions,
            field_name="cockpit_metrics_retention_days",
            bounds_name="custom_metrics_retentions",
        )
    )

    logs_source = scaleway.observability.Source(
        ctx.resource_name("logs"),
        name=ctx.resource_name("logs"),
        type="logs",
        project_id=project_id,
        region=ctx.region,
        retention_days=validated_logs_retention_days,
        opts=ctx.protect_options(protect=True),
    )

    metrics_source = scaleway.observability.Source(
        ctx.resource_name("metrics"),
        name=ctx.resource_name("metrics"),
        type="metrics",
        project_id=project_id,
        region=ctx.region,
        retention_days=validated_metrics_retention_days,
        opts=ctx.protect_options(protect=True),
    )

    registry = scaleway.registry.Namespace(
        ctx.resource_name("registry"),
        name=ctx.resource_name("registry"),
        is_public=False,
        project_id=project_id,
        region=ctx.region,
        description="Private Container Registry for Document IA images",
        opts=ctx.protect_options(protect=True),
    )

    stack_data: dict[str, Any] = {
        "region": ctx.region,
        "vpc_id": vpc.id,
        "analytics_subnet_cidr": cfg.analytics_subnet_cidr,
        "boundary_subnet_cidrs": dict(cfg.boundary_subnet_cidrs),
        "cockpit_grafana_url": grafana.grafana_url,
        "cockpit_loki_url": logs_source.push_url,
        "cockpit_metrics_url": metrics_source.push_url,
        "registry_namespace_id": registry.id,
        "registry_endpoint": registry.endpoint,
    }
    if frozenset(stack_data) != _EXPECTED_OUTPUT_KEYS:
        raise RuntimeError(
            "Contrat BaseStackOutput rompu : "
            f"attendu={sorted(_EXPECTED_OUTPUT_KEYS)}, obtenu={sorted(stack_data)}"
        )

    export_stack_data(stack_data)

    return {
        "vpc": vpc,
        "grafana": grafana,
        "logs_source": logs_source,
        "metrics_source": metrics_source,
        "registry": registry,
        "stack_data": stack_data,
    }


if __name__ == "__main__":
    build_base_stack(
        InfraContext.from_pulumi(),
        load_base_config(pulumi.Config()),
    )
