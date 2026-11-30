from __future__ import annotations

import ipaddress
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, TypedDict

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

_DEFAULT_COCKPIT_LOGS_RETENTION_DAYS = 30
_MAX_COCKPIT_LOGS_RETENTION_DAYS = 1825
_BOUNDARY_NAME_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?$")
_EXPECTED_OUTPUT_KEYS: frozenset[str] = frozenset(BaseStackOutput.__annotations__)


@dataclass(frozen=True, slots=True)
class BaseStackConfig:
    """Configuration IPAM et observabilité de la stack Layer 0 `base`."""

    analytics_subnet_cidr: str
    boundary_subnet_cidrs: Mapping[str, str]
    cockpit_logs_retention_days: int = _DEFAULT_COCKPIT_LOGS_RETENTION_DAYS


class BaseStackResources(TypedDict):
    """Ressources Pulumi et contrat exporté retournés par `build_base_stack`."""

    vpc: scaleway.network.Vpc
    grafana: pulumi.Output[scaleway.observability.GetGrafanaResult]
    logs_source: scaleway.observability.Source
    registry: scaleway.registry.Namespace
    ci_app: scaleway.iam.Application
    ci_policy: scaleway.iam.Policy
    ci_api_key: scaleway.iam.ApiKey
    ci_secret: scaleway.secrets.Secret
    ci_secret_version: scaleway.secrets.Version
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

    raw_retention = config.get_int("cockpit_logs_retention_days")
    cockpit_logs_retention_days = (
        _DEFAULT_COCKPIT_LOGS_RETENTION_DAYS if raw_retention is None else raw_retention
    )

    return BaseStackConfig(
        analytics_subnet_cidr=analytics_subnet_cidr,
        boundary_subnet_cidrs=boundary_subnet_cidrs,
        cockpit_logs_retention_days=cockpit_logs_retention_days,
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
    """Valide strictement le plan d'adressage IPAM et la rétention logs de `stacks/base`."""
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
        or cfg.cockpit_logs_retention_days < 1
        or cfg.cockpit_logs_retention_days > _MAX_COCKPIT_LOGS_RETENTION_DAYS
    ):
        raise ValueError(
            "cockpit_logs_retention_days doit être un entier compris entre 1 et "
            f"{_MAX_COCKPIT_LOGS_RETENTION_DAYS} (reçu : {cfg.cockpit_logs_retention_days!r})."
        )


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

    logs_source = scaleway.observability.Source(
        ctx.resource_name("logs"),
        name=ctx.resource_name("logs"),
        type="logs",
        project_id=project_id,
        region=ctx.region,
        retention_days=cfg.cockpit_logs_retention_days,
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

    ci_app = scaleway.iam.Application(
        ctx.resource_name("ci-registry"),
        name=ctx.resource_name("ci-registry"),
        description="GitHub Actions CI application for Document IA Container Registry",
        tags=ctx.default_tags(),
        opts=ctx.protect_options(protect=True),
    )

    ci_policy = scaleway.iam.Policy(
        ctx.resource_name("ci-registry-policy"),
        name=ctx.resource_name("ci-registry-policy"),
        application_id=ci_app.id,
        description=(
            "Project-scoped Container Registry full access strictly reserved for GitHub Actions "
            "CI push (never reuse as Kubernetes imagePullSecret)"
        ),
        rules=[
            scaleway.iam.PolicyRuleArgs(
                project_ids=[project_id],
                permission_set_names=["ContainerRegistryFullAccess"],
            )
        ],
        tags=ctx.default_tags(),
        opts=ctx.protect_options(protect=True),
    )

    ci_api_key = scaleway.iam.ApiKey(
        ctx.resource_name("ci-registry-api-key"),
        application_id=ci_app.id,
        default_project_id=project_id,
        description=(
            "GitHub Actions CI push API key for Document IA Container Registry "
            "(never reuse as Kubernetes imagePullSecret; clusters use dedicated "
            "ContainerRegistryReadOnly credentials)"
        ),
    )

    ci_secret = scaleway.secrets.Secret(
        ctx.resource_name("ci-registry-credentials"),
        name="ci-registry-credentials",
        path="/docia/shared",
        type="key_value",
        protected=True,
        description=(
            "GitHub Actions CI Container Registry push credentials "
            "(never reuse as Kubernetes imagePullSecret)"
        ),
        project_id=project_id,
        region=ctx.region,
        tags=ctx.default_tags(),
        opts=ctx.protect_options(protect=True),
    )

    ci_secret_payload = pulumi.Output.secret(
        pulumi.Output.all(ci_api_key.access_key, ci_api_key.secret_key).apply(
            lambda creds: json.dumps(
                {
                    "access_key": creds[0],
                    "secret_key": creds[1],
                }
            )
        )
    )

    ci_secret_version = scaleway.secrets.Version(
        ctx.resource_name("ci-registry-credentials-v1"),
        secret_id=ci_secret.id,
        region=ctx.region,
        description="Initial CI Container Registry push credentials JSON payload",
        data=ci_secret_payload,
        opts=pulumi.ResourceOptions(depends_on=[ci_policy, registry]),
    )

    stack_data: dict[str, Any] = {
        "region": ctx.region,
        "vpc_id": vpc.id,
        "analytics_subnet_cidr": cfg.analytics_subnet_cidr,
        "boundary_subnet_cidrs": dict(cfg.boundary_subnet_cidrs),
        "cockpit_grafana_url": grafana.grafana_url,
        "cockpit_loki_url": logs_source.push_url,
        "registry_namespace_id": registry.id,
        "registry_endpoint": registry.endpoint,
        "ci_registry_secret_id": ci_secret.id,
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
        "registry": registry,
        "ci_app": ci_app,
        "ci_policy": ci_policy,
        "ci_api_key": ci_api_key,
        "ci_secret": ci_secret,
        "ci_secret_version": ci_secret_version,
        "stack_data": stack_data,
    }


if __name__ == "__main__":
    build_base_stack(
        InfraContext.from_pulumi(),
        load_base_config(pulumi.Config()),
    )
