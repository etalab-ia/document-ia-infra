from __future__ import annotations

import ipaddress
import re
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, TypedDict

import pulumi
import pulumiverse_scaleway as scaleway

from infra_lib import InfraContext, export_stack_data, export_stack_secrets

_STACKS_DIR = str(Path(__file__).resolve().parent.parent)
if _STACKS_DIR not in sys.path:
    sys.path.append(_STACKS_DIR)

from base import BaseStackOutput, get_base_stack_output  # noqa: E402
from network.outputs import NetworkStackOutput, NetworkStackSecrets  # noqa: E402

_DEFAULT_BASE_ENV = "shared"
_DEFAULT_GATEWAY_TYPE_NON_PROD = "VPC-GW-S"
_DEFAULT_GATEWAY_TYPE_PROD = "VPC-GW-M"
_DEFAULT_BASTION_PORT = 61000
_MIN_PORT = 1
_MAX_PORT = 65535

_ALLOWED_GATEWAY_TYPES: frozenset[str] = frozenset(
    {"VPC-GW-S", "VPC-GW-M", "VPC-GW-L", "VPC-GW-XL"}
)
_BOUNDARY_NAME_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?$")
_EXPECTED_OUTPUT_KEYS: frozenset[str] = frozenset(NetworkStackOutput.__annotations__)
_EXPECTED_SECRET_KEYS: frozenset[str] = frozenset(NetworkStackSecrets.__annotations__)


@dataclass(frozen=True, slots=True)
class NetworkStackConfig:
    """Configuration réseau et Bastion SSH de la stack Layer 1A `network`."""

    base_env: str = _DEFAULT_BASE_ENV
    gateway_type: str = _DEFAULT_GATEWAY_TYPE_NON_PROD
    bastion_enabled: bool = True
    bastion_port: int = _DEFAULT_BASTION_PORT
    bastion_allowed_ips: Sequence[str] | None = None


class NetworkStackResources(TypedDict):
    """Ressources Pulumi et contrats exportés retournés par `build_network_stack`."""

    private_network: scaleway.network.PrivateNetwork
    pgw_ip: scaleway.network.PublicGatewayIp
    pgw: scaleway.network.PublicGateway
    pgw_network: scaleway.network.GatewayNetwork
    lb_ip: scaleway.loadbalancers.Ip
    cockpit_token: scaleway.observability.Token
    stack_data: dict[str, Any]
    stack_secrets: dict[str, Any]


def load_network_config(config: pulumi.Config, *, is_prod: bool = False) -> NetworkStackConfig:
    """Charge la configuration typée de `stacks/network` depuis `pulumi.Config`."""
    raw_base_env = config.get("base_env")
    base_env = _DEFAULT_BASE_ENV if raw_base_env is None else raw_base_env.strip()

    default_gateway_type = _DEFAULT_GATEWAY_TYPE_PROD if is_prod else _DEFAULT_GATEWAY_TYPE_NON_PROD
    raw_gateway_type = config.get("gateway_type")
    gateway_type = default_gateway_type if raw_gateway_type is None else raw_gateway_type.strip()

    raw_bastion_enabled = config.get_bool("bastion_enabled")
    bastion_enabled = True if raw_bastion_enabled is None else raw_bastion_enabled

    raw_bastion_port = config.get_int("bastion_port")
    bastion_port = _DEFAULT_BASTION_PORT if raw_bastion_port is None else raw_bastion_port

    raw_allowed_ips = config.get_object("bastion_allowed_ips")
    bastion_allowed_ips: tuple[str, ...] | None
    if raw_allowed_ips is None:
        bastion_allowed_ips = None
    else:
        if not isinstance(raw_allowed_ips, list):
            raise ValueError(
                "network:bastion_allowed_ips doit être une liste de CIDRs (list[str])."
            )
        parsed_entries: list[str] = []
        for entry in raw_allowed_ips:
            if not isinstance(entry, str):
                raise ValueError(
                    "network:bastion_allowed_ips doit contenir uniquement des CIDRs de type str."
                )
            parsed_entries.append(entry)
        bastion_allowed_ips = tuple(parsed_entries)

    return NetworkStackConfig(
        base_env=base_env,
        gateway_type=gateway_type,
        bastion_enabled=bastion_enabled,
        bastion_port=bastion_port,
        bastion_allowed_ips=bastion_allowed_ips,
    )


def _parse_strict_cidr(cidr: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    """Valide qu'un CIDR IPv4 ou IPv6 est strictement formé (préfixe explicite, sans bits hôte)."""
    if not isinstance(cidr, str) or not cidr or cidr != cidr.strip() or "/" not in cidr:
        raise ValueError(f"CIDR IPv4/IPv6 strict invalide dans bastion_allowed_ips : {cidr!r}")
    try:
        return ipaddress.ip_network(cidr, strict=True)
    except ValueError as exc:
        raise ValueError(
            f"CIDR IPv4/IPv6 strict invalide dans bastion_allowed_ips : {cidr!r}"
        ) from exc


def validate_network_config(ctx: InfraContext, cfg: NetworkStackConfig) -> None:
    """Valide les garde-fous plan-time de `stacks/network` (env, gateway, Bastion fail-closed)."""
    if ctx.env == "shared":
        raise ValueError(
            "La stack Layer 1A `network` ne peut pas être déployée avec env='shared' "
            "(attendu : un boundary applicatif tel que 'staging', 'sandbox' ou 'prod')."
        )
    if not _BOUNDARY_NAME_RE.fullmatch(ctx.env):
        raise ValueError(
            f"Nom d'environnement invalide pour `stacks/network` : {ctx.env!r} "
            "(attendu : slug minuscule [a-z0-9-], 1 à 32 caractères)."
        )

    if not _BOUNDARY_NAME_RE.fullmatch(cfg.base_env):
        raise ValueError(
            f"Nom d'environnement base_env invalide : {cfg.base_env!r} "
            "(attendu : slug minuscule [a-z0-9-], 1 à 32 caractères)."
        )

    if cfg.gateway_type not in _ALLOWED_GATEWAY_TYPES:
        raise ValueError(
            f"Type de Public Gateway invalide : {cfg.gateway_type!r} "
            f"(attendu parmi {sorted(_ALLOWED_GATEWAY_TYPES)})."
        )

    if not isinstance(cfg.bastion_enabled, bool):
        raise ValueError(f"bastion_enabled doit être un booléen (reçu : {cfg.bastion_enabled!r}).")

    if (
        isinstance(cfg.bastion_port, bool)
        or not isinstance(cfg.bastion_port, int)
        or cfg.bastion_port < _MIN_PORT
        or cfg.bastion_port > _MAX_PORT
    ):
        raise ValueError(
            f"bastion_port doit être un entier compris entre {_MIN_PORT} et {_MAX_PORT} "
            f"(reçu : {cfg.bastion_port!r})."
        )

    parsed_networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    if cfg.bastion_allowed_ips is not None:
        if isinstance(cfg.bastion_allowed_ips, str):
            raise ValueError(
                "bastion_allowed_ips doit être une séquence de CIDRs, pas une chaîne brute."
            )
        for cidr in cfg.bastion_allowed_ips:
            parsed_networks.append(_parse_strict_cidr(cidr))

    if ctx.is_prod and cfg.bastion_enabled:
        if not parsed_networks:
            raise ValueError(
                "Garde-fou production (fail-closed) : bastion_allowed_ips est obligatoire et "
                "non vide lorsque bastion_enabled=True en production."
            )
        for net in parsed_networks:
            if net.prefixlen == 0:
                raise ValueError(
                    "Garde-fou production (fail-closed) : aucune plage /0 "
                    f"(0.0.0.0/0 ou ::/0) n'est autorisée dans bastion_allowed_ips (reçu : {net})."
                )


def _resolve_boundary_subnet_cidr(base_output: BaseStackOutput, boundary: str) -> str:
    """Résout le CIDR du boundary depuis `BaseStackOutput` avec erreur explicite si absent."""
    cidrs = base_output.get("boundary_subnet_cidrs")
    if not isinstance(cidrs, Mapping) or boundary not in cidrs:
        available = sorted(cidrs) if isinstance(cidrs, Mapping) else []
        raise ValueError(
            f"Le boundary {boundary!r} est absent de base.boundary_subnet_cidrs "
            f"(disponibles : {available})."
        )
    cidr = cidrs[boundary]
    if not isinstance(cidr, str) or not cidr.strip():
        raise ValueError(
            f"CIDR invalide pour le boundary {boundary!r} dans base.boundary_subnet_cidrs : "
            f"{cidr!r}."
        )
    return cidr


def build_network_stack(
    ctx: InfraContext,
    cfg: NetworkStackConfig,
    base_output: pulumi.Output[BaseStackOutput],
) -> NetworkStackResources:
    """Construit la stack Layer 1A `network` et exporte `stack_data` et `stack_secrets`."""
    validate_network_config(ctx, cfg)
    project_id = ctx.require_project_id()

    vpc_id = base_output.apply(lambda out: out["vpc_id"])
    subnet_cidr = base_output.apply(lambda out: _resolve_boundary_subnet_cidr(out, ctx.env))
    cockpit_loki_url = base_output.apply(lambda out: out["cockpit_loki_url"])

    private_network = scaleway.network.PrivateNetwork(
        ctx.resource_name("pn"),
        name=ctx.resource_name("pn"),
        vpc_id=vpc_id,
        ipv4_subnet=scaleway.network.PrivateNetworkIpv4SubnetArgs(subnet=subnet_cidr),
        project_id=project_id,
        region=ctx.region,
        tags=ctx.default_tags(),
        opts=ctx.protect_options(),
    )

    pgw_ip = scaleway.network.PublicGatewayIp(
        ctx.resource_name("pgw-ip"),
        project_id=project_id,
        zone=ctx.zone,
        tags=ctx.default_tags(),
        opts=ctx.protect_options(),
    )

    allowed_ip_ranges = (
        list(cfg.bastion_allowed_ips) if (cfg.bastion_enabled and cfg.bastion_allowed_ips) else None
    )

    pgw = scaleway.network.PublicGateway(
        ctx.resource_name("pgw"),
        name=ctx.resource_name("pgw"),
        type=cfg.gateway_type,
        ip_id=pgw_ip.id,
        bastion_enabled=cfg.bastion_enabled,
        bastion_port=cfg.bastion_port,
        allowed_ip_ranges=allowed_ip_ranges,
        enable_smtp=False,
        project_id=project_id,
        zone=ctx.zone,
        tags=ctx.default_tags(),
        opts=ctx.protect_options(),
    )

    pgw_network = scaleway.network.GatewayNetwork(
        ctx.resource_name("pgw-net"),
        gateway_id=pgw.id,
        private_network_id=private_network.id,
        enable_masquerade=True,
        ipam_configs=[
            scaleway.network.GatewayNetworkIpamConfigArgs(push_default_route=True),
        ],
        zone=ctx.zone,
        opts=ctx.protect_options(),
    )

    lb_ip = scaleway.loadbalancers.Ip(
        ctx.resource_name("lb-ip"),
        is_ipv6=False,
        project_id=project_id,
        zone=ctx.zone,
        tags=ctx.default_tags(),
        opts=ctx.protect_options(),
    )

    cockpit_token = scaleway.observability.Token(
        ctx.resource_name("loki-push"),
        name=ctx.resource_name("loki-push"),
        project_id=project_id,
        region=ctx.region,
        scopes=scaleway.observability.TokenScopesArgs(
            write_logs=True,
            query_logs=False,
            write_metrics=False,
            query_metrics=False,
            write_traces=False,
            query_traces=False,
            setup_logs_rules=False,
            setup_metrics_rules=False,
            setup_alerts=False,
        ),
        opts=ctx.protect_options(protect=False),
    )

    stack_data: dict[str, Any] = {
        "boundary": ctx.env,
        "region": ctx.region,
        "zone": ctx.zone,
        "vpc_id": vpc_id,
        "private_network_id": private_network.id,
        "private_subnet_cidr": subnet_cidr,
        "pgw_id": pgw.id,
        "pgw_network_id": pgw_network.id,
        "pgw_public_ip": pgw_ip.address,
        "lb_reserved_ip_id": lb_ip.id,
        "lb_public_ip": lb_ip.ip_address,
        "cockpit_loki_url": cockpit_loki_url,
    }
    if frozenset(stack_data) != _EXPECTED_OUTPUT_KEYS:
        raise RuntimeError(
            "Contrat NetworkStackOutput rompu : "
            f"attendu={sorted(_EXPECTED_OUTPUT_KEYS)}, obtenu={sorted(stack_data)}"
        )

    stack_secrets: dict[str, Any] = {
        "cockpit_loki_token": cockpit_token.secret_key,
    }
    if frozenset(stack_secrets) != _EXPECTED_SECRET_KEYS:
        raise RuntimeError(
            "Contrat NetworkStackSecrets rompu : "
            f"attendu={sorted(_EXPECTED_SECRET_KEYS)}, obtenu={sorted(stack_secrets)}"
        )

    export_stack_data(stack_data)
    export_stack_secrets(stack_secrets)

    return {
        "private_network": private_network,
        "pgw_ip": pgw_ip,
        "pgw": pgw,
        "pgw_network": pgw_network,
        "lb_ip": lb_ip,
        "cockpit_token": cockpit_token,
        "stack_data": stack_data,
        "stack_secrets": stack_secrets,
    }


if __name__ == "__main__":
    _ctx = InfraContext.from_pulumi()
    _cfg = load_network_config(pulumi.Config(), is_prod=_ctx.is_prod)
    build_network_stack(
        _ctx,
        _cfg,
        get_base_stack_output(_cfg.base_env),
    )
