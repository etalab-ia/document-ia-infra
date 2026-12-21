from __future__ import annotations

import ipaddress
import re
import sys
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, TypedDict

import pulumi
import pulumi_random as random
import pulumiverse_scaleway as scaleway

from infra_lib import InfraContext, export_stack_data, export_stack_secrets

_STACKS_DIR = str(Path(__file__).resolve().parent.parent)
if _STACKS_DIR not in sys.path:
    sys.path.append(_STACKS_DIR)

from analytics.outputs import AnalyticsStackOutput, AnalyticsStackSecrets  # noqa: E402
from base import BaseStackOutput, get_base_stack_output  # noqa: E402

_DEFAULT_BASE_ENV = "shared"
_DEFAULT_ENGINE = "PostgreSQL-16"
_DEFAULT_NODE_TYPE = "DB-DEV-M"
_DEFAULT_VOLUME_TYPE = "sbs_5k"
_DEFAULT_VOLUME_SIZE_GB = 20
_DEFAULT_BACKUP_FREQUENCY_HOURS = 24
_DEFAULT_BACKUP_RETENTION_DAYS = 30
_MIN_BACKUP_RETENTION_DAYS = 30
_MAX_BACKUP_RETENTION_DAYS = 365
_MIN_VOLUME_SIZE_GB = 5
_MAX_VOLUME_SIZE_GB = 10000
_DEFAULT_DB_PORT = 5432
_REQUIRED_PG_SETTINGS: dict[str, str] = {
    "log_connections": "on",
    "log_disconnections": "on",
}
_EPHEMERAL_PORT_LOW = 32768
_EPHEMERAL_PORT_HIGH = 65535
_MAX_TCP_PORT = 65535

ANALYTICS_DB_NAME = "docia_analytics"
ANALYTICS_DB_ADMIN_USER = "docia_analytics_admin"

_NODE_TYPE_RE = re.compile(r"^DB-(DEV|PRO2|GP|PLAY2)-[A-Z0-9]+$")
_ENV_NAME_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?$")
_RFC1918_NETWORKS: tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
)
_ALLOWED_VOLUME_TYPES: frozenset[str] = frozenset({"bssd", "lssd", "sbs_5k", "sbs_15k"})
_EXPECTED_OUTPUT_KEYS: frozenset[str] = frozenset(AnalyticsStackOutput.__annotations__)
_EXPECTED_SECRET_KEYS: frozenset[str] = frozenset(AnalyticsStackSecrets.__annotations__)


@dataclass(frozen=True, slots=True)
class AnalyticsStackConfig:
    """Configuration de la stack Layer 1B `analytics` (`env=shared`)."""

    base_env: str = _DEFAULT_BASE_ENV
    node_type: str = _DEFAULT_NODE_TYPE
    is_ha_cluster: bool = False
    volume_type: str = _DEFAULT_VOLUME_TYPE
    volume_size_in_gb: int = _DEFAULT_VOLUME_SIZE_GB
    encryption_at_rest: bool = True
    backup_schedule_retention: int = _DEFAULT_BACKUP_RETENTION_DAYS


class AnalyticsStackResources(TypedDict):
    """Ressources Pulumi et contrats exportés retournés par `build_analytics_stack`."""

    private_network: scaleway.network.PrivateNetwork
    admin_password: random.RandomPassword
    pg_instance: scaleway.databases.Instance
    pg_acl: scaleway.databases.Acl
    vpc_acl_ipv4: scaleway.network.Acl
    vpc_acl_ipv6: scaleway.network.Acl
    stack_data: dict[str, Any]
    stack_secrets: dict[str, Any]


def load_analytics_config(config: pulumi.Config) -> AnalyticsStackConfig:
    """Charge la configuration typée de `stacks/analytics` depuis `pulumi.Config`."""
    raw_base_env = config.get("base_env")
    base_env = _DEFAULT_BASE_ENV if raw_base_env is None else raw_base_env.strip()

    raw_node_type = config.get("node_type")
    node_type = _DEFAULT_NODE_TYPE if raw_node_type is None else raw_node_type.strip()

    raw_is_ha = config.get_bool("is_ha_cluster")
    is_ha_cluster = False if raw_is_ha is None else raw_is_ha

    raw_volume_type = config.get("volume_type")
    volume_type = _DEFAULT_VOLUME_TYPE if raw_volume_type is None else raw_volume_type.strip()

    raw_volume_size = config.get_int("volume_size_in_gb")
    volume_size_in_gb = _DEFAULT_VOLUME_SIZE_GB if raw_volume_size is None else raw_volume_size

    raw_encryption = config.get_bool("encryption_at_rest")
    encryption_at_rest = True if raw_encryption is None else raw_encryption

    raw_retention = config.get_int("backup_schedule_retention")
    backup_schedule_retention = (
        _DEFAULT_BACKUP_RETENTION_DAYS if raw_retention is None else raw_retention
    )

    return AnalyticsStackConfig(
        base_env=base_env,
        node_type=node_type,
        is_ha_cluster=is_ha_cluster,
        volume_type=volume_type,
        volume_size_in_gb=volume_size_in_gb,
        encryption_at_rest=encryption_at_rest,
        backup_schedule_retention=backup_schedule_retention,
    )


def validate_analytics_config(ctx: InfraContext, cfg: AnalyticsStackConfig) -> None:
    """Valide les garde-fous plan-time de `stacks/analytics`."""
    if ctx.env != "shared":
        raise ValueError(
            "La stack Layer 1B `analytics` est un singleton devant être déployé avec env='shared' "
            f"(reçu : {ctx.env!r})."
        )

    if not _ENV_NAME_RE.fullmatch(cfg.base_env):
        raise ValueError(
            f"Nom d'environnement base_env invalide : {cfg.base_env!r} "
            "(attendu : slug minuscule [a-z0-9-], 1 à 32 caractères)."
        )

    if not _NODE_TYPE_RE.fullmatch(cfg.node_type):
        raise ValueError(
            f"Type de nœud PostgreSQL Scaleway invalide : {cfg.node_type!r} "
            "(attendu : motif ^DB-(DEV|PRO2|GP|PLAY2)-[A-Z0-9]+$)."
        )

    if not isinstance(cfg.is_ha_cluster, bool):
        raise ValueError(f"is_ha_cluster doit être un booléen (reçu : {cfg.is_ha_cluster!r}).")

    if cfg.volume_type not in _ALLOWED_VOLUME_TYPES:
        raise ValueError(
            f"Type de volume invalide : {cfg.volume_type!r} "
            f"(attendu parmi {sorted(_ALLOWED_VOLUME_TYPES)})."
        )

    if (
        isinstance(cfg.volume_size_in_gb, bool)
        or not isinstance(cfg.volume_size_in_gb, int)
        or cfg.volume_size_in_gb < _MIN_VOLUME_SIZE_GB
        or cfg.volume_size_in_gb > _MAX_VOLUME_SIZE_GB
    ):
        raise ValueError(
            f"volume_size_in_gb doit être un entier compris entre {_MIN_VOLUME_SIZE_GB} et "
            f"{_MAX_VOLUME_SIZE_GB} (reçu : {cfg.volume_size_in_gb!r})."
        )

    if not isinstance(cfg.encryption_at_rest, bool) or not cfg.encryption_at_rest:
        raise ValueError(
            "encryption_at_rest doit être activé (True) pour la base PostgreSQL analytics "
            f"(reçu : {cfg.encryption_at_rest!r})."
        )

    if (
        isinstance(cfg.backup_schedule_retention, bool)
        or not isinstance(cfg.backup_schedule_retention, int)
        or cfg.backup_schedule_retention < _MIN_BACKUP_RETENTION_DAYS
        or cfg.backup_schedule_retention > _MAX_BACKUP_RETENTION_DAYS
    ):
        raise ValueError(
            "backup_schedule_retention doit être un entier compris entre "
            f"{_MIN_BACKUP_RETENTION_DAYS} et {_MAX_BACKUP_RETENTION_DAYS} jours "
            f"(reçu : {cfg.backup_schedule_retention!r})."
        )


def _resolve_base_str(base_output: Mapping[str, object], key: str) -> str:
    """Résout un champ texte non vide depuis `BaseStackOutput` avec erreur explicite."""
    value = base_output.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"Champ {key!r} absent ou vide dans BaseStackOutput (reçu : {value!r}).")
    return value


def _validate_rfc1918_cidr(cidr: object, label: str) -> str:
    """Valide un CIDR IPv4 strict appartenant à RFC 1918."""
    if not isinstance(cidr, str) or not cidr.strip():
        raise ValueError(f"CIDR invalide pour {label} dans BaseStackOutput : {cidr!r}.")
    try:
        network = ipaddress.IPv4Network(cidr, strict=True)
    except (ipaddress.AddressValueError, ipaddress.NetmaskValueError, ValueError) as exc:
        raise ValueError(f"CIDR IPv4 strict invalide pour {label} : {cidr!r}.") from exc
    if not any(network.subnet_of(rfc1918) for rfc1918 in _RFC1918_NETWORKS):
        raise ValueError(f"Le CIDR de {label} doit être privé (RFC 1918) : {network}.")
    return str(network)


def _resolve_analytics_subnet_cidr(base_output: Mapping[str, object]) -> str:
    """Résout et valide `analytics_subnet_cidr` (CIDR IPv4 strict RFC 1918)."""
    raw = _resolve_base_str(base_output, "analytics_subnet_cidr")
    return _validate_rfc1918_cidr(raw, "'analytics_subnet_cidr'")


def _resolve_boundary_cidrs(base_output: Mapping[str, object]) -> dict[str, str]:
    """Résout et valide `boundary_subnet_cidrs` depuis `BaseStackOutput`."""
    raw = base_output.get("boundary_subnet_cidrs")
    if not isinstance(raw, Mapping) or not raw:
        raise ValueError(
            f"Champ 'boundary_subnet_cidrs' absent ou vide dans BaseStackOutput (reçu : {raw!r})."
        )
    result: dict[str, str] = {}
    for boundary_name, cidr in raw.items():
        if not isinstance(boundary_name, str) or not boundary_name.strip():
            raise ValueError(f"Nom de boundary invalide dans BaseStackOutput : {boundary_name!r}.")
        result[boundary_name] = _validate_rfc1918_cidr(cidr, f"le boundary {boundary_name!r}")
    return result


def _extract_private_network_ip(
    private_network: scaleway.databases.outputs.InstancePrivateNetwork | None,
) -> str:
    """Extrait et valide l'adresse IPv4 IPAM assignée au PostgreSQL analytics."""
    if private_network is None or not private_network.ip:
        raise ValueError(
            "Adresse IPv4 privée IPAM absente sur l'instance PostgreSQL analytics "
            "(private_network.ip non renseigné)."
        )
    try:
        ipv4 = ipaddress.IPv4Address(private_network.ip.strip())
    except (ipaddress.AddressValueError, ValueError) as exc:
        raise ValueError(
            f"Adresse IPv4 privée invalide sur l'instance PostgreSQL analytics : "
            f"{private_network.ip!r}."
        ) from exc
    if not any(ipv4 in rfc1918 for rfc1918 in _RFC1918_NETWORKS):
        raise ValueError(
            f"L'adresse IP de l'instance PostgreSQL analytics doit être privée (RFC 1918) : {ipv4}."
        )
    return str(ipv4)


def _extract_private_network_port(
    private_network: scaleway.databases.outputs.InstancePrivateNetwork | None,
) -> int:
    """Extrait le port PostgreSQL du Private Network (défaut 5432)."""
    if private_network is None or private_network.port is None:
        return _DEFAULT_DB_PORT
    port = int(private_network.port)
    if port < 1 or port > 65535:
        raise ValueError(f"Port PostgreSQL analytics invalide : {port!r}.")
    return port


def _validate_pg_ca_cert(raw_cert: object) -> str:
    """Valide que le certificat CA PostgreSQL analytics est un bloc PEM complet non vide."""
    begin_marker = "-----BEGIN CERTIFICATE-----"
    end_marker = "-----END CERTIFICATE-----"
    if not isinstance(raw_cert, str):
        raise ValueError(
            "Certificat CA PostgreSQL analytics absent ou invalide (attendu un bloc PEM complet "
            f"{begin_marker!r} ... {end_marker!r}, valeur masquée)."
        )
    begin_idx = raw_cert.find(begin_marker)
    end_idx = raw_cert.find(end_marker)
    if begin_idx == -1 or end_idx == -1 or begin_idx >= end_idx:
        raise ValueError(
            "Certificat CA PostgreSQL analytics absent ou invalide (attendu un bloc PEM complet "
            f"{begin_marker!r} ... {end_marker!r}, valeur masquée)."
        )
    body = raw_cert[begin_idx + len(begin_marker) : end_idx]
    if not body.strip():
        raise ValueError(
            "Certificat CA PostgreSQL analytics absent ou invalide (corps PEM vide entre "
            f"{begin_marker!r} et {end_marker!r}, valeur masquée)."
        )
    return raw_cert.strip()


def _build_vpc_ipv4_acl_rules(
    analytics_db_ip: str,
    analytics_db_port: int,
    boundary_subnet_cidrs: Mapping[str, str],
) -> list[scaleway.network.AclRuleArgs]:
    """Construit la paire de règles VPC ACL stateless (/32) par boundary trié."""
    target_cidr = f"{analytics_db_ip}/32"
    rules: list[scaleway.network.AclRuleArgs] = []
    for boundary_name in sorted(boundary_subnet_cidrs):
        boundary_cidr = boundary_subnet_cidrs[boundary_name]
        rules.append(
            scaleway.network.AclRuleArgs(
                source=boundary_cidr,
                # L'API Scaleway VPC ACL normalise src_port_high à 65535 lorsque la plage source
                # est omise (src_port_low=0 reste omis par le bridge) : valeur explicite anti-drift.
                src_port_high=_MAX_TCP_PORT,
                destination=target_cidr,
                protocol="TCP",
                dst_port_low=analytics_db_port,
                dst_port_high=analytics_db_port,
                action="accept",
                description=f"Allow {boundary_name} to analytics PG {analytics_db_port}",
            )
        )
        rules.append(
            scaleway.network.AclRuleArgs(
                source=target_cidr,
                src_port_low=analytics_db_port,
                src_port_high=analytics_db_port,
                destination=boundary_cidr,
                dst_port_low=_EPHEMERAL_PORT_LOW,
                dst_port_high=_EPHEMERAL_PORT_HIGH,
                protocol="TCP",
                action="accept",
                description=f"Allow analytics PG {analytics_db_port} return to {boundary_name}",
            )
        )
    return rules


def build_analytics_stack(
    ctx: InfraContext,
    cfg: AnalyticsStackConfig,
    base_output: pulumi.Output[BaseStackOutput],
) -> AnalyticsStackResources:
    """Construit la stack Layer 1B `analytics` (`env=shared`) et exporte ses contrats."""
    validate_analytics_config(ctx, cfg)
    project_id = ctx.require_project_id()

    vpc_id = base_output.apply(lambda out: _resolve_base_str(out, "vpc_id"))
    analytics_subnet_cidr = base_output.apply(_resolve_analytics_subnet_cidr)
    boundary_subnet_cidrs = base_output.apply(_resolve_boundary_cidrs)

    pn_analytics = scaleway.network.PrivateNetwork(
        ctx.resource_name("pn", "analytics"),
        name=ctx.resource_name("pn", "analytics"),
        vpc_id=vpc_id,
        ipv4_subnet=scaleway.network.PrivateNetworkIpv4SubnetArgs(subnet=analytics_subnet_cidr),
        project_id=project_id,
        region=ctx.region,
        tags=ctx.default_tags(),
        opts=ctx.protect_options(protect=True),
    )

    admin_password = random.RandomPassword(
        ctx.resource_name("pg-analytics-admin-pwd"),
        length=32,
        special=True,
        override_special="-_=+!#^*()",
        min_lower=1,
        min_upper=1,
        min_numeric=1,
        min_special=1,
        opts=ctx.protect_options(protect=True),
    )

    pg_instance = scaleway.databases.Instance(
        ctx.resource_name("pg-analytics"),
        name=ctx.resource_name("pg-analytics"),
        engine=_DEFAULT_ENGINE,
        node_type=cfg.node_type,
        is_ha_cluster=cfg.is_ha_cluster,
        volume_type=cfg.volume_type,
        volume_size_in_gb=cfg.volume_size_in_gb,
        encryption_at_rest=cfg.encryption_at_rest,
        user_name=ANALYTICS_DB_ADMIN_USER,
        password=admin_password.result,
        private_network=scaleway.databases.InstancePrivateNetworkArgs(
            pn_id=pn_analytics.id,
            enable_ipam=True,
        ),
        disable_backup=False,
        backup_same_region=True,
        backup_schedule_frequency=_DEFAULT_BACKUP_FREQUENCY_HOURS,
        backup_schedule_retention=cfg.backup_schedule_retention,
        settings=dict(_REQUIRED_PG_SETTINGS),
        project_id=project_id,
        region=ctx.region,
        tags=ctx.default_tags(),
        opts=ctx.protect_options(protect=True),
    )

    pg_acl = scaleway.databases.Acl(
        ctx.resource_name("pg-analytics-acl"),
        instance_id=pg_instance.id,
        acl_rules=[],
        region=ctx.region,
    )

    analytics_db_ip = pg_instance.private_network.apply(_extract_private_network_ip)
    analytics_db_port = pg_instance.private_network.apply(_extract_private_network_port)
    pg_ca_certificate = pulumi.Output.secret(pg_instance.certificate.apply(_validate_pg_ca_cert))

    ipv4_rules = pulumi.Output.all(analytics_db_ip, analytics_db_port, boundary_subnet_cidrs).apply(
        lambda values: _build_vpc_ipv4_acl_rules(values[0], values[1], values[2])
    )

    vpc_acl_ipv4 = scaleway.network.Acl(
        ctx.resource_name("vpc-acl"),
        vpc_id=vpc_id,
        is_ipv6=False,
        default_policy="drop",
        rules=ipv4_rules,
        region=ctx.region,
        opts=ctx.protect_options(protect=True),
    )

    vpc_acl_ipv6 = scaleway.network.Acl(
        ctx.resource_name("vpc-acl-ipv6"),
        vpc_id=vpc_id,
        is_ipv6=True,
        default_policy="drop",
        rules=[],
        region=ctx.region,
        opts=ctx.protect_options(protect=True),
    )

    stack_data: dict[str, Any] = {
        "analytics_private_network_id": pn_analytics.id,
        "analytics_subnet_cidr": analytics_subnet_cidr,
        "analytics_instance_id": pg_instance.id,
        "analytics_db_private_host": analytics_db_ip,
        "analytics_db_port": analytics_db_port,
        "analytics_db_name": ANALYTICS_DB_NAME,
        "analytics_db_admin_user": ANALYTICS_DB_ADMIN_USER,
    }
    if frozenset(stack_data) != _EXPECTED_OUTPUT_KEYS:
        raise RuntimeError(
            "Contrat AnalyticsStackOutput rompu : "
            f"attendu={sorted(_EXPECTED_OUTPUT_KEYS)}, obtenu={sorted(stack_data)}"
        )

    stack_secrets: dict[str, Any] = {
        "analytics_db_admin_password": admin_password.result,
        "pg_ca_certificate": pg_ca_certificate,
    }
    if frozenset(stack_secrets) != _EXPECTED_SECRET_KEYS:
        raise RuntimeError(
            "Contrat AnalyticsStackSecrets rompu : "
            f"attendu={sorted(_EXPECTED_SECRET_KEYS)}, obtenu={sorted(stack_secrets)}"
        )

    export_stack_data(stack_data)
    export_stack_secrets(stack_secrets)

    return {
        "private_network": pn_analytics,
        "admin_password": admin_password,
        "pg_instance": pg_instance,
        "pg_acl": pg_acl,
        "vpc_acl_ipv4": vpc_acl_ipv4,
        "vpc_acl_ipv6": vpc_acl_ipv6,
        "stack_data": stack_data,
        "stack_secrets": stack_secrets,
    }


if __name__ == "__main__":
    _ctx = InfraContext.from_pulumi()
    _cfg = load_analytics_config(pulumi.Config())
    build_analytics_stack(_ctx, _cfg, get_base_stack_output(_cfg.base_env))
