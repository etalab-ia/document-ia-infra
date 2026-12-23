from __future__ import annotations

import ipaddress
import json
import os
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Protocol, TypedDict

import pulumi
import pulumiverse_scaleway as scaleway

from infra_lib import InfraContext, S3BucketServerSideEncryption, export_stack_data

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
_STATE_BUCKET_NAME_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{1,61}[a-z0-9])$")
_SCW_PRINCIPAL_RE = re.compile(
    r"^(?:application_id|user_id):[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"
)
_NIL_UUID = "00000000-0000-0000-0000-000000000000"
_STATE_BUCKET_POLICY_VERSION = "2023-04-17"
_STATE_BUCKET_POLICY_ID = "docia-shared-pulumi-state-allowlist"
_STATE_BUCKET_MANAGEMENT_ACTIONS: tuple[str, ...] = (
    "s3:ListBucket",
    "s3:GetBucketLocation",
    "s3:ListBucketMultipartUploads",
    "s3:ListBucketVersions",
    "s3:GetBucketVersioning",
    "s3:PutBucketVersioning",
    "s3:GetBucketAcl",
    "s3:PutBucketAcl",
    "s3:GetEncryptionConfiguration",
    "s3:PutEncryptionConfiguration",
)
_STATE_BUCKET_OBJECT_ACTIONS: tuple[str, ...] = (
    "s3:GetObject",
    "s3:GetObjectVersion",
    "s3:PutObject",
    "s3:DeleteObject",
    "s3:AbortMultipartUpload",
    "s3:ListMultipartUploadParts",
)
_EXPECTED_OUTPUT_KEYS: frozenset[str] = frozenset(BaseStackOutput.__annotations__)


class _RetentionBounds(Protocol):
    """Protocole minimal des bornes de rétention retournées par Cockpit `get_config`."""

    @property
    def min_days(self) -> int: ...

    @property
    def max_days(self) -> int: ...


@dataclass(frozen=True, slots=True)
class BaseStackConfig:
    """Configuration IPAM, observabilité et durcissement state S3 de la stack Layer 0 `base`."""

    analytics_subnet_cidr: str
    boundary_subnet_cidrs: Mapping[str, str]
    state_bucket_name: str | pulumi.Output[str] = field(repr=False)
    state_bucket_allowed_principals: Sequence[str] | pulumi.Output[Any] = field(repr=False)
    cockpit_logs_retention_days: int = _DEFAULT_COCKPIT_LOGS_RETENTION_DAYS
    cockpit_metrics_retention_days: int = _DEFAULT_COCKPIT_METRICS_RETENTION_DAYS


class BaseStackResources(TypedDict):
    """Ressources Pulumi et contrat exporté retournés par `build_base_stack`."""

    vpc: scaleway.network.Vpc
    grafana: pulumi.Output[scaleway.observability.GetGrafanaResult]
    logs_source: scaleway.observability.Source
    metrics_source: scaleway.observability.Source
    registry: scaleway.registry.Namespace
    state_bucket_acl: scaleway.object.BucketAcl
    state_bucket_sse: S3BucketServerSideEncryption
    state_bucket_policy: scaleway.object.BucketPolicy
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

    state_bucket_name = config.require_secret("state_bucket_name")
    state_bucket_allowed_principals = config.require_secret_object(
        "state_bucket_allowed_principals"
    )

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
        state_bucket_name=state_bucket_name,
        state_bucket_allowed_principals=state_bucket_allowed_principals,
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


def _validate_state_bucket_name(
    value: object,
    *,
    expected_env_bucket: str | None = None,
) -> str:
    """Valide le nom du bucket S3 de state Pulumi (DNS-1123 strict, messages redactés)."""
    if (
        not isinstance(value, str)
        or value != value.strip()
        or not _STATE_BUCKET_NAME_RE.fullmatch(value)
    ):
        raise ValueError(
            "base:state_bucket_name invalide (attendu : nom S3 DNS-1123 strict "
            "^[a-z0-9](?:[a-z0-9-]{1,61}[a-z0-9])$, valeur masquée)."
        )

    normalized_expected = (expected_env_bucket or "").strip()
    if normalized_expected and value != normalized_expected:
        raise ValueError(
            "Incohérence détectée entre base:state_bucket_name et la variable "
            "d'environnement PULUMI_STATE_BUCKET (valeurs masquées)."
        )
    return value


def _validate_state_bucket_allowed_principals(raw: object) -> tuple[str, ...]:
    """Valide l'allowlist d'identités IAM Scaleway sur le bucket de state (messages redactés)."""
    if not isinstance(raw, (list, tuple)):
        raise ValueError(
            "base:state_bucket_allowed_principals doit être une liste non vide "
            "d'identités Scaleway au format 'application_id:<uuid>' ou 'user_id:<uuid>' "
            "(valeur masquée)."
        )
    if not raw:
        raise ValueError(
            "base:state_bucket_allowed_principals ne peut pas être vide "
            "(au moins une identité 'application_id:<uuid>' ou 'user_id:<uuid>' est requise)."
        )

    seen: set[str] = set()
    normalized_items: list[str] = []
    for index, entry in enumerate(raw):
        if not isinstance(entry, str):
            raise ValueError(
                f"base:state_bucket_allowed_principals[{index}] doit être une chaîne "
                "au format 'application_id:<uuid>' ou 'user_id:<uuid>' (valeur masquée)."
            )
        normalized = entry.strip().lower()
        if normalized.endswith(f":{_NIL_UUID}"):
            raise ValueError(
                f"base:state_bucket_allowed_principals[{index}] invalide : "
                "UUID nul interdit (valeur masquée)."
            )
        if not _SCW_PRINCIPAL_RE.fullmatch(normalized):
            raise ValueError(
                f"base:state_bucket_allowed_principals[{index}] invalide "
                "(attendu : 'application_id:<uuid-rfc4122>' ou 'user_id:<uuid-rfc4122>', "
                "sans wildcard, valeur masquée)."
            )
        if normalized in seen:
            raise ValueError(
                f"Doublon détecté dans base:state_bucket_allowed_principals à l'index {index} "
                "(chaque identité Scaleway doit être unique, valeur masquée)."
            )
        seen.add(normalized)
        normalized_items.append(normalized)

    return tuple(sorted(normalized_items))


def _build_state_bucket_policy_json(
    bucket_name: str,
    allowed_principals: Sequence[str],
) -> str:
    """Génère la BucketPolicy Scaleway S3 (2023-04-17) en allowlist stricte pour le state Pulumi."""
    principals = list(allowed_principals)
    policy = {
        "Version": _STATE_BUCKET_POLICY_VERSION,
        "Id": _STATE_BUCKET_POLICY_ID,
        "Statement": [
            {
                "Sid": "AllowPulumiStateBucketManagement",
                "Effect": "Allow",
                "Principal": {
                    "SCW": principals,
                },
                "Action": list(_STATE_BUCKET_MANAGEMENT_ACTIONS),
                "Resource": [bucket_name],
            },
            {
                "Sid": "AllowPulumiStateObjectOperations",
                "Effect": "Allow",
                "Principal": {
                    "SCW": principals,
                },
                "Action": list(_STATE_BUCKET_OBJECT_ACTIONS),
                "Resource": [f"{bucket_name}/*"],
            },
            {
                "Sid": "DenyInsecureTransport",
                "Effect": "Deny",
                "Principal": "*",
                "Action": "s3:*",
                "Resource": [
                    bucket_name,
                    f"{bucket_name}/*",
                ],
                "Condition": {
                    "Bool": {
                        "aws:SecureTransport": "false",
                    }
                },
            },
        ],
    }
    return json.dumps(policy, indent=2)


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

    expected_env_bucket = os.environ.get("PULUMI_STATE_BUCKET", "").strip() or None
    if isinstance(cfg.state_bucket_name, pulumi.Output):
        state_bucket_name_out: pulumi.Output[str] = pulumi.Output.secret(
            cfg.state_bucket_name
        ).apply(
            lambda val: _validate_state_bucket_name(
                val,
                expected_env_bucket=expected_env_bucket,
            )
        )
    else:
        validated_bucket_name = _validate_state_bucket_name(
            cfg.state_bucket_name,
            expected_env_bucket=expected_env_bucket,
        )
        state_bucket_name_out = pulumi.Output.secret(validated_bucket_name)

    if isinstance(cfg.state_bucket_allowed_principals, pulumi.Output):
        allowed_principals_out: pulumi.Output[tuple[str, ...]] = pulumi.Output.secret(
            cfg.state_bucket_allowed_principals
        ).apply(_validate_state_bucket_allowed_principals)
    else:
        validated_principals = _validate_state_bucket_allowed_principals(
            cfg.state_bucket_allowed_principals
        )
        allowed_principals_out = pulumi.Output.secret(validated_principals)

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

    # Durcissement S3 du bucket de state Pulumi (SEC-01) : ACL private + SSE-S3 + BucketPolicy
    state_bucket_acl = scaleway.object.BucketAcl(
        ctx.resource_name("state-bucket-acl"),
        bucket=state_bucket_name_out,
        acl="private",
        project_id=project_id,
        region=ctx.region,
        opts=ctx.protect_options(
            protect=True,
            opts=pulumi.ResourceOptions(additional_secret_outputs=["bucket"]),
        ),
    )

    state_bucket_sse = S3BucketServerSideEncryption(
        ctx.resource_name("state-bucket-sse"),
        bucket_name=state_bucket_name_out,
        region=ctx.region,
        sse_algorithm="AES256",
        opts=ctx.protect_options(
            protect=True,
            opts=pulumi.ResourceOptions(additional_secret_outputs=["bucket_name"]),
        ),
    )

    state_bucket_policy_json = pulumi.Output.all(
        state_bucket_name_out,
        allowed_principals_out,
    ).apply(lambda values: _build_state_bucket_policy_json(values[0], values[1]))

    # Sur Scaleway Object Storage, la BucketPolicy restreint immédiatement l'accès
    # au bucket : elle doit donc être appliquée en dernier (après ACL et SSE).
    state_bucket_policy = scaleway.object.BucketPolicy(
        ctx.resource_name("state-bucket-policy"),
        bucket=state_bucket_name_out,
        policy=state_bucket_policy_json,
        project_id=project_id,
        region=ctx.region,
        opts=ctx.protect_options(
            protect=True,
            opts=pulumi.ResourceOptions(
                depends_on=[state_bucket_acl, state_bucket_sse],
                additional_secret_outputs=["bucket", "policy"],
            ),
        ),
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
        "state_bucket_acl": state_bucket_acl,
        "state_bucket_sse": state_bucket_sse,
        "state_bucket_policy": state_bucket_policy,
        "stack_data": stack_data,
    }


if __name__ == "__main__":
    build_base_stack(
        InfraContext.from_pulumi(),
        load_base_config(pulumi.Config()),
    )
