from __future__ import annotations

import json
import os
import re
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, TypedDict

import pulumi
import pulumiverse_grafana as grafana
import pulumiverse_scaleway as scaleway

from infra_lib import InfraContext, export_stack_data
from infra_lib.cockpit_api import (
    CockpitAlertmanagerConfig,
    CockpitRuleGroup,
    validate_cockpit_endpoint_url,
    validate_cockpit_grafana_url,
    validate_webhook_url,
)

_STACKS_DIR = str(Path(__file__).resolve().parent.parent)
if _STACKS_DIR not in sys.path:
    sys.path.append(_STACKS_DIR)

from base import BaseStackOutput, get_base_stack_output  # noqa: E402
from observability.loaders import (  # noqa: E402
    load_alert_rule_groups,
    load_dashboards,
    render_alert_rule_group_yaml,
    render_dashboard_json,
)
from observability.outputs import ObservabilityStackOutput  # noqa: E402

_DEFAULT_BASE_ENV = "shared"
_DEFAULT_GRAFANA_FOLDER_TITLE = "Document IA"
_DEFAULT_GRAFANA_FOLDER_UID = "document-ia"
_DEFAULT_RULE_NAMESPACE = "document-ia"
_DEFAULT_REDIS_LAG_ALERT_THRESHOLD = 150
_DEFAULT_PRECONFIGURED_ALERT_PRODUCTS: tuple[str, ...] = (
    "Kubernetes",
    "PostgreSQL",
    "Redis",
    "Load Balancer",
)
_DEFAULT_WEBHOOK_TYPE = "slack"
_ALLOWED_WEBHOOK_TYPES: frozenset[str] = frozenset({"slack", "generic"})

_ENV_SLUG_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?$")
_FOLDER_UID_RE = re.compile(r"^[a-z0-9_-]{1,40}$")
_RULE_NAMESPACE_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$")
_EXPECTED_OUTPUT_KEYS: frozenset[str] = frozenset(ObservabilityStackOutput.__annotations__)

_STACK_DIR = Path(__file__).resolve().parent
_DEFAULT_DASHBOARDS_DIR = _STACK_DIR / "dashboards"
_DEFAULT_ALERTS_DIR = _STACK_DIR / "alerts"
_DEFAULT_METRICS_ALERTS_DIR = _STACK_DIR / "metrics_alerts"


@dataclass(frozen=True, slots=True)
class ObservabilityStackConfig:
    """Configuration typée de la stack Layer 1C `observability` (`env=shared`)."""

    base_env: str = _DEFAULT_BASE_ENV
    grafana_folder_title: str = _DEFAULT_GRAFANA_FOLDER_TITLE
    grafana_folder_uid: str = _DEFAULT_GRAFANA_FOLDER_UID
    grafana_loki_datasource_name: str | None = None
    grafana_metrics_datasource_name: str | None = None
    rule_namespace: str = _DEFAULT_RULE_NAMESPACE
    preconfigured_alert_products: Sequence[str] = _DEFAULT_PRECONFIGURED_ALERT_PRODUCTS
    preconfigured_alert_ids: Sequence[str] = ()
    preconfigured_alert_exclude_names: Sequence[str] = ()
    webhook_type: str = _DEFAULT_WEBHOOK_TYPE
    webhook_url: pulumi.Output[str] | None = field(default=None, repr=False)
    webhook_send_resolved: bool = True
    redis_lag_alert_threshold: int = _DEFAULT_REDIS_LAG_ALERT_THRESHOLD


class ObservabilityStackResources(TypedDict):
    """Ressources Pulumi et contrat exporté retournés par `build_observability_stack`."""

    grafana_provider: grafana.Provider
    grafana_folder: grafana.oss.Folder
    dashboards: list[grafana.oss.Dashboard]
    alert_manager: scaleway.observability.AlertManager
    cockpit_rules_token: scaleway.observability.Token
    alertmanager_webhook: CockpitAlertmanagerConfig | None
    rule_groups: list[CockpitRuleGroup]
    metrics_rule_groups: list[CockpitRuleGroup]
    stack_data: dict[str, Any]


def _parse_str_list_config(
    config: pulumi.Config,
    key: str,
    *,
    default: tuple[str, ...],
) -> tuple[str, ...]:
    """Lit une liste de chaînes depuis `pulumi.Config` avec validation de type stricte."""
    raw = config.get_object(key)
    if raw is None:
        return default
    if not isinstance(raw, list):
        raise ValueError(f"observability:{key} doit être une liste de chaînes (list[str]).")
    items: list[str] = []
    for entry in raw:
        if not isinstance(entry, str):
            raise ValueError(
                f"observability:{key} doit contenir uniquement des éléments de type str."
            )
        items.append(entry)
    return tuple(items)


def load_observability_config(config: pulumi.Config) -> ObservabilityStackConfig:
    """Charge la configuration typée de `stacks/observability` depuis `pulumi.Config`."""
    raw_base_env = config.get("base_env")
    base_env = _DEFAULT_BASE_ENV if raw_base_env is None else raw_base_env.strip()

    raw_folder_title = config.get("grafana_folder_title")
    grafana_folder_title = (
        _DEFAULT_GRAFANA_FOLDER_TITLE if raw_folder_title is None else raw_folder_title.strip()
    )

    raw_folder_uid = config.get("grafana_folder_uid")
    grafana_folder_uid = (
        _DEFAULT_GRAFANA_FOLDER_UID if raw_folder_uid is None else raw_folder_uid.strip()
    )

    raw_grafana_ds_name = config.get("grafana_loki_datasource_name")
    grafana_loki_datasource_name = (
        None if raw_grafana_ds_name is None else raw_grafana_ds_name.strip()
    )

    raw_grafana_metrics_ds_name = config.get("grafana_metrics_datasource_name")
    grafana_metrics_datasource_name = (
        None if raw_grafana_metrics_ds_name is None else raw_grafana_metrics_ds_name.strip()
    )

    raw_rule_namespace = config.get("rule_namespace")
    rule_namespace = (
        _DEFAULT_RULE_NAMESPACE if raw_rule_namespace is None else raw_rule_namespace.strip()
    )

    preconfigured_alert_products = _parse_str_list_config(
        config,
        "preconfigured_alert_products",
        default=_DEFAULT_PRECONFIGURED_ALERT_PRODUCTS,
    )
    preconfigured_alert_ids = _parse_str_list_config(
        config,
        "preconfigured_alert_ids",
        default=(),
    )
    preconfigured_alert_exclude_names = _parse_str_list_config(
        config,
        "preconfigured_alert_exclude_names",
        default=(),
    )

    raw_webhook_type = config.get("webhook_type")
    webhook_type = _DEFAULT_WEBHOOK_TYPE if raw_webhook_type is None else raw_webhook_type.strip()

    webhook_url = config.get_secret("webhook_url")

    raw_send_resolved = config.get_bool("webhook_send_resolved")
    webhook_send_resolved = True if raw_send_resolved is None else raw_send_resolved

    raw_redis_lag_threshold = config.get_int("redis_lag_alert_threshold")
    redis_lag_alert_threshold = (
        _DEFAULT_REDIS_LAG_ALERT_THRESHOLD
        if raw_redis_lag_threshold is None
        else raw_redis_lag_threshold
    )

    return ObservabilityStackConfig(
        base_env=base_env,
        grafana_folder_title=grafana_folder_title,
        grafana_folder_uid=grafana_folder_uid,
        grafana_loki_datasource_name=grafana_loki_datasource_name,
        grafana_metrics_datasource_name=grafana_metrics_datasource_name,
        rule_namespace=rule_namespace,
        preconfigured_alert_products=preconfigured_alert_products,
        preconfigured_alert_ids=preconfigured_alert_ids,
        preconfigured_alert_exclude_names=preconfigured_alert_exclude_names,
        webhook_type=webhook_type,
        webhook_url=webhook_url,
        webhook_send_resolved=webhook_send_resolved,
        redis_lag_alert_threshold=redis_lag_alert_threshold,
    )


def _validate_non_empty_str_sequence(values: Sequence[str], field_name: str) -> None:
    if isinstance(values, str):
        raise ValueError(f"{field_name} doit être une séquence de chaînes, pas une chaîne brute.")
    for entry in values:
        if not isinstance(entry, str) or not entry.strip():
            raise ValueError(
                f"{field_name} doit contenir uniquement des chaînes non vides (reçu : {entry!r})."
            )


def validate_observability_config(ctx: InfraContext, cfg: ObservabilityStackConfig) -> None:
    """Valide les garde-fous plan-time de la stack singleton `stacks/observability`."""
    if ctx.env != "shared":
        raise ValueError(
            "La stack Layer 1C `observability` est un singleton devant être déployé avec "
            f"env='shared' (reçu : {ctx.env!r})."
        )

    if not _ENV_SLUG_RE.fullmatch(cfg.base_env):
        raise ValueError(
            f"Nom d'environnement base_env invalide : {cfg.base_env!r} "
            "(attendu : slug minuscule [a-z0-9-], 1 à 32 caractères)."
        )

    if not isinstance(cfg.grafana_folder_title, str) or not cfg.grafana_folder_title.strip():
        raise ValueError("grafana_folder_title ne peut pas être vide.")

    if not isinstance(cfg.grafana_folder_uid, str) or not _FOLDER_UID_RE.fullmatch(
        cfg.grafana_folder_uid
    ):
        raise ValueError(
            f"grafana_folder_uid invalide : {cfg.grafana_folder_uid!r} "
            "(attendu : slug [a-z0-9_-] de 1 à 40 caractères)."
        )

    if cfg.grafana_loki_datasource_name is not None and (
        not isinstance(cfg.grafana_loki_datasource_name, str)
        or not cfg.grafana_loki_datasource_name.strip()
    ):
        raise ValueError("grafana_loki_datasource_name ne peut pas être vide.")

    if cfg.grafana_metrics_datasource_name is not None and (
        not isinstance(cfg.grafana_metrics_datasource_name, str)
        or not cfg.grafana_metrics_datasource_name.strip()
    ):
        raise ValueError("grafana_metrics_datasource_name ne peut pas être vide.")

    if (
        not isinstance(cfg.rule_namespace, str)
        or not _RULE_NAMESPACE_RE.fullmatch(cfg.rule_namespace)
        or ".." in cfg.rule_namespace
    ):
        raise ValueError(
            f"rule_namespace invalide : {cfg.rule_namespace!r} "
            "(attendu : identifiant [a-zA-Z0-9._-] de 1 à 64 caractères)."
        )

    _validate_non_empty_str_sequence(
        cfg.preconfigured_alert_products,
        "preconfigured_alert_products",
    )
    _validate_non_empty_str_sequence(
        cfg.preconfigured_alert_ids,
        "preconfigured_alert_ids",
    )
    _validate_non_empty_str_sequence(
        cfg.preconfigured_alert_exclude_names,
        "preconfigured_alert_exclude_names",
    )

    if cfg.webhook_type not in _ALLOWED_WEBHOOK_TYPES:
        raise ValueError(
            f"webhook_type invalide : {cfg.webhook_type!r} "
            f"(attendu parmi {sorted(_ALLOWED_WEBHOOK_TYPES)})."
        )

    if not isinstance(cfg.webhook_send_resolved, bool):
        raise ValueError(
            f"webhook_send_resolved doit être un booléen (reçu : {cfg.webhook_send_resolved!r})."
        )

    if (
        isinstance(cfg.redis_lag_alert_threshold, bool)
        or not isinstance(cfg.redis_lag_alert_threshold, int)
        or cfg.redis_lag_alert_threshold < 1
    ):
        raise ValueError(
            "redis_lag_alert_threshold doit être un entier strict >= 1 "
            f"(reçu : {cfg.redis_lag_alert_threshold!r})."
        )


def validate_grafana_runtime_auth(raw_headers: str | None = None) -> None:
    """Valide `GRAFANA_HTTP_HEADERS` au plan-time sans jamais retourner ni logger le secret.

    Le plugin Go `pulumi-resource-grafana` lit `GRAFANA_HTTP_HEADERS` directement depuis
    l'environnement runtime du CLI `pulumi` (injecté par `scripts/with_observability_auth.sh`
    en local ou `scripts/ci_pulumi_deploy.sh` en CI), évitant ainsi toute persistance de
    `SCW_SECRET_KEY` dans le state Pulumi S3 (SEC-08).
    """
    effective_raw = (
        os.environ.get("GRAFANA_HTTP_HEADERS", "") if raw_headers is None else raw_headers
    )
    if not isinstance(effective_raw, str) or not effective_raw.strip():
        raise ValueError(
            "GRAFANA_HTTP_HEADERS est requis pour authentifier le provider Grafana Cockpit "
            "(Scaleway IAM SSO via X-Auth-Token). Exécutez la stack via "
            "`make preview stack=observability env=shared` ou "
            "`make up stack=observability env=shared` "
            "(qui injecte GRAFANA_HTTP_HEADERS au runtime)."
        )

    try:
        parsed: Any = json.loads(effective_raw)
    except json.JSONDecodeError:
        raise ValueError(
            "GRAFANA_HTTP_HEADERS doit être un objet JSON valide contenant la clé "
            "'X-Auth-Token' (ne jamais passer une valeur brute non-JSON)."
        ) from None

    if not isinstance(parsed, dict):
        raise ValueError(
            "GRAFANA_HTTP_HEADERS doit être un objet JSON (dict) contenant la clé 'X-Auth-Token'."
        )

    token = parsed.get("X-Auth-Token")
    if not isinstance(token, str):
        raise ValueError(
            "GRAFANA_HTTP_HEADERS doit contenir une clé 'X-Auth-Token' de type chaîne non vide."
        )

    if any(ord(ch) < 32 or ord(ch) == 127 for ch in token):
        raise ValueError(
            "GRAFANA_HTTP_HEADERS['X-Auth-Token'] contient des caractères de contrôle "
            "interdits (anti-injection d'en-tête HTTP)."
        )

    if not token.strip():
        raise ValueError("GRAFANA_HTTP_HEADERS['X-Auth-Token'] ne peut pas être vide.")


def _resolve_base_cockpit_url(
    base_output: Mapping[str, object],
    key: str,
    *,
    region: str,
) -> str:
    """Extrait et valide (anti-SSRF Cockpit régional) une URL depuis `BaseStackOutput`."""
    value = base_output.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"Champ {key!r} absent ou vide dans BaseStackOutput (reçu : {value!r}).")
    return validate_cockpit_endpoint_url(value.strip(), region, field_name=key)


def _resolve_optional_base_cockpit_url(
    base_output: Mapping[str, object],
    key: str,
    *,
    region: str,
) -> str | None:
    """Extrait et valide (anti-SSRF Cockpit régional) une URL optionnelle de `BaseStackOutput`."""
    if key not in base_output or base_output.get(key) is None:
        return None
    value = base_output.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"Champ {key!r} vide ou invalide dans BaseStackOutput (reçu : {value!r}).")
    return validate_cockpit_endpoint_url(value.strip(), region, field_name=key)


def _resolve_base_cockpit_grafana_url(
    base_output: Mapping[str, object],
    key: str,
    *,
    region: str,
) -> str:
    """Extrait et valide (anti-SSRF Cockpit Grafana) l'URL Grafana depuis `BaseStackOutput`."""
    value = base_output.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"Champ {key!r} absent ou vide dans BaseStackOutput (reçu : {value!r}).")
    return validate_cockpit_grafana_url(value.strip(), region, field_name=key)


def _resolve_grafana_datasource_uid(
    uid: str,
    *,
    source_name: str,
    kind: str = "Loki",
) -> str:
    """Valide que l'UID Grafana d'une datasource Cockpit a bien été résolu."""
    clean = uid.strip() if isinstance(uid, str) else ""
    if not clean:
        raise ValueError(
            f"Impossible de résoudre l'UID Grafana de la datasource {kind} {source_name!r}."
        )
    return clean


def select_preconfigured_alert_ids(
    alerts: Sequence[scaleway.observability.outputs.GetPreconfiguredAlertAlertResult],
    *,
    products: Sequence[str],
    explicit_ids: Sequence[str] = (),
    exclude_names: Sequence[str] = (),
) -> list[str]:
    """Sélectionne dynamiquement les `preconfigured_rule_id` par produits Scaleway (fail-fast)."""
    excluded = {name.strip().casefold() for name in exclude_names if name.strip()}
    available_product_names = sorted(
        {alert.product_name.strip() for alert in alerts if alert.product_name.strip()}
    )
    available_product_families = sorted(
        {alert.product_family.strip() for alert in alerts if alert.product_family.strip()}
    )

    selected_ids: set[str] = set()
    for requested_product in products:
        target = requested_product.strip().casefold()
        matches = [
            alert
            for alert in alerts
            if alert.product_name.strip().casefold() == target
            or alert.product_family.strip().casefold() == target
        ]
        if not matches:
            raise ValueError(
                f"Aucune alerte préconfigurée Scaleway Cockpit trouvée pour le produit "
                f"{requested_product!r}. Produits disponibles (product_name) : "
                f"{available_product_names} ; familles disponibles (product_family) : "
                f"{available_product_families}."
            )
        for alert in matches:
            rule_name_key = alert.name.strip().casefold()
            display_name_key = alert.display_name.strip().casefold()
            if rule_name_key in excluded or display_name_key in excluded:
                continue
            rule_id = alert.preconfigured_rule_id.strip()
            if rule_id:
                selected_ids.add(rule_id)

    for explicit_id in explicit_ids:
        clean_id = explicit_id.strip()
        if clean_id:
            selected_ids.add(clean_id)

    return sorted(selected_ids)


def _resolve_cockpit_source_from_push_url(
    sources_result: scaleway.observability.GetSourcesResult,
    *,
    expected_push_url: str,
    region: str,
    source_type: str,
    label: str,
    url_field_name: str,
) -> tuple[str, str]:
    """Découvre une source Cockpit par `push_url` et retourne `(source.name, validated_url)`."""
    target_push_url = expected_push_url.rstrip("/")
    matches = [
        source
        for source in (sources_result.sources or [])
        if source.type == source_type and source.push_url.rstrip("/") == target_push_url
    ]
    if not matches:
        available = sorted(
            f"{source.name} ({source.type})" for source in (sources_result.sources or [])
        )
        raise ValueError(
            f"Source Cockpit {label} introuvable dans la région {region!r} pour "
            f"push_url={expected_push_url!r} (sources disponibles : {available})."
        )
    if len(matches) > 1:
        matched_names = sorted(source.name for source in matches)
        raise ValueError(
            f"Plusieurs sources Cockpit {label} correspondent à push_url={expected_push_url!r} "
            f"dans la région {region!r} ({len(matches)} correspondances : {matched_names}). "
            "Spécifiez explicitement la datasource Grafana dans la configuration."
        )

    matched = matches[0]
    source_name = matched.name.strip()
    if not source_name:
        raise ValueError(
            f"La source Cockpit {label} correspondant à push_url={expected_push_url!r} "
            "a un nom vide."
        )
    if getattr(matched, "synchronized_with_grafana", True) is False:
        pulumi.log.warn(
            f"La source Cockpit {label} {source_name!r} (région {region}) n'est pas marquée "
            "synchronisée avec Grafana. Exécutez 'scw cockpit grafana sync-data-sources' "
            "si la résolution de la datasource échoue."
        )
    validated_url = validate_cockpit_endpoint_url(
        matched.url,
        region,
        field_name=url_field_name,
    )
    return source_name, validated_url


def _resolve_loki_source_from_push_url(
    sources_result: scaleway.observability.GetSourcesResult,
    *,
    expected_push_url: str,
    region: str,
) -> tuple[str, str]:
    """Découvre la source Loki par `push_url` et retourne `(source.name, validated_url)`."""
    return _resolve_cockpit_source_from_push_url(
        sources_result,
        expected_push_url=expected_push_url,
        region=region,
        source_type="logs",
        label="Loki",
        url_field_name="loki_source_url",
    )


def _resolve_metrics_source_from_push_url(
    sources_result: scaleway.observability.GetSourcesResult,
    *,
    expected_push_url: str,
    region: str,
) -> tuple[str, str]:
    """Découvre la source Metrics par `push_url` et retourne `(source.name, validated_url)`."""
    return _resolve_cockpit_source_from_push_url(
        sources_result,
        expected_push_url=expected_push_url,
        region=region,
        source_type="metrics",
        label="Metrics",
        url_field_name="metrics_source_url",
    )


def build_observability_stack(
    ctx: InfraContext,
    cfg: ObservabilityStackConfig,
    base_output: pulumi.Output[BaseStackOutput],
    *,
    grafana_http_headers: str | None = None,
    dashboards_dir: Path | None = None,
    alerts_dir: Path | None = None,
    metrics_alerts_dir: Path | None = None,
) -> ObservabilityStackResources:
    """Construit la stack Layer 1C `observability` (`env=shared`) et exporte `stack_data`."""
    validate_observability_config(ctx, cfg)
    project_id = ctx.require_project_id()
    validate_grafana_runtime_auth(grafana_http_headers)

    effective_dashboards_dir = _DEFAULT_DASHBOARDS_DIR if dashboards_dir is None else dashboards_dir
    effective_alerts_dir = _DEFAULT_ALERTS_DIR if alerts_dir is None else alerts_dir
    effective_metrics_alerts_dir = (
        _DEFAULT_METRICS_ALERTS_DIR if metrics_alerts_dir is None else metrics_alerts_dir
    )

    loaded_dashboards = load_dashboards(effective_dashboards_dir)
    loaded_rule_groups = load_alert_rule_groups(effective_alerts_dir)
    loaded_metrics_rule_groups = load_alert_rule_groups(effective_metrics_alerts_dir)

    cockpit_grafana_url = base_output.apply(
        lambda out: _resolve_base_cockpit_grafana_url(out, "cockpit_grafana_url", region=ctx.region)
    )
    cockpit_loki_push_url = base_output.apply(
        lambda out: _resolve_base_cockpit_url(out, "cockpit_loki_url", region=ctx.region)
    )
    cockpit_metrics_push_url = base_output.apply(
        lambda out: _resolve_optional_base_cockpit_url(
            out, "cockpit_metrics_url", region=ctx.region
        )
    )

    # 1. Découverte dynamique de la source Loki créée par `stacks/base` via `cockpit_loki_url`
    loki_sources = scaleway.observability.get_sources_output(
        project_id=project_id,
        region=ctx.region,
        type="logs",
    )
    resolved_loki_source = pulumi.Output.all(loki_sources, cockpit_loki_push_url).apply(
        lambda pair: _resolve_loki_source_from_push_url(
            pair[0],
            expected_push_url=pair[1],
            region=ctx.region,
        )
    )
    loki_ruler_url = resolved_loki_source.apply(lambda pair: pair[1])

    # 2. Provider Grafana (Scaleway IAM SSO — X-Auth-Token injecté au runtime via
    # GRAFANA_HTTP_HEADERS, jamais persisté dans le state Pulumi — SEC-08)
    grafana_provider = grafana.Provider(
        ctx.resource_name("grafana-provider"),
        url=cockpit_grafana_url,
        auth="anonymous",
        store_dashboard_sha256=True,
        retries=3,
        retry_wait=2,
    )

    # 3. Résolution dynamique de l'UID Grafana de la datasource Loki (zéro UUID hardcodé dans Git)
    effective_grafana_ds_name: pulumi.Input[str] = (
        cfg.grafana_loki_datasource_name.strip()
        if cfg.grafana_loki_datasource_name
        else resolved_loki_source.apply(lambda pair: f"{pair[0]} - {ctx.region}")
    )
    loki_datasource = grafana.oss.get_data_source_output(
        name=effective_grafana_ds_name,
        opts=pulumi.InvokeOutputOptions(provider=grafana_provider),
    )
    loki_datasource_uid = pulumi.Output.all(loki_datasource.uid, effective_grafana_ds_name).apply(
        lambda pair: _resolve_grafana_datasource_uid(pair[0], source_name=pair[1], kind="Loki")
    )

    # 3b. Découverte mutualisée de la source Metrics (datasource Grafana + Metrics Ruler)
    needs_metrics_source_discovery = cfg.grafana_metrics_datasource_name is None or bool(
        loaded_metrics_rule_groups
    )
    if needs_metrics_source_discovery:

        def _discover_metrics_source(
            push_url: str | None,
        ) -> pulumi.Output[tuple[str, str] | None]:
            if push_url is None:
                return pulumi.Output.from_input(None)
            metrics_sources = scaleway.observability.get_sources_output(
                project_id=project_id,
                region=ctx.region,
                type="metrics",
            )
            return metrics_sources.apply(
                lambda sources: _resolve_metrics_source_from_push_url(
                    sources,
                    expected_push_url=push_url,
                    region=ctx.region,
                )
            )

        resolved_metrics_source: pulumi.Output[tuple[str, str] | None] = (
            cockpit_metrics_push_url.apply(_discover_metrics_source)
        )
    else:
        resolved_metrics_source = pulumi.Output.from_input(None)

    if cfg.grafana_metrics_datasource_name:
        metrics_ds_name_override = cfg.grafana_metrics_datasource_name.strip()
        metrics_datasource = grafana.oss.get_data_source_output(
            name=metrics_ds_name_override,
            opts=pulumi.InvokeOutputOptions(provider=grafana_provider),
        )
        metrics_datasource_uid: pulumi.Output[str | None] = metrics_datasource.uid.apply(
            lambda uid: _resolve_grafana_datasource_uid(
                uid,
                source_name=metrics_ds_name_override,
                kind="Metrics",
            )
        )
    else:

        def _resolve_metrics_ds_uid_from_source(
            source_pair: tuple[str, str] | None,
        ) -> pulumi.Output[str | None]:
            if source_pair is None:
                return pulumi.Output.from_input(None)
            ds_name = f"{source_pair[0]} - {ctx.region}"
            metrics_ds = grafana.oss.get_data_source_output(
                name=ds_name,
                opts=pulumi.InvokeOutputOptions(provider=grafana_provider),
            )
            return metrics_ds.uid.apply(
                lambda uid: _resolve_grafana_datasource_uid(
                    uid, source_name=ds_name, kind="Metrics"
                )
            )

        metrics_datasource_uid = resolved_metrics_source.apply(_resolve_metrics_ds_uid_from_source)

    # 3. Dossier Grafana & Dashboards JSON versionnés (triés alphabétiquement, protect=False)
    grafana_folder = grafana.oss.Folder(
        ctx.resource_name("grafana-folder"),
        title=cfg.grafana_folder_title,
        uid=cfg.grafana_folder_uid,
        opts=ctx.protect_options(
            protect=False,
            opts=pulumi.ResourceOptions(provider=grafana_provider),
        ),
    )

    dashboards: list[grafana.oss.Dashboard] = []
    for loaded_dashboard in loaded_dashboards:
        rendered_json = pulumi.Output.all(loki_datasource_uid, metrics_datasource_uid).apply(
            lambda pair, d=loaded_dashboard: render_dashboard_json(
                d,
                pair[0],
                metrics_datasource_uid=pair[1],
                redis_lag_alert_threshold=cfg.redis_lag_alert_threshold,
            )
        )
        dashboard_resource = grafana.oss.Dashboard(
            f"dashboard-{loaded_dashboard.uid}",
            config_json=rendered_json,
            folder=grafana_folder.uid,
            overwrite=True,
            opts=ctx.protect_options(
                protect=False,
                opts=pulumi.ResourceOptions(
                    provider=grafana_provider,
                    depends_on=[grafana_folder],
                    delete_before_replace=True,
                ),
            ),
        )
        dashboards.append(dashboard_resource)

    # 4. AlertManager Scaleway Cockpit (100 % Webhook, zéro email) + alertes préconfigurées
    preconfigured_alerts = scaleway.observability.get_preconfigured_alert_output(
        project_id=project_id,
        region=ctx.region,
    )
    selected_alert_ids = preconfigured_alerts.alerts.apply(
        lambda alerts: select_preconfigured_alert_ids(
            alerts,
            products=cfg.preconfigured_alert_products,
            explicit_ids=cfg.preconfigured_alert_ids,
            exclude_names=cfg.preconfigured_alert_exclude_names,
        )
    )

    alert_manager = scaleway.observability.AlertManager(
        ctx.resource_name("alert-manager"),
        project_id=project_id,
        region=ctx.region,
        preconfigured_alert_ids=selected_alert_ids,
        contact_points=[],
        opts=ctx.protect_options(protect=False),
    )

    # 5. Token Cockpit dédié (moindre privilège : rules logs/metrics + alerts uniquement)
    cockpit_rules_token = scaleway.observability.Token(
        ctx.resource_name("cockpit-rules"),
        name=ctx.resource_name("cockpit-rules"),
        project_id=project_id,
        region=ctx.region,
        scopes=scaleway.observability.TokenScopesArgs(
            write_logs=False,
            query_logs=False,
            write_metrics=False,
            query_metrics=False,
            write_traces=False,
            query_traces=False,
            setup_logs_rules=True,
            setup_metrics_rules=True,
            setup_alerts=True,
        ),
        opts=ctx.protect_options(protect=False),
    )

    # 6. Configuration Webhook déclarative Alertmanager (conditionnelle au secret webhook_url)
    alertmanager_webhook: CockpitAlertmanagerConfig | None = None
    if cfg.webhook_url is not None:
        validated_webhook_url = pulumi.Output.secret(cfg.webhook_url.apply(validate_webhook_url))
        alertmanager_webhook = CockpitAlertmanagerConfig(
            ctx.resource_name("alertmanager-webhook"),
            alert_manager_url=alert_manager.alert_manager_url,
            region=ctx.region,
            token=cockpit_rules_token.secret_key,
            webhook_url=validated_webhook_url,
            webhook_type=cfg.webhook_type,
            send_resolved=cfg.webhook_send_resolved,
            opts=ctx.protect_options(
                protect=False,
                opts=pulumi.ResourceOptions(depends_on=[alert_manager, cockpit_rules_token]),
            ),
        )
    else:
        pulumi.log.info(
            "observability:webhook_url non configuré — AlertManager est activé sans receiver "
            "webhook (0 email). Pour activer les notifications webhook, exécutez : "
            "pulumi -C stacks/observability config set --stack shared --secret "
            'observability:webhook_url "https://..."'
        )

    # 7. Déploiement des groupes de règles Loki Ruler sur la source Loki découverte dynamiquement
    rule_groups: list[CockpitRuleGroup] = []
    for loaded_group in loaded_rule_groups:
        rendered_yaml, _ = render_alert_rule_group_yaml(
            loaded_group,
            redis_lag_alert_threshold=cfg.redis_lag_alert_threshold,
        )
        rule_group_resource = CockpitRuleGroup(
            f"loki-rule-group-{loaded_group.name}",
            ruler_base_url=loki_ruler_url,
            region=ctx.region,
            namespace=cfg.rule_namespace,
            group_name=loaded_group.name,
            canonical_yaml=rendered_yaml,
            token=cockpit_rules_token.secret_key,
            opts=ctx.protect_options(
                protect=False,
                opts=pulumi.ResourceOptions(depends_on=[alert_manager, cockpit_rules_token]),
            ),
        )
        rule_groups.append(rule_group_resource)

    # 7b. Déploiement des groupes de règles Metrics Ruler (Prometheus/Mimir)
    metrics_rule_groups: list[CockpitRuleGroup] = []
    if loaded_metrics_rule_groups:

        def _require_metrics_ruler_url(source_pair: tuple[str, str] | None) -> str:
            if source_pair is None:
                raise ValueError(
                    "Champ 'cockpit_metrics_url' absent dans BaseStackOutput : impossible de "
                    "déployer les groupes de règles Metrics Ruler (fail-closed)."
                )
            return source_pair[1]

        metrics_ruler_url = resolved_metrics_source.apply(_require_metrics_ruler_url)
        for loaded_group in loaded_metrics_rule_groups:
            rendered_yaml, _ = render_alert_rule_group_yaml(
                loaded_group,
                redis_lag_alert_threshold=cfg.redis_lag_alert_threshold,
            )
            metrics_rule_group_resource = CockpitRuleGroup(
                f"metrics-rule-group-{loaded_group.name}",
                ruler_base_url=metrics_ruler_url,
                region=ctx.region,
                namespace=cfg.rule_namespace,
                group_name=loaded_group.name,
                canonical_yaml=rendered_yaml,
                token=cockpit_rules_token.secret_key,
                ruler_type="metrics",
                opts=ctx.protect_options(
                    protect=False,
                    opts=pulumi.ResourceOptions(depends_on=[alert_manager, cockpit_rules_token]),
                ),
            )
            metrics_rule_groups.append(metrics_rule_group_resource)

    # 8. Export du contrat strictement non sensible `ObservabilityStackOutput`
    dashboard_uids_output: pulumi.Input[list[str]] = (
        pulumi.Output.all(*[dash.uid for dash in dashboards]).apply(lambda uids: list(uids))
        if dashboards
        else []
    )
    alert_manager_enabled_output = pulumi.Output.all(
        alert_manager.id,
        cockpit_loki_push_url,
        loki_ruler_url,
    ).apply(lambda _: True)

    stack_data: dict[str, Any] = {
        "grafana_url": cockpit_grafana_url,
        "grafana_folder_uid": grafana_folder.uid,
        "dashboard_uids": dashboard_uids_output,
        "alert_manager_enabled": alert_manager_enabled_output,
        "alert_manager_webhook_configured": alertmanager_webhook is not None,
    }
    if frozenset(stack_data) != _EXPECTED_OUTPUT_KEYS:
        raise RuntimeError(
            "Contrat ObservabilityStackOutput rompu : "
            f"attendu={sorted(_EXPECTED_OUTPUT_KEYS)}, obtenu={sorted(stack_data)}"
        )

    export_stack_data(stack_data)

    return {
        "grafana_provider": grafana_provider,
        "grafana_folder": grafana_folder,
        "dashboards": dashboards,
        "alert_manager": alert_manager,
        "cockpit_rules_token": cockpit_rules_token,
        "alertmanager_webhook": alertmanager_webhook,
        "rule_groups": rule_groups,
        "metrics_rule_groups": metrics_rule_groups,
        "stack_data": stack_data,
    }


if __name__ == "__main__":
    _ctx = InfraContext.from_pulumi()
    _cfg = load_observability_config(pulumi.Config())
    build_observability_stack(
        _ctx,
        _cfg,
        get_base_stack_output(_cfg.base_env),
    )
