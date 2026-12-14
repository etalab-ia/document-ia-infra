from __future__ import annotations

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from infra_lib.cockpit_api import CockpitRuleGroupProvider

LOKI_DATASOURCE_UID_PLACEHOLDER = "${DOCIA_LOKI_DATASOURCE_UID}"
METRICS_DATASOURCE_UID_PLACEHOLDER = "${DOCIA_METRICS_DATASOURCE_UID}"
REDIS_LAG_ALERT_THRESHOLD_PLACEHOLDER = "${DOCIA_REDIS_LAG_ALERT_THRESHOLD}"
REDIS_LAG_WARNING_THRESHOLD_PLACEHOLDER = "${DOCIA_REDIS_LAG_WARNING_THRESHOLD}"
DEFAULT_REDIS_LAG_ALERT_THRESHOLD = 150
_UNRESOLVED_DOCIA_PLACEHOLDER_RE = re.compile(r"\$\{DOCIA_[^}]*\}")

_DASHBOARD_UID_RE = re.compile(r"^[a-z0-9_-]{1,40}$")
_RULE_GROUP_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$")
_PROMETHEUS_DURATION_RE = re.compile(
    r"^(?:(?P<y>\d+)y)?(?:(?P<w>\d+)w)?(?:(?P<d>\d+)d)?"
    r"(?:(?P<h>\d+)h)?(?:(?P<m>\d+)m)?(?:(?P<s>\d+)s)?(?:(?P<ms>\d+)ms)?$"
)
_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_ALLOWED_SEVERITIES: frozenset[str] = frozenset({"info", "warning", "critical"})

# Motifs anti-secrets contrôlés sur chaque fichier déclaratif JSON/YAML
_FORBIDDEN_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("Scaleway IAM access key (SCW...)", re.compile(r"SCW[A-Z0-9]{17}")),
    ("Document IA token (dia_...)", re.compile(r"dia_[A-Za-z0-9_-]{12,}")),
    ("Slack webhook URL", re.compile(r"hooks\.slack\.com", re.IGNORECASE)),
    ("HTTP Bearer token", re.compile(r"Bearer\s+", re.IGNORECASE)),
    ("HTTP header X-Auth-Token", re.compile(r"X-Auth-Token", re.IGNORECASE)),
    ("HTTP header X-Token", re.compile(r"X-Token", re.IGNORECASE)),
)


@dataclass(frozen=True, slots=True)
class LoadedDashboard:
    """Dashboard Grafana validé et prêt pour substitution d'UID et déploiement Pulumi."""

    path: Path
    uid: str
    title: str
    raw_document: Mapping[str, Any]


@dataclass(frozen=True, slots=True)
class LoadedRuleGroup:
    """Groupe de règles Loki Ruler validé et sérialisé canoniquement en YAML."""

    path: Path
    name: str
    canonical_yaml: str
    content_sha256: str
    rule_count: int


def _scan_for_forbidden_secrets(raw_text: str, *, source: str) -> None:
    """Rejette tout fichier déclaratif contenant un secret, token ou URL webhook en clair."""
    for label, pattern in _FORBIDDEN_SECRET_PATTERNS:
        if pattern.search(raw_text):
            raise ValueError(
                f"Secret ou jeton interdit détecté ({label}) dans {source}. "
                "Aucun secret ne doit être versionné dans dashboards/ ou alerts/."
            )


def _validate_no_hardcoded_datasource_uids(node: Any, *, source: str) -> None:
    """Rejette récursivement tout UUID hardcodé dans `datasource` / `datasource.uid`."""
    if isinstance(node, dict):
        datasource = node.get("datasource")
        if isinstance(datasource, dict):
            ds_uid = datasource.get("uid")
            if isinstance(ds_uid, str) and _UUID_RE.fullmatch(ds_uid.strip()):
                raise ValueError(
                    f"UUID hardcodé détecté dans datasource.uid de {source}. "
                    f"Utilisez le placeholder {LOKI_DATASOURCE_UID_PLACEHOLDER!r} "
                    f"ou {METRICS_DATASOURCE_UID_PLACEHOLDER!r}."
                )
        elif isinstance(datasource, str) and _UUID_RE.fullmatch(datasource.strip()):
            raise ValueError(
                f"UUID hardcodé détecté dans datasource de {source}. "
                f"Utilisez le placeholder {LOKI_DATASOURCE_UID_PLACEHOLDER!r} "
                f"ou {METRICS_DATASOURCE_UID_PLACEHOLDER!r}."
            )
        for value in node.values():
            _validate_no_hardcoded_datasource_uids(value, source=source)
    elif isinstance(node, list):
        for item in node:
            _validate_no_hardcoded_datasource_uids(item, source=source)


def _replace_placeholder(node: Any, placeholder: str, replacement: str) -> Any:
    """Remplace récursivement `placeholder` par `replacement` dans les chaînes d'un objet JSON."""
    if isinstance(node, str):
        return node.replace(placeholder, replacement)
    if isinstance(node, dict):
        return {
            key: _replace_placeholder(val, placeholder, replacement) for key, val in node.items()
        }
    if isinstance(node, list):
        return [_replace_placeholder(item, placeholder, replacement) for item in node]
    return node


def _replace_int_placeholder(node: Any, placeholder: str, replacement: int) -> Any:
    """Remplace `placeholder` par un entier JSON si exact, ou par sa forme str dans un texte."""
    if isinstance(node, str):
        if node == placeholder:
            return replacement
        if placeholder in node:
            return node.replace(placeholder, str(replacement))
        return node
    if isinstance(node, dict):
        return {
            key: _replace_int_placeholder(val, placeholder, replacement)
            for key, val in node.items()
        }
    if isinstance(node, list):
        return [_replace_int_placeholder(item, placeholder, replacement) for item in node]
    return node


def _contains_placeholder(node: Any, placeholder: str) -> bool:
    """Indique récursivement si `placeholder` apparaît dans une chaîne d'un objet JSON."""
    if isinstance(node, str):
        return placeholder in node
    if isinstance(node, dict):
        return any(_contains_placeholder(val, placeholder) for val in node.values())
    if isinstance(node, list):
        return any(_contains_placeholder(item, placeholder) for item in node)
    return False


def load_dashboards(dashboards_dir: Path) -> list[LoadedDashboard]:
    """Charge et valide tous les dashboards `*.json` d'un dossier, triés alphabétiquement."""
    if not dashboards_dir.is_dir():
        raise ValueError(f"Le dossier dashboards est introuvable : {dashboards_dir}")

    loaded: list[LoadedDashboard] = []
    seen_uids: dict[str, Path] = {}

    for json_path in sorted(dashboards_dir.glob("*.json")):
        raw_text = json_path.read_text(encoding="utf-8")
        _scan_for_forbidden_secrets(raw_text, source=str(json_path))

        try:
            doc = json.loads(raw_text)
        except json.JSONDecodeError as exc:
            raise ValueError(f"JSON invalide dans le dashboard {json_path} : {exc}") from exc

        if not isinstance(doc, dict):
            raise ValueError(f"Le dashboard {json_path} doit contenir un objet JSON racine (dict).")

        uid = doc.get("uid")
        if not isinstance(uid, str) or not _DASHBOARD_UID_RE.fullmatch(uid):
            raise ValueError(
                f"Champ 'uid' invalide dans {json_path} : {uid!r} "
                "(attendu : slug [a-z0-9_-] de 1 à 40 caractères)."
            )
        if uid in seen_uids:
            raise ValueError(
                f"UID de dashboard dupliqué {uid!r} entre {seen_uids[uid]} et {json_path}."
            )
        seen_uids[uid] = json_path

        title = doc.get("title")
        if not isinstance(title, str) or not title.strip():
            raise ValueError(f"Champ 'title' manquant ou vide dans le dashboard {json_path}.")

        panels = doc.get("panels")
        if not isinstance(panels, list) or len(panels) == 0:
            raise ValueError(
                f"Champ 'panels' doit être une liste non vide dans le dashboard {json_path}."
            )

        schema_version = doc.get("schemaVersion")
        if (
            isinstance(schema_version, bool)
            or not isinstance(schema_version, int)
            or schema_version <= 0
        ):
            raise ValueError(
                f"Champ 'schemaVersion' doit être un entier strictement positif dans {json_path} "
                f"(reçu : {schema_version!r})."
            )

        _validate_no_hardcoded_datasource_uids(doc, source=str(json_path))

        loaded.append(
            LoadedDashboard(
                path=json_path,
                uid=uid,
                title=title.strip(),
                raw_document=doc,
            )
        )

    return loaded


def render_dashboard_json(
    dashboard: LoadedDashboard,
    loki_datasource_uid: str,
    *,
    metrics_datasource_uid: str | None = None,
    redis_lag_alert_threshold: int = DEFAULT_REDIS_LAG_ALERT_THRESHOLD,
) -> str:
    """Injecte les UIDs Grafana et seuils configurables puis sérialise en JSON canonique."""
    clean_uid = loki_datasource_uid.strip()
    if not clean_uid:
        raise ValueError(
            "L'UID de la datasource Loki Grafana est vide : impossible de rendre le dashboard "
            f"{dashboard.uid!r}."
        )
    rendered = _replace_placeholder(
        dashboard.raw_document,
        LOKI_DATASOURCE_UID_PLACEHOLDER,
        clean_uid,
    )
    if _contains_placeholder(rendered, METRICS_DATASOURCE_UID_PLACEHOLDER):
        clean_metrics_uid = (
            metrics_datasource_uid.strip() if isinstance(metrics_datasource_uid, str) else ""
        )
        if not clean_metrics_uid:
            raise ValueError(
                f"Le dashboard {dashboard.uid!r} référence {METRICS_DATASOURCE_UID_PLACEHOLDER!r}, "
                "mais l'UID de la datasource Metrics Grafana est absent ou vide (fail-closed)."
            )
        rendered = _replace_placeholder(
            rendered,
            METRICS_DATASOURCE_UID_PLACEHOLDER,
            clean_metrics_uid,
        )
    if _contains_placeholder(
        rendered, REDIS_LAG_ALERT_THRESHOLD_PLACEHOLDER
    ) or _contains_placeholder(rendered, REDIS_LAG_WARNING_THRESHOLD_PLACEHOLDER):
        if (
            isinstance(redis_lag_alert_threshold, bool)
            or not isinstance(redis_lag_alert_threshold, int)
            or redis_lag_alert_threshold < 1
        ):
            raise ValueError(
                "redis_lag_alert_threshold doit être un entier strict >= 1 "
                f"(reçu : {redis_lag_alert_threshold!r})."
            )
        redis_lag_warning_threshold = max(1, redis_lag_alert_threshold // 2)
        rendered = _replace_int_placeholder(
            rendered,
            REDIS_LAG_ALERT_THRESHOLD_PLACEHOLDER,
            redis_lag_alert_threshold,
        )
        rendered = _replace_int_placeholder(
            rendered,
            REDIS_LAG_WARNING_THRESHOLD_PLACEHOLDER,
            redis_lag_warning_threshold,
        )
    rendered_json = json.dumps(rendered, sort_keys=True, ensure_ascii=False)
    unresolved = _UNRESOLVED_DOCIA_PLACEHOLDER_RE.findall(rendered_json)
    if unresolved:
        raise ValueError(
            f"Placeholder(s) non résolu(s) dans le dashboard {dashboard.uid!r} : "
            f"{sorted(set(unresolved))} (fail-closed)."
        )
    return rendered_json


def _is_valid_prometheus_duration(value: Any, *, allow_zero: bool = False) -> bool:
    """Vérifie qu'une durée suit la grammaire Prometheus/Loki (ex. `30s`, `5m`, `1h30m`)."""
    if not isinstance(value, str) or not value or value != value.strip():
        return False
    match = _PROMETHEUS_DURATION_RE.fullmatch(value)
    if match is None:
        return False
    parts = [int(group) for group in match.groups() if group is not None]
    if not parts:
        return False
    total = sum(parts)
    return total >= 0 if allow_zero else total > 0


def _has_balanced_delimiters(expr: str) -> bool:
    """Vérifie l'équilibre de `()`, `{}` et `[]` hors littéraux et commentaires LogQL."""
    stack: list[str] = []
    matching = {")": "(", "}": "{", "]": "["}
    in_quote: str | None = None
    in_comment = False
    escaped = False

    for ch in expr:
        if in_comment:
            if ch == "\n":
                in_comment = False
            continue

        if in_quote is not None:
            if in_quote == "`":
                if ch == "`":
                    in_quote = None
            else:
                if escaped:
                    escaped = False
                elif ch == "\\":
                    escaped = True
                elif ch == in_quote:
                    in_quote = None
            continue

        if ch == "#":
            in_comment = True
        elif ch in ('"', "`"):
            in_quote = ch
        elif ch in ("(", "{", "["):
            stack.append(ch)
        elif ch in matching:
            if not stack or stack[-1] != matching[ch]:
                return False
            stack.pop()

    return in_quote is None and not stack


def _validate_alert_rule(rule: Any, *, source: str, index: int) -> None:
    """Valide une règle d'alerte Loki individuelle."""
    if not isinstance(rule, dict):
        raise ValueError(f"La règle #{index} dans {source} doit être un mapping YAML.")

    alert_name = rule.get("alert")
    if not isinstance(alert_name, str) or not alert_name.strip():
        raise ValueError(f"Champ 'alert' manquant ou vide pour la règle #{index} dans {source}.")

    expr = rule.get("expr")
    if not isinstance(expr, str) or not expr.strip():
        raise ValueError(
            f"Champ 'expr' manquant ou vide pour la règle {alert_name!r} dans {source}."
        )
    if not _has_balanced_delimiters(expr):
        raise ValueError(
            f"Expression LogQL déséquilibrée (parenthèses/accolades/crochets) pour la règle "
            f"{alert_name!r} dans {source}."
        )

    for_duration = rule.get("for")
    if not _is_valid_prometheus_duration(for_duration, allow_zero=True):
        raise ValueError(
            f"Champ 'for' invalide pour la règle {alert_name!r} dans {source} : {for_duration!r} "
            "(attendu : durée Prometheus valide, ex. '5m', '30s', '0s')."
        )

    labels = rule.get("labels")
    if not isinstance(labels, dict):
        raise ValueError(
            f"Champ 'labels' manquant ou invalide pour la règle {alert_name!r} dans {source}."
        )
    for key, val in labels.items():
        if (
            not isinstance(key, str)
            or not key.strip()
            or not isinstance(val, str)
            or not val.strip()
        ):
            raise ValueError(
                f"Label invalide ({key!r}: {val!r}) pour la règle {alert_name!r} dans {source} : "
                "toutes les clés et valeurs de labels doivent être des str non vides."
            )
    severity = labels.get("severity")
    if not isinstance(severity, str) or severity not in _ALLOWED_SEVERITIES:
        raise ValueError(
            f"Label 'severity' invalide pour la règle {alert_name!r} dans {source} : {severity!r} "
            f"(attendu parmi {sorted(_ALLOWED_SEVERITIES)})."
        )

    annotations = rule.get("annotations")
    if not isinstance(annotations, dict):
        raise ValueError(
            f"Champ 'annotations' manquant ou invalide pour la règle {alert_name!r} dans {source}."
        )
    for field_name in ("summary", "description"):
        val = annotations.get(field_name)
        if not isinstance(val, str) or not val.strip():
            raise ValueError(
                f"Annotation {field_name!r} manquante ou vide pour la règle {alert_name!r} "
                f"dans {source}."
            )
    for key, val in annotations.items():
        if (
            not isinstance(key, str)
            or not key.strip()
            or not isinstance(val, str)
            or not val.strip()
        ):
            raise ValueError(
                f"Annotation invalide ({key!r}: {val!r}) pour la règle {alert_name!r} "
                f"dans {source} : toutes les clés et valeurs doivent être des str non vides."
            )


def load_alert_rule_groups(alerts_dir: Path) -> list[LoadedRuleGroup]:
    """Charge et valide tous les groupes de règles Loki `*.yaml` d'un dossier, triés."""
    if not alerts_dir.is_dir():
        raise ValueError(f"Le dossier d'alertes est introuvable : {alerts_dir}")

    yml_files = sorted(alerts_dir.glob("*.yml"))
    if yml_files:
        names = ", ".join(p.name for p in yml_files)
        raise ValueError(
            f"Fichier(s) avec extension '.yml' détecté(s) dans {alerts_dir} ({names}) : "
            "utilisez l'extension '.yaml' pour qu'ils soient chargés."
        )

    loaded: list[LoadedRuleGroup] = []
    seen_names: dict[str, Path] = {}

    for yaml_path in sorted(alerts_dir.glob("*.yaml")):
        raw_text = yaml_path.read_text(encoding="utf-8")
        _scan_for_forbidden_secrets(raw_text, source=str(yaml_path))

        try:
            doc = yaml.safe_load(raw_text)
        except yaml.YAMLError as exc:
            raise ValueError(
                f"YAML invalide dans le fichier d'alertes {yaml_path} : {exc}"
            ) from exc

        if not isinstance(doc, dict):
            raise ValueError(
                f"Le fichier d'alertes {yaml_path} doit contenir un objet YAML racine (mapping)."
            )

        group_name = doc.get("name")
        if (
            not isinstance(group_name, str)
            or not _RULE_GROUP_NAME_RE.fullmatch(group_name)
            or ".." in group_name
        ):
            raise ValueError(
                f"Champ 'name' invalide dans {yaml_path} : {group_name!r} "
                "(attendu : identifiant [a-zA-Z0-9._-] de 1 à 64 caractères)."
            )
        if group_name in seen_names:
            raise ValueError(
                f"Nom de groupe de règles dupliqué {group_name!r} entre "
                f"{seen_names[group_name]} et {yaml_path}."
            )
        seen_names[group_name] = yaml_path

        interval = doc.get("interval")
        if not _is_valid_prometheus_duration(interval, allow_zero=False):
            raise ValueError(
                f"Champ 'interval' invalide dans {yaml_path} : {interval!r} "
                "(attendu : durée Prometheus strictement positive, ex. '1m', '30s')."
            )

        rules = doc.get("rules")
        if not isinstance(rules, list) or len(rules) == 0:
            raise ValueError(
                f"Champ 'rules' doit être une liste non vide dans le fichier d'alertes {yaml_path}."
            )

        for idx, rule in enumerate(rules):
            _validate_alert_rule(rule, source=str(yaml_path), index=idx)

        canonical_yaml = yaml.safe_dump(
            doc,
            sort_keys=True,
            allow_unicode=True,
            default_flow_style=False,
        )
        content_sha256 = CockpitRuleGroupProvider._canonical_rule_group_sha256(canonical_yaml)

        loaded.append(
            LoadedRuleGroup(
                path=yaml_path,
                name=group_name,
                canonical_yaml=canonical_yaml,
                content_sha256=content_sha256,
                rule_count=len(rules),
            )
        )

    return loaded


def render_alert_rule_group_yaml(
    rule_group: LoadedRuleGroup,
    *,
    redis_lag_alert_threshold: int,
) -> tuple[str, str]:
    """Substitue les placeholders `${DOCIA_...}` d'un groupe Loki et recalcule le SHA-256."""
    if (
        isinstance(redis_lag_alert_threshold, bool)
        or not isinstance(redis_lag_alert_threshold, int)
        or redis_lag_alert_threshold < 1
    ):
        raise ValueError(
            "redis_lag_alert_threshold doit être un entier strict >= 1 "
            f"(reçu : {redis_lag_alert_threshold!r})."
        )

    rendered_yaml = rule_group.canonical_yaml.replace(
        REDIS_LAG_ALERT_THRESHOLD_PLACEHOLDER,
        str(redis_lag_alert_threshold),
    )

    unresolved = _UNRESOLVED_DOCIA_PLACEHOLDER_RE.findall(rendered_yaml)
    if unresolved:
        raise ValueError(
            f"Placeholder(s) non résolu(s) dans le groupe d'alertes {rule_group.name!r} : "
            f"{sorted(set(unresolved))} (fail-closed)."
        )

    try:
        parsed = yaml.safe_load(rendered_yaml)
    except yaml.YAMLError as exc:
        raise ValueError(
            f"YAML invalide après rendu du groupe d'alertes {rule_group.name!r} : {exc}"
        ) from exc
    if not isinstance(parsed, dict):
        raise ValueError(
            f"Le groupe d'alertes {rule_group.name!r} doit rester un mapping YAML après rendu."
        )

    canonical_yaml = yaml.safe_dump(
        parsed,
        sort_keys=True,
        allow_unicode=True,
        default_flow_style=False,
    )
    content_sha256 = CockpitRuleGroupProvider._canonical_rule_group_sha256(canonical_yaml)
    return canonical_yaml, content_sha256
