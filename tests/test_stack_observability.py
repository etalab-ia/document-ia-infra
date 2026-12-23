from __future__ import annotations

import base64
import email.message
import hashlib
import http.client
import io
import json
import os
import subprocess
import sys
import urllib.error
import urllib.request
import urllib.response
from pathlib import Path
from typing import Any, cast
from unittest.mock import patch

import dill
import pulumi
import pulumi.dynamic.dynamic as pulumi_dynamic_internal
import pulumiverse_grafana as grafana
import pytest
import yaml
from pulumi.runtime.rpc import is_rpc_secret, unwrap_rpc_secret

from base import BaseStackOutput
from infra_lib import STACK_DATA_KEY, STACK_SECRETS_KEY, InfraContext
from observability import ObservabilityStackOutput, get_observability_stack_output
from observability.__main__ import (
    ObservabilityStackConfig,
    build_observability_stack,
    load_observability_config,
    select_preconfigured_alert_ids,
    validate_grafana_runtime_auth,
    validate_observability_config,
)
from observability.cockpit_api import (
    CockpitAlertmanagerConfigProvider,
    CockpitRuleGroupProvider,
    render_alertmanager_webhook_yaml,
    validate_cockpit_endpoint_url,
    validate_cockpit_grafana_url,
    validate_webhook_url,
)
from observability.loaders import (
    LOKI_DATASOURCE_UID_PLACEHOLDER,
    METRICS_DATASOURCE_UID_PLACEHOLDER,
    REDIS_LAG_ALERT_THRESHOLD_PLACEHOLDER,
    REDIS_LAG_WARNING_THRESHOLD_PLACEHOLDER,
    load_alert_rule_groups,
    load_dashboards,
    render_alert_rule_group_yaml,
    render_dashboard_json,
)
from pulumi_mocks import (
    DocumentIAMocks,
    get_exported_outputs,
    is_output_secret,
    resolve_output,
    run_with_pulumi_mocks,
)

_PROJECT_ID = "11111111-2222-3333-4444-555555555555"
_REPO_ROOT = Path(__file__).resolve().parent.parent
_OBS_STACK_DIR = _REPO_ROOT / "stacks" / "observability"
_MOCK_SCW_SECRET = "mock-iam-secret-for-unit-tests"
_MOCK_GRAFANA_HTTP_HEADERS = json.dumps({"X-Auth-Token": _MOCK_SCW_SECRET})
_MOCK_WEBHOOK_URL = "https://chat.example.org/hooks/docia-alerts"
_MOCK_ALERTMANAGER_URL = f"https://{_PROJECT_ID}.alertmanager.cockpit.fr-par.scw.cloud"
_MOCK_LOKI_RULER_URL = f"https://{_PROJECT_ID}.logs.cockpit.fr-par.scw.cloud"


def _shared_context(*, project_id: str = _PROJECT_ID, env: str = "shared") -> InfraContext:
    return InfraContext(
        env=env,
        stack_name="observability",
        project_id=project_id,
        region="fr-par",
        zone="fr-par-1",
    )


def _mock_base_output(
    *,
    grafana_url: str | None = None,
    loki_url: str | None = None,
    metrics_url: str | None = None,
) -> BaseStackOutput:
    return {
        "region": "fr-par",
        "vpc_id": "fr-par/vpc-documentia-shared-id",
        "analytics_subnet_cidr": "172.16.0.0/24",
        "boundary_subnet_cidrs": {
            "staging": "172.16.4.0/22",
            "sandbox": "172.16.8.0/22",
            "prod": "172.16.12.0/22",
        },
        "cockpit_grafana_url": (
            f"https://{_PROJECT_ID}.dashboard.obs.fr-par.scw.cloud"
            if grafana_url is None
            else grafana_url
        ),
        "cockpit_loki_url": (
            "https://logs.cockpit.fr-par.scw.cloud/loki/api/v1/push"
            if loki_url is None
            else loki_url
        ),
        "cockpit_metrics_url": (
            "https://metrics.cockpit.fr-par.scw.cloud/api/v1/push"
            if metrics_url is None
            else metrics_url
        ),
        "registry_namespace_id": "fr-par/registry-documentia-shared-id",
        "registry_endpoint": "rg.fr-par.scw.cloud/registry-documentia-shared",
    }


class _FakeConfig:
    """Stub minimal de `pulumi.Config` pour tester `load_observability_config` hors runtime."""

    def __init__(self, values: dict[str, Any], *, secrets: dict[str, str] | None = None) -> None:
        self._values = values
        self._secrets = secrets or {}

    def get(self, key: str) -> str | None:
        val = self._values.get(key)
        return str(val) if val is not None else None

    def get_bool(self, key: str) -> bool | None:
        val = self._values.get(key)
        if val is None:
            return None
        if isinstance(val, bool):
            return val
        return str(val).lower() == "true"

    def get_int(self, key: str) -> int | None:
        val = self._values.get(key)
        if val is None:
            return None
        if isinstance(val, bool):
            raise ValueError(f"Configuration {key!r} must be an integer, not bool.")
        if isinstance(val, int):
            return val
        return int(str(val))

    def get_object(self, key: str) -> Any:
        return self._values.get(key)

    def get_secret(self, key: str) -> pulumi.Output[str] | None:
        val = self._secrets.get(key)
        if val is None:
            return None
        return pulumi.Output.secret(val)


def _valid_dashboard_dict(*, uid: str = "sample-dash", title: str = "Sample") -> dict[str, Any]:
    return {
        "uid": uid,
        "title": title,
        "schemaVersion": 39,
        "panels": [
            {
                "id": 1,
                "type": "logs",
                "title": "Logs",
                "datasource": {"type": "loki", "uid": LOKI_DATASOURCE_UID_PLACEHOLDER},
                "targets": [{"expr": '{job=~".+"}', "refId": "A"}],
            }
        ],
    }


def _valid_rule_group_yaml(
    *,
    name: str = "docia-api-errors",
    interval: str = "1m",
    alert: str = "HighApi5xxRate",
    expr: str = 'sum(rate({app="api", level="error"}[5m])) > 0.1',
    for_duration: str = "5m",
    severity: str = "critical",
    summary: str = "Taux d'erreurs 5xx élevé",
    description: str = "Le taux d'erreurs API dépasse le seuil critique.",
) -> str:
    doc = {
        "name": name,
        "interval": interval,
        "rules": [
            {
                "alert": alert,
                "expr": expr,
                "for": for_duration,
                "labels": {"severity": severity},
                "annotations": {
                    "summary": summary,
                    "description": description,
                },
            }
        ],
    }
    return yaml.safe_dump(doc, sort_keys=False, allow_unicode=True)


class _FakeHTTPResponse:
    """Stub de réponse `urllib` supportant le protocole context manager."""

    def __init__(self, *, status: int = 200, body: str = "") -> None:
        self._status = status
        self._body = body.encode("utf-8")

    def __enter__(self) -> _FakeHTTPResponse:
        return self

    def __exit__(self, *args: object) -> None:
        return None

    def getcode(self) -> int:
        return self._status

    def read(self, size: int = -1) -> bytes:
        return self._body if size < 0 else self._body[:size]


# ---------------------------------------------------------------------------
# 1. Chargeur Dashboards JSON (`loaders.load_dashboards`, `render_dashboard_json`)
# ---------------------------------------------------------------------------


def test_real_repo_dashboards_are_valid_and_render_cleanly() -> None:
    """Tous les dashboards réels de `stacks/observability/dashboards/` passent la validation."""
    dashboards = load_dashboards(_OBS_STACK_DIR / "dashboards")
    assert [d.uid for d in dashboards] == [
        "docia-api-monitoring",
        "docia-cockpit-logs-overview",
        "docia-cronjobs-monitoring",
        "docia-k8s-resources-autoscaling",
        "docia-platform-status",
        "docia-worker-monitoring",
    ]
    by_uid = {d.uid: d for d in dashboards}
    assert by_uid["docia-api-monitoring"].title == "Document IA — API Monitoring"
    assert by_uid["docia-cockpit-logs-overview"].title == "Document IA — Cockpit Logs Overview"
    assert by_uid["docia-cronjobs-monitoring"].title == "Document IA — CronJobs Monitoring"
    assert (
        by_uid["docia-k8s-resources-autoscaling"].title
        == "Document IA — K8s Resources & Worker Autoscaling"
    )
    assert by_uid["docia-platform-status"].title == "Document IA — Platform Status"
    assert by_uid["docia-worker-monitoring"].title == "Document IA — Worker Monitoring"

    expected_panel_counts = {
        "docia-api-monitoring": 16,
        "docia-cockpit-logs-overview": 9,
        "docia-cronjobs-monitoring": 12,
        "docia-k8s-resources-autoscaling": 11,
        "docia-platform-status": 13,
        "docia-worker-monitoring": 16,
    }
    expected_vars = {
        "docia-api-monitoring": {"interval", "env"},
        "docia-cockpit-logs-overview": {"env", "app", "level", "search"},
        "docia-cronjobs-monitoring": {"env", "job"},
        "docia-k8s-resources-autoscaling": {"env", "namespace"},
        "docia-platform-status": {"env"},
        "docia-worker-monitoring": {"env", "interval", "workflow_id"},
    }
    allowed_datasources = {
        ("loki", "resolved-loki-uid-123"),
        ("prometheus", "resolved-metrics-uid-456"),
        ("datasource", "-- Mixed --"),
    }
    for uid, dashboard in by_uid.items():
        rendered = render_dashboard_json(
            dashboard,
            "resolved-loki-uid-123",
            metrics_datasource_uid="resolved-metrics-uid-456",
        )
        assert LOKI_DATASOURCE_UID_PLACEHOLDER not in rendered
        assert METRICS_DATASOURCE_UID_PLACEHOLDER not in rendered
        assert "{job=" not in rendered
        assert "P8E80F9AEF21F6940" not in rendered
        assert 'method="POST|PUT|PATCH|DELETE"' not in rendered
        parsed = json.loads(rendered)
        assert parsed["uid"] == uid
        assert len(parsed["panels"]) == expected_panel_counts[uid]
        templating_vars = {var["name"]: var for var in parsed["templating"]["list"]}
        assert set(templating_vars.keys()) == expected_vars[uid]
        for panel in parsed["panels"]:
            if panel.get("type") == "row":
                continue
            p_ds = panel["datasource"]
            assert (p_ds["type"], p_ds["uid"]) in allowed_datasources
            for target in panel["targets"]:
                t_ds = target["datasource"]
                assert (t_ds["type"], t_ds["uid"]) in {
                    ("loki", "resolved-loki-uid-123"),
                    ("prometheus", "resolved-metrics-uid-456"),
                }


def test_cronjobs_monitoring_dashboard_queries_and_cockpit_dbt_selector() -> None:
    """Vérifie les requêtes clés de `docia-cronjobs-monitoring` et le fix dbt dans Cockpit."""
    dashboards = {d.uid: d for d in load_dashboards(_OBS_STACK_DIR / "dashboards")}

    cronjobs_doc = json.loads(
        render_dashboard_json(
            dashboards["docia-cronjobs-monitoring"],
            "resolved-loki-uid-123",
            metrics_datasource_uid="resolved-metrics-uid-456",
        )
    )
    assert cronjobs_doc["editable"] is False
    assert cronjobs_doc["timezone"] == "utc"
    assert cronjobs_doc["time"] == {"from": "now-7d", "to": "now"}
    assert cronjobs_doc["refresh"] == "5m"

    templating_vars = {var["name"]: var for var in cronjobs_doc["templating"]["list"]}
    assert templating_vars["env"]["multi"] is True
    assert templating_vars["env"]["includeAll"] is True
    assert templating_vars["env"]["allValue"] == ".+"
    assert templating_vars["job"]["multi"] is True
    assert templating_vars["job"]["includeAll"] is True
    assert templating_vars["job"]["allValue"] == "RemovePPI|ReplicateAnalytics|dbt-transform"

    all_exprs = [
        target["expr"] for panel in cronjobs_doc["panels"] for target in panel.get("targets", [])
    ]
    joined_exprs = "\n".join(all_exprs)

    for required_fragment in (
        'app="document-ia-task-scheduler"',
        'service="dbt-transform"',
        'service=~"$job"',
        'task_name=~"$job"',
        "elapsed_time_ms",
        "duration_s",
        "pass_count",
        "warn_count",
        "error_count",
        "skip_count",
        'status="failed"',
        'level=~"error|warning"',
        "kube_job_status_failed",
        "kube_cronjob_status_last_successful_time",
        "kube_cronjob_spec_suspend",
    ):
        assert required_fragment in joined_exprs, f"Fragment manquant : {required_fragment}"

    logs_panels = [panel for panel in cronjobs_doc["panels"] if panel["type"] == "logs"]
    assert len(logs_panels) == 2
    for log_panel in logs_panels:
        opts = log_panel["options"]
        assert opts["enableLogDetails"] is True
        assert opts["prettifyLogMessage"] is True
        assert opts["wrapLogMessage"] is True
        assert opts["sortOrder"] == "Descending"

    # Vérifie la correction connexe dans `cockpit-logs-overview.json` (panel 8)
    cockpit_doc = json.loads(
        render_dashboard_json(
            dashboards["docia-cockpit-logs-overview"],
            "resolved-loki-uid-123",
            metrics_datasource_uid="resolved-metrics-uid-456",
        )
    )
    panel_8 = next(panel for panel in cockpit_doc["panels"] if panel["id"] == 8)
    target_b = next(target for target in panel_8["targets"] if target["refId"] == "B")
    assert 'app="dbt-transform"' not in target_b["expr"]
    assert 'service="dbt-transform"' in target_b["expr"]
    assert target_b["legendFormat"] == "{{service}} — {{level}} ({{env}})"


def test_platform_status_dashboard_structure_and_queries() -> None:
    """Vérifie la structure, les seuils feux tricolores et requêtes de `docia-platform-status`."""
    dashboards = {d.uid: d for d in load_dashboards(_OBS_STACK_DIR / "dashboards")}
    doc = json.loads(
        render_dashboard_json(
            dashboards["docia-platform-status"],
            "resolved-loki-uid-123",
            metrics_datasource_uid="resolved-metrics-uid-456",
        )
    )
    assert doc["editable"] is False
    assert doc["timezone"] == "browser"
    assert doc["refresh"] == "30s"
    assert doc["time"] == {"from": "now-3h", "to": "now"}
    assert doc["tags"] == ["document-ia", "status", "overview"]
    assert doc["links"] == [
        {
            "asDropdown": False,
            "icon": "external link",
            "includeVars": True,
            "keepTime": True,
            "tags": ["document-ia"],
            "targetBlank": False,
            "title": "Dashboards Document IA",
            "type": "dashboards",
        }
    ]

    env_var = doc["templating"]["list"][0]
    assert env_var["name"] == "env"
    assert env_var["multi"] is False
    assert env_var["includeAll"] is False
    assert env_var["current"]["value"] == "staging"
    assert [opt["value"] for opt in env_var["options"]] == ["staging", "sandbox", "prod"]

    panels_by_id = {panel["id"]: panel for panel in doc["panels"]}
    assert len(panels_by_id) == 13

    # Row 1 : 6 feux tricolores alignés sur les seuils d'alertes Loki
    expected_row1_thresholds = {
        1: [None, 1, 3],
        2: [None, 0.05, 0.1],
        3: [None, 75, 150],
        4: [None, 1, 3],
        5: [None, 0.1, 0.2],
        6: [None, 1],
    }
    for panel_id, expected_steps in expected_row1_thresholds.items():
        panel = panels_by_id[panel_id]
        assert panel["type"] == "stat"
        assert panel["datasource"]["type"] == "loki"
        assert panel["options"]["colorMode"] == "background"
        assert panel["options"]["graphMode"] == "none"
        steps = [step["value"] for step in panel["fieldConfig"]["defaults"]["thresholds"]["steps"]]
        assert steps == expected_steps

    # Row 2 : 4 métriques Prometheus K8s
    expected_row2_metrics = {
        7: "kube_deployment_status_replicas_available",
        8: "kube_deployment_status_replicas_available",
        9: "kube_pod_container_status_restarts_total",
        10: "kube_job_status_failed",
    }
    for panel_id, metric_name in expected_row2_metrics.items():
        panel = panels_by_id[panel_id]
        assert panel["type"] == "stat"
        assert panel["datasource"]["type"] == "prometheus"
        assert metric_name in panel["targets"][0]["expr"]

    # Row 4 : panel logs unifié à 5 targets
    logs_panel = panels_by_id[13]
    assert logs_panel["type"] == "logs"
    assert logs_panel["options"]["enableLogDetails"] is True
    assert logs_panel["options"]["prettifyLogMessage"] is True
    assert logs_panel["options"]["wrapLogMessage"] is True
    assert logs_panel["options"]["sortOrder"] == "Descending"
    assert len(logs_panel["targets"]) == 5
    joined_log_exprs = "\n".join(t["expr"] for t in logs_panel["targets"])
    for fragment in (
        'app="document-ia-api"',
        'app="document-ia-worker"',
        "moved to DLQ",
        'app="document-ia-task-scheduler"',
        'service="dbt-transform"',
    ):
        assert fragment in joined_log_exprs


def test_load_dashboards_sorts_alphabetically_and_rejects_duplicates(tmp_path: Path) -> None:
    """`load_dashboards` trie par nom de fichier et rejette les doublons d'UID."""
    (tmp_path / "b-second.json").write_text(
        json.dumps(_valid_dashboard_dict(uid="dash-b", title="B")), encoding="utf-8"
    )
    (tmp_path / "a-first.json").write_text(
        json.dumps(_valid_dashboard_dict(uid="dash-a", title="A")), encoding="utf-8"
    )
    loaded = load_dashboards(tmp_path)
    assert [d.uid for d in loaded] == ["dash-a", "dash-b"]

    (tmp_path / "c-dup.json").write_text(
        json.dumps(_valid_dashboard_dict(uid="dash-a", title="Dup")), encoding="utf-8"
    )
    with pytest.raises(ValueError, match="UID de dashboard dupliqué"):
        load_dashboards(tmp_path)


@pytest.mark.parametrize(
    ("mutator", "error_fragment"),
    [
        (lambda d: d.pop("uid"), "Champ 'uid' invalide"),
        (lambda d: d.__setitem__("uid", "INVALID UID!"), "Champ 'uid' invalide"),
        (lambda d: d.__setitem__("uid", "a" * 41), "Champ 'uid' invalide"),
        (lambda d: d.__setitem__("title", "   "), "Champ 'title'"),
        (lambda d: d.__setitem__("panels", []), "Champ 'panels'"),
        (lambda d: d.pop("panels"), "Champ 'panels'"),
        (lambda d: d.__setitem__("schemaVersion", 0), "schemaVersion"),
        (lambda d: d.__setitem__("schemaVersion", True), "schemaVersion"),
        (
            lambda d: d["panels"][0]["datasource"].__setitem__(
                "uid", "12345678-1234-4abc-9def-1234567890ab"
            ),
            "UUID hardcodé",
        ),
        (
            lambda d: d["panels"][0]["datasource"].__setitem__(
                "uid", "12345678-1234-1abc-8def-1234567890ab"
            ),
            "UUID hardcodé",
        ),
        (
            lambda d: d["panels"][0].__setitem__(
                "datasource", "12345678-1234-7abc-8def-1234567890ab"
            ),
            "UUID hardcodé",
        ),
    ],
)
def test_load_dashboards_rejects_invalid_structure(
    tmp_path: Path,
    mutator: Any,
    error_fragment: str,
) -> None:
    """`load_dashboards` rejette toute structure invalide ou UUID v4 hardcodé."""
    doc = _valid_dashboard_dict()
    mutator(doc)
    (tmp_path / "bad.json").write_text(json.dumps(doc), encoding="utf-8")
    with pytest.raises(ValueError, match=error_fragment):
        load_dashboards(tmp_path)


def test_load_dashboards_rejects_malformed_json_and_non_dict_root(tmp_path: Path) -> None:
    """`load_dashboards` rejette un JSON invalide ou une racine non-objet."""
    (tmp_path / "broken.json").write_text("{not-json", encoding="utf-8")
    with pytest.raises(ValueError, match="JSON invalide"):
        load_dashboards(tmp_path)

    (tmp_path / "broken.json").write_text("[]", encoding="utf-8")
    with pytest.raises(ValueError, match="objet JSON racine"):
        load_dashboards(tmp_path)


@pytest.mark.parametrize(
    "secret_payload",
    [
        "SCW" + "A1B2C3D4E5F6G7H89",
        "dia_" + "x" * 44,
        "https://hooks." + "slack.com/services/T000/B000/xxxx",
        "Bearer " + "eyJhbGciOiJIUzI1NiJ9.mock",
        "X-Auth-Token: dummy",
        "X-Token: dummy",
    ],
)
def test_load_dashboards_rejects_embedded_secrets(tmp_path: Path, secret_payload: str) -> None:
    """`load_dashboards` bloque tout motif de secret ou header d'auth dans un dashboard JSON."""
    doc = _valid_dashboard_dict(title=f"Dashboard {secret_payload}")
    (tmp_path / "leak.json").write_text(json.dumps(doc), encoding="utf-8")
    with pytest.raises(ValueError, match="Secret ou jeton interdit"):
        load_dashboards(tmp_path)


def test_render_dashboard_json_fails_closed_on_unresolved_docia_placeholder(tmp_path: Path) -> None:
    """`render_dashboard_json` échoue fail-closed sur placeholder `${DOCIA_...}` inconnu."""
    doc = _valid_dashboard_dict(uid="unknown-placeholder")
    doc["panels"][0]["title"] = "Broken ${DOCIA_UNKNOWN_SETTING}"
    (tmp_path / "broken.json").write_text(json.dumps(doc), encoding="utf-8")
    loaded = load_dashboards(tmp_path)[0]

    with pytest.raises(ValueError, match=r"Placeholder\(s\) non résolu\(s\)"):
        render_dashboard_json(loaded, "resolved-loki-uid-123")


def test_render_dashboard_json_injects_redis_lag_threshold_as_int_in_platform_status() -> None:
    """Injecte `redis_lag_alert_threshold` en entier JSON dans `platform-status.json`."""
    dashboards = {d.uid: d for d in load_dashboards(_OBS_STACK_DIR / "dashboards")}
    platform_dash = dashboards["docia-platform-status"]

    rendered = render_dashboard_json(
        platform_dash,
        "resolved-loki-uid-123",
        metrics_datasource_uid="resolved-metrics-uid-456",
        redis_lag_alert_threshold=300,
    )
    assert REDIS_LAG_ALERT_THRESHOLD_PLACEHOLDER not in rendered
    assert REDIS_LAG_WARNING_THRESHOLD_PLACEHOLDER not in rendered
    parsed = json.loads(rendered)
    panel_3 = next(p for p in parsed["panels"] if p["id"] == 3)
    orange_step = panel_3["fieldConfig"]["defaults"]["thresholds"]["steps"][1]
    red_step = panel_3["fieldConfig"]["defaults"]["thresholds"]["steps"][2]
    assert orange_step["value"] == 150
    assert type(orange_step["value"]) is int
    assert red_step["value"] == 300
    assert type(red_step["value"]) is int
    assert "> 300" in panel_3["description"]

    for threshold_val, expected_warn in ((20, 10), (1, 1)):
        rendered_edge = render_dashboard_json(
            platform_dash,
            "resolved-loki-uid-123",
            metrics_datasource_uid="resolved-metrics-uid-456",
            redis_lag_alert_threshold=threshold_val,
        )
        parsed_edge = json.loads(rendered_edge)
        p3_edge = next(p for p in parsed_edge["panels"] if p["id"] == 3)
        steps_edge = p3_edge["fieldConfig"]["defaults"]["thresholds"]["steps"]
        assert steps_edge[1]["value"] == expected_warn
        assert type(steps_edge[1]["value"]) is int
        assert steps_edge[2]["value"] == threshold_val

    for bad_threshold in (0, -10, True):
        with pytest.raises(ValueError, match="redis_lag_alert_threshold"):
            render_dashboard_json(
                platform_dash,
                "resolved-loki-uid-123",
                metrics_datasource_uid="resolved-metrics-uid-456",
                redis_lag_alert_threshold=cast(Any, bad_threshold),
            )


def test_real_repo_dashboards_have_no_unused_templating_variables() -> None:
    """Chaque variable Grafana de `templating.list` est référencée dans les panels ou variables."""
    for dashboard in load_dashboards(_OBS_STACK_DIR / "dashboards"):
        doc = dashboard.raw_document
        variables = doc.get("templating", {}).get("list", [])
        panels_blob = json.dumps(doc["panels"], ensure_ascii=False)
        for idx, var in enumerate(variables):
            var_name = var["name"]
            other_vars_blob = json.dumps(
                [v for i, v in enumerate(variables) if i != idx],
                ensure_ascii=False,
            )
            haystack = f"{panels_blob}\n{other_vars_blob}"
            assert f"${var_name}" in haystack or f"${{{var_name}}}" in haystack, (
                f"Variable Grafana morte {var_name!r} dans le dashboard {dashboard.uid!r}"
            )


def test_k8s_resources_autoscaling_dashboard_scopes_all_prometheus_queries_by_env() -> None:
    """Le dashboard K8s filtre `$namespace` et Prometheus par `env="$env"` sans `shared`."""
    dashboards = {d.uid: d for d in load_dashboards(_OBS_STACK_DIR / "dashboards")}
    doc = dashboards["docia-k8s-resources-autoscaling"].raw_document

    templating_vars = {var["name"]: var for var in doc["templating"]["list"]}
    env_var = templating_vars["env"]
    assert [opt["value"] for opt in env_var["options"]] == ["staging", "sandbox", "prod"]
    assert env_var["query"] == "staging,sandbox,prod"

    ns_var = templating_vars["namespace"]
    assert 'env="$env"' in ns_var["definition"]
    assert 'env="$env"' in ns_var["query"]["query"]

    panels_by_id = {panel["id"]: panel for panel in doc["panels"]}
    for panel_id in (3, 4, 6, 7, 11):
        expr = panels_by_id[panel_id]["targets"][0]["expr"]
        assert 'env="$env"' in expr, f'Panel {panel_id} sans filtre env="$env" : {expr}'
    for panel_id in (8, 9):
        expr = panels_by_id[panel_id]["targets"][0]["expr"]
        assert expr.count('env="$env"') == 2, (
            f'Panel {panel_id} doit filtrer les 2 sélecteurs par env="$env" : {expr}'
        )


def test_api_monitoring_latency_panels_cover_v1_and_v2_with_error_filter() -> None:
    """Les panneaux de latence API couvrent `/api/v1` et `/api/v2` et filtrent `| __error__=""`."""
    dashboards = {d.uid: d for d in load_dashboards(_OBS_STACK_DIR / "dashboards")}
    panels_by_id = {
        panel["id"]: panel for panel in dashboards["docia-api-monitoring"].raw_document["panels"]
    }

    async_expr = panels_by_id[5]["targets"][0]["expr"]
    assert 'normalized_path=~"/api/v[12]/workflows/.*/execute"' in async_expr
    assert '| unwrap elapsed_ms | __error__=""' in async_expr

    sync_expr = panels_by_id[12]["targets"][0]["expr"]
    assert 'normalized_path=~"/api/v[12]/workflows/.*/execute-sync"' in sync_expr
    assert '| unwrap elapsed_ms | __error__=""' in sync_expr


def test_kube_job_status_failed_queries_filter_last_24h_by_env() -> None:
    """`kube_job_status_failed` filtre sur les dernières 24h (`< 86400`) et par `env`."""
    dashboards = {d.uid: d for d in load_dashboards(_OBS_STACK_DIR / "dashboards")}

    platform_p10 = next(
        p for p in dashboards["docia-platform-status"].raw_document["panels"] if p["id"] == 10
    )
    platform_expr = platform_p10["targets"][0]["expr"]
    assert 'env="$env"' in platform_expr
    assert "kube_job_status_start_time" in platform_expr
    assert "< 86400" in platform_expr

    cron_p5 = next(
        p for p in dashboards["docia-cronjobs-monitoring"].raw_document["panels"] if p["id"] == 5
    )
    cron_expr = next(t for t in cron_p5["targets"] if t["refId"] == "A")["expr"]
    assert 'env=~"$env"' in cron_expr
    assert "on(env, namespace, job_name)" in cron_expr
    assert "kube_job_status_start_time" in cron_expr
    assert "< 86400" in cron_expr


def test_cockpit_logs_overview_dbt_filters_and_error_color_override() -> None:
    """Vérifie les filtres `$app`/`$level` (Panel 9) et l'override rouge (Panel 8) Cockpit."""
    dashboards = {d.uid: d for d in load_dashboards(_OBS_STACK_DIR / "dashboards")}
    panels_by_id = {
        panel["id"]: panel
        for panel in dashboards["docia-cockpit-logs-overview"].raw_document["panels"]
    }

    p8_override = panels_by_id[8]["fieldConfig"]["overrides"][0]
    assert p8_override["matcher"]["options"] == ".*failed.*|.*ERROR.*|.*error.*"

    p9_target_b = next(t for t in panels_by_id[9]["targets"] if t["refId"] == "B")
    assert p9_target_b["expr"] == (
        '{env=~"$env", service="dbt-transform", '
        'service=~"$app", level=~"(?i)($level)"} |~ "$search"'
    )


def test_all_unwrap_queries_in_dashboards_and_alerts_drop_parse_errors() -> None:
    """100 % des requêtes `| unwrap` dans dashboards et alertes ont `| __error__=""`."""
    unwrap_count = 0
    for dashboard in load_dashboards(_OBS_STACK_DIR / "dashboards"):
        for panel in dashboard.raw_document["panels"]:
            for target in panel.get("targets", []):
                expr = target.get("expr", "")
                if "| unwrap" in expr:
                    unwrap_count += 1
                    assert '| __error__=""' in expr, (
                        f'Requête `| unwrap` sans `| __error__=""` dans '
                        f"{dashboard.uid} panel {panel['id']}: {expr}"
                    )

    for group in load_alert_rule_groups(_OBS_STACK_DIR / "alerts"):
        parsed = yaml.safe_load(group.canonical_yaml)
        for rule in parsed["rules"]:
            expr = rule.get("expr", "")
            if "| unwrap" in expr:
                unwrap_count += 1
                assert '| __error__=""' in expr, (
                    f'Alerte `| unwrap` sans `| __error__=""` dans '
                    f"{group.name}/{rule['alert']}: {expr}"
                )

    assert unwrap_count >= 20


def test_worker_redis_delivery_and_cronjobs_event_purge_panels() -> None:
    """Vérifie la présence et les requêtes des panneaux `redis_delivery` et `event_purge`."""
    dashboards = {d.uid: d for d in load_dashboards(_OBS_STACK_DIR / "dashboards")}

    worker_panels = {
        panel["id"]: panel for panel in dashboards["docia-worker-monitoring"].raw_document["panels"]
    }
    assert 16 in worker_panels
    redis_delivery_panel = worker_panels[16]
    assert redis_delivery_panel["type"] == "timeseries"
    rd_expr = redis_delivery_panel["targets"][0]["expr"]
    assert 'env="$env"' in rd_expr
    assert '|= "redis_delivery"' in rd_expr
    assert 'app=~"document-ia-api|document-ia-worker"' in rd_expr
    assert '| logfmt | unwrap value | __error__=""' in rd_expr

    cron_panels = {
        panel["id"]: panel
        for panel in dashboards["docia-cronjobs-monitoring"].raw_document["panels"]
    }
    assert 12 in cron_panels
    event_purge_panel = cron_panels[12]
    assert event_purge_panel["type"] == "timeseries"
    targets_by_ref = {t["refId"]: t["expr"] for t in event_purge_panel["targets"]}
    assert '|= "event_purge" |= "operation=purge"' in targets_by_ref["A"]
    assert 'app="document-ia-task-scheduler"' in targets_by_ref["A"]
    assert '| logfmt | unwrap value | __error__=""' in targets_by_ref["A"]
    assert targets_by_ref["B"].startswith("max(max_over_time(")
    assert '|= "event_purge" |= "operation=lag"' in targets_by_ref["B"]
    assert 'app="document-ia-task-scheduler"' in targets_by_ref["B"]
    assert '| logfmt | unwrap value | __error__=""' in targets_by_ref["B"]


def test_real_repo_dashboards_have_unique_panel_ids_and_non_overlapping_grid_positions() -> None:
    """Chaque dashboard réel a des `id` de panneaux uniques et aucun chevauchement `gridPos`."""
    for dashboard in load_dashboards(_OBS_STACK_DIR / "dashboards"):
        panels = dashboard.raw_document["panels"]
        ids = [panel["id"] for panel in panels]
        assert len(ids) == len(set(ids)), f"IDs de panneaux dupliqués dans {dashboard.uid}: {ids}"

        boxes: list[tuple[int, int, int, int, int]] = []
        for panel in panels:
            gp = panel["gridPos"]
            x1, y1 = gp["x"], gp["y"]
            x2, y2 = x1 + gp["w"], y1 + gp["h"]
            assert x1 >= 0 and y1 >= 0 and gp["w"] > 0 and gp["h"] > 0
            assert x2 <= 24, f"Panel {panel['id']} dépasse 24 colonnes dans {dashboard.uid}"
            for other_id, ox1, oy1, ox2, oy2 in boxes:
                overlaps = x1 < ox2 and x2 > ox1 and y1 < oy2 and y2 > oy1
                assert not overlaps, (
                    f"Chevauchement gridPos dans {dashboard.uid} entre panels "
                    f"{panel['id']} et {other_id}"
                )
            boxes.append((panel["id"], x1, y1, x2, y2))


# ---------------------------------------------------------------------------
# 2. Chargeur Règles Loki YAML (`loaders.load_alert_rule_groups`)
# ---------------------------------------------------------------------------


def test_real_repo_alerts_dir_loads_cleanly() -> None:
    """Le dossier `stacks/observability/alerts/` charge et valide les groupes réels du dépôt."""
    groups = load_alert_rule_groups(_OBS_STACK_DIR / "alerts")
    assert [g.name for g in groups] == [
        "document-ia-api-alerts",
        "document-ia-cronjobs-alerts",
        "document-ia-redis-pipeline-alerts",
        "document-ia-worker-alerts",
    ]
    by_name = {g.name: g for g in groups}

    # 1. Groupe API (`api-alerts.yaml`)
    api_group = by_name["document-ia-api-alerts"]
    assert api_group.rule_count == 2
    api_parsed = yaml.safe_load(api_group.canonical_yaml)
    assert api_parsed["name"] == "document-ia-api-alerts"
    assert api_parsed["interval"] == "1m"
    api_rules_by_name = {rule["alert"]: rule for rule in api_parsed["rules"]}
    assert list(api_rules_by_name.keys()) == [
        "DocumentIAApiHigh5xxRate",
        "DocumentIAApiHealthDegraded",
    ]
    api_rule = api_rules_by_name["DocumentIAApiHigh5xxRate"]
    expected_api_expr = (
        "(sum by (env) (count_over_time("
        '{app="document-ia-api", logger="aggregator", status_code=~"5..", '
        'normalized_path=~"/api/.*", normalized_path!="/api/v1/health"}[5m])) '
        "/ sum by (env) (count_over_time("
        '{app="document-ia-api", logger="aggregator", '
        'normalized_path=~"/api/.*", normalized_path!="/api/v1/health"}[5m]))) >= 0.1 '
        "and sum by (env) (count_over_time("
        '{app="document-ia-api", logger="aggregator", status_code=~"5..", '
        'normalized_path=~"/api/.*", normalized_path!="/api/v1/health"}[5m])) >= 5'
    )
    assert api_rule["expr"] == expected_api_expr
    assert api_rule["for"] == "2m"
    assert api_rule["labels"] == {"severity": "critical", "component": "api"}
    assert (
        api_rule["annotations"]["summary"]
        == "Taux d'erreurs HTTP 5xx élevé sur document-ia-api ({{ $labels.env }})"
    )
    assert "{{ $value | humanizePercentage }}" in api_rule["annotations"]["description"]
    assert "{{ $labels.env }}" in api_rule["annotations"]["description"]
    assert "Document IA — API Monitoring" in api_rule["annotations"]["description"]

    health_rule = api_rules_by_name["DocumentIAApiHealthDegraded"]
    expected_health_expr = (
        "sum by (env) (count_over_time("
        '{app="document-ia-api", logger="aggregator", normalized_path="/api/v1/health", '
        'status_code=~"5.."}[5m])) >= 3'
    )
    assert health_rule["expr"] == expected_health_expr
    assert health_rule["for"] == "1m"
    assert health_rule["labels"] == {"severity": "critical", "component": "api"}
    assert (
        health_rule["annotations"]["summary"]
        == "Healthcheck /api/v1/health en erreur sur document-ia-api ({{ $labels.env }})"
    )
    assert "{{ $value }}" in health_rule["annotations"]["description"]
    assert "{{ $labels.env }}" in health_rule["annotations"]["description"]
    assert "/api/v1/health" in health_rule["annotations"]["description"]
    assert "Document IA — API Monitoring" in health_rule["annotations"]["description"]

    # 2. Groupe CronJobs (`cronjobs-alerts.yaml`)
    group = by_name["document-ia-cronjobs-alerts"]
    assert group.rule_count == 3

    parsed = yaml.safe_load(group.canonical_yaml)
    assert parsed["name"] == "document-ia-cronjobs-alerts"
    assert parsed["interval"] == "1m"

    rules_by_name = {rule["alert"]: rule for rule in parsed["rules"]}
    assert list(rules_by_name.keys()) == [
        "DocumentIACronJobTaskFailed",
        "DocumentIADbtTransformFailed",
        "DocumentIADbtFreshnessWarning",
    ]

    expected_rules = {
        "DocumentIACronJobTaskFailed": (
            "sum by (env, task_name) (count_over_time("
            '{app="document-ia-task-scheduler", logger="aggregator", status="failed"}[5m])) > 0',
            "critical",
        ),
        "DocumentIADbtTransformFailed": (
            "sum by (env, service) (count_over_time("
            '{service="dbt-transform", level="error"}[5m])) > 0',
            "critical",
        ),
        "DocumentIADbtFreshnessWarning": (
            "sum by (env, service) (count_over_time("
            '{service="dbt-transform", level="warning"}'
            ' | json | event="freshness_guard_failed" [5m])) > 0',
            "warning",
        ),
    }
    for alert_name, (expected_expr, expected_severity) in expected_rules.items():
        rule = rules_by_name[alert_name]
        assert rule["expr"] == expected_expr
        assert rule["for"] == "0s"
        assert rule["labels"] == {"severity": expected_severity, "component": "cronjobs"}
        assert (
            isinstance(rule["annotations"]["summary"], str)
            and rule["annotations"]["summary"].strip()
        )
        assert (
            isinstance(rule["annotations"]["description"], str)
            and rule["annotations"]["description"].strip()
        )
        assert "Document IA — CronJobs Monitoring" in rule["annotations"]["description"]
        assert "{{ $labels.env }}" in rule["annotations"]["summary"]
        assert "{{ $labels.env }}" in rule["annotations"]["description"]
        assert "{{ $value }}" in rule["annotations"]["description"]
        assert "5 dernières minutes" in rule["annotations"]["description"]

    assert (
        "{{ $labels.task_name }}"
        in rules_by_name["DocumentIACronJobTaskFailed"]["annotations"]["summary"]
    )
    assert (
        "{{ $labels.task_name }}"
        in rules_by_name["DocumentIACronJobTaskFailed"]["annotations"]["description"]
    )

    # 3. Groupe Redis Pipeline (`redis-pipeline-alerts.yaml`)
    redis_group = by_name["document-ia-redis-pipeline-alerts"]
    assert redis_group.rule_count == 2
    assert REDIS_LAG_ALERT_THRESHOLD_PLACEHOLDER in redis_group.canonical_yaml

    rendered_150, sha_150 = render_alert_rule_group_yaml(
        redis_group,
        redis_lag_alert_threshold=150,
    )
    rendered_300, sha_300 = render_alert_rule_group_yaml(
        redis_group,
        redis_lag_alert_threshold=300,
    )
    assert REDIS_LAG_ALERT_THRESHOLD_PLACEHOLDER not in rendered_150
    assert REDIS_LAG_ALERT_THRESHOLD_PLACEHOLDER not in rendered_300
    assert sha_150 != sha_300

    redis_parsed = yaml.safe_load(rendered_150)
    assert redis_parsed["name"] == "document-ia-redis-pipeline-alerts"
    assert redis_parsed["interval"] == "1m"
    redis_rules_by_name = {rule["alert"]: rule for rule in redis_parsed["rules"]}
    assert list(redis_rules_by_name.keys()) == [
        "DocumentIARedisStreamHighLag",
        "DocumentIARedisDlqGrowth",
    ]
    redis_rule = redis_rules_by_name["DocumentIARedisStreamHighLag"]
    expected_redis_expr = (
        "max by (env) (last_over_time("
        '{app="document-ia-api", logger="aggregator", normalized_path="/api/v1/health"} '
        '| json metrics_nb_execution_undelivered="metrics.nb_execution_undelivered" '
        '| unwrap metrics_nb_execution_undelivered | __error__="" [5m])) > 150'
    )
    assert redis_rule["expr"] == expected_redis_expr
    assert '| unwrap metrics_nb_execution_undelivered | __error__=""' in redis_rule["expr"]
    assert redis_rule["for"] == "5m"
    assert redis_rule["labels"] == {"severity": "warning", "component": "redis-pipeline"}
    assert (
        redis_rule["annotations"]["summary"]
        == "Lag Redis Streams élevé sur document-ia ({{ $labels.env }})"
    )
    assert "> 150" in redis_rule["annotations"]["description"]
    assert "{{ $value }}" in redis_rule["annotations"]["description"]
    assert "{{ $labels.env }}" in redis_rule["annotations"]["description"]
    assert (
        "Document IA — K8s Resources & Worker Autoscaling"
        in redis_rule["annotations"]["description"]
    )
    assert "> 300" in rendered_300

    dlq_rule = redis_rules_by_name["DocumentIARedisDlqGrowth"]
    expected_dlq_expr = (
        "sum by (env) (count_over_time("
        '{app="document-ia-worker", logger!="aggregator", level="WARNING"} '
        '|= "moved to DLQ" [10m])) >= 3'
    )
    assert dlq_rule["expr"] == expected_dlq_expr
    assert dlq_rule["for"] == "0s"
    assert dlq_rule["labels"] == {
        "severity": "warning",
        "component": "redis-pipeline",
        "send_resolved": "false",
    }
    assert (
        dlq_rule["annotations"]["summary"]
        == "Messages envoyés en DLQ Redis sur document-ia-worker ({{ $labels.env }})"
    )
    assert "{{ $value }}" in dlq_rule["annotations"]["description"]
    assert "{{ $labels.env }}" in dlq_rule["annotations"]["description"]
    assert "moved to DLQ" in dlq_rule["annotations"]["description"]

    # 4. Groupe Worker (`worker-alerts.yaml`)
    worker_group = by_name["document-ia-worker-alerts"]
    assert worker_group.rule_count == 1
    worker_parsed = yaml.safe_load(worker_group.canonical_yaml)
    assert worker_parsed["name"] == "document-ia-worker-alerts"
    assert worker_parsed["interval"] == "1m"
    assert len(worker_parsed["rules"]) == 1
    worker_rule = worker_parsed["rules"][0]
    assert worker_rule["alert"] == "DocumentIAWorkflowHighFailureRate"
    expected_worker_expr = (
        "(sum by (env, workflow_id) (count_over_time("
        '{app="document-ia-worker", logger="aggregator", status="failed", '
        'workflow_id=~".+"}[10m])) / sum by (env, workflow_id) (count_over_time('
        '{app="document-ia-worker", logger="aggregator", '
        'workflow_id=~".+"}[10m]))) >= 0.2 and sum by (env, workflow_id) ('
        'count_over_time({app="document-ia-worker", logger="aggregator", '
        'status="failed", workflow_id=~".+"}[10m])) >= 5'
    )
    assert worker_rule["expr"] == expected_worker_expr
    assert worker_rule["for"] == "1m"
    assert worker_rule["labels"] == {"severity": "critical", "component": "worker"}
    assert (
        worker_rule["annotations"]["summary"]
        == "Taux d'échec élevé sur le workflow {{ $labels.workflow_id }} ({{ $labels.env }})"
    )
    assert "{{ $labels.workflow_id }}" in worker_rule["annotations"]["description"]
    assert "{{ $labels.env }}" in worker_rule["annotations"]["description"]
    assert "{{ $value | humanizePercentage }}" in worker_rule["annotations"]["description"]
    assert "Document IA — Worker Monitoring" in worker_rule["annotations"]["description"]


def test_load_alert_rule_groups_sorts_and_computes_deterministic_sha256(tmp_path: Path) -> None:
    """`load_alert_rule_groups` trie alphabétiquement et calcule un SHA-256 déterministe."""
    (tmp_path / "20-workers.yaml").write_text(
        _valid_rule_group_yaml(
            name="docia-workers",
            expr='count_over_time({app="worker"} |= "error (fatal)"[5m]) > 0',
        ),
        encoding="utf-8",
    )
    (tmp_path / "10-api.yaml").write_text(
        _valid_rule_group_yaml(name="docia-api", for_duration="0s"),
        encoding="utf-8",
    )

    loaded_a = load_alert_rule_groups(tmp_path)
    loaded_b = load_alert_rule_groups(tmp_path)
    assert [g.name for g in loaded_a] == ["docia-api", "docia-workers"]
    assert [g.content_sha256 for g in loaded_a] == [g.content_sha256 for g in loaded_b]
    assert all(g.rule_count == 1 for g in loaded_a)


@pytest.mark.parametrize(
    ("kwargs", "error_fragment"),
    [
        ({"name": "bad name!"}, "Champ 'name' invalide"),
        ({"name": "foo..bar"}, "Champ 'name' invalide"),
        ({"interval": "0s"}, "Champ 'interval' invalide"),
        ({"interval": "invalid"}, "Champ 'interval' invalide"),
        ({"alert": "  "}, "Champ 'alert'"),
        ({"expr": ""}, "Champ 'expr'"),
        ({"expr": 'sum(rate({app="api"}[5m])'}, "Expression LogQL déséquilibrée"),
        ({"expr": 'sum(rate({app="api"[5m]))'}, "Expression LogQL déséquilibrée"),
        ({"expr": 'sum(rate({app="api"}[5m])) "unclosed'}, "Expression LogQL déséquilibrée"),
        ({"for_duration": "not-a-duration"}, "Champ 'for' invalide"),
        ({"severity": "urgent"}, "Label 'severity' invalide"),
        ({"summary": "   "}, "Annotation 'summary'"),
        ({"description": ""}, "Annotation 'description'"),
    ],
)
def test_load_alert_rule_groups_rejects_invalid_rules(
    tmp_path: Path,
    kwargs: dict[str, Any],
    error_fragment: str,
) -> None:
    """`load_alert_rule_groups` rejette toute règle YAML invalide."""
    (tmp_path / "bad.yaml").write_text(_valid_rule_group_yaml(**kwargs), encoding="utf-8")
    with pytest.raises(ValueError, match=error_fragment):
        load_alert_rule_groups(tmp_path)


def test_load_alert_rule_groups_rejects_duplicates_empty_rules_and_secrets(tmp_path: Path) -> None:
    """Rejette les doublons de nom de groupe, règles vides et secrets en clair."""
    (tmp_path / "a.yaml").write_text(_valid_rule_group_yaml(name="same-group"), encoding="utf-8")
    (tmp_path / "b.yaml").write_text(_valid_rule_group_yaml(name="same-group"), encoding="utf-8")
    with pytest.raises(ValueError, match="Nom de groupe de règles dupliqué"):
        load_alert_rule_groups(tmp_path)

    (tmp_path / "b.yaml").unlink()
    (tmp_path / "a.yaml").write_text("name: empty\ninterval: 1m\nrules: []\n", encoding="utf-8")
    with pytest.raises(ValueError, match="liste non vide"):
        load_alert_rule_groups(tmp_path)

    secret_token = "SCW" + "Z9Y8X7W6V5U4T3S21"
    (tmp_path / "a.yaml").write_text(
        _valid_rule_group_yaml(description=f"token={secret_token}"),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="Secret ou jeton interdit"):
        load_alert_rule_groups(tmp_path)


# ---------------------------------------------------------------------------
@pytest.mark.parametrize("bad_threshold", [0, -1, True, False, "150"])
def test_render_alert_rule_group_yaml_rejects_invalid_threshold(
    tmp_path: Path,
    bad_threshold: Any,
) -> None:
    """`render_alert_rule_group_yaml` rejette tout seuil non-entier, booléen ou < 1."""
    (tmp_path / "redis.yaml").write_text(
        _valid_rule_group_yaml(
            name="docia-redis",
            expr=f'count_over_time({{app="api"}}[5m]) > {REDIS_LAG_ALERT_THRESHOLD_PLACEHOLDER}',
        ),
        encoding="utf-8",
    )
    group = load_alert_rule_groups(tmp_path)[0]
    with pytest.raises(ValueError, match="redis_lag_alert_threshold"):
        render_alert_rule_group_yaml(group, redis_lag_alert_threshold=bad_threshold)


def test_render_alert_rule_group_yaml_fails_closed_on_unresolved_placeholder(
    tmp_path: Path,
) -> None:
    """`render_alert_rule_group_yaml` échoue si un placeholder `${DOCIA_...}` reste non résolu."""
    (tmp_path / "bad-ph.yaml").write_text(
        _valid_rule_group_yaml(
            name="docia-unknown-ph",
            expr='count_over_time({app="api"}[5m]) > ${DOCIA_UNKNOWN_THRESHOLD}',
        ),
        encoding="utf-8",
    )
    group = load_alert_rule_groups(tmp_path)[0]
    with pytest.raises(ValueError, match=r"Placeholder\(s\) non résolu\(s\)"):
        render_alert_rule_group_yaml(group, redis_lag_alert_threshold=150)


# 3. Configuration, `Pulumi.shared.yaml`, Guards & Validation URL/SSRF
# ---------------------------------------------------------------------------


def test_pulumi_shared_yaml_loads_and_validates_without_secrets_or_emails() -> None:
    """`Pulumi.shared.yaml` est valide, sans secret en clair et sans email."""
    yaml_path = _OBS_STACK_DIR / "Pulumi.shared.yaml"
    raw = yaml.safe_load(yaml_path.read_text(encoding="utf-8"))
    assert isinstance(raw, dict)
    if "encryptionsalt" in raw:
        assert isinstance(raw["encryptionsalt"], str)
        assert raw["encryptionsalt"].startswith("v1:")
    config_map = raw["config"]
    assert isinstance(config_map, dict)
    if "observability:webhook_url" in config_map:
        webhook_entry = config_map["observability:webhook_url"]
        assert isinstance(webhook_entry, dict)
        assert isinstance(webhook_entry.get("secure"), str) and webhook_entry["secure"].strip()
    assert not any("email" in str(k).lower() for k in config_map)

    stripped = {
        str(k).removeprefix("observability:"): v
        for k, v in config_map.items()
        if k != "observability:webhook_url"
    }
    cfg = load_observability_config(cast(pulumi.Config, _FakeConfig(stripped)))
    assert cfg.base_env == "shared"
    assert cfg.grafana_folder_title == "Document IA"
    assert cfg.grafana_folder_uid == "document-ia"
    assert cfg.rule_namespace == "document-ia"
    assert cfg.preconfigured_alert_products == (
        "Kubernetes",
        "PostgreSQL",
        "Redis",
        "Load Balancer",
    )
    assert cfg.webhook_type == "slack"
    assert cfg.webhook_send_resolved is True
    assert cfg.webhook_url is None
    assert cfg.redis_lag_alert_threshold == 150

    validate_observability_config(_shared_context(), cfg)


def test_load_observability_config_defaults_and_type_checks() -> None:
    """`load_observability_config` applique les défauts et rejette les types invalides."""
    cfg = load_observability_config(cast(pulumi.Config, _FakeConfig({})))
    assert cfg.base_env == "shared"
    assert cfg.webhook_type == "slack"
    assert cfg.webhook_send_resolved is True
    assert cfg.webhook_url is None
    assert cfg.redis_lag_alert_threshold == 150

    cfg_override = load_observability_config(
        cast(pulumi.Config, _FakeConfig({"redis_lag_alert_threshold": 300}))
    )
    assert cfg_override.redis_lag_alert_threshold == 300

    with pytest.raises(ValueError, match="liste de chaînes"):
        load_observability_config(
            cast(pulumi.Config, _FakeConfig({"preconfigured_alert_products": "Redis"}))
        )
    with pytest.raises(ValueError, match="de type str"):
        load_observability_config(
            cast(pulumi.Config, _FakeConfig({"preconfigured_alert_ids": [123]}))
        )


@pytest.mark.parametrize(
    ("env", "cfg", "error_fragment"),
    [
        ("staging", ObservabilityStackConfig(), "env='shared'"),
        ("prod", ObservabilityStackConfig(), "env='shared'"),
        ("sandbox", ObservabilityStackConfig(), "env='shared'"),
        ("shared", ObservabilityStackConfig(base_env="Shared"), "base_env invalide"),
        ("shared", ObservabilityStackConfig(grafana_folder_title="   "), "grafana_folder_title"),
        ("shared", ObservabilityStackConfig(grafana_folder_uid="BAD UID"), "grafana_folder_uid"),
        (
            "shared",
            ObservabilityStackConfig(grafana_loki_datasource_name="   "),
            "grafana_loki_datasource_name",
        ),
        ("shared", ObservabilityStackConfig(rule_namespace="bad/ns"), "rule_namespace"),
        ("shared", ObservabilityStackConfig(rule_namespace="foo..bar"), "rule_namespace"),
        ("shared", ObservabilityStackConfig(webhook_type="email"), "webhook_type invalide"),
        (
            "shared",
            ObservabilityStackConfig(webhook_send_resolved=cast(Any, "true")),
            "webhook_send_resolved",
        ),
        (
            "shared",
            ObservabilityStackConfig(preconfigured_alert_products=cast(Any, "Redis")),
            "pas une chaîne brute",
        ),
        (
            "shared",
            ObservabilityStackConfig(redis_lag_alert_threshold=0),
            "redis_lag_alert_threshold",
        ),
        (
            "shared",
            ObservabilityStackConfig(redis_lag_alert_threshold=-1),
            "redis_lag_alert_threshold",
        ),
        (
            "shared",
            ObservabilityStackConfig(redis_lag_alert_threshold=True),
            "redis_lag_alert_threshold",
        ),
        (
            "shared",
            ObservabilityStackConfig(redis_lag_alert_threshold=cast(Any, "150")),
            "redis_lag_alert_threshold",
        ),
    ],
)
def test_validate_observability_config_rejects_invalid_inputs(
    env: str,
    cfg: ObservabilityStackConfig,
    error_fragment: str,
) -> None:
    """`validate_observability_config` applique le singleton guard et rejette les erreurs."""
    with pytest.raises(ValueError, match=error_fragment):
        validate_observability_config(_shared_context(env=env), cfg)


def test_validate_grafana_runtime_auth_missing_or_empty(monkeypatch: pytest.MonkeyPatch) -> None:
    """`validate_grafana_runtime_auth` échoue fail-closed si l'en-tête est absent ou vide."""
    monkeypatch.delenv("GRAFANA_HTTP_HEADERS", raising=False)
    with pytest.raises(ValueError) as exc_missing:
        validate_grafana_runtime_auth()
    msg_missing = str(exc_missing.value)
    assert "GRAFANA_HTTP_HEADERS" in msg_missing
    assert "make preview stack=observability env=shared" in msg_missing
    assert "make up stack=observability env=shared" in msg_missing

    for empty_val in ("", "   ", "\t\n"):
        with pytest.raises(ValueError, match="GRAFANA_HTTP_HEADERS"):
            validate_grafana_runtime_auth(empty_val)


@pytest.mark.parametrize(
    ("raw_payload", "expected_fragment"),
    [
        ("{not-valid-json: sentinel-secret-token}", "JSON valide"),
        ("[]", "objet JSON"),
        ("12345", "objet JSON"),
        ("null", "objet JSON"),
        (json.dumps("sentinel-secret-token"), "objet JSON"),
        (json.dumps({}), "X-Auth-Token"),
        (json.dumps({"Authorization": "Bearer sentinel-secret-token"}), "X-Auth-Token"),
        (json.dumps({"X-Auth-Token": None}), "X-Auth-Token"),
        (json.dumps({"X-Auth-Token": 12345}), "X-Auth-Token"),
        (json.dumps({"X-Auth-Token": ["sentinel-secret-token"]}), "X-Auth-Token"),
        (json.dumps({"X-Auth-Token": ""}), "vide"),
        (json.dumps({"X-Auth-Token": "   "}), "vide"),
        (json.dumps({"X-Auth-Token": "sentinel-secret-token\r\nX-Injected: 1"}), "contrôle"),
        (json.dumps({"X-Auth-Token": "sentinel-secret-token\nnext"}), "contrôle"),
        (json.dumps({"X-Auth-Token": "sentinel-secret-token\x00null"}), "contrôle"),
        (json.dumps({"X-Auth-Token": "sentinel-secret-token\x7fdel"}), "contrôle"),
    ],
)
def test_validate_grafana_runtime_auth_rejects_invalid_payloads_without_leaking(
    raw_payload: str,
    expected_fragment: str,
) -> None:
    """`validate_grafana_runtime_auth` rejette tout payload invalide sans fuiter le secret."""
    with pytest.raises(ValueError) as exc_info:
        validate_grafana_runtime_auth(raw_payload)
    message = str(exc_info.value)
    assert expected_fragment in message
    assert "sentinel-secret-token" not in message


def test_validate_grafana_runtime_auth_accepts_valid_headers_from_arg_and_env(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """`validate_grafana_runtime_auth` accepte un JSON valide et ne retourne jamais le secret."""
    valid_payload = json.dumps({"X-Auth-Token": "valid-scw-iam-token"})
    assert validate_grafana_runtime_auth(valid_payload) is None

    monkeypatch.setenv("GRAFANA_HTTP_HEADERS", valid_payload)
    assert validate_grafana_runtime_auth() is None


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "http://chat.example.org/hooks/1",
        "https://user:pass@chat.example.org/hooks/1",
        "https://localhost/hooks/1",
        "https://webhook.localhost/hooks/1",
        "https://svc.local/hooks/1",
        "https://pg.internal/hooks/1",
        "https://metadata/latest",
        "https://127.0.0.1/hooks/1",
        "https://10.0.0.1/hooks/1",
        "https://172.16.0.10/hooks/1",
        "https://192.168.1.5/hooks/1",
        "https://169.254.169.254/latest/meta-data",
        "https://100.64.0.1/hooks/1",
        "https://224.0.0.1/hooks/1",
        "https://[::1]/hooks/1",
        "https://[::ffff:127.0.0.1]/hooks/1",
        "https://127.1/hook",
        "https://0177.0.0.1/hook",
        "https://0x7f.0.0.1/hook",
        "https://2130706433/hook",
        "https://chat.example.org:0/hook",
        "https://chat.example.org:99999/hook",
        "https://chat.example.org/hook with space",
        "https://chat.example.123/hook",
        "https://chat.example.org/hooks/1\ninjected: true",
    ],
)
def test_validate_webhook_url_blocks_ssrf_and_non_https(bad_url: str) -> None:
    """`validate_webhook_url` bloque HTTP, IPs privées/CGNAT/loopback/link-local et hôtes locaux."""
    with pytest.raises(ValueError) as exc_info:
        validate_webhook_url(bad_url)
    # Ne jamais exposer la valeur brute de l'URL webhook dans l'exception
    if bad_url:
        assert bad_url not in str(exc_info.value)


def test_validate_webhook_url_accepts_public_https() -> None:
    assert validate_webhook_url(_MOCK_WEBHOOK_URL) == _MOCK_WEBHOOK_URL


@pytest.mark.parametrize(
    "bad_endpoint",
    [
        "http://proj.alertmanager.cockpit.fr-par.scw.cloud",
        "https://evil.example.com/api/v1/alerts",
        "https://proj.alertmanager.cockpit.nl-ams.scw.cloud",
        "https://cockpit.fr-par.scw.cloud",
        "https://user:pass@proj.alertmanager.cockpit.fr-par.scw.cloud",
        "https://proj.alertmanager.cockpit.fr-par.scw.cloud:8443",
        "https://proj.alertmanager.cockpit.fr-par.scw.cloud?foo=bar",
        "https://proj.alertmanager.cockpit.fr-par.scw.cloud/../etc/passwd",
        "https://proj.alertmanager.cockpit.fr-par.scw.cloud/%2e%2e/etc/passwd",
        "https://proj.alertmanager.cockpit.fr-par.scw.cloud/%252e%252e/etc/passwd",
        "https://proj.alertmanager.cockpit.fr-par.scw.cloud/foo\\bar",
        "https://proj.alertmanager.cockpit.fr-par.scw.cloud:99999",
        "https://proj.dashboard.obs.nl-ams.scw.cloud",
        "https://obs.fr-par.scw.cloud",
    ],
)
def test_validate_cockpit_endpoint_url_enforces_strict_anti_ssrf(bad_endpoint: str) -> None:
    """`validate_cockpit_endpoint_url` impose HTTPS et suffixe `.cockpit.<region>.scw.cloud`."""
    with pytest.raises(ValueError):
        validate_cockpit_endpoint_url(bad_endpoint, "fr-par")


def test_validate_cockpit_endpoint_url_accepts_valid_scaleway_urls() -> None:
    obs_grafana = f"https://{_PROJECT_ID}.dashboard.obs.fr-par.scw.cloud"
    obs_am = f"https://{_PROJECT_ID}.alertmanager.obs.fr-par.scw.cloud"
    obs_logs = f"https://{_PROJECT_ID}.logs.obs.fr-par.scw.cloud"
    assert (
        validate_cockpit_endpoint_url(f"{_MOCK_ALERTMANAGER_URL}/", "fr-par")
        == _MOCK_ALERTMANAGER_URL
    )
    assert validate_cockpit_endpoint_url(_MOCK_LOKI_RULER_URL, "fr-par") == _MOCK_LOKI_RULER_URL
    assert validate_cockpit_endpoint_url(obs_grafana, "fr-par") == obs_grafana
    assert validate_cockpit_endpoint_url(obs_am, "fr-par") == obs_am
    assert validate_cockpit_endpoint_url(obs_logs, "fr-par") == obs_logs


# ---------------------------------------------------------------------------
# 4. Exécution complète `build_observability_stack` avec `DocumentIAMocks`
# ---------------------------------------------------------------------------


def test_build_observability_stack_without_webhook_provisions_all_resources() -> None:
    """Vérifie le graphe complet sans webhook (IAM SSO, Folder, Dashboard, AlertManager, Token)."""
    mocks = DocumentIAMocks()
    ctx = _shared_context()
    cfg = ObservabilityStackConfig()

    async def _scenario() -> None:
        base_out = pulumi.Output.from_input(_mock_base_output())
        resources = build_observability_stack(
            ctx,
            cfg,
            base_out,
            grafana_http_headers=_MOCK_GRAFANA_HTTP_HEADERS,
        )

        exported = get_exported_outputs()
        assert STACK_DATA_KEY in exported
        assert STACK_SECRETS_KEY not in exported

        stack_data_output = pulumi.Output.from_input(exported[STACK_DATA_KEY])
        assert await is_output_secret(stack_data_output) is False
        resolved_data = await resolve_output(stack_data_output)

        # 1. Provider Grafana IAM SSO (auth="anonymous", 0 httpHeaders dans le state — SEC-08)
        providers = mocks.resources_by_type("pulumi:providers:grafana")
        assert len(providers) == 1
        assert providers[0].name == "grafana-provider-documentia-shared"
        prov_inputs = providers[0].inputs
        assert prov_inputs["url"] == f"https://{_PROJECT_ID}.dashboard.obs.fr-par.scw.cloud"
        assert is_rpc_secret(prov_inputs["auth"]) is True
        assert unwrap_rpc_secret(prov_inputs["auth"]) == "anonymous"
        assert "httpHeaders" not in prov_inputs
        assert "http_headers" not in prov_inputs
        assert _MOCK_SCW_SECRET not in json.dumps(prov_inputs, default=str)
        assert prov_inputs["storeDashboardSha256"] == "true"
        assert prov_inputs["retries"] == "3"
        assert prov_inputs["retryWait"] == "2"

        # 2. Résolution dynamique des datasources Loki et Metrics (`<name> - <region>`)
        ds_calls = mocks.calls_by_token("grafana:oss/getDataSource:getDataSource")
        assert len(ds_calls) == 2
        assert {call.args["name"] for call in ds_calls} == {
            "logs-documentia-shared - fr-par",
            "metrics-documentia-shared - fr-par",
        }

        # 3. Folder & Dashboards Grafana (protect=False, UID datasource injecté)
        folders = mocks.resources_by_type("grafana:oss/folder:Folder")
        assert len(folders) == 1
        assert folders[0].inputs["title"] == "Document IA"
        assert folders[0].inputs["uid"] == "document-ia"
        assert getattr(resources["grafana_folder"], "_protect", None) is False

        dashboards = mocks.resources_by_type("grafana:oss/dashboard:Dashboard")
        assert sorted(d.name for d in dashboards) == [
            "dashboard-docia-api-monitoring",
            "dashboard-docia-cockpit-logs-overview",
            "dashboard-docia-cronjobs-monitoring",
            "dashboard-docia-k8s-resources-autoscaling",
            "dashboard-docia-platform-status",
            "dashboard-docia-worker-monitoring",
        ]
        for idx, dash in enumerate(dashboards):
            assert dash.inputs["folder"] == "document-ia"
            assert dash.inputs["overwrite"] is True
            config_json = json.loads(dash.inputs["configJson"])
            assert LOKI_DATASOURCE_UID_PLACEHOLDER not in dash.inputs["configJson"]
            assert METRICS_DATASOURCE_UID_PLACEHOLDER not in dash.inputs["configJson"]
            first_data_panel = next(
                panel for panel in config_json["panels"] if panel.get("type") != "row"
            )
            assert first_data_panel["datasource"]["uid"] in {
                "mock-ds-uid-logs-documentia-shared - fr-par",
                "mock-ds-uid-metrics-documentia-shared - fr-par",
            }
            assert getattr(resources["dashboards"][idx], "_protect", None) is False

        # 4. AlertManager Scaleway : 0 email (`contactPoints=[]`), 4 produits filtrés & triés
        am_list = mocks.resources_by_type("scaleway:observability/alertManager:AlertManager")
        assert len(am_list) == 1
        am_inputs = am_list[0].inputs
        assert am_inputs["projectId"] == _PROJECT_ID
        assert am_inputs["region"] == "fr-par"
        assert am_inputs["contactPoints"] == []
        assert am_inputs["preconfiguredAlertIds"] == [
            "rule-k8s-node-cpu",
            "rule-lb-5xx",
            "rule-pg-disk-full",
            "rule-redis-mem-high",
        ]
        assert getattr(resources["alert_manager"], "_protect", None) is False

        # 5. Token Cockpit scopé dédié (9 scopes explicites, protect=False)
        tokens = mocks.resources_by_type("scaleway:observability/token:Token")
        assert len(tokens) == 1
        assert tokens[0].name == "cockpit-rules-documentia-shared"
        assert tokens[0].inputs["scopes"] == {
            "writeLogs": False,
            "queryLogs": False,
            "writeMetrics": False,
            "queryMetrics": False,
            "writeTraces": False,
            "queryTraces": False,
            "setupLogsRules": True,
            "setupMetricsRules": True,
            "setupAlerts": True,
        }
        assert getattr(resources["cockpit_rules_token"], "_protect", None) is False

        # 6. Aucun Webhook sans config, mais les RuleGroups réels du dépôt sont provisionnés
        assert resources["alertmanager_webhook"] is None
        expected_rule_group_names = [
            "loki-rule-group-document-ia-api-alerts",
            "loki-rule-group-document-ia-cronjobs-alerts",
            "loki-rule-group-document-ia-redis-pipeline-alerts",
            "loki-rule-group-document-ia-worker-alerts",
        ]
        assert len(resources["rule_groups"]) == 4
        for rg in resources["rule_groups"]:
            await resolve_output(rg.id)
            assert getattr(rg, "_protect", None) is False
        assert [getattr(rg, "_name", "") for rg in resources["rule_groups"]] == (
            expected_rule_group_names
        )
        expected_metrics_rule_group_names = [
            "metrics-rule-group-document-ia-k8s-pod-alerts",
        ]
        assert len(resources["metrics_rule_groups"]) == 1
        for mrg in resources["metrics_rule_groups"]:
            await resolve_output(mrg.id)
            assert getattr(mrg, "_protect", None) is False
        assert [getattr(mrg, "_name", "") for mrg in resources["metrics_rule_groups"]] == (
            expected_metrics_rule_group_names
        )
        dynamic_resources = mocks.resources_by_type("pulumi-python:dynamic:Resource")
        assert sorted(r.name for r in dynamic_resources) == sorted(
            expected_rule_group_names + expected_metrics_rule_group_names
        )
        k8s_mrg = next(
            r
            for r in dynamic_resources
            if r.name == "metrics-rule-group-document-ia-k8s-pod-alerts"
        )
        assert k8s_mrg.inputs["ruler_type"] == "metrics"
        assert k8s_mrg.inputs["ruler_base_url"] == "https://metrics.cockpit.fr-par.scw.cloud"
        assert "DocumentIAPodOOMKilled" in k8s_mrg.inputs["canonical_yaml"]
        assert "DocumentIAPodCrashLoopBackOff" in k8s_mrg.inputs["canonical_yaml"]
        assert "DocumentIAPodFrequentRestarts" in k8s_mrg.inputs["canonical_yaml"]
        metrics_source_calls = [
            call
            for call in mocks.calls_by_token("scaleway:observability/getSources:getSources")
            if call.args.get("type") == "metrics"
        ]
        assert len(metrics_source_calls) == 1
        redis_rg = next(
            r
            for r in dynamic_resources
            if r.name == "loki-rule-group-document-ia-redis-pipeline-alerts"
        )
        assert REDIS_LAG_ALERT_THRESHOLD_PLACEHOLDER not in redis_rg.inputs["canonical_yaml"]
        assert "> 150" in redis_rg.inputs["canonical_yaml"]

        # 7. Contrat ObservabilityStackOutput exact (5 clés, 100 % non sensible)
        expected_keys = set(ObservabilityStackOutput.__annotations__)
        assert len(expected_keys) == 5
        assert set(resolved_data.keys()) == expected_keys
        assert resolved_data == {
            "grafana_url": f"https://{_PROJECT_ID}.dashboard.obs.fr-par.scw.cloud",
            "grafana_folder_uid": "document-ia",
            "dashboard_uids": [
                "docia-api-monitoring",
                "docia-cockpit-logs-overview",
                "docia-cronjobs-monitoring",
                "docia-k8s-resources-autoscaling",
                "docia-platform-status",
                "docia-worker-monitoring",
            ],
            "alert_manager_enabled": True,
            "alert_manager_webhook_configured": False,
        }

        serialized = json.dumps(resolved_data)
        assert _MOCK_SCW_SECRET not in serialized
        assert "mock-cockpit-token" not in serialized

    run_with_pulumi_mocks(mocks, _scenario, project="observability", stack="shared")


@pytest.mark.parametrize("webhook_type", ["slack", "generic"])
def test_build_observability_stack_with_webhook_and_rule_groups(
    tmp_path: Path,
    webhook_type: str,
) -> None:
    """Vérifie le provisioning du webhook (`slack`/`generic`) et des règles Loki YAML sans fuite."""
    alerts_dir = tmp_path / "alerts"
    alerts_dir.mkdir()
    (alerts_dir / "20-workers.yaml").write_text(
        _valid_rule_group_yaml(name="docia-workers"), encoding="utf-8"
    )
    (alerts_dir / "10-api.yaml").write_text(
        _valid_rule_group_yaml(name="docia-api"), encoding="utf-8"
    )

    mocks = DocumentIAMocks()
    ctx = _shared_context()

    async def _scenario() -> None:
        cfg = ObservabilityStackConfig(
            webhook_type=webhook_type,
            webhook_url=pulumi.Output.secret(_MOCK_WEBHOOK_URL),
            webhook_send_resolved=True,
            preconfigured_alert_ids=("rule-custom-extra",),
            preconfigured_alert_exclude_names=("RedisMemoryUsageHigh",),
        )
        base_out = pulumi.Output.from_input(_mock_base_output())
        resources = build_observability_stack(
            ctx,
            cfg,
            base_out,
            grafana_http_headers=_MOCK_GRAFANA_HTTP_HEADERS,
            alerts_dir=alerts_dir,
        )

        exported = get_exported_outputs()
        stack_data_output = pulumi.Output.from_input(exported[STACK_DATA_KEY])
        assert await is_output_secret(stack_data_output) is False
        resolved_data = await resolve_output(stack_data_output)

        assert resolved_data["alert_manager_webhook_configured"] is True
        assert resolved_data["alert_manager_enabled"] is True
        assert _MOCK_WEBHOOK_URL not in json.dumps(resolved_data)
        assert _MOCK_SCW_SECRET not in json.dumps(resolved_data)

        # AlertManager : exclusion appliquée + ID explicite fusionné & trié
        am_list = mocks.resources_by_type("scaleway:observability/alertManager:AlertManager")
        assert am_list[0].inputs["preconfiguredAlertIds"] == [
            "rule-custom-extra",
            "rule-k8s-node-cpu",
            "rule-lb-5xx",
            "rule-pg-disk-full",
        ]

        # Attendre la résolution complète des ressources dynamiques avant inspection
        assert resources["alertmanager_webhook"] is not None
        await resolve_output(resources["alertmanager_webhook"].id)
        for rg in resources["rule_groups"]:
            await resolve_output(rg.id)
        for mrg in resources["metrics_rule_groups"]:
            await resolve_output(mrg.id)

        # Ressources dynamiques : 1 Webhook + 2 Loki RuleGroups + 1 Metrics RuleGroup
        dynamic_resources = mocks.resources_by_type("pulumi-python:dynamic:Resource")
        assert len(dynamic_resources) == 4
        metrics_registered = [
            r.name for r in dynamic_resources if r.name.startswith("metrics-rule-group-")
        ]
        assert metrics_registered == ["metrics-rule-group-document-ia-k8s-pod-alerts"]

        webhook_res = mocks.find_resource("alertmanager-webhook-documentia-shared")
        assert webhook_res is not None
        assert webhook_res.inputs["webhook_type"] == webhook_type
        assert webhook_res.inputs["alert_manager_url"] == _MOCK_ALERTMANAGER_URL
        assert getattr(resources["alertmanager_webhook"], "_protect", None) is False

        instantiated_names = [getattr(rg, "_name", "") for rg in resources["rule_groups"]]
        assert instantiated_names == ["loki-rule-group-docia-api", "loki-rule-group-docia-workers"]
        registered_names = sorted(
            r.name for r in dynamic_resources if r.name.startswith("loki-rule-group-")
        )
        assert registered_names == ["loki-rule-group-docia-api", "loki-rule-group-docia-workers"]
        for rg in resources["rule_groups"]:
            assert getattr(rg, "_protect", None) is False

    run_with_pulumi_mocks(mocks, _scenario, project="observability", stack="shared")


def test_build_observability_stack_fails_fast_on_unknown_preconfigured_product() -> None:
    """Lève `ValueError` explicite si un produit demandé ne matche aucune alerte Scaleway."""
    mocks = DocumentIAMocks()
    ctx = _shared_context()
    cfg = ObservabilityStackConfig(preconfigured_alert_products=("Kubernetes", "UnknownService"))

    def _scenario() -> None:
        build_observability_stack(
            ctx,
            cfg,
            pulumi.Output.from_input(_mock_base_output()),
            grafana_http_headers=_MOCK_GRAFANA_HTTP_HEADERS,
        )

    with pytest.raises(ValueError, match="UnknownService"):
        run_with_pulumi_mocks(mocks, _scenario, project="observability", stack="shared")


def test_build_observability_stack_fails_fast_when_loki_source_missing() -> None:
    """Lève `ValueError` explicite si `logs-documentia-shared` est absent de `getSources`."""

    def _missing_loki_sources(args: pulumi.runtime.MockCallArgs) -> dict[str, Any]:
        if args.args.get("type") == "metrics":
            return {
                "id": "fr-par/sources",
                "region": "fr-par",
                "sources": [
                    {
                        "id": "fr-par/src-metrics-documentia-shared-id",
                        "name": "metrics-documentia-shared",
                        "type": "metrics",
                        "origin": "custom",
                        "projectId": _PROJECT_ID,
                        "region": "fr-par",
                        "retentionDays": 30,
                        "synchronizedWithGrafana": True,
                        "url": "https://metrics.cockpit.fr-par.scw.cloud",
                        "pushUrl": "https://metrics.cockpit.fr-par.scw.cloud/api/v1/push",
                        "srn": f"scw:cockpit:fr-par:project:{_PROJECT_ID}:source:metrics",
                        "createdAt": "2026-01-01T00:00:00Z",
                        "updatedAt": "2026-01-01T00:00:00Z",
                    }
                ],
            }
        return {
            "id": "fr-par/sources",
            "region": "fr-par",
            "sources": [],
        }

    mocks = DocumentIAMocks(
        call_handlers={"scaleway:observability/getSources:getSources": _missing_loki_sources}
    )
    ctx = _shared_context()
    cfg = ObservabilityStackConfig()

    def _scenario() -> None:
        build_observability_stack(
            ctx,
            cfg,
            pulumi.Output.from_input(_mock_base_output()),
            grafana_http_headers=_MOCK_GRAFANA_HTTP_HEADERS,
        )

    with pytest.raises(ValueError, match="Source Cockpit Loki"):
        run_with_pulumi_mocks(mocks, _scenario, project="observability", stack="shared")


@pytest.mark.parametrize(
    ("grafana_url", "loki_url", "error_fragment"),
    [
        ("", None, "cockpit_grafana_url"),
        ("http://insecure.example.com", None, "HTTPS strict"),
        ("https://evil.example.com", None, "anti-SSRF"),
        ("https://proj.dashboard.obs.nl-ams.scw.cloud", None, "anti-SSRF"),
        (None, "", "cockpit_loki_url"),
        (None, "http://logs.cockpit.fr-par.scw.cloud/loki/api/v1/push", "HTTPS strict"),
        (None, "https://evil.example.com/loki/api/v1/push", "anti-SSRF"),
    ],
)
def test_build_observability_stack_rejects_invalid_base_urls(
    grafana_url: str | None,
    loki_url: str | None,
    error_fragment: str,
) -> None:
    """Rejette toute URL Grafana ou Loki absente ou non-HTTPS venant de `stacks/base`."""
    mocks = DocumentIAMocks()
    ctx = _shared_context()
    cfg = ObservabilityStackConfig()

    def _scenario() -> None:
        build_observability_stack(
            ctx,
            cfg,
            pulumi.Output.from_input(_mock_base_output(grafana_url=grafana_url, loki_url=loki_url)),
            grafana_http_headers=_MOCK_GRAFANA_HTTP_HEADERS,
        )

    with pytest.raises(ValueError, match=error_fragment):
        run_with_pulumi_mocks(mocks, _scenario, project="observability", stack="shared")


def test_select_preconfigured_alert_ids_matches_product_family_case_insensitively() -> None:
    """`select_preconfigured_alert_ids` matche `product_name` et `product_family` sans casse."""

    class _FakeAlert:
        def __init__(self, rule_id: str, name: str, product: str, family: str) -> None:
            self.preconfigured_rule_id = rule_id
            self.name = name
            self.display_name = name
            self.product_name = product
            self.product_family = family

    alerts = [
        _FakeAlert("id-2", "RedisMem", "Redis", "Managed Databases"),
        _FakeAlert("id-1", "PgDisk", "PostgreSQL", "Managed Databases"),
    ]
    selected = select_preconfigured_alert_ids(
        cast(Any, alerts),
        products=("managed databases",),
    )
    assert selected == ["id-1", "id-2"]


def test_get_observability_stack_output_reads_shared_stack_reference() -> None:
    """`get_observability_stack_output()` lit `organization/observability/shared` par défaut."""
    expected: ObservabilityStackOutput = {
        "grafana_url": f"https://{_PROJECT_ID}.dashboard.obs.fr-par.scw.cloud",
        "grafana_folder_uid": "document-ia",
        "dashboard_uids": [
            "docia-api-monitoring",
            "docia-cockpit-logs-overview",
            "docia-cronjobs-monitoring",
            "docia-k8s-resources-autoscaling",
            "docia-platform-status",
            "docia-worker-monitoring",
        ],
        "alert_manager_enabled": True,
        "alert_manager_webhook_configured": False,
    }
    mocks = DocumentIAMocks(stack_outputs={"organization/observability/shared": expected})

    async def _scenario() -> None:
        resolved = await resolve_output(get_observability_stack_output())
        assert resolved == expected

    run_with_pulumi_mocks(mocks, _scenario, project="apps", stack="staging")


def test_build_observability_stack_injects_custom_redis_lag_alert_threshold() -> None:
    """`ObservabilityStackConfig(redis_lag_alert_threshold=300)` propage `300` à Loki et Grafana."""
    mocks = DocumentIAMocks()
    ctx = _shared_context()
    cfg = ObservabilityStackConfig(redis_lag_alert_threshold=300)

    async def _scenario() -> None:
        resources = build_observability_stack(
            ctx,
            cfg,
            pulumi.Output.from_input(_mock_base_output()),
            grafana_http_headers=_MOCK_GRAFANA_HTTP_HEADERS,
        )
        for dash in resources["dashboards"]:
            await resolve_output(dash.config_json)
        for rg in resources["rule_groups"]:
            await resolve_output(rg.id)

        dynamic_resources = mocks.resources_by_type("pulumi-python:dynamic:Resource")
        redis_rg = next(
            r
            for r in dynamic_resources
            if r.name == "loki-rule-group-document-ia-redis-pipeline-alerts"
        )
        canonical_yaml = redis_rg.inputs["canonical_yaml"]
        assert REDIS_LAG_ALERT_THRESHOLD_PLACEHOLDER not in canonical_yaml
        assert "> 300" in canonical_yaml
        assert "> 150" not in canonical_yaml

        dash_resources = mocks.resources_by_type("grafana:oss/dashboard:Dashboard")
        platform_dash = next(
            d for d in dash_resources if d.name == "dashboard-docia-platform-status"
        )
        parsed_dash = json.loads(platform_dash.inputs["configJson"])
        panel_3 = next(p for p in parsed_dash["panels"] if p["id"] == 3)
        red_step = panel_3["fieldConfig"]["defaults"]["thresholds"]["steps"][2]
        assert red_step["value"] == 300
        assert type(red_step["value"]) is int
        assert "> 300" in panel_3["description"]

    run_with_pulumi_mocks(mocks, _scenario, project="observability", stack="shared")


# ---------------------------------------------------------------------------
# 5. Tests unitaires directs des providers dynamiques (`cockpit_api.py`)
# ---------------------------------------------------------------------------


def test_dynamic_providers_serialize_and_deserialize_cleanly_with_dill() -> None:
    """Les `ResourceProvider` dynamiques se sérialisent/désérialisent via `dill` (Py 3.14)."""
    for provider in (
        CockpitAlertmanagerConfigProvider(retry_base_delay=0.0),
        CockpitRuleGroupProvider(retry_base_delay=0.0),
    ):
        encoded = pulumi_dynamic_internal.serialize_provider(provider)
        restored = dill.loads(base64.b64decode(encoded))
        assert type(restored).__name__ == type(provider).__name__


@pytest.mark.parametrize("webhook_type", ["slack", "generic"])
def test_render_alertmanager_webhook_yaml_produces_valid_zero_email_yaml(webhook_type: str) -> None:
    """Le YAML Mimir Alertmanager généré est valide, 100 % webhook et sans `email_configs`."""
    raw = render_alertmanager_webhook_yaml(
        webhook_url=_MOCK_WEBHOOK_URL,
        webhook_type=webhook_type,
        send_resolved=True,
    )
    outer = yaml.safe_load(raw)
    assert isinstance(outer, dict)
    assert "alertmanager_config" in outer

    inner = yaml.safe_load(outer["alertmanager_config"])
    assert inner["route"]["receiver"] == "document-ia-webhook"
    routes = inner["route"]["routes"]
    assert len(routes) == 2
    assert routes[0]["matchers"] == ['component="cronjobs"']
    assert routes[0]["receiver"] == "document-ia-webhook-no-resolved"
    assert routes[0]["group_by"] == ["alertname", "env", "task_name", "service"]
    assert routes[0]["group_wait"] == "10s"
    assert routes[0]["group_interval"] == "1m"
    assert routes[0]["repeat_interval"] == "4h"
    assert routes[1]["matchers"] == ['send_resolved="false"']
    assert routes[1]["receiver"] == "document-ia-webhook-no-resolved"
    assert routes[1]["group_by"] == ["alertname", "env", "severity"]
    assert routes[1]["group_wait"] == "30s"
    assert routes[1]["group_interval"] == "5m"
    assert routes[1]["repeat_interval"] == "4h"

    receivers = {r["name"]: r for r in inner["receivers"]}
    assert list(receivers.keys()) == [
        "document-ia-webhook",
        "document-ia-webhook-no-resolved",
    ]
    for receiver_name, expected_resolved in (
        ("document-ia-webhook", True),
        ("document-ia-webhook-no-resolved", False),
    ):
        receiver = receivers[receiver_name]
        assert "email_configs" not in receiver
        if webhook_type == "slack":
            assert receiver["slack_configs"][0]["api_url"] == _MOCK_WEBHOOK_URL
            assert receiver["slack_configs"][0]["send_resolved"] is expected_resolved
        else:
            assert receiver["webhook_configs"][0]["url"] == _MOCK_WEBHOOK_URL
            assert receiver["webhook_configs"][0]["send_resolved"] is expected_resolved


@pytest.mark.parametrize("webhook_type", ["slack", "generic"])
def test_render_alertmanager_webhook_yaml_send_resolved_false_applies_to_both_receivers(
    webhook_type: str,
) -> None:
    """Avec `send_resolved=False`, les deux receivers désactivent `send_resolved`."""
    raw = render_alertmanager_webhook_yaml(
        webhook_url=_MOCK_WEBHOOK_URL,
        webhook_type=webhook_type,
        send_resolved=False,
    )
    outer = yaml.safe_load(raw)
    inner = yaml.safe_load(outer["alertmanager_config"])
    receivers = {r["name"]: r for r in inner["receivers"]}
    assert list(receivers.keys()) == [
        "document-ia-webhook",
        "document-ia-webhook-no-resolved",
    ]
    for receiver in receivers.values():
        if webhook_type == "slack":
            assert receiver["slack_configs"][0]["send_resolved"] is False
        else:
            assert receiver["webhook_configs"][0]["send_resolved"] is False


def test_alertmanager_provider_full_crud_diff_and_404_delete() -> None:
    """Teste create/diff/update/read/delete (404 inclus) de `CockpitAlertmanagerConfigProvider`."""
    provider = CockpitAlertmanagerConfigProvider(retry_base_delay=0.0)
    calls: list[tuple[str, str, dict[str, str], str]] = []
    stored_body = {"yaml": ""}

    class _FakeOpener:
        def open(self, req: urllib.request.Request, timeout: int = 15) -> _FakeHTTPResponse:
            method = req.get_method()
            body = req.data.decode("utf-8") if isinstance(req.data, bytes) else ""
            headers = {k.lower(): v for k, v in req.header_items()}
            calls.append((method, req.full_url, headers, body))
            if method == "POST":
                stored_body["yaml"] = body
                return _FakeHTTPResponse(status=202, body="")
            if method == "GET":
                if not stored_body["yaml"]:
                    raise urllib.error.HTTPError(
                        req.full_url, 404, "Not Found", cast(Any, {}), io.BytesIO(b"not found")
                    )
                return _FakeHTTPResponse(status=200, body=stored_body["yaml"])
            if method == "DELETE":
                if not stored_body["yaml"]:
                    raise urllib.error.HTTPError(
                        req.full_url, 404, "Not Found", cast(Any, {}), io.BytesIO(b"not found")
                    )
                stored_body["yaml"] = ""
                return _FakeHTTPResponse(status=200, body="")
            raise AssertionError(f"Méthode inattendue : {method}")

    base_props = {
        "alert_manager_url": _MOCK_ALERTMANAGER_URL,
        "region": "fr-par",
        "token": "tok-secret-123",
        "webhook_url": _MOCK_WEBHOOK_URL,
        "webhook_type": "slack",
        "send_resolved": True,
    }

    with patch("urllib.request.build_opener", return_value=_FakeOpener()):
        # Create
        created = provider.create(base_props)
        assert created.outs is not None
        assert created.id == "alertmanager-config:fr-par"
        assert "webhook_url" not in created.outs
        assert created.outs["webhook_type"] == "slack"
        assert calls[-1][0] == "POST"
        assert calls[-1][1] == f"{_MOCK_ALERTMANAGER_URL}/api/v1/alerts"
        assert calls[-1][2]["x-token"] == "tok-secret-123"
        assert calls[-1][2]["content-type"] == "application/yaml"

        # Diff sans changement -> 0 diff
        no_diff = provider.diff(created.id, created.outs, base_props)
        assert no_diff.changes is False
        assert no_diff.replaces == []

        # Diff avec changement de webhook_url -> changes=True sans fuite
        changed_url_props = {**base_props, "webhook_url": "https://chat.example.org/hooks/new"}
        url_diff = provider.diff(created.id, created.outs, changed_url_props)
        assert url_diff.changes is True
        assert url_diff.replaces == []

        # Diff avec changement d'endpoint -> replace
        changed_endpoint = {
            **base_props,
            "alert_manager_url": "https://other.alertmanager.cockpit.fr-par.scw.cloud",
        }
        ep_diff = provider.diff(created.id, created.outs, changed_endpoint)
        assert ep_diff.changes is True
        assert ep_diff.replaces == ["alert_manager_url"]

        # Update vers generic
        updated_props = {**base_props, "webhook_type": "generic", "send_resolved": False}
        updated = provider.update(created.id, created.outs, updated_props)
        assert updated.outs is not None
        assert updated.outs["webhook_type"] == "generic"
        assert updated.outs["config_sha256"] != created.outs["config_sha256"]
        assert "webhook_url" not in updated.outs

        # Read 200 -> SHA-256 identique
        read_res = provider.read(created.id, updated.outs)
        assert read_res.outs is not None
        assert read_res.id == created.id
        assert read_res.outs["config_sha256"] == updated.outs["config_sha256"]

        # Delete 200 + second Delete tolère 404 + Read 404 -> id=""
        provider.delete(created.id, updated.outs)
        provider.delete(created.id, updated.outs)
        read_deleted = provider.read(created.id, updated.outs)
        assert read_deleted.id == ""
        assert read_deleted.outs == {}


def test_alertmanager_provider_masks_secrets_and_retries_on_5xx() -> None:
    """Masque `token` et `webhook_url` en cas d'erreur HTTP et réessaie sur 503."""
    provider = CockpitAlertmanagerConfigProvider(retry_base_delay=0.0)
    secret_token = "tok-ultra-secret-value"
    secret_webhook = "https://chat.example.org/hooks/super-secret-path"
    attempts = {"count": 0}

    class _FlakyThenFailOpener:
        def open(self, req: urllib.request.Request, timeout: int = 15) -> _FakeHTTPResponse:
            attempts["count"] += 1
            leaked_body = f"upstream rejected {secret_token} for {secret_webhook}".encode()
            raise urllib.error.HTTPError(
                req.full_url,
                503,
                "Service Unavailable",
                cast(Any, {}),
                io.BytesIO(leaked_body),
            )

    props = {
        "alert_manager_url": _MOCK_ALERTMANAGER_URL,
        "region": "fr-par",
        "token": secret_token,
        "webhook_url": secret_webhook,
        "webhook_type": "slack",
        "send_resolved": True,
    }

    with (
        patch("urllib.request.build_opener", return_value=_FlakyThenFailOpener()),
        pytest.raises(RuntimeError, match="HTTP 503") as exc_info,
    ):
        provider.create(props)

    assert attempts["count"] == 3
    err_msg = str(exc_info.value)
    assert secret_token not in err_msg
    assert secret_webhook not in err_msg
    assert "[REDACTED]" in err_msg


def test_alertmanager_provider_rejects_ssrf_urls() -> None:
    """`CockpitAlertmanagerConfigProvider` bloque SSRF sur `alert_manager_url` et `webhook_url`."""
    provider = CockpitAlertmanagerConfigProvider(retry_base_delay=0.0)
    with pytest.raises(ValueError, match="anti-SSRF"):
        provider.create(
            {
                "alert_manager_url": "https://attacker.example.com",
                "region": "fr-par",
                "token": "tok",
                "webhook_url": _MOCK_WEBHOOK_URL,
                "webhook_type": "slack",
                "send_resolved": True,
            }
        )
    with pytest.raises(ValueError, match="anti-SSRF"):
        provider.create(
            {
                "alert_manager_url": _MOCK_ALERTMANAGER_URL,
                "region": "fr-par",
                "token": "tok",
                "webhook_url": "https://169.254.169.254/latest/meta-data",
                "webhook_type": "slack",
                "send_resolved": True,
            }
        )


def test_rule_group_provider_full_crud_diff_ssrf_and_secret_masking() -> None:
    """Teste CRUD/diff (404 inclus), SSRF et masquage de `CockpitRuleGroupProvider`."""
    provider = CockpitRuleGroupProvider(retry_base_delay=0.0)
    calls: list[tuple[str, str, dict[str, str], str]] = []
    stored_rules: dict[str, str] = {}

    class _FakeRulerOpener:
        def open(self, req: urllib.request.Request, timeout: int = 15) -> _FakeHTTPResponse:
            method = req.get_method()
            body = req.data.decode("utf-8") if isinstance(req.data, bytes) else ""
            headers = {k.lower(): v for k, v in req.header_items()}
            calls.append((method, req.full_url, headers, body))
            if method == "POST":
                stored_rules["docia-api"] = body
                return _FakeHTTPResponse(status=202, body="")
            if method == "GET":
                if "docia-api" not in stored_rules:
                    raise urllib.error.HTTPError(
                        req.full_url, 404, "Not Found", cast(Any, {}), io.BytesIO(b"not found")
                    )
                return _FakeHTTPResponse(status=200, body=stored_rules["docia-api"])
            if method == "DELETE":
                if "docia-api" not in stored_rules:
                    raise urllib.error.HTTPError(
                        req.full_url, 404, "Not Found", cast(Any, {}), io.BytesIO(b"not found")
                    )
                stored_rules.pop("docia-api")
                return _FakeHTTPResponse(status=202, body="")
            raise AssertionError(f"Méthode inattendue : {method}")

    yaml_v1 = _valid_rule_group_yaml(name="docia-api", summary="V1")
    yaml_v2 = _valid_rule_group_yaml(name="docia-api", summary="V2")
    base_props = {
        "ruler_base_url": _MOCK_LOKI_RULER_URL,
        "region": "fr-par",
        "namespace": "document-ia",
        "group_name": "docia-api",
        "canonical_yaml": yaml_v1,
        "token": "tok-ruler-secret",
    }

    with patch("urllib.request.build_opener", return_value=_FakeRulerOpener()):
        created = provider.create(base_props)
        assert created.outs is not None
        assert created.id == "loki-rule-group:fr-par:document-ia/docia-api"
        assert calls[-1][0] == "POST"
        assert calls[-1][1] == f"{_MOCK_LOKI_RULER_URL}/loki/api/v1/rules/document-ia"
        assert calls[-1][2]["x-token"] == "tok-ruler-secret"

        # 0 diff
        assert provider.diff(created.id, created.outs, base_props).changes is False

        # Contenu YAML modifié -> update sans replace
        content_diff = provider.diff(
            created.id, created.outs, {**base_props, "canonical_yaml": yaml_v2}
        )
        assert content_diff.changes is True
        assert content_diff.replaces == []

        # Changement de namespace ou group_name -> replace
        ns_diff = provider.diff(created.id, created.outs, {**base_props, "namespace": "other-ns"})
        assert ns_diff.changes is True
        assert ns_diff.replaces == ["namespace"]

        # Update
        updated = provider.update(
            created.id, created.outs, {**base_props, "canonical_yaml": yaml_v2}
        )
        assert updated.outs is not None
        assert updated.outs["content_sha256"] != created.outs["content_sha256"]

        # Read 200
        read_res = provider.read(created.id, updated.outs)
        assert read_res.outs is not None
        assert read_res.id == created.id
        assert read_res.outs["content_sha256"] == updated.outs["content_sha256"]
        assert calls[-1][1] == f"{_MOCK_LOKI_RULER_URL}/loki/api/v1/rules/document-ia/docia-api"

        # Delete 202 + second Delete tolère 404 + Read 404
        provider.delete(created.id, updated.outs)
        provider.delete(created.id, updated.outs)
        read_deleted = provider.read(created.id, updated.outs)
        assert read_deleted.id == ""
        assert read_deleted.outs == {}

    # Anti-SSRF
    with pytest.raises(ValueError, match="anti-SSRF"):
        provider.create({**base_props, "ruler_base_url": "https://evil.example.com"})

    # Masquage du token sur erreur HTTP
    class _FailOpener:
        def open(self, req: urllib.request.Request, timeout: int = 15) -> _FakeHTTPResponse:
            raise urllib.error.HTTPError(
                req.full_url,
                403,
                "Forbidden",
                cast(Any, {}),
                io.BytesIO(b"invalid token tok-ruler-secret"),
            )

    with (
        patch("urllib.request.build_opener", return_value=_FailOpener()),
        pytest.raises(RuntimeError, match="HTTP 403") as exc_info,
    ):
        provider.create(base_props)
    assert "tok-ruler-secret" not in str(exc_info.value)
    assert "[REDACTED]" in str(exc_info.value)


def test_build_observability_stack_rejects_invalid_webhook_url_fail_fast() -> None:
    """Rejette une URL webhook HTTP ou privée dès l'exécution de `build_observability_stack`."""
    mocks = DocumentIAMocks()
    ctx = _shared_context()

    def _scenario() -> None:
        cfg = ObservabilityStackConfig(
            webhook_url=pulumi.Output.secret("http://127.0.0.1/hook"),
        )
        build_observability_stack(
            ctx,
            cfg,
            pulumi.Output.from_input(_mock_base_output()),
            grafana_http_headers=_MOCK_GRAFANA_HTTP_HEADERS,
        )

    with pytest.raises(ValueError, match="HTTPS"):
        run_with_pulumi_mocks(mocks, _scenario, project="observability", stack="shared")


def test_load_alert_rule_groups_rejects_non_str_labels_and_annotations(tmp_path: Path) -> None:
    """Rejette les clés/valeurs non-str ou vides dans `labels` et `annotations` (QUAL-06)."""
    bad_label_doc = {
        "name": "docia-bad-label",
        "interval": "1m",
        "rules": [
            {
                "alert": "BadLabelType",
                "expr": 'count_over_time({app="api"}[5m]) > 0',
                "for": "5m",
                "labels": {"severity": "warning", "priority": 1},
                "annotations": {"summary": "S", "description": "D"},
            }
        ],
    }
    (tmp_path / "bad-label.yaml").write_text(yaml.safe_dump(bad_label_doc), encoding="utf-8")
    with pytest.raises(ValueError, match="Label invalide"):
        load_alert_rule_groups(tmp_path)

    (tmp_path / "bad-label.yaml").unlink()
    bad_ann_doc = {
        "name": "docia-bad-ann",
        "interval": "1m",
        "rules": [
            {
                "alert": "BadAnnType",
                "expr": 'count_over_time({app="api"}[5m]) > 0',
                "for": "5m",
                "labels": {"severity": "warning"},
                "annotations": {"summary": "S", "description": "D", "runbook_ok": True},
            }
        ],
    }
    (tmp_path / "bad-ann.yaml").write_text(yaml.safe_dump(bad_ann_doc), encoding="utf-8")
    with pytest.raises(ValueError, match="Annotation invalide"):
        load_alert_rule_groups(tmp_path)


def test_observability_config_repr_hides_webhook_url() -> None:
    """`ObservabilityStackConfig.__repr__` n'expose jamais `webhook_url` (QUAL-08)."""
    cfg = ObservabilityStackConfig(webhook_url=cast(Any, "https://chat.example.org/secret-hook"))
    rendered = repr(cfg)
    assert "webhook_url" not in rendered
    assert "secret-hook" not in rendered


def test_cockpit_url_validators_have_exact_parity_between_providers() -> None:
    """Parité stricte entre `_validate_cockpit_url` et `_validate_ruler_url` (QUAL-05)."""
    valid_urls = [
        _MOCK_ALERTMANAGER_URL,
        _MOCK_LOKI_RULER_URL,
        f"https://{_PROJECT_ID}.dashboard.obs.fr-par.scw.cloud",
        f"https://{_PROJECT_ID}.alertmanager.obs.fr-par.scw.cloud/",
        f"https://{_PROJECT_ID}.logs.obs.fr-par.scw.cloud",
    ]
    for url in valid_urls:
        assert CockpitAlertmanagerConfigProvider._validate_cockpit_url(
            url, "fr-par"
        ) == CockpitRuleGroupProvider._validate_ruler_url(url, "fr-par")

    invalid_urls = [
        "http://proj.logs.cockpit.fr-par.scw.cloud",
        "https://evil.example.com",
        "https://proj.obs.nl-ams.scw.cloud",
        "https://proj.cockpit.fr-par.scw.cloud/%2e%2e/secret",
        "https://proj.cockpit.fr-par.scw.cloud/a\\b",
        "https://proj.cockpit.fr-par.scw.cloud:8443",
    ]
    for bad in invalid_urls:
        with pytest.raises(ValueError):
            CockpitAlertmanagerConfigProvider._validate_cockpit_url(bad, "fr-par")
        with pytest.raises(ValueError):
            CockpitRuleGroupProvider._validate_ruler_url(bad, "fr-par")


def test_dynamic_providers_diff_handles_pulumi_unknown_sentinel() -> None:
    """`diff()` gère `rpc.UNKNOWN` sans crash lors de `pulumi preview` (QUAL-01)."""
    unknown = "04da6b54-80e4-46f7-96ec-b56ff0331ba9"

    am_provider = CockpitAlertmanagerConfigProvider(retry_base_delay=0.0)
    am_base = {
        "alert_manager_url": _MOCK_ALERTMANAGER_URL,
        "region": "fr-par",
        "token": "tok-1",
        "webhook_url": _MOCK_WEBHOOK_URL,
        "webhook_type": "slack",
        "send_resolved": True,
    }
    _, am_sha = am_provider._render_yaml(am_base)
    am_olds = {
        "alert_manager_url": _MOCK_ALERTMANAGER_URL,
        "region": "fr-par",
        "webhook_type": "slack",
        "send_resolved": True,
        "config_sha256": am_sha,
        "token": "tok-1",
    }

    diff_am_url = am_provider.diff("id", am_olds, {**am_base, "alert_manager_url": unknown})
    assert diff_am_url.changes is True
    assert diff_am_url.replaces == ["alert_manager_url"]

    diff_am_region = am_provider.diff("id", am_olds, {**am_base, "region": unknown})
    assert diff_am_region.changes is True
    assert diff_am_region.replaces == ["region"]

    diff_am_wh = am_provider.diff("id", am_olds, {**am_base, "webhook_url": unknown})
    assert diff_am_wh.changes is True
    assert diff_am_wh.replaces == []

    diff_am_tok = am_provider.diff("id", am_olds, {**am_base, "token": unknown})
    assert diff_am_tok.changes is True
    assert diff_am_tok.replaces == []

    rg_provider = CockpitRuleGroupProvider(retry_base_delay=0.0)
    yaml_v1 = _valid_rule_group_yaml(name="docia-api")
    rg_base = {
        "ruler_base_url": _MOCK_LOKI_RULER_URL,
        "region": "fr-par",
        "namespace": "document-ia",
        "group_name": "docia-api",
        "canonical_yaml": yaml_v1,
        "token": "tok-2",
    }
    rg_olds = {
        "ruler_base_url": _MOCK_LOKI_RULER_URL,
        "region": "fr-par",
        "namespace": "document-ia",
        "group_name": "docia-api",
        "content_sha256": rg_provider._canonical_rule_group_sha256(yaml_v1),
        "token": "tok-2",
    }

    for field_name in ("ruler_base_url", "region", "namespace", "group_name"):
        res = rg_provider.diff("id", rg_olds, {**rg_base, field_name: unknown})
        assert res.changes is True
        assert res.replaces == [field_name]

    for field_name in ("canonical_yaml", "token"):
        res = rg_provider.diff("id", rg_olds, {**rg_base, field_name: unknown})
        assert res.changes is True
        assert res.replaces == []


def test_dynamic_providers_read_handles_reformatted_remote_yaml_without_false_drift() -> None:
    """`read()` + `diff()` renvoie 0 diff face au reformatage YAML de Mimir et Loki (QUAL-02)."""
    # 1. Mimir Alertmanager : ajoute template_files: {}, réordonne les clés et change les quotes
    am_provider = CockpitAlertmanagerConfigProvider(retry_base_delay=0.0)
    am_props = {
        "alert_manager_url": _MOCK_ALERTMANAGER_URL,
        "region": "fr-par",
        "token": "tok-am",
        "webhook_url": _MOCK_WEBHOOK_URL,
        "webhook_type": "generic",
        "send_resolved": True,
    }
    mimir_reformatted = (
        "template_files: {}\n"
        "alertmanager_config: |-\n"
        "  receivers:\n"
        "    - webhook_configs:\n"
        "        - send_resolved: true\n"
        f"          url: '{_MOCK_WEBHOOK_URL}'\n"
        "      name: 'document-ia-webhook'\n"
        "    - webhook_configs:\n"
        "        - send_resolved: false\n"
        f"          url: '{_MOCK_WEBHOOK_URL}'\n"
        "      name: 'document-ia-webhook-no-resolved'\n"
        "  route:\n"
        "    routes:\n"
        "      - repeat_interval: 4h\n"
        "        group_interval: 1m\n"
        "        group_wait: 10s\n"
        "        group_by: [alertname, env, task_name, service]\n"
        "        receiver: document-ia-webhook-no-resolved\n"
        "        matchers: ['component=\"cronjobs\"']\n"
        "      - repeat_interval: 4h\n"
        "        group_interval: 5m\n"
        "        group_wait: 30s\n"
        "        group_by: [alertname, env, severity]\n"
        "        receiver: document-ia-webhook-no-resolved\n"
        "        matchers: ['send_resolved=\"false\"']\n"
        "    repeat_interval: 4h\n"
        "    group_interval: 5m\n"
        "    group_wait: 30s\n"
        "    group_by: [alertname, severity]\n"
        "    receiver: document-ia-webhook\n"
        "  global:\n"
        "    resolve_timeout: 5m\n"
    )

    class _MimirOpener:
        def __init__(self, get_body: str) -> None:
            self._get_body = get_body

        def open(self, req: urllib.request.Request, timeout: int = 15) -> _FakeHTTPResponse:
            if req.get_method() == "POST":
                return _FakeHTTPResponse(status=202, body="")
            return _FakeHTTPResponse(status=200, body=self._get_body)

    with patch("urllib.request.build_opener", return_value=_MimirOpener(mimir_reformatted)):
        created = am_provider.create(am_props)
        assert created.outs is not None
        refreshed = am_provider.read(created.id, created.outs)
        assert refreshed.outs is not None
        assert refreshed.outs["config_sha256"] == created.outs["config_sha256"]
        assert am_provider.diff(created.id, refreshed.outs, am_props).changes is False

    # Un vrai drift distant est toujours détecté
    mimir_drifted = mimir_reformatted.replace(_MOCK_WEBHOOK_URL, "https://chat.example.org/other")
    with patch("urllib.request.build_opener", return_value=_MimirOpener(mimir_drifted)):
        refreshed_drift = am_provider.read(created.id, created.outs)
        assert refreshed_drift.outs is not None
        assert am_provider.diff(created.id, refreshed_drift.outs, am_props).changes is True

    # 2. Loki Ruler : renvoie l'ordre des champs Go et omet `for: 0s` (`omitempty`)
    rg_provider = CockpitRuleGroupProvider(retry_base_delay=0.0)
    local_yaml = yaml.safe_dump(
        {
            "interval": "1m",
            "name": "docia-api",
            "rules": [
                {
                    "alert": "High5xx",
                    "annotations": {"description": "Desc", "summary": "Sum"},
                    "expr": 'count_over_time({app="api"}[5m]) > 0',
                    "for": "0s",
                    "labels": {"severity": "critical"},
                }
            ],
        },
        sort_keys=True,
    )
    loki_go_yaml = (
        "name: docia-api\n"
        "interval: 1m\n"
        "rules:\n"
        "  - alert: High5xx\n"
        '    expr: count_over_time({app="api"}[5m]) > 0\n'
        "    labels:\n"
        "      severity: critical\n"
        "    annotations:\n"
        "      summary: Sum\n"
        "      description: Desc\n"
    )
    rg_props = {
        "ruler_base_url": _MOCK_LOKI_RULER_URL,
        "region": "fr-par",
        "namespace": "document-ia",
        "group_name": "docia-api",
        "canonical_yaml": local_yaml,
        "token": "tok-loki",
    }

    with patch("urllib.request.build_opener", return_value=_MimirOpener(loki_go_yaml)):
        rg_created = rg_provider.create(rg_props)
        assert rg_created.outs is not None
        rg_refreshed = rg_provider.read(rg_created.id, rg_created.outs)
        assert rg_refreshed.outs is not None
        assert rg_refreshed.outs["content_sha256"] == rg_created.outs["content_sha256"]
        assert rg_provider.diff(rg_created.id, rg_refreshed.outs, rg_props).changes is False

    # Fallback robuste si YAML distant invalide -> détecte drift sans crash
    with patch("urllib.request.build_opener", return_value=_MimirOpener(":::not-yaml")):
        rg_bad = rg_provider.read(rg_created.id, rg_created.outs)
        assert rg_bad.outs is not None
        assert rg_provider.diff(rg_created.id, rg_bad.outs, rg_props).changes is True


def test_alertmanager_provider_read_redacts_third_party_urls_and_newlines() -> None:
    """En erreur lors de `read()`, toute URL tierce est masquée et `\r\n` nettoyés (SEC-02)."""
    provider = CockpitAlertmanagerConfigProvider(retry_base_delay=0.0)
    leaked_hook = "https://chat.example.org/hooks/leaked-in-read-error"

    class _ReadErrorOpener:
        def open(self, req: urllib.request.Request, timeout: int = 15) -> _FakeHTTPResponse:
            payload = (
                f"invalid config\r\napi_url: {leaked_hook}\ntoken=tok-read-secret\tline-injected"
            ).encode()
            raise urllib.error.HTTPError(
                req.full_url,
                400,
                "Bad Request",
                cast(Any, {}),
                io.BytesIO(payload),
            )

    props = {
        "alert_manager_url": _MOCK_ALERTMANAGER_URL,
        "region": "fr-par",
        "token": "tok-read-secret",
        "webhook_type": "slack",
        "send_resolved": True,
    }
    with (
        patch("urllib.request.build_opener", return_value=_ReadErrorOpener()),
        pytest.raises(RuntimeError, match="HTTP 400") as exc_info,
    ):
        provider.read("alertmanager-config:fr-par", props)

    err_msg = str(exc_info.value)
    assert leaked_hook not in err_msg
    assert "tok-read-secret" not in err_msg
    assert "[REDACTED_URL]" in err_msg
    assert "[REDACTED]" in err_msg
    assert "\n" not in err_msg
    assert "\r" not in err_msg
    assert "\t" not in err_msg


@pytest.mark.parametrize(
    "valid_grafana_url",
    [
        f"https://{_PROJECT_ID}.dashboard.cockpit.scaleway.com",
        f"https://{_PROJECT_ID}.dashboard.cockpit.scaleway.com/",
        f"https://{_PROJECT_ID}.dashboard.obs.fr-par.scw.cloud",
        f"https://{_PROJECT_ID}.dashboard.cockpit.fr-par.scw.cloud",
    ],
)
def test_validate_cockpit_grafana_url_accepts_official_scaleway_domains(
    valid_grafana_url: str,
) -> None:
    """`validate_cockpit_grafana_url` accepte les 3 suffixes officiels Scaleway Grafana."""
    assert validate_cockpit_grafana_url(valid_grafana_url, "fr-par") == valid_grafana_url.rstrip(
        "/"
    )


@pytest.mark.parametrize(
    "bad_grafana_url",
    [
        "https://evil.scaleway.com",
        "https://grafana.evil.example",
        "https://dashboard.cockpit.scaleway.com",
        f"http://{_PROJECT_ID}.dashboard.cockpit.scaleway.com",
        f"https://{_PROJECT_ID}.dashboard.obs.nl-ams.scw.cloud",
        f"https://{_PROJECT_ID}.logs.cockpit.fr-par.scw.cloud",
        f"https://{_PROJECT_ID}.dashboard.cockpit.scaleway.com:8443",
        f"https://user:pass@{_PROJECT_ID}.dashboard.cockpit.scaleway.com",
        f"https://{_PROJECT_ID}.dashboard.cockpit.scaleway.com/%2e%2e/admin",
    ],
)
def test_validate_cockpit_grafana_url_rejects_untrusted_or_malformed_urls(
    bad_grafana_url: str,
) -> None:
    """`validate_cockpit_grafana_url` bloque tout domaine tiers, HTTP, mauvaise région ou SSRF."""
    with pytest.raises(ValueError):
        validate_cockpit_grafana_url(bad_grafana_url, "fr-par")


def test_build_observability_stack_accepts_global_scaleway_grafana_domain() -> None:
    """`build_observability_stack` accepte `https://<project_id>.dashboard.cockpit.scaleway.com`."""
    mocks = DocumentIAMocks()
    ctx = _shared_context()
    cfg = ObservabilityStackConfig()
    global_grafana_url = f"https://{_PROJECT_ID}.dashboard.cockpit.scaleway.com"

    async def _scenario() -> None:
        base_out = pulumi.Output.from_input(_mock_base_output(grafana_url=global_grafana_url))
        build_observability_stack(
            ctx, cfg, base_out, grafana_http_headers=_MOCK_GRAFANA_HTTP_HEADERS
        )

        exported = get_exported_outputs()
        resolved = await resolve_output(pulumi.Output.from_input(exported[STACK_DATA_KEY]))
        assert resolved["grafana_url"] == global_grafana_url

        providers = mocks.resources_by_type("pulumi:providers:grafana")
        assert len(providers) == 1
        assert providers[0].inputs["url"] == global_grafana_url

    run_with_pulumi_mocks(mocks, _scenario, project="observability", stack="shared")


def test_dynamic_providers_deserialize_in_isolated_subprocess_without_stacks_on_sys_path() -> None:
    """Simule `pulumi-resource-pulumi-python` (`cwd=/tmp`, `PYTHONPATH=""`) pour `dill.loads`."""
    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    env["PYTHONPATH"] = ""

    for provider in (
        CockpitAlertmanagerConfigProvider(retry_base_delay=0.0),
        CockpitRuleGroupProvider(retry_base_delay=0.0),
    ):
        assert type(provider).__module__ == "infra_lib.cockpit_api"
        encoded = pulumi_dynamic_internal.serialize_provider(provider)
        probe_script = (
            "import base64, sys, dill; "
            "assert all('stacks' not in p for p in sys.path); "
            "obj = dill.loads(base64.b64decode(sys.argv[1])); "
            "print(type(obj).__module__, type(obj).__name__)"
        )
        proc = subprocess.run(
            [sys.executable, "-c", probe_script, encoded],
            cwd="/tmp",
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, f"stderr={proc.stderr!r}"
        assert proc.stdout.strip() == f"infra_lib.cockpit_api {type(provider).__name__}"


def test_build_observability_stack_supports_custom_grafana_loki_datasource_name() -> None:
    """Permet de surcharger explicitement `grafana_loki_datasource_name` si besoin."""
    loaded_cfg = load_observability_config(
        cast(pulumi.Config, _FakeConfig({"grafana_loki_datasource_name": "Custom Loki DS"}))
    )
    assert loaded_cfg.grafana_loki_datasource_name == "Custom Loki DS"

    mocks = DocumentIAMocks()
    ctx = _shared_context()

    async def _scenario() -> None:
        build_observability_stack(
            ctx,
            loaded_cfg,
            pulumi.Output.from_input(_mock_base_output()),
            grafana_http_headers=_MOCK_GRAFANA_HTTP_HEADERS,
        )
        exported = get_exported_outputs()
        await resolve_output(pulumi.Output.from_input(exported[STACK_DATA_KEY]))

        ds_calls = mocks.calls_by_token("grafana:oss/getDataSource:getDataSource")
        assert len(ds_calls) == 2
        assert {call.args["name"] for call in ds_calls} == {
            "Custom Loki DS",
            "metrics-documentia-shared - fr-par",
        }

        src_calls = mocks.calls_by_token("scaleway:observability/getSources:getSources")
        assert len(src_calls) == 2
        assert {call.args["type"] for call in src_calls} == {"logs", "metrics"}
        assert all(call.args.get("name") is None for call in src_calls)

        dashboards = mocks.resources_by_type("grafana:oss/dashboard:Dashboard")
        loki_panel_uids = {
            p["datasource"]["uid"]
            for dash in dashboards
            for p in json.loads(dash.inputs["configJson"])["panels"]
            if p.get("type") != "row" and p.get("datasource", {}).get("type") == "loki"
        }
        assert loki_panel_uids == {"mock-ds-uid-Custom Loki DS"}

    run_with_pulumi_mocks(mocks, _scenario, project="observability", stack="shared")


def test_build_observability_stack_discovers_arbitrary_loki_source_by_push_url(
    tmp_path: Path,
) -> None:
    """Découvre dynamiquement la source Loki par `push_url` quel que soit son `source.name`."""
    alerts_dir = tmp_path / "alerts"
    alerts_dir.mkdir()
    (alerts_dir / "10-api.yaml").write_text(
        _valid_rule_group_yaml(name="docia-api"), encoding="utf-8"
    )

    custom_url = "https://custom-123.logs.cockpit.fr-par.scw.cloud"
    custom_push_url = f"{custom_url}/loki/api/v1/push"

    def _custom_sources(args: pulumi.runtime.MockCallArgs) -> dict[str, Any]:
        assert args.args.get("name") is None
        assert args.args.get("type") in {"logs", "metrics"}
        return {
            "id": "fr-par/sources",
            "region": "fr-par",
            "sources": [
                {
                    "id": "fr-par/src-other",
                    "name": "other-logs-source",
                    "type": "logs",
                    "origin": "scaleway",
                    "projectId": _PROJECT_ID,
                    "region": "fr-par",
                    "retentionDays": 30,
                    "synchronizedWithGrafana": True,
                    "url": "https://other.logs.cockpit.fr-par.scw.cloud",
                    "pushUrl": "https://other.logs.cockpit.fr-par.scw.cloud/loki/api/v1/push",
                    "srn": f"scw:cockpit:fr-par:project:{_PROJECT_ID}:source:other",
                    "createdAt": "2026-01-01T00:00:00Z",
                    "updatedAt": "2026-01-01T00:00:00Z",
                },
                {
                    "id": "fr-par/src-custom",
                    "name": "custom-loki-source",
                    "type": "logs",
                    "origin": "custom",
                    "projectId": _PROJECT_ID,
                    "region": "fr-par",
                    "retentionDays": 30,
                    "synchronizedWithGrafana": True,
                    "url": custom_url,
                    "pushUrl": custom_push_url,
                    "srn": f"scw:cockpit:fr-par:project:{_PROJECT_ID}:source:custom",
                    "createdAt": "2026-01-01T00:00:00Z",
                    "updatedAt": "2026-01-01T00:00:00Z",
                },
                {
                    "id": "fr-par/src-metrics-default",
                    "name": "metrics-documentia-shared",
                    "type": "metrics",
                    "origin": "custom",
                    "projectId": _PROJECT_ID,
                    "region": "fr-par",
                    "retentionDays": 30,
                    "synchronizedWithGrafana": True,
                    "url": "https://metrics.cockpit.fr-par.scw.cloud",
                    "pushUrl": "https://metrics.cockpit.fr-par.scw.cloud/api/v1/push",
                    "srn": f"scw:cockpit:fr-par:project:{_PROJECT_ID}:source:metrics",
                    "createdAt": "2026-01-01T00:00:00Z",
                    "updatedAt": "2026-01-01T00:00:00Z",
                },
            ],
        }

    mocks = DocumentIAMocks(
        call_handlers={"scaleway:observability/getSources:getSources": _custom_sources}
    )
    ctx = _shared_context()
    cfg = ObservabilityStackConfig()

    async def _scenario() -> None:
        resources = build_observability_stack(
            ctx,
            cfg,
            pulumi.Output.from_input(_mock_base_output(loki_url=custom_push_url)),
            grafana_http_headers=_MOCK_GRAFANA_HTTP_HEADERS,
            alerts_dir=alerts_dir,
        )
        for rg in resources["rule_groups"]:
            await resolve_output(rg.id)
        exported = get_exported_outputs()
        await resolve_output(pulumi.Output.from_input(exported[STACK_DATA_KEY]))

        ds_calls = mocks.calls_by_token("grafana:oss/getDataSource:getDataSource")
        assert len(ds_calls) == 2
        assert {call.args["name"] for call in ds_calls} == {
            "custom-loki-source - fr-par",
            "metrics-documentia-shared - fr-par",
        }

        dashboards = mocks.resources_by_type("grafana:oss/dashboard:Dashboard")
        loki_panel_uids = {
            p["datasource"]["uid"]
            for dash in dashboards
            for p in json.loads(dash.inputs["configJson"])["panels"]
            if p.get("type") != "row" and p.get("datasource", {}).get("type") == "loki"
        }
        assert loki_panel_uids == {"mock-ds-uid-custom-loki-source - fr-par"}

        rg_res = mocks.find_resource("loki-rule-group-docia-api")
        assert rg_res is not None
        assert rg_res.inputs["ruler_base_url"] == custom_url

    run_with_pulumi_mocks(mocks, _scenario, project="observability", stack="shared")


def test_build_observability_stack_fails_fast_when_push_url_matches_no_source() -> None:
    """Lève `ValueError` explicite si aucune source Loki ne correspond à `cockpit_loki_url`."""
    mocks = DocumentIAMocks()
    ctx = _shared_context()
    cfg = ObservabilityStackConfig()

    def _scenario() -> None:
        build_observability_stack(
            ctx,
            cfg,
            pulumi.Output.from_input(
                _mock_base_output(
                    loki_url="https://unmatched.logs.cockpit.fr-par.scw.cloud/loki/api/v1/push"
                )
            ),
            grafana_http_headers=_MOCK_GRAFANA_HTTP_HEADERS,
        )

    with pytest.raises(ValueError, match="Source Cockpit Loki introuvable"):
        run_with_pulumi_mocks(mocks, _scenario, project="observability", stack="shared")


def test_render_alertmanager_slack_templates_are_null_safe_for_minimal_alerts() -> None:
    """Les templates Go `slack_configs` gardent tous les champs optionnels avec `if`."""
    raw = render_alertmanager_webhook_yaml(
        webhook_url=_MOCK_WEBHOOK_URL,
        webhook_type="slack",
        send_resolved=True,
    )
    inner = yaml.safe_load(yaml.safe_load(raw)["alertmanager_config"])
    slack_cfg = inner["receivers"][0]["slack_configs"][0]
    title = slack_cfg["title"]
    text = slack_cfg["text"]

    assert "{{ if .CommonLabels.alertname }}" in title
    assert "{{ else }}Scaleway Cockpit Alert{{ end }}" in title
    assert "{{ if .Labels.severity }}*{{ .Labels.severity | toUpper }}*: {{ end }}" in text
    assert "{{ if .Annotations.summary }}" in text
    assert "{{ else }}{{ .Labels.SortedPairs }}{{ end }}" in text
    assert "{{ if .Annotations.description }}" in text
    assert '{{ "\\n" }}' in text


# ---------------------------------------------------------------------------
# 6. Correctifs revue PR #23 (SEC-01..03, QUAL-01..08, TEST-01)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("redirect_code", [302, 307])
def test_no_redirect_handler_blocks_302_and_307_without_mocking_build_opener(
    redirect_code: int,
) -> None:
    """`_NoRedirectHandler` bloque réellement les redirections 302/307 sur les 2 providers."""
    called_urls: list[str] = []

    class _RedirectResponse(urllib.response.addinfourl):
        msg: str

    def _fake_https_open(
        _self: urllib.request.HTTPSHandler,
        req: urllib.request.Request,
    ) -> _RedirectResponse:
        called_urls.append(req.full_url)
        headers = email.message.Message()
        headers["Location"] = "https://evil.example.com/steal-token"
        resp = _RedirectResponse(
            io.BytesIO(b""),
            headers,
            req.full_url,
            code=redirect_code,
        )
        resp.msg = "Found" if redirect_code == 302 else "Temporary Redirect"
        return resp

    am_provider = CockpitAlertmanagerConfigProvider(retry_base_delay=0.0)
    am_props = {
        "alert_manager_url": _MOCK_ALERTMANAGER_URL,
        "region": "fr-par",
        "token": "tok-redirect-am",
        "webhook_url": _MOCK_WEBHOOK_URL,
        "webhook_type": "slack",
        "send_resolved": True,
    }
    with (
        patch.object(urllib.request.HTTPSHandler, "https_open", _fake_https_open),
        pytest.raises(RuntimeError, match=f"HTTP {redirect_code}") as exc_am,
    ):
        am_provider.create(am_props)

    assert len(called_urls) == 1
    assert "Redirects are disabled" in str(exc_am.value)
    assert "evil.example.com" not in str(exc_am.value)
    assert "tok-redirect-am" not in str(exc_am.value)

    called_urls.clear()
    rg_provider = CockpitRuleGroupProvider(retry_base_delay=0.0)
    rg_props = {
        "ruler_base_url": _MOCK_LOKI_RULER_URL,
        "region": "fr-par",
        "namespace": "document-ia",
        "group_name": "docia-api",
        "canonical_yaml": _valid_rule_group_yaml(name="docia-api"),
        "token": "tok-redirect-rg",
    }
    with (
        patch.object(urllib.request.HTTPSHandler, "https_open", _fake_https_open),
        pytest.raises(RuntimeError, match=f"HTTP {redirect_code}") as exc_rg,
    ):
        rg_provider.create(rg_props)

    assert len(called_urls) == 1
    assert "Redirects are disabled" in str(exc_rg.value)
    assert "evil.example.com" not in str(exc_rg.value)
    assert "tok-redirect-rg" not in str(exc_rg.value)


@pytest.mark.parametrize(
    "exc_factory",
    [
        lambda tok, hook: urllib.error.URLError(f"dns failed for {tok} {hook}"),
        lambda tok, hook: TimeoutError(f"timed out for {tok} {hook}"),
        lambda tok, hook: http.client.RemoteDisconnected(f"closed {tok} {hook}"),
        lambda tok, hook: ConnectionResetError(f"reset by peer {tok} {hook}"),
    ],
)
def test_providers_retry_and_redact_on_network_and_http_client_errors(
    exc_factory: Any,
) -> None:
    """Retries (3 tentatives) + redaction sur URLError, TimeoutError, RemoteDisconnected."""
    secret_tok = "tok-net-err-secret"
    secret_hook = "https://chat.example.org/hooks/net-secret"

    # 1. Alertmanager provider
    am_attempts = {"count": 0}

    class _NetworkFailAMOpener:
        def open(self, req: urllib.request.Request, timeout: int = 15) -> _FakeHTTPResponse:
            am_attempts["count"] += 1
            raise exc_factory(secret_tok, secret_hook)

    am_provider = CockpitAlertmanagerConfigProvider(retry_base_delay=0.0)
    with (
        patch("urllib.request.build_opener", return_value=_NetworkFailAMOpener()),
        pytest.raises(RuntimeError, match="erreur réseau") as exc_am,
    ):
        am_provider.create(
            {
                "alert_manager_url": _MOCK_ALERTMANAGER_URL,
                "region": "fr-par",
                "token": secret_tok,
                "webhook_url": secret_hook,
                "webhook_type": "slack",
                "send_resolved": True,
            }
        )

    assert am_attempts["count"] == 3
    assert secret_tok not in str(exc_am.value)
    assert secret_hook not in str(exc_am.value)
    assert "[REDACTED]" in str(exc_am.value)

    # 2. RuleGroup provider
    rg_attempts = {"count": 0}

    class _NetworkFailRGOpener:
        def open(self, req: urllib.request.Request, timeout: int = 15) -> _FakeHTTPResponse:
            rg_attempts["count"] += 1
            raise exc_factory(secret_tok, secret_hook)

    rg_provider = CockpitRuleGroupProvider(retry_base_delay=0.0)
    with (
        patch("urllib.request.build_opener", return_value=_NetworkFailRGOpener()),
        pytest.raises(RuntimeError, match="erreur réseau") as exc_rg,
    ):
        rg_provider.create(
            {
                "ruler_base_url": _MOCK_LOKI_RULER_URL,
                "region": "fr-par",
                "namespace": "document-ia",
                "group_name": "docia-api",
                "canonical_yaml": _valid_rule_group_yaml(name="docia-api"),
                "token": secret_tok,
            }
        )

    assert rg_attempts["count"] == 3
    assert secret_tok not in str(exc_rg.value)
    assert secret_hook not in str(exc_rg.value)
    assert "[REDACTED]" in str(exc_rg.value)


def test_providers_redact_ansi_escapes_and_nul_bytes() -> None:
    """`_redact()` neutralise les séquences ANSI (`\x1b[31m`) et les octets NUL (`\x00`)."""
    raw_payload = b"boom \x1b[31mALERT\x1b[0m\x00tok-ansi-secret"

    class _AnsiErrorOpener:
        def open(self, req: urllib.request.Request, timeout: int = 15) -> _FakeHTTPResponse:
            raise urllib.error.HTTPError(
                req.full_url,
                400,
                "Bad Request",
                cast(Any, {}),
                io.BytesIO(raw_payload),
            )

    am_provider = CockpitAlertmanagerConfigProvider(retry_base_delay=0.0)
    with (
        patch("urllib.request.build_opener", return_value=_AnsiErrorOpener()),
        pytest.raises(RuntimeError, match="HTTP 400") as exc_am,
    ):
        am_provider.create(
            {
                "alert_manager_url": _MOCK_ALERTMANAGER_URL,
                "region": "fr-par",
                "token": "tok-ansi-secret",
                "webhook_url": _MOCK_WEBHOOK_URL,
                "webhook_type": "slack",
                "send_resolved": True,
            }
        )
    am_msg = str(exc_am.value)
    assert "\x1b" not in am_msg
    assert "\x00" not in am_msg
    assert "tok-ansi-secret" not in am_msg
    assert "[REDACTED]" in am_msg

    rg_provider = CockpitRuleGroupProvider(retry_base_delay=0.0)
    with (
        patch("urllib.request.build_opener", return_value=_AnsiErrorOpener()),
        pytest.raises(RuntimeError, match="HTTP 400") as exc_rg,
    ):
        rg_provider.create(
            {
                "ruler_base_url": _MOCK_LOKI_RULER_URL,
                "region": "fr-par",
                "namespace": "document-ia",
                "group_name": "docia-api",
                "canonical_yaml": _valid_rule_group_yaml(name="docia-api"),
                "token": "tok-ansi-secret",
            }
        )
    rg_msg = str(exc_rg.value)
    assert "\x1b" not in rg_msg
    assert "\x00" not in rg_msg
    assert "tok-ansi-secret" not in rg_msg
    assert "[REDACTED]" in rg_msg


def test_alertmanager_webhook_resource_sets_delete_before_replace() -> None:
    """`CockpitAlertmanagerConfig` active `delete_before_replace=True` (QUAL-01)."""
    mocks = DocumentIAMocks()
    ctx = _shared_context()
    captured_opts: dict[str, pulumi.ResourceOptions | None] = {}
    orig_dynamic_init = pulumi.dynamic.Resource.__init__

    def _spy_dynamic_init(
        self: pulumi.dynamic.Resource,
        provider: pulumi.dynamic.ResourceProvider,
        name: str,
        props: dict[str, Any],
        opts: pulumi.ResourceOptions | None = None,
        *args: Any,
        **kwargs: Any,
    ) -> None:
        captured_opts[name] = opts
        orig_dynamic_init(self, provider, name, props, opts, *args, **kwargs)

    async def _scenario() -> None:
        cfg = ObservabilityStackConfig(
            webhook_url=pulumi.Output.secret(_MOCK_WEBHOOK_URL),
        )
        with patch.object(pulumi.dynamic.Resource, "__init__", _spy_dynamic_init):
            resources = build_observability_stack(
                ctx,
                cfg,
                pulumi.Output.from_input(_mock_base_output()),
                grafana_http_headers=_MOCK_GRAFANA_HTTP_HEADERS,
            )
        assert resources["alertmanager_webhook"] is not None
        await resolve_output(resources["alertmanager_webhook"].id)
        webhook_opts = captured_opts.get("alertmanager-webhook-documentia-shared")
        assert webhook_opts is not None
        assert webhook_opts.delete_before_replace is True

    run_with_pulumi_mocks(mocks, _scenario, project="observability", stack="shared")


def test_rule_group_provider_rejects_yaml_name_mismatch_on_create_and_update() -> None:
    """Rejette tout décalage entre `group_name` et le champ YAML `name:` (QUAL-02)."""
    provider = CockpitRuleGroupProvider(retry_base_delay=0.0)
    mismatched_props = {
        "ruler_base_url": _MOCK_LOKI_RULER_URL,
        "region": "fr-par",
        "namespace": "document-ia",
        "group_name": "docia-api",
        "canonical_yaml": _valid_rule_group_yaml(name="other-group-name"),
        "token": "tok-ruler-secret",
    }

    with pytest.raises(ValueError, match="Incohérence entre group_name"):
        provider.create(mismatched_props)

    with pytest.raises(ValueError, match="Incohérence entre group_name"):
        provider.update(
            "loki-rule-group:fr-par:document-ia/docia-api",
            {},
            mismatched_props,
        )


def test_canonical_sha256_falls_back_cleanly_on_non_json_serializable_yaml() -> None:
    """`_canonical_*_sha256` ne lève jamais `TypeError` si le YAML contient une date (QUAL-08)."""
    am_yaml_with_date = (
        "alertmanager_config: |\n  global:\n    resolve_timeout: 5m\n    updated_on: 2026-01-01\n"
    )
    expected_am_fallback = hashlib.sha256(am_yaml_with_date.strip().encode("utf-8")).hexdigest()
    assert (
        CockpitAlertmanagerConfigProvider._canonical_alertmanager_sha256(am_yaml_with_date)
        == expected_am_fallback
    )

    rg_yaml_with_date = "name: docia-api\ninterval: 1m\ncreated_on: 2026-01-01\nrules: []\n"
    expected_rg_fallback = hashlib.sha256(rg_yaml_with_date.strip().encode("utf-8")).hexdigest()
    assert (
        CockpitRuleGroupProvider._canonical_rule_group_sha256(rg_yaml_with_date)
        == expected_rg_fallback
    )


def test_loaders_accepts_logql_comments_with_apostrophe_rejects_yml_and_aligns_sha256(
    tmp_path: Path,
) -> None:
    """Vérifie QUAL-03 (`.yml` rejeté), QUAL-04 (commentaire `# don't ...`) et QUAL-05 (SHA-256)."""
    multiline_expr = (
        "# don't fire during backup (unclosed paren in comment\n"
        'sum(rate({app="api", level="error"}[5m])) > 0.1\n'
    )
    (tmp_path / "10-api.yaml").write_text(
        _valid_rule_group_yaml(name="docia-api", expr=multiline_expr, for_duration="0s"),
        encoding="utf-8",
    )

    groups = load_alert_rule_groups(tmp_path)
    assert len(groups) == 1
    assert groups[0].content_sha256 == CockpitRuleGroupProvider._canonical_rule_group_sha256(
        groups[0].canonical_yaml
    )

    # Présence d'un fichier .yml -> rejet explicite
    (tmp_path / "20-ignored.yml").write_text(
        _valid_rule_group_yaml(name="docia-yml"),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match=r"\.yml"):
        load_alert_rule_groups(tmp_path)


def test_build_observability_stack_warns_when_loki_source_not_synchronized_with_grafana() -> None:
    """Émet un `pulumi.log.warn` si `synchronized_with_grafana` est False (QUAL-07)."""
    loki_url = "https://logs.cockpit.fr-par.scw.cloud"
    loki_push_url = f"{loki_url}/loki/api/v1/push"

    def _unsynced_sources(_args: pulumi.runtime.MockCallArgs) -> dict[str, Any]:
        return {
            "id": "fr-par/sources",
            "region": "fr-par",
            "sources": [
                {
                    "id": "fr-par/src-unsynced",
                    "name": "logs-documentia-shared",
                    "type": "logs",
                    "origin": "custom",
                    "projectId": _PROJECT_ID,
                    "region": "fr-par",
                    "retentionDays": 30,
                    "synchronizedWithGrafana": False,
                    "url": loki_url,
                    "pushUrl": loki_push_url,
                    "srn": f"scw:cockpit:fr-par:project:{_PROJECT_ID}:source:unsynced",
                    "createdAt": "2026-01-01T00:00:00Z",
                    "updatedAt": "2026-01-01T00:00:00Z",
                },
                {
                    "id": "fr-par/src-metrics-synced",
                    "name": "metrics-documentia-shared",
                    "type": "metrics",
                    "origin": "custom",
                    "projectId": _PROJECT_ID,
                    "region": "fr-par",
                    "retentionDays": 30,
                    "synchronizedWithGrafana": True,
                    "url": "https://metrics.cockpit.fr-par.scw.cloud",
                    "pushUrl": "https://metrics.cockpit.fr-par.scw.cloud/api/v1/push",
                    "srn": f"scw:cockpit:fr-par:project:{_PROJECT_ID}:source:metrics",
                    "createdAt": "2026-01-01T00:00:00Z",
                    "updatedAt": "2026-01-01T00:00:00Z",
                },
            ],
        }

    mocks = DocumentIAMocks(
        call_handlers={"scaleway:observability/getSources:getSources": _unsynced_sources}
    )
    ctx = _shared_context()
    cfg = ObservabilityStackConfig()
    warnings: list[str] = []

    async def _scenario() -> None:
        with patch("pulumi.log.warn", side_effect=lambda msg, *a, **kw: warnings.append(str(msg))):
            build_observability_stack(
                ctx,
                cfg,
                pulumi.Output.from_input(_mock_base_output(loki_url=loki_push_url)),
                grafana_http_headers=_MOCK_GRAFANA_HTTP_HEADERS,
            )
            exported = get_exported_outputs()
            await resolve_output(pulumi.Output.from_input(exported[STACK_DATA_KEY]))

    run_with_pulumi_mocks(mocks, _scenario, project="observability", stack="shared")
    assert any("scw cockpit grafana sync-data-sources" in msg for msg in warnings)


# ---------------------------------------------------------------------------
# 10. Résolution dynamique Metrics & `${DOCIA_METRICS_DATASOURCE_UID}`
# ---------------------------------------------------------------------------


def test_render_dashboard_json_substitutes_metrics_placeholder_and_fails_closed(
    tmp_path: Path,
) -> None:
    """Substitue `${DOCIA_METRICS_DATASOURCE_UID}` et rejette fail-closed si UID absent."""
    dash_file = tmp_path / "k8s-metrics.json"
    dash_file.write_text(
        json.dumps(
            {
                "uid": "docia-k8s-metrics",
                "title": "Document IA — Kubernetes Metrics",
                "schemaVersion": 39,
                "panels": [
                    {
                        "id": 1,
                        "type": "timeseries",
                        "title": "CPU",
                        "datasource": {
                            "type": "prometheus",
                            "uid": METRICS_DATASOURCE_UID_PLACEHOLDER,
                        },
                    },
                    {
                        "id": 2,
                        "type": "logs",
                        "title": "Logs",
                        "datasource": {
                            "type": "loki",
                            "uid": LOKI_DATASOURCE_UID_PLACEHOLDER,
                        },
                    },
                ],
            }
        ),
        encoding="utf-8",
    )
    loaded = load_dashboards(tmp_path)
    assert len(loaded) == 1

    rendered = json.loads(
        render_dashboard_json(
            loaded[0],
            "uid-loki-123",
            metrics_datasource_uid="uid-metrics-456",
        )
    )
    assert rendered["panels"][0]["datasource"]["uid"] == "uid-metrics-456"
    assert rendered["panels"][1]["datasource"]["uid"] == "uid-loki-123"

    # Fail-closed si metrics_datasource_uid est None ou vide
    with pytest.raises(ValueError, match="DOCIA_METRICS_DATASOURCE_UID"):
        render_dashboard_json(loaded[0], "uid-loki-123", metrics_datasource_uid=None)
    with pytest.raises(ValueError, match="DOCIA_METRICS_DATASOURCE_UID"):
        render_dashboard_json(loaded[0], "uid-loki-123", metrics_datasource_uid="   ")


def test_build_observability_stack_resolves_metrics_ds_and_sets_delete_before_replace(
    tmp_path: Path,
) -> None:
    """Résout `${DOCIA_METRICS_DATASOURCE_UID}` dynamiquement et active `delete_before_replace`."""
    dash_dir = tmp_path / "dashboards"
    dash_dir.mkdir()
    (dash_dir / "metrics.json").write_text(
        json.dumps(
            {
                "uid": "docia-k8s-pods",
                "title": "Document IA — Pods",
                "schemaVersion": 39,
                "panels": [
                    {
                        "id": 1,
                        "type": "timeseries",
                        "title": "Memory",
                        "datasource": {
                            "type": "prometheus",
                            "uid": METRICS_DATASOURCE_UID_PLACEHOLDER,
                        },
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    alerts_dir = tmp_path / "alerts"
    alerts_dir.mkdir()

    mocks = DocumentIAMocks()
    ctx = _shared_context()
    cfg = ObservabilityStackConfig()

    async def _scenario() -> None:
        recorded_delete_before_replace: dict[str, bool | None] = {}

        def _capture_options(
            args: pulumi.ResourceTransformationArgs,
        ) -> pulumi.ResourceTransformationResult | None:
            recorded_delete_before_replace[args.name] = args.opts.delete_before_replace
            return None

        pulumi.runtime.register_stack_transformation(_capture_options)

        resources = build_observability_stack(
            ctx,
            cfg,
            pulumi.Output.from_input(_mock_base_output()),
            grafana_http_headers=_MOCK_GRAFANA_HTTP_HEADERS,
            dashboards_dir=dash_dir,
            alerts_dir=alerts_dir,
            metrics_alerts_dir=alerts_dir,
        )
        for dash in resources["dashboards"]:
            await resolve_output(dash.id)

        assert recorded_delete_before_replace.get("dashboard-docia-k8s-pods") is True

        dashboards = mocks.resources_by_type("grafana:oss/dashboard:Dashboard")
        assert len(dashboards) == 1
        config_json = json.loads(dashboards[0].inputs["configJson"])
        assert (
            next(p for p in config_json["panels"] if p.get("type") != "row")["datasource"]["uid"]
            == "mock-ds-uid-metrics-documentia-shared - fr-par"
        )

    run_with_pulumi_mocks(mocks, _scenario, project="observability", stack="shared")


def test_build_observability_stack_fails_closed_when_metrics_placeholder_used_without_base_url(
    tmp_path: Path,
) -> None:
    """Échoue (fail-closed) si un dashboard utilise `${DOCIA_METRICS_DATASOURCE_UID}` sans URL."""
    dash_dir = tmp_path / "dashboards"
    dash_dir.mkdir()
    (dash_dir / "metrics.json").write_text(
        json.dumps(
            {
                "uid": "docia-k8s-pods",
                "title": "Document IA — Pods",
                "schemaVersion": 39,
                "panels": [
                    {
                        "id": 1,
                        "type": "timeseries",
                        "title": "CPU",
                        "datasource": {
                            "type": "prometheus",
                            "uid": METRICS_DATASOURCE_UID_PLACEHOLDER,
                        },
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    alerts_dir = tmp_path / "alerts"
    alerts_dir.mkdir()
    metrics_alerts_dir = tmp_path / "metrics_alerts"
    metrics_alerts_dir.mkdir()

    base_without_metrics = dict(_mock_base_output())
    base_without_metrics.pop("cockpit_metrics_url")

    mocks = DocumentIAMocks()
    ctx = _shared_context()
    cfg = ObservabilityStackConfig()

    async def _scenario() -> None:
        resources = build_observability_stack(
            ctx,
            cfg,
            pulumi.Output.from_input(cast(BaseStackOutput, base_without_metrics)),
            grafana_http_headers=_MOCK_GRAFANA_HTTP_HEADERS,
            dashboards_dir=dash_dir,
            alerts_dir=alerts_dir,
            metrics_alerts_dir=metrics_alerts_dir,
        )
        for dash in resources["dashboards"]:
            await resolve_output(dash.id)

    with pytest.raises(ValueError, match="DOCIA_METRICS_DATASOURCE_UID"):
        run_with_pulumi_mocks(mocks, _scenario, project="observability", stack="shared")


def test_validate_observability_config_rejects_empty_metrics_datasource_name() -> None:
    """`validate_observability_config` rejette un `grafana_metrics_datasource_name` vide."""
    ctx = _shared_context()
    cfg = ObservabilityStackConfig(grafana_metrics_datasource_name="   ")
    with pytest.raises(ValueError, match="grafana_metrics_datasource_name"):
        validate_observability_config(ctx, cfg)


def test_build_observability_stack_supports_custom_grafana_metrics_datasource_name(
    tmp_path: Path,
) -> None:
    """Résout `grafana_metrics_datasource_name` sans appeler `getSources(type="metrics")`."""
    dash_dir = tmp_path / "dashboards"
    dash_dir.mkdir()
    (dash_dir / "metrics.json").write_text(
        json.dumps(
            {
                "uid": "docia-k8s-custom-ds",
                "title": "Document IA — Custom Metrics DS",
                "schemaVersion": 39,
                "panels": [
                    {
                        "id": 1,
                        "type": "timeseries",
                        "title": "CPU",
                        "datasource": {
                            "type": "prometheus",
                            "uid": METRICS_DATASOURCE_UID_PLACEHOLDER,
                        },
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    alerts_dir = tmp_path / "alerts"
    alerts_dir.mkdir()

    mocks = DocumentIAMocks()
    ctx = _shared_context()
    cfg = ObservabilityStackConfig(grafana_metrics_datasource_name="Custom Metrics DS")

    async def _scenario() -> None:
        resources = build_observability_stack(
            ctx,
            cfg,
            pulumi.Output.from_input(_mock_base_output()),
            grafana_http_headers=_MOCK_GRAFANA_HTTP_HEADERS,
            dashboards_dir=dash_dir,
            alerts_dir=alerts_dir,
            metrics_alerts_dir=alerts_dir,
        )
        for dash in resources["dashboards"]:
            await resolve_output(dash.id)

        dashboards = mocks.resources_by_type("grafana:oss/dashboard:Dashboard")
        assert len(dashboards) == 1
        config_json = json.loads(dashboards[0].inputs["configJson"])
        assert (
            next(p for p in config_json["panels"] if p.get("type") != "row")["datasource"]["uid"]
            == "mock-ds-uid-Custom Metrics DS"
        )

        metrics_source_calls = [
            call
            for call in mocks.calls_by_token("scaleway:observability/getSources:getSources")
            if call.args.get("type") == "metrics"
        ]
        assert metrics_source_calls == []

    run_with_pulumi_mocks(mocks, _scenario, project="observability", stack="shared")


@pytest.mark.parametrize(
    ("metrics_url", "error_fragment"),
    [
        ("", "cockpit_metrics_url"),
        ("http://metrics.cockpit.fr-par.scw.cloud/api/v1/push", "HTTPS strict"),
        ("https://evil.example.com/api/v1/push", "anti-SSRF"),
        ("https://metrics.cockpit.nl-ams.scw.cloud/api/v1/push", "anti-SSRF"),
    ],
)
def test_build_observability_stack_rejects_invalid_cockpit_metrics_url(
    metrics_url: str,
    error_fragment: str,
) -> None:
    """Rejette toute URL `cockpit_metrics_url` invalide ou hors allowlist anti-SSRF."""
    mocks = DocumentIAMocks()
    ctx = _shared_context()
    cfg = ObservabilityStackConfig()

    def _scenario() -> None:
        build_observability_stack(
            ctx,
            cfg,
            pulumi.Output.from_input(_mock_base_output(metrics_url=metrics_url)),
            grafana_http_headers=_MOCK_GRAFANA_HTTP_HEADERS,
        )

    with pytest.raises(ValueError, match=error_fragment):
        run_with_pulumi_mocks(mocks, _scenario, project="observability", stack="shared")


@pytest.mark.parametrize(
    ("source_type", "label"),
    [
        ("logs", "Loki"),
        ("metrics", "Metrics"),
    ],
)
def test_build_observability_stack_fails_closed_on_ambiguous_cockpit_source(
    source_type: str,
    label: str,
) -> None:
    """Lève `ValueError` (fail-closed) si plusieurs sources Cockpit partagent le même `push_url`."""
    loki_src = {
        "id": "fr-par/src-logs-documentia-shared-id",
        "name": "logs-documentia-shared",
        "type": "logs",
        "origin": "custom",
        "projectId": _PROJECT_ID,
        "region": "fr-par",
        "retentionDays": 31,
        "synchronizedWithGrafana": True,
        "url": "https://logs.cockpit.fr-par.scw.cloud",
        "pushUrl": "https://logs.cockpit.fr-par.scw.cloud/loki/api/v1/push",
        "srn": f"scw:cockpit:fr-par:project:{_PROJECT_ID}:source:logs",
        "createdAt": "2026-01-01T00:00:00Z",
        "updatedAt": "2026-01-01T00:00:00Z",
    }
    metrics_src = {
        "id": "fr-par/src-metrics-documentia-shared-id",
        "name": "metrics-documentia-shared",
        "type": "metrics",
        "origin": "custom",
        "projectId": _PROJECT_ID,
        "region": "fr-par",
        "retentionDays": 30,
        "synchronizedWithGrafana": True,
        "url": "https://metrics.cockpit.fr-par.scw.cloud",
        "pushUrl": "https://metrics.cockpit.fr-par.scw.cloud/api/v1/push",
        "srn": f"scw:cockpit:fr-par:project:{_PROJECT_ID}:source:metrics",
        "createdAt": "2026-01-01T00:00:00Z",
        "updatedAt": "2026-01-01T00:00:00Z",
    }

    def _duplicate_sources(args: pulumi.runtime.MockCallArgs) -> dict[str, Any]:
        req_type = args.args.get("type")
        if req_type == "logs":
            sources = (
                [loki_src, {**loki_src, "id": "fr-par/src-logs-dup", "name": "logs-dup"}]
                if source_type == "logs"
                else [loki_src]
            )
            return {"id": "fr-par/sources", "region": "fr-par", "sources": sources}
        sources = (
            [metrics_src, {**metrics_src, "id": "fr-par/src-metrics-dup", "name": "metrics-dup"}]
            if source_type == "metrics"
            else [metrics_src]
        )
        return {"id": "fr-par/sources", "region": "fr-par", "sources": sources}

    mocks = DocumentIAMocks(
        call_handlers={"scaleway:observability/getSources:getSources": _duplicate_sources}
    )
    ctx = _shared_context()
    cfg = ObservabilityStackConfig()

    def _scenario() -> None:
        build_observability_stack(
            ctx,
            cfg,
            pulumi.Output.from_input(_mock_base_output()),
            grafana_http_headers=_MOCK_GRAFANA_HTTP_HEADERS,
        )

    with pytest.raises(ValueError, match=f"Plusieurs sources Cockpit {label}") as exc_info:
        run_with_pulumi_mocks(mocks, _scenario, project="observability", stack="shared")
    assert _MOCK_SCW_SECRET not in str(exc_info.value)


def test_dashboard_resources_set_delete_before_replace() -> None:
    """`grafana.oss.Dashboard` active `delete_before_replace=True` (anti-suppression UID fixe)."""
    mocks = DocumentIAMocks()
    ctx = _shared_context()
    captured_opts: dict[str, pulumi.ResourceOptions | None] = {}
    orig_dashboard_init = grafana.oss.Dashboard.__init__

    def _spy_dashboard_init(
        self: grafana.oss.Dashboard,
        resource_name: str,
        *args: Any,
        **kwargs: Any,
    ) -> None:
        captured_opts[resource_name] = kwargs.get("opts")
        orig_dashboard_init(self, resource_name, *args, **kwargs)

    async def _scenario() -> None:
        with patch.object(grafana.oss.Dashboard, "__init__", _spy_dashboard_init):
            resources = build_observability_stack(
                ctx,
                ObservabilityStackConfig(),
                pulumi.Output.from_input(_mock_base_output()),
                grafana_http_headers=_MOCK_GRAFANA_HTTP_HEADERS,
            )
        assert len(resources["dashboards"]) >= 1
        await resolve_output(resources["dashboards"][0].id)
        for dash_name in (
            "dashboard-docia-api-monitoring",
            "dashboard-docia-cockpit-logs-overview",
            "dashboard-docia-cronjobs-monitoring",
            "dashboard-docia-k8s-resources-autoscaling",
            "dashboard-docia-platform-status",
            "dashboard-docia-worker-monitoring",
        ):
            dash_opts = captured_opts.get(dash_name)
            assert dash_opts is not None
            assert dash_opts.delete_before_replace is True

    run_with_pulumi_mocks(mocks, _scenario, project="observability", stack="shared")


def test_real_repo_metrics_alerts_dir_loads_cleanly() -> None:
    """Charge `stacks/observability/metrics_alerts/k8s-pod-alerts.yaml` et vérifie les 3 règles."""
    groups = load_alert_rule_groups(_OBS_STACK_DIR / "metrics_alerts")
    assert [group.name for group in groups] == ["document-ia-k8s-pod-alerts"]

    k8s_group = groups[0]
    assert k8s_group.rule_count == 3
    parsed = yaml.safe_load(k8s_group.canonical_yaml)
    assert parsed["name"] == "document-ia-k8s-pod-alerts"
    assert parsed["interval"] == "1m"

    rules_by_alert = {rule["alert"]: rule for rule in parsed["rules"]}
    assert set(rules_by_alert) == {
        "DocumentIAPodOOMKilled",
        "DocumentIAPodCrashLoopBackOff",
        "DocumentIAPodFrequentRestarts",
    }

    oom = rules_by_alert["DocumentIAPodOOMKilled"]
    assert oom["for"] == "0m"
    assert oom["labels"] == {"severity": "critical", "component": "kubernetes"}
    expected_oom_metric = (
        "kube_pod_container_status_last_terminated_reason"
        '{namespace=~"docia-.*", reason="OOMKilled"}'
    )
    assert expected_oom_metric in oom["expr"]
    assert (
        'increase(kube_pod_container_status_restarts_total{namespace=~"docia-.*"}[15m])'
        in oom["expr"]
    )
    assert "Document IA — K8s Resources & Autoscaling" in oom["annotations"]["description"]

    crash = rules_by_alert["DocumentIAPodCrashLoopBackOff"]
    assert crash["for"] == "2m"
    assert crash["labels"] == {"severity": "critical", "component": "kubernetes"}
    assert (
        'kube_pod_container_status_waiting_reason{namespace=~"docia-.*", reason="CrashLoopBackOff"}'
        in crash["expr"]
    )
    assert "Document IA — K8s Resources & Autoscaling" in crash["annotations"]["description"]

    restarts = rules_by_alert["DocumentIAPodFrequentRestarts"]
    assert restarts["for"] == "2m"
    assert restarts["labels"] == {"severity": "warning", "component": "kubernetes"}
    assert (
        'increase(kube_pod_container_status_restarts_total{namespace=~"docia-.*"}[15m])'
        in restarts["expr"]
    )
    assert ">= 3" in restarts["expr"]
    assert "Document IA — K8s Resources & Autoscaling" in restarts["annotations"]["description"]


def test_build_observability_stack_custom_metrics_ds_name_still_deploys_metrics_rules(
    tmp_path: Path,
) -> None:
    """Déploie les règles Metrics Ruler même avec `grafana_metrics_datasource_name` défini."""
    alerts_dir = tmp_path / "alerts"
    alerts_dir.mkdir()
    mocks = DocumentIAMocks()
    ctx = _shared_context()
    cfg = ObservabilityStackConfig(grafana_metrics_datasource_name="Custom Metrics DS")

    async def _scenario() -> None:
        resources = build_observability_stack(
            ctx,
            cfg,
            pulumi.Output.from_input(_mock_base_output()),
            grafana_http_headers=_MOCK_GRAFANA_HTTP_HEADERS,
            alerts_dir=alerts_dir,
        )
        assert len(resources["metrics_rule_groups"]) == 1
        await resolve_output(resources["metrics_rule_groups"][0].id)

        mrg = mocks.find_resource("metrics-rule-group-document-ia-k8s-pod-alerts")
        assert mrg is not None
        assert mrg.inputs["ruler_type"] == "metrics"
        assert mrg.inputs["ruler_base_url"] == "https://metrics.cockpit.fr-par.scw.cloud"

        metrics_source_calls = [
            call
            for call in mocks.calls_by_token("scaleway:observability/getSources:getSources")
            if call.args.get("type") == "metrics"
        ]
        assert len(metrics_source_calls) == 1

    run_with_pulumi_mocks(mocks, _scenario, project="observability", stack="shared")


def test_build_observability_stack_fails_closed_on_metrics_rules_without_base_url(
    tmp_path: Path,
) -> None:
    """Échoue (fail-closed) si des règles Metrics existent mais `cockpit_metrics_url` est absent."""
    dash_dir = tmp_path / "dashboards"
    dash_dir.mkdir()
    alerts_dir = tmp_path / "alerts"
    alerts_dir.mkdir()

    base_without_metrics = dict(_mock_base_output())
    base_without_metrics.pop("cockpit_metrics_url")

    mocks = DocumentIAMocks()
    ctx = _shared_context()
    cfg = ObservabilityStackConfig()

    async def _scenario() -> None:
        resources = build_observability_stack(
            ctx,
            cfg,
            pulumi.Output.from_input(cast(BaseStackOutput, base_without_metrics)),
            grafana_http_headers=_MOCK_GRAFANA_HTTP_HEADERS,
            dashboards_dir=dash_dir,
            alerts_dir=alerts_dir,
        )
        for mrg in resources["metrics_rule_groups"]:
            await resolve_output(mrg.id)

    with pytest.raises(ValueError, match="cockpit_metrics_url"):
        run_with_pulumi_mocks(mocks, _scenario, project="observability", stack="shared")
