# Layer 1C — `stacks/observability` (`env=shared`) Technical Reference

This document specifies the architecture, security controls (IAM SSO, anti-SSRF, secret handling), typed cross-stack contract, webhook alerting configuration, and operational runbook for **`stacks/observability`** (`env=shared`), the **Layer 1C** Observability-as-Code stack of **Document IA** on Scaleway Cockpit.

---

## 1. Scope & Position in the Stack DAG

`stacks/observability` is a **singleton stack** strictly enforced to run with `env="shared"` (`validate_observability_config()` raises `ValueError` for any other environment). It isolates all Grafana dashboards, Scaleway Cockpit AlertManager infrastructure alerts, webhook routing, and custom Loki & Prometheus/Mimir alerting rules into an independent Pulumi state with **zero blast radius** on `stacks/base` (VPC, Container Registry, Loki log source), `stacks/network` (Private Networks, PGWs), or `stacks/analytics` (IPv4/IPv6 `/32` VPC Network ACLs).

- **Upstream dependency**: `stacks/base` (`env="shared"`) $\rightarrow$ `cockpit_grafana_url`, `cockpit_loki_url`, `cockpit_metrics_url` (Cockpit Prometheus Metrics source used by 4 dashboards and **required (fail-closed)** to deploy Metrics Ruler rules in `metrics_alerts/*.yaml`).
- **Downstream consumers**: None required in the core infra DAG (optional consumption via `get_observability_stack_output("shared")`).
- **Stateless reproducibility**: All resources provisioned in `stacks/observability` are 100 % declarative and stateless (`protect=False` across the stack), enabling clean teardowns and deterministic rebuilds from Git.
- **Declarative catalog**: `stacks/observability` provisions 6 thematic Grafana dashboards (`dashboards/*.json`), 4 Loki Ruler alert rule groups (`alerts/*.yaml`), and 1 Prometheus/Mimir Metrics Ruler alert rule group (`metrics_alerts/*.yaml`) covering API HTTP 5xx/health, worker workflows & LLM/OCR latencies, Redis Streams lag & DLQ, CronJobs (`RemovePPI`, `ReplicateAnalytics`, `dbt-transform`), K8s pod lifecycle (`OOMKilled`, `CrashLoopBackOff`, frequent restarts), K8s resources/KEDA autoscaling, and unified platform status.

### Intra-Stack Resource Dependency Graph

```mermaid
flowchart LR
    REF_BASE[["StackReference: stacks/base (shared)<br/>cockpit_grafana_url, cockpit_loki_url, cockpit_metrics_url"]]
    CFG["Pulumi.shared.yaml<br/>preconfigured_alert_products, rule_namespace,<br/>webhook_type + optional secure: webhook_url"]
    ENV["Runtime Env: GRAFANA_HTTP_HEADERS<br/>(injected from SCW_SECRET_KEY by with_observability_auth.sh / ci_pulumi_deploy.sh — never in Git or S3 state)"]

    REF_BASE & ENV --> G_PROV["pulumiverse_grafana.Provider<br/>url=cockpit_grafana_url, auth='anonymous'<br/>(0 http_headers input — reads GRAFANA_HTTP_HEADERS at runtime)<br/>store_dashboard_sha256=True"]

    G_PROV & SOURCES --> DS_LOKI["grafana.oss.get_data_source_output<br/>name='<source.name> - <region>' -> uid"]
    G_PROV --> G_FLD["grafana.oss.Folder<br/>title='Document IA', uid='document-ia'"]
    G_FLD & DS_LOKI --> G_DASH["grafana.oss.Dashboard[]<br/>(sorted dashboards/*.json,<br/>placeholder UID injected)"]

    CFG --> PRECONF["scaleway.observability.get_preconfigured_alert_output<br/>(Kubernetes, PostgreSQL, Redis, Load Balancer)"]
    REF_BASE & PRECONF --> AM["scaleway.observability.AlertManager<br/>preconfigured_alert_ids + contact_points=[] (0 email)"]

    REF_BASE --> SOURCES["scaleway.observability.get_sources_output (type='logs' | 'metrics')<br/>(match push_url == cockpit_loki_url & cockpit_metrics_url -> name & url)"]
    REF_BASE --> C_TOK["scaleway.observability.Token<br/>(cockpit-rules-documentia-shared)<br/>setup_logs_rules=True, setup_metrics_rules=True, setup_alerts=True<br/>(all 6 data read/write scopes False)"]

    AM & C_TOK & CFG --> WH["CockpitAlertmanagerConfig (optional)<br/>POST/GET/DELETE &lt;alert_manager_url&gt;/api/v1/alerts<br/>(Slack/Mattermost or Generic JSON webhook)"]
    SOURCES & C_TOK & AM --> RULES["CockpitRuleGroup[] (loki &amp; metrics)<br/>alerts/*.yaml -> &lt;loki_url&gt;/loki/api/v1/rules/&lt;ns&gt;<br/>metrics_alerts/*.yaml -> &lt;metrics_url&gt;/prometheus/config/v1/rules/&lt;ns&gt;"]

    G_DASH & AM & WH & RULES --> OUT[["Export: ObservabilityStackOutput<br/>(stack_data — 5 non-sensitive keys)"]]
```

---

## 2. Architecture & Design Decisions

### 2.1 Grafana IAM SSO (`pulumiverse-grafana`) — Zero Legacy User/Password

Scaleway Cockpit v2 authenticates Grafana natively via Scaleway IAM. `stacks/observability` configures `pulumiverse_grafana.Provider` with:
- `url=cockpit_grafana_url` (validated HTTPS URL from `stacks/base`).
- `auth="anonymous"` (disables legacy basic auth).
- **Runtime-only IAM header (`SEC-08`)**: `http_headers` is **deliberately omitted** from `grafana.Provider` so that `SCW_SECRET_KEY` is never persisted in the shared Pulumi S3 state (`observability/shared`). Instead, `scripts/with_observability_auth.sh` (routed automatically by `Makefile` for `stack=observability`) and `scripts/ci_pulumi_deploy.sh` (CI/CD, with GitHub Actions `::add-mask::`) serialize `SCW_SECRET_KEY` from the process environment into `GRAFANA_HTTP_HEADERS='{"X-Auth-Token": "..."}'` for the `pulumi-resource-grafana` plugin at runtime. Plan-time validation (`validate_grafana_runtime_auth()`) fails fast if `GRAFANA_HTTP_HEADERS` is missing, malformed, or contains control characters (CRLF injection guard), without ever returning or logging the secret.
- `store_dashboard_sha256=True` (prevents drift on volatile Grafana-side fields like `version` or internal numeric `id`).
- `delete_before_replace=True` on every `grafana.oss.Dashboard` resource so replacements on fixed dashboard UIDs never delete a newly created dashboard.

### 2.2 Zero Internal UUIDs in Git (`${DOCIA_LOKI_DATASOURCE_UID}` & `${DOCIA_METRICS_DATASOURCE_UID}`)

In compliance with Core Design Goal #3 (*Zero sensitive or internal identifiers in Git*), dashboard JSON files committed under `stacks/observability/dashboards/` **must never contain hardcoded Scaleway datasource UUIDs**:
- Dashboards reference `"uid": "${DOCIA_LOKI_DATASOURCE_UID}"` for Loki and `"uid": "${DOCIA_METRICS_DATASOURCE_UID}"` for Cockpit Prometheus Metrics (overridable via `observability:grafana_metrics_datasource_name`).
- `loaders.py` actively rejects any hardcoded UUID (all versions) found under `datasource` / `datasource.uid`.
- At deploy time, `scaleway.observability.get_sources_output(type="logs")` dynamically discovers the Cockpit Loki source whose `push_url` matches `BaseStackOutput.cockpit_loki_url` (zero hardcoded source name), derives the synchronized Grafana datasource name (`"<source.name> - <region>"`, overridable via `observability:grafana_loki_datasource_name`), resolves its live Grafana UID via `grafana.oss.get_data_source_output`, substitutes `${DOCIA_LOKI_DATASOURCE_UID}`, and serializes canonical sorted JSON (`sort_keys=True`) to guarantee **0 diff** on subsequent previews.

### 2.3 Scaleway AlertManager — 100 % Webhook Routing (Zero Email)

Scaleway's managed `scaleway.observability.AlertManager` resource only supports `email` in its `contact_points` argument. Because Document IA routes alerts exclusively to a **webhook** (Slack / Mattermost incoming webhook, or generic JSON webhook) with **zero email notifications**:
1. **`scaleway.observability.AlertManager`** enables the regional AlertManager and dynamically enables Scaleway's native managed-metric alerts (`preconfigured_alert_ids` filtered across `Kubernetes`, `PostgreSQL`, `Redis`, `Load Balancer` via `get_preconfigured_alert_output`, sorted and deduplicated) with **`contact_points=[]`**.
   - **Fail-fast guard**: If any product configured in `observability:preconfigured_alert_products` matches zero rules returned by Scaleway, `select_preconfigured_alert_ids()` raises an explicit `ValueError` listing the available `product_name` and `product_family` values.
2. **`CockpitAlertmanagerConfig`** (autonomous Pulumi dynamic resource in [`lib/infra_lib/cockpit_api.py`](../lib/infra_lib/cockpit_api.py)) pushes a declarative Mimir Alertmanager YAML configuration directly to `<alert_manager_url>/api/v1/alerts` using the dedicated scoped token (`setup_alerts=True`):
   - Supports `observability:webhook_type`:
     - `"slack"` *(default)*: renders `slack_configs` (compatible with both **Slack** and **Mattermost** incoming webhooks, including formatted status/severity/summary/description templates).
     - `"generic"`: renders `webhook_configs` (standard Prometheus Alertmanager HTTP POST JSON payload).
   - **Declarative ownership & replacement safety**: Because `/api/v1/alerts` is a singleton configuration per regional Alertmanager, each `POST` replaces the entire Alertmanager configuration (any receiver created manually in the Grafana UI will be overwritten on the next `pulumi up`), and `CockpitAlertmanagerConfig` sets `delete_before_replace=True` so replacements never delete a newly written configuration.
   - **Conditional provisioning**: If `observability:webhook_url` has not yet been set via `pulumi config set --secret`, `stacks/observability` still deploys cleanly (`alert_manager` enabled with preconfigured alerts and `contact_points=[]`, `alert_manager_webhook_configured=False`) and logs the exact `pulumi config set --secret` command required to activate webhook notifications.

### 2.4 Custom Alerting — Loki Ruler (LogQL) & Prometheus/Mimir Metrics Ruler (PromQL)

Document IA applications emit structured JSON logs and operational metrics (`redis_delivery`, `event_purge`) to Scaleway Cockpit Loki (`logs-documentia-shared`), while Kubernetes cluster and workload metrics (`k8s-monitoring` / `kube-state-metrics`) are scraped into Scaleway Cockpit Prometheus Metrics (`cockpit_metrics_url`) and queried by 4 Grafana dashboards (`platform-status`, `worker-monitoring`, `cronjobs-monitoring`, `k8s-resources-autoscaling`). Managed Scaleway infrastructure metrics (Redis, PostgreSQL RDB, Kapsule, Load Balancer) are monitored by Scaleway's `preconfigured_alert_ids`.

Custom alerting combines **Loki Ruler (LogQL)** for application logs (`alerts/*.yaml`) and **Prometheus/Mimir Metrics Ruler (PromQL)** for Kubernetes pod lifecycle events such as `OOMKilled` / `CrashLoopBackOff` (`metrics_alerts/*.yaml`):
- The dedicated Cockpit token `cockpit-rules-documentia-shared` enforces least privilege across all 9 explicit scopes: `setup_logs_rules=True`, `setup_metrics_rules=True`, `setup_alerts=True`, and all 6 data read/write scopes (`write_logs`, `query_logs`, `write_metrics`, `query_metrics`, `write_traces`, `query_traces`) explicitly set to `False`.
- `scaleway.observability.get_sources_output(type="logs" | "metrics")` dynamically resolves both regional Cockpit source names and base URLs by matching `push_url` against `cockpit_loki_url` and `cockpit_metrics_url` without modifying `stacks/base`.
- `CockpitRuleGroup` (autonomous Pulumi dynamic resource in [`lib/infra_lib/cockpit_api.py`](../lib/infra_lib/cockpit_api.py)) supports both `ruler_type="loki"` (`POST /loki/api/v1/rules/<namespace>`, `GET` / `DELETE /loki/api/v1/rules/<namespace>/<group_name>`) and `ruler_type="metrics"` (`POST /prometheus/config/v1/rules/<namespace>`, `GET` / `DELETE /prometheus/config/v1/rules/<namespace>/<group_name>`) using canonical YAML SHA-256 digests.

---

## 3. Security Controls Matrix

| Control | Implementation | Threat Mitigated |
|---|---|---|
| **IAM SSO Only (Zero State Secret — `SEC-08`)** | `pulumiverse_grafana.Provider(auth="anonymous")` with `http_headers` omitted; `GRAFANA_HTTP_HEADERS` (`X-Auth-Token`) injected strictly at runtime by `scripts/with_observability_auth.sh` / `scripts/ci_pulumi_deploy.sh` (JSON-serialized from env, never passed in argv, `::add-mask::` in CI) and validated plan-time by `validate_grafana_runtime_auth()` | Eliminates static Grafana admin passwords, preserves per-operator Audit Trail, and prevents `SCW_SECRET_KEY` persistence in the shared S3 Pulumi state |
| **Least-Privilege Cockpit Token** | `setup_logs_rules=True`, `setup_metrics_rules=True`, `setup_alerts=True`; all 6 read/write data scopes (`logs`/`metrics`/`traces`) explicitly `False`; token never exported in `stack_data` | Prevents a leaked rule-management token from reading or injecting production logs/metrics |
| **Anti-SSRF on Cockpit Endpoints** | `validate_cockpit_grafana_url()` validates `cockpit_grafana_url` against `.dashboard.cockpit.scaleway.com`, `.dashboard.obs.<region>.scw.cloud`, and `.dashboard.cockpit.<region>.scw.cloud`; `validate_cockpit_endpoint_url()` validates `cockpit_loki_url`, `cockpit_metrics_url`, `loki_source_url`, `metrics_source_url`, and `alert_manager_url` against `.cockpit.<region>.scw.cloud` and `.obs.<region>.scw.cloud`. Both enforce `https://`, port `443` only, no userinfo/query/fragment or percent-encoded path traversal (`..`, `\`), and HTTP redirects disabled (`_NoRedirectHandler`) | Blocks credential exfiltration (`X-Auth-Token` IAM key & `X-Token`) to arbitrary hosts or via 30x redirects |
| **Anti-SSRF on Webhook URL** | `validate_webhook_url()` enforces `https://`, valid port range (`1–65535`, blocking `:0`), rejects whitespace and embedded credentials, private/loopback/link-local/CGNAT/multicast IPs (including IPv4-mapped IPv6), abbreviated/octal/hex IPv4 literals, non-RFC-1123 hostnames/non-alphabetic TLDs, and `localhost`/`.local`/`.internal` suffixes | Prevents SSRF via misconfigured webhook destinations |
| **Secret Redaction & Encryption** | `webhook_url` stored exclusively via `pulumi config set --secret`; `additional_secret_outputs=["token", "webhook_url"]`; error bodies sanitize secrets (`[REDACTED]`), strip third-party URLs (`[REDACTED_URL]`) and ASCII control characters (`\x00-\x1f`, `\x7f`, including ANSI escapes), and cap HTTP reads (`1 MiB` response / `4 KiB` error / 512 chars message); `webhook_url` omitted from non-sensitive outputs | Prevents secret leakage in Pulumi previews, exception tracebacks, or S3 plaintext outputs |
| **Static Declarative Scanning** | `loaders.py` rejects `SCW...`, `dia_...`, `hooks.slack.com`, `Bearer `, `X-Auth-Token`, `X-Token`, and hardcoded UUIDs (all versions) in `datasource` / `datasource.uid` across every `dashboards/*.json`, `alerts/*.yaml`, and `metrics_alerts/*.yaml` | Defense-in-depth alongside Gitleaks against accidental credential commits |

---

## 4. Configuration Reference (`stacks/observability/Pulumi.shared.yaml`)

| Config Key | Type | Default | Description |
|---|---|---|---|
| `observability:base_env` | `str` | `"shared"` | Upstream `stacks/base` stack name |
| `observability:grafana_folder_title` | `str` | `"Document IA"` | Grafana folder title |
| `observability:grafana_folder_uid` | `str` | `"document-ia"` | Grafana folder UID (`[a-z0-9_-]`, 1–40 chars) |
| `observability:grafana_loki_datasource_name` | `str` | *(auto: `<source.name> - <region>`)* | Optional override for the synchronized Grafana Loki datasource name |
| `observability:grafana_metrics_datasource_name` | `str` | *(auto: `<source.name> - <region>`)* | Optional override for the synchronized Grafana Prometheus Metrics datasource name |
| `observability:rule_namespace` | `str` | `"document-ia"` | Loki & Metrics Ruler namespace |
| `observability:redis_lag_alert_threshold` | `int` | `150` | Threshold (`>= 1`) injected into `${DOCIA_REDIS_LAG_ALERT_THRESHOLD}` for `DocumentIARedisStreamHighLag` and `platform-status.json` |
| `observability:preconfigured_alert_products` | `list[str]` | `["Kubernetes", "PostgreSQL", "Redis", "Load Balancer"]` | Scaleway products whose managed preconfigured alerts are enabled |
| `observability:preconfigured_alert_ids` | `list[str]` | `[]` | Optional explicit preconfigured alert UUIDs to merge |
| `observability:preconfigured_alert_exclude_names` | `list[str]` | `[]` | Optional rule `name` or `display_name` values to exclude |
| `observability:webhook_type` | `str` | `"slack"` | Alertmanager receiver type: `"slack"` (Slack / Mattermost) or `"generic"` |
| `observability:webhook_send_resolved` | `bool` | `true` | Send resolved notifications to the webhook |
| `observability:webhook_url` | `secret str` | *(unset by default; encrypted in `Pulumi.shared.yaml`)* | HTTPS webhook URL configured via `pulumi config set --secret` |

---

## 5. Typed Cross-Stack Contract (`stacks/observability/outputs.py`)

```python
class ObservabilityStackOutput(TypedDict):
    grafana_url: str
    grafana_folder_uid: str
    dashboard_uids: list[str]
    alert_manager_enabled: bool
    alert_manager_webhook_configured: bool
```

All 5 fields exported under `stack_data` are strictly non-sensitive (`is_secret == False`).

---

## 6. Developer Guide: Adding Dashboards & Alert Rules (Loki & Metrics)

### 6.1 Adding a Grafana Dashboard (`stacks/observability/dashboards/*.json`)
1. Drop a valid JSON file into `stacks/observability/dashboards/` (files are loaded in deterministic alphabetical order).
2. Required fields: unique `uid` (`[a-z0-9_-]{1,40}`), non-empty `title`, non-empty `panels`, positive integer `schemaVersion`.
3. Reference Grafana datasources exclusively via placeholders (never hardcoded UUIDs):
   ```json
   "datasource": {
     "type": "loki",
     "uid": "${DOCIA_LOKI_DATASOURCE_UID}"
   }
   ```
   and for Cockpit Prometheus Metrics (`k8s-monitoring` / `kube-state-metrics`):
   ```json
   "datasource": {
     "type": "prometheus",
     "uid": "${DOCIA_METRICS_DATASOURCE_UID}"
   }
   ```
4. Run `make check && make gitleaks` (automatically validates JSON structure, UID uniqueness, and absence of secrets/hardcoded UUIDs).

#### Versioned Dashboards Catalog (`stacks/observability/dashboards/`)

| File | Grafana UID | Datasources | Scope |
|---|---|---|---|
| `api-monitoring.json` | `docia-api-monitoring` | Loki | HTTP request volume, status codes (2xx/4xx/5xx), latencies, error paths for `document-ia-api` |
| `cockpit-logs-overview.json` | `docia-cockpit-logs-overview` | Loki | Cross-service log volume, severity breakdown, scheduled tasks summary (`document-ia-task-scheduler` & `service="dbt-transform"`), live log stream |
| `cronjobs-monitoring.json` | `docia-cronjobs-monitoring` | Loki + Prometheus | Scheduled jobs monitoring (`remove-ppi` / `RemovePPI`, `replicate-analytics` / `ReplicateAnalytics`, `dbt-transform`): executions, success/failure/freshness-warning breakdown, execution durations (`elapsed_time_ms` / `duration_s`), K8s `kube-state-metrics` health (`kube_job_status_failed`, `kube_cronjob_status_last_successful_time`, `kube_cronjob_spec_suspend`), dbt model counts, and dedicated error log panels |
| `k8s-resources-autoscaling.json` | `docia-k8s-resources-autoscaling` | Prometheus + Loki | Cluster pod CPU/memory, container restarts, KEDA worker HPA scaling & Redis lag |
| `platform-status.json` | `docia-platform-status` | Loki + Prometheus | Single-pane traffic-light platform health overview aligned 1:1 with all Tchap alert conditions (`/api/v1/health` 5xx, API 5xx rate, Redis lag, Redis DLQ, worst workflow failure rate, CronJobs 24h failures), K8s pod/job health, live trends, unified critical error logs, and quick navigation links |
| `worker-monitoring.json` | `docia-worker-monitoring` | Loki + Prometheus | Workflow executions, success/error rates, processing latencies, and KEDA worker activity |

### 6.2 Adding an Alert Rule Group (`alerts/*.yaml` for Loki & `metrics_alerts/*.yaml` for Metrics)
1. Drop a `.yaml` file into `stacks/observability/alerts/` (LogQL rules pushed to Loki Ruler) or `stacks/observability/metrics_alerts/` (PromQL rules pushed to Prometheus/Mimir Metrics Ruler, e.g. `kube-state-metrics` queries). Both directories are loaded in deterministic alphabetical order (`.yml` files are explicitly rejected to prevent silent skips):
   ```yaml
   name: document-ia-api-alerts
   interval: 1m
   rules:
     - alert: DocumentIAApiHigh5xxRate
       expr: sum(rate({app="document-ia-api"} | json | status_code >= 500 [5m])) > 0.5
       for: 5m
       labels:
         severity: critical
       annotations:
         summary: "Elevated HTTP 5xx rate on document-ia-api"
         description: "More than 0.5 HTTP 5xx errors/s observed over the last 5 minutes."
   ```
2. Required fields: unique `name`, valid positive Prometheus `interval`, non-empty `rules` where each rule defines `alert`, delimiter-balanced `expr`, valid `for` duration, `labels.severity` in `{"info", "warning", "critical"}`, and non-empty `annotations.summary` & `annotations.description`.
3. Run `make check && make gitleaks`.

#### Versioned Loki Alert Rule Groups Catalog (`stacks/observability/alerts/`)

| File | Rule Group (`name`) | Rules | Severity | Scope |
|---|---|---|---|---|
| `api-alerts.yaml` | `document-ia-api-alerts` | `DocumentIAApiHigh5xxRate`, `DocumentIAApiHealthDegraded` | `critical` | Sustained HTTP 5xx error ratio (`>= 10 %` and `>= 5` errors over `5m`, `for: 2m`, excluding `/api/v1/health`) and `/api/v1/health` 5xx failures (`>= 3` over `5m`, `for: 1m`) across all environments, routed to `document-ia-webhook` (`send_resolved: true`) |
| `cronjobs-alerts.yaml` | `document-ia-cronjobs-alerts` | `DocumentIACronJobTaskFailed`, `DocumentIADbtTransformFailed`, `DocumentIADbtFreshnessWarning` | `critical` / `warning` | Immediate AlertManager/Tchap notification (`for: 0s`, `[5m]` lookback, `1m` eval, routed to `document-ia-webhook-no-resolved` with `send_resolved: false` via `component="cronjobs"` sub-route) on `RemovePPI` & `ReplicateAnalytics` failures (`app="document-ia-task-scheduler", logger="aggregator", status="failed"`), `dbt-transform` errors (`service="dbt-transform", level="error"`), and `dbt-transform` freshness guard warnings (`event="freshness_guard_failed"`) |
| `redis-pipeline-alerts.yaml` | `document-ia-redis-pipeline-alerts` | `DocumentIARedisStreamHighLag`, `DocumentIARedisDlqGrowth` | `warning` | Sustained Redis Streams backlog (`nb_execution_undelivered > observability:redis_lag_alert_threshold`, default `150`, `for: 5m`) and Redis DLQ growth (`>= 3` `moved to DLQ` warnings over `10m`, `for: 0s`, `logger!="aggregator"`) across all environments, routed to `document-ia-webhook` (`send_resolved: true`) |
| `worker-alerts.yaml` | `document-ia-worker-alerts` | `DocumentIAWorkflowHighFailureRate` | `critical` | Per-workflow failure ratio (`>= 20 %` and `>= 5` failed executions over `10m`, `for: 1m`, grouped by `env, workflow_id`) on `document-ia-worker`, routed to `document-ia-webhook` (`send_resolved: true`) |

#### Versioned Prometheus/Mimir Metrics Alert Rule Groups Catalog (`stacks/observability/metrics_alerts/`)

| File | Rule Group (`name`) | Rules | Severity | Scope |
|---|---|---|---|---|
| `k8s-pod-alerts.yaml` | `document-ia-k8s-pod-alerts` | `DocumentIAPodOOMKilled`, `DocumentIAPodCrashLoopBackOff`, `DocumentIAPodFrequentRestarts` | `critical` / `warning` | Kubernetes pod lifecycle alerts across `namespace=~"docia-.*"` (from `kube-state-metrics` via `k8s-monitoring`): immediate alert on `OOMKilled` joined with recent restart (`increase(...[15m]) > 0`, `for: 0m`, auto-resolves after 15m), sustained `CrashLoopBackOff` (`for: 2m`), and `>= 3` container restarts over `15m` (`for: 2m`), routed to `document-ia-webhook` (`send_resolved: true`) |

---

## 7. Operator Runbook & Live Smoke-Test Checklist

### 7.1 Required Scaleway IAM Permissions
- **Project `DocumentIA`**: `ObservabilityFullAccess`, plus Pulumi S3 state bucket access.

### 7.2 Configuring the Webhook Secret (Once Available)
```bash
pulumi -C stacks/observability stack select shared --create
pulumi -C stacks/observability config set --stack shared --secret \
  observability:webhook_url "https://hooks.example.com/services/..."
```
*(Optional: set `observability:webhook_type generic` if using a raw JSON webhook instead of Slack/Mattermost.)*

### 7.3 Deployment & Stage Gate Verification

> [!NOTE]
> Always invoke `preview`, `up`, `refresh`, and `destroy` via `make <cmd> stack=observability env=shared` (not raw `pulumi`), so `scripts/with_observability_auth.sh` injects `GRAFANA_HTTP_HEADERS` at runtime (`SEC-08`).

```bash
# 1. Offline static checks, unit tests & secret scanning
make check
make gitleaks

# 2. Plan & apply Layer 1C (shared)
make preview stack=observability env=shared
make up stack=observability env=shared
make output stack=observability env=shared
```

Verify each Stage Gate criterion:
1. **Non-sensitive outputs**: `make output stack=observability env=shared` prints all 5 `ObservabilityStackOutput` fields in plaintext (`alert_manager_enabled: true`).
2. **Grafana Folder & Dashboards (IAM SSO)**:
   ```bash
   GRAFANA_URL=$(make output stack=observability env=shared | python3 -c 'import json,sys; print(json.load(sys.stdin)["stack_data"]["grafana_url"])')
   curl -fsSL -H "X-Auth-Token: $SCW_SECRET_KEY" "$GRAFANA_URL/api/folders/document-ia"
   curl -fsSL -H "X-Auth-Token: $SCW_SECRET_KEY" "$GRAFANA_URL/api/search?folderUIDs=document-ia"
   ```
   Confirm the `Document IA` folder and every UID in `dashboard_uids` (`docia-cockpit-logs-overview`, ...) exist.
3. **AlertManager & Webhook Notification Test**:
   ```bash
   scw cockpit alert-manager get region=fr-par project-id="$SCW_DEFAULT_PROJECT_ID"
   scw cockpit test-alert trigger region=fr-par project-id="$SCW_DEFAULT_PROJECT_ID"
   ```
   Confirm `alert_manager` is enabled, zero email contact points are configured, and the test alert is delivered to the configured webhook channel.
4. **Loki & Metrics Ruler APIs**:
   - Query `GET <loki_source_url>/loki/api/v1/rules/document-ia` with `X-Token` to confirm active Loki (LogQL) rule groups.
   - Query `GET <metrics_source_url>/prometheus/config/v1/rules/document-ia` with `X-Token` to confirm active Metrics (PromQL) rule groups (`document-ia-k8s-pod-alerts`).
5. **Zero `SCW_SECRET_KEY` in Grafana Provider State (`SEC-08`)**:
   ```bash
   pulumi -C stacks/observability stack export --stack shared --show-secrets | python3 -c '
   import json, os, sys
   res = [r for r in json.load(sys.stdin)["deployment"]["resources"] if r.get("type") == "pulumi:providers:grafana"]
   blob = json.dumps(res)
   print("grafana_scw_secret:", blob.count(os.environ["SCW_SECRET_KEY"]), "httpHeaders:", blob.count("httpHeaders"))
   '
   ```
   Confirm both counts are `0`. *(Note: an unfiltered `grep` across the entire stack export still reports `2` encrypted occurrences inside `pulumi:providers:scaleway::default_*` — `inputs.secretKey` and `outputs.secretKey` — which is upstream `pulumiverse-scaleway` Terraform Bridge behavior shared across all Scaleway stacks.)*
6. **Idempotence (0 diff)**:
   Re-run `make preview stack=observability env=shared` and confirm **0 resources to create/update/replace/delete**.
