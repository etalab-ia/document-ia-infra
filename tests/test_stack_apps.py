from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Any, cast

import pulumi
import pytest
import yaml

from apps import AppsStackOutput, get_apps_stack_output
from apps.__main__ import AppsStackResources, build_apps_stack
from apps.config import (
    AppsStackConfig,
    load_apps_config,
    resolve_api_hostname,
    resolve_workload_image,
    validate_apps_config,
    validate_distinct_peppers,
    validate_document_ia_api_key,
    validate_fernet_key,
    validate_https_url,
    validate_pepper_secret,
)
from apps.ingress import (
    ANSSI_TLS_CIPHER_SUITES,
    SECURITY_HEADERS_MIDDLEWARE_NAME,
    TLS_OPTION_NAME,
)
from apps.network_policies import (
    CRON_ANALYTICS_EGRESS_CNP_NAME,
    CRON_PPI_EGRESS_CNP_NAME,
    PRIVATE_EGRESS_EXCEPT_CIDRS,
    TWO_D_DOC_CRL_HOSTS,
    WORKER_2DDOC_CRL_CNP_NAME,
)
from apps.secrets import (
    REGISTRY_PULL_SECRET_NAME,
    SECRET_ALLOWED_KEYS,
    SECRET_FORBIDDEN_KEYS,
    SENSITIVE_ENV_KEY_NAMES,
    build_dockerconfigjson,
    build_postgresql_url,
    build_redis_tls_url,
    compute_secret_checksum,
    validate_secret_payload,
)
from apps.workloads import (
    API_FORWARDED_ALLOW_IPS,
    API_GUNICORN_CMD_ARGS,
    API_TERMINATION_GRACE_PERIOD_SECONDS,
    PG_ANALYTICS_CA_CHECKSUM_ANNOTATION,
    PG_MAIN_CA_CHECKSUM_ANNOTATION,
    REDIS_CA_CHECKSUM_ANNOTATION,
    SECRET_CHECKSUM_ANNOTATION,
)
from base import BaseStackOutput
from cluster import ClusterStackSecrets
from cluster_addons import ClusterAddonsStackOutput
from data import DataStackOutput, DataStackSecrets
from infra_lib import STACK_DATA_KEY, STACK_SECRETS_KEY, InfraContext
from network import NetworkStackSecrets
from postgres_analytics import PostgresAnalyticsStackSecrets
from pulumi_mocks import (
    DEFAULT_MOCK_PG_CA_CERT,
    DEFAULT_MOCK_REDIS_CA_CERT,
    DocumentIAMocks,
    get_exported_outputs,
    is_output_secret,
    resolve_output,
    run_with_pulumi_mocks,
)

_REPO_ROOT = Path(__file__).resolve().parent.parent
_PROJECT_ID = "11111111-2222-4333-8444-555555555555"


# ---------------------------------------------------------------------------
# Générateurs de fixtures synthétiques (zéro chaîne littérale Gitleaks/GitGuardian)
# ---------------------------------------------------------------------------


def _synthetic_scw_access_key() -> str:
    return "SCW" + "A" * 17


def _synthetic_fernet_key(fill: bytes = b"k") -> str:
    return base64.urlsafe_b64encode(fill * 32).decode("ascii")


def _synthetic_api_key(env: str = "staging", version: str = "2") -> str:
    return f"dia_{env}_{version}_" + "A" * 8 + "_" + "B" * 32 + "_CCCC"


def _synthetic_malformed_api_key(*parts: str) -> str:
    return "_".join(parts)


def _synthetic_pepper(char: str) -> str:
    return char * 40


def _synthetic_basic_auth_url(scheme: str, user: str, pwd: str, host_and_path: str) -> str:
    return f"{scheme}://{user}:{pwd}@{host_and_path}"


def _synthetic_special_pwd(parts: tuple[str, ...]) -> str:
    return "".join(parts)


def _apps_context(env: str = "staging") -> InfraContext:
    return InfraContext(
        env=env,
        stack_name="apps",
        project_id=_PROJECT_ID,
        region="fr-par",
        zone="fr-par-1",
    )


def _valid_apps_config(env: str = "staging", **overrides: Any) -> AppsStackConfig:
    is_prod = env == "prod"
    defaults: dict[str, Any] = {
        "openai_api_key": "mock-openai-" + env,
        "api_key_pepper_hash": _synthetic_pepper("h"),
        "api_key_pepper_chk": _synthetic_pepper("c"),
        "webhook_secret_encryption_key": _synthetic_fernet_key(b"w"),
        "document_ia_api_key": _synthetic_api_key(env=env),
        "registry_pull_password": "mock-registry-pull-" + env,
        "network_env": env,
        "cluster_env": env,
        "api_replicas": 1,
        "web_concurrency": 2 if is_prod else 1,
        "rate_limit_requests_per_minute": 300 if is_prod else 100,
        "rate_limit_requests_per_day": 5000 if is_prod else 1000,
        "keda_min_replicas": 2 if is_prod else 1,
        "keda_max_replicas": 5 if is_prod else 3,
        "api_image_digest": ("sha256:" + "1" * 64) if is_prod else None,
        "worker_image_digest": ("sha256:" + "2" * 64) if is_prod else None,
        "remove_ppi_image_digest": ("sha256:" + "3" * 64) if is_prod else None,
        "replicate_analytics_image_digest": ("sha256:" + "4" * 64) if is_prod else None,
    }
    defaults.update(overrides)
    return AppsStackConfig(**defaults)


def _mock_base_output() -> BaseStackOutput:
    return {
        "region": "fr-par",
        "vpc_id": "fr-par/vpc-documentia-shared-id",
        "analytics_subnet_cidr": "172.16.0.0/22",
        "boundary_subnet_cidrs": {
            "staging": "172.16.4.0/22",
            "sandbox": "172.16.8.0/22",
            "prod": "172.16.12.0/22",
        },
        "cockpit_grafana_url": "https://mock.dashboard.obs.fr-par.scw.cloud",
        "cockpit_loki_url": "https://logs.cockpit.fr-par.scw.cloud/loki/api/v1/push",
        "cockpit_metrics_url": "https://metrics.cockpit.fr-par.scw.cloud/api/v1/push",
        "registry_namespace_id": "fr-par/ns-registry-id",
        "registry_endpoint": "rg.fr-par.scw.cloud/registry-documentia-shared",
    }


def _mock_network_secrets() -> NetworkStackSecrets:
    return {
        "cockpit_loki_token": "mock-cockpit-loki-token",
        "cockpit_metrics_token": "mock-cockpit-metrics-token",
    }


def _mock_data_output(env: str = "staging", **overrides: Any) -> DataStackOutput:
    base: dict[str, Any] = {
        "env": env,
        "network_boundary": env,
        "s3_bucket_name": f"documents-documentia-{env}",
        "s3_endpoint_url": "https://s3.fr-par.scw.cloud",
        "s3_region": "fr-par",
        "pg_main_instance_id": f"fr-par/pg-main-documentia-{env}-id",
        "pg_main_private_host": "172.16.4.10",
        "pg_main_port": 5432,
        "pg_main_db_name": "document_ia",
        "pg_main_api_user": f"docia_{env}_api",
        "pg_main_worker_user": f"docia_{env}_worker",
        "pg_main_evals_db_name": "document_ia_evals",
        "pg_main_evals_user": f"docia_{env}_evals",
        "redis_cluster_id": f"fr-par-1/redis-documentia-{env}-id",
        "redis_private_host": "172.16.4.20",
        "redis_port": 6379,
        "redis_tls_enabled": True,
        "analytics_db_private_host": "172.16.0.10",
        "analytics_db_port": 5432,
        "analytics_db_name": "docia_analytics",
        "analytics_db_schema": f"data_{env}",
        "analytics_db_user": f"docia_{env}_analytics",
    }
    base.update(overrides)
    return cast(DataStackOutput, base)


def _mock_data_secrets(env: str = "staging", **overrides: Any) -> DataStackSecrets:
    base: dict[str, Any] = {
        "s3_iam_application_id": "22222222-3333-4444-8555-666666666666",
        "s3_access_key": _synthetic_scw_access_key(),
        "s3_secret_key": "33333333-4444-4555-8666-777777777777",
        "pg_main_api_password": _synthetic_special_pwd(("pg-api-", "p@ss:", env, "/#1")),
        "pg_main_worker_password": _synthetic_special_pwd(("pg-worker-", "p@ss:", env, "/#2")),
        "pg_main_evals_password": _synthetic_special_pwd(
            ("pg-evals-", env, chr(64), chr(58), chr(47), chr(35), "4")
        ),
        "pg_ca_certificate": DEFAULT_MOCK_PG_CA_CERT,
        "redis_username": f"docia_{env}_redis",
        "redis_password": _synthetic_special_pwd(("redis-", "p@ss:", env, "/#3")),
        "redis_ca_cert": DEFAULT_MOCK_REDIS_CA_CERT,
    }
    base.update(overrides)
    return cast(DataStackSecrets, base)


def _mock_pg_analytics_secrets(**overrides: Any) -> PostgresAnalyticsStackSecrets:
    base: dict[str, Any] = {
        "metabase_db_password": "mock-metabase-password",
        "dbt_db_password": "mock-dbt-password",
        "env_db_passwords": {
            "staging": _synthetic_special_pwd(("analytics-", "p@ss:staging", "/#1")),
            "sandbox": _synthetic_special_pwd(("analytics-", "p@ss:sandbox", "/#2")),
            "prod": _synthetic_special_pwd(("analytics-", "p@ss:prod", "/#3")),
        },
        "pg_ca_certificate": DEFAULT_MOCK_PG_CA_CERT,
    }
    base.update(overrides)
    return cast(PostgresAnalyticsStackSecrets, base)


def _mock_cluster_output(env: str = "staging", **overrides: Any) -> ClusterAddonsStackOutput:
    base: dict[str, Any] = {
        "boundary": env,
        "kapsule_cluster_id": f"fr-par/k8s-documentia-{env}-id",
        "kapsule_version": "1.37",
        "api_system_pool_id": f"fr-par/pool-api-system-{env}-id",
        "workers_pool_id": f"fr-par/pool-workers-{env}-id",
        "ingress_class_name": "traefik",
        "cert_manager_issuer_name": "letsencrypt-prod",
        "load_balancer_ip": "203.0.113.20",
        "namespaces": {env: f"docia-{env}"},
        "arc_runner_scale_set_name": None,
    }
    base.update(overrides)
    return cast(ClusterAddonsStackOutput, base)


def _mock_cluster_secrets() -> ClusterStackSecrets:
    return {"kubeconfig": "apiVersion: v1\nkind: Config\nclusters: []\n"}


class _FakeConfig:
    """Stub minimal de `pulumi.Config` pour tester `load_apps_config` hors runtime."""

    def __init__(self, values: dict[str, Any], secrets: dict[str, str] | None = None) -> None:
        self._values = values
        self._secrets = secrets or {}

    def get(self, key: str) -> str | None:
        val = self._values.get(key)
        return str(val) if val is not None else None

    def require(self, key: str) -> str:
        val = self.get(key)
        if val is None:
            raise KeyError(f"Missing required config key: {key}")
        return val

    def get_bool(self, key: str) -> bool | None:
        val = self._values.get(key)
        if val is None:
            return None
        if isinstance(val, bool):
            return val
        return str(val).lower() == "true"

    def get_int(self, key: str) -> int | None:
        val = self._values.get(key)
        return int(val) if val is not None else None

    def get_float(self, key: str) -> float | None:
        val = self._values.get(key)
        return float(val) if val is not None else None

    def get_secret(self, key: str) -> str | None:
        return self._secrets.get(key)

    def require_secret(self, key: str) -> str:
        if key not in self._secrets:
            raise KeyError(f"Missing required secret key: {key}")
        return self._secrets[key]


def _default_fake_secrets(env: str = "staging") -> dict[str, str]:
    return {
        "openai_api_key": f"mock-openai-{env}",
        "api_key_pepper_hash": _synthetic_pepper("h"),
        "api_key_pepper_chk": _synthetic_pepper("c"),
        "webhook_secret_encryption_key": _synthetic_fernet_key(b"w"),
        "document_ia_api_key": _synthetic_api_key(env=env),
        "registry_pull_password": f"mock-registry-pass-{env}",
    }


async def _await_apps_resources(resources: AppsStackResources) -> None:
    for secret in resources["secrets"].all_secrets():
        await resolve_output(secret.id)
    for netpol in resources["network_policies"].all_policies():
        await resolve_output(netpol.id)
    await resolve_output(resources["workloads"].api_deployment.id)
    await resolve_output(resources["workloads"].api_service.id)
    await resolve_output(resources["workloads"].worker_deployment.id)
    await resolve_output(resources["keda"].trigger_authentication.id)
    await resolve_output(resources["keda"].scaled_object.id)
    await resolve_output(resources["cronjobs"].remove_ppi.id)
    await resolve_output(resources["cronjobs"].replicate_analytics.id)
    if resources["ingress"] is not None:
        await resolve_output(resources["ingress"].tls_option.id)
        await resolve_output(resources["ingress"].security_headers_middleware.id)
        await resolve_output(resources["ingress"].ingress.id)


def _env_list_to_dict(env_list: list[dict[str, Any]]) -> dict[str, str]:
    return {entry["name"]: entry["value"] for entry in env_list}


def _unwrap_pulumi_secret_map(raw: Any) -> dict[str, str]:
    """Vérifie que `stringData` est chiffré par Pulumi (secret sentinel) puis extrait le dict."""
    assert isinstance(raw, dict)
    assert "4dabf18193072939515e22adb298388d" in raw, (
        "stringData du Secret Kubernetes doit être enveloppé dans pulumi.Output.secret(...)"
    )
    value = raw["value"]
    assert isinstance(value, dict)
    return cast(dict[str, str], value)


def _build_default_stack(
    ctx: InfraContext,
    cfg: AppsStackConfig,
    *,
    base_out: BaseStackOutput | None = None,
    net_sec: NetworkStackSecrets | None = None,
    data_out: DataStackOutput | None = None,
    data_sec: DataStackSecrets | None = None,
    pg_ana_sec: PostgresAnalyticsStackSecrets | None = None,
    cluster_out: ClusterAddonsStackOutput | None = None,
    cluster_sec: ClusterStackSecrets | None = None,
) -> AppsStackResources:
    return build_apps_stack(
        ctx,
        cfg,
        base_output=pulumi.Output.from_input(base_out or _mock_base_output()),
        network_secrets=pulumi.Output.secret(net_sec or _mock_network_secrets()),
        data_output=pulumi.Output.from_input(data_out or _mock_data_output(ctx.env)),
        data_secrets=pulumi.Output.secret(data_sec or _mock_data_secrets(ctx.env)),
        pg_analytics_secrets=pulumi.Output.secret(pg_ana_sec or _mock_pg_analytics_secrets()),
        cluster_output=pulumi.Output.from_input(cluster_out or _mock_cluster_output(ctx.env)),
        cluster_secrets=pulumi.Output.secret(cluster_sec or _mock_cluster_secrets()),
    )


# ---------------------------------------------------------------------------
# 1. Chargement, valeurs par défaut, masquage repr() et garde-fous plan-time
# ---------------------------------------------------------------------------


def test_load_apps_config_applies_defaults_non_prod_and_prod() -> None:
    """`load_apps_config` applique les valeurs arbitrées par défaut (non-prod vs prod)."""
    staging_cfg = load_apps_config(
        cast(pulumi.Config, _FakeConfig({}, _default_fake_secrets("staging"))),
        env="staging",
        is_prod=False,
    )
    assert staging_cfg.app_env == "staging"
    assert staging_cfg.base_env == "shared"
    assert staging_cfg.network_env == "staging"
    assert staging_cfg.cluster_env == "staging"
    assert staging_cfg.app_image_version == "v1.1.1"
    assert staging_cfg.base_domain == "document-ia.beta.gouv.fr"
    assert staging_cfg.base_url is None
    assert staging_cfg.event_consumer_group == "document-ia-worker-workflow"
    assert staging_cfg.pg_ssl_mode == "verify-ca"
    assert staging_cfg.ingress_enabled is True
    assert staging_cfg.api_replicas == 1
    assert staging_cfg.web_concurrency == 1
    assert staging_cfg.api_key_allow_v1 is False
    assert staging_cfg.rate_limit_requests_per_minute == 100
    assert staging_cfg.rate_limit_requests_per_day == 1000
    assert staging_cfg.worker_cpu_request == "1500m"
    assert staging_cfg.worker_omp_num_threads == 2
    assert staging_cfg.worker_omp_thread_limit == 2
    assert staging_cfg.qrdet_model_size == "s"
    assert staging_cfg.worker_drain_timeout_s == 150.0
    assert staging_cfg.worker_shutdown_timeout_s == 170.0
    assert staging_cfg.keda_min_replicas == 1
    assert staging_cfg.keda_max_replicas == 3
    assert staging_cfg.keda_lag_count == 10
    assert staging_cfg.keda_polling_interval == 30
    assert staging_cfg.registry_pull_username == "nologin"

    prod_cfg = load_apps_config(
        cast(pulumi.Config, _FakeConfig({}, _default_fake_secrets("prod"))),
        env="prod",
        is_prod=True,
    )
    assert prod_cfg.app_env == "prod"
    assert prod_cfg.api_key_allow_v1 is False
    assert prod_cfg.api_replicas == 1
    assert prod_cfg.web_concurrency == 2
    assert prod_cfg.rate_limit_requests_per_minute == 300
    assert prod_cfg.rate_limit_requests_per_day == 5000
    assert prod_cfg.worker_cpu_request == "1500m"
    assert prod_cfg.worker_omp_num_threads == 2
    assert prod_cfg.worker_omp_thread_limit == 2
    assert prod_cfg.keda_min_replicas == 2
    assert prod_cfg.keda_max_replicas == 5

    direct_cfg = _valid_apps_config("staging")
    assert direct_cfg.worker_cpu_request == "1500m"
    assert direct_cfg.worker_omp_num_threads == 2
    assert direct_cfg.worker_omp_thread_limit == 2


def test_apps_config_repr_hides_all_secrets() -> None:
    """`repr(AppsStackConfig)` ne doit exposer aucun secret."""
    cfg = _valid_apps_config("staging")
    rendered = repr(cfg)
    for secret_val in (
        cfg.openai_api_key,
        cfg.api_key_pepper_hash,
        cfg.api_key_pepper_chk,
        cfg.webhook_secret_encryption_key,
        cfg.document_ia_api_key,
        cfg.registry_pull_password,
    ):
        assert isinstance(secret_val, str)
        assert secret_val not in rendered


@pytest.mark.parametrize(
    ("env", "overrides", "match"),
    [
        ("shared", {}, "env='shared'"),
        ("Bad_Env", {}, "Nom d'environnement invalide"),
        ("staging_1", {}, "Nom d'environnement invalide"),
        ("staging-", {}, "Nom d'environnement invalide"),
        ("staging", {"network_env": "shared"}, "network_env invalide"),
        ("staging", {"cluster_env": "shared"}, "cluster_env invalide"),
        ("staging", {"app_image_version": ""}, "app_image_version invalide"),
        ("staging", {"app_image_version": "latest"}, "latest"),
        ("staging", {"app_image_version": "LATEST"}, "latest"),
        ("staging", {"api_image": "rg.fr-par.scw.cloud/ns/document-ia-api:latest"}, "latest"),
        ("staging", {"worker_image": "rg.fr-par.scw.cloud/ns/document-ia-worker"}, "tag explicite"),
        (
            "staging",
            {"remove_ppi_image": "rg.fr-par.scw.cloud/ns/document-ia-remove-ppi@sha256:nothex"},
            "digest OCI",
        ),
        (
            "staging",
            {"api_image": "INVALID_REPO/api@sha256:" + "a" * 64},
            "nom de dépôt OCI invalide",
        ),
        (
            "staging",
            {"api_image": "rg.fr-par.scw.cloud/ns/api:latest@sha256:" + "a" * 64},
            "latest",
        ),
        (
            "staging",
            {"api_image": "rg.fr-par.scw.cloud/ns/api:bad$tag@sha256:" + "a" * 64},
            "tag OCI invalide",
        ),
        (
            "staging",
            {
                "api_key_pepper_hash": _synthetic_pepper("z"),
                "api_key_pepper_chk": _synthetic_pepper("z"),
            },
            "strictement distincts",
        ),
        ("staging", {"api_key_pepper_hash": "default_pepper_hash_value"}, "valeur par défaut"),
        ("staging", {"api_key_pepper_chk": "default_pepper_chk_value"}, "valeur par défaut"),
        ("staging", {"api_key_pepper_hash": "too-short-pepper"}, "longueur minimale"),
        ("staging", {"webhook_secret_encryption_key": "not-a-fernet-key"}, "clé Fernet"),
        (
            "staging",
            {"webhook_secret_encryption_key": "A" * 44},
            "urlsafe-base64",
        ),
        (
            "staging",
            {"document_ia_api_key": _synthetic_api_key(env="prod")},
            "dia_staging_",
        ),
        (
            "staging",
            {
                "document_ia_api_key": _synthetic_malformed_api_key(
                    "dia", "staging", "3", "aaa", "bbb", "ccc"
                )
            },
            "dia_staging_",
        ),
        (
            "staging",
            {"document_ia_api_key": _synthetic_malformed_api_key("dia", "staging", "2", "only")},
            "structure",
        ),
        ("staging", {"openai_api_key": "   "}, "openai_api_key invalide"),
        ("staging", {"registry_pull_password": ""}, "registry_pull_password invalide"),
        ("staging", {"registry_pull_username": "user:bad"}, "registry_pull_username invalide"),
        ("staging", {"pg_ssl_mode": None}, "pg_ssl_mode invalide"),
        ("staging", {"pg_ssl_mode": ""}, "pg_ssl_mode invalide"),
        ("staging", {"pg_ssl_mode": "invalid-mode"}, "pg_ssl_mode invalide"),
        ("staging", {"pg_ssl_mode": "disable"}, "pg_ssl_mode invalide"),
        ("staging", {"pg_ssl_mode": "allow"}, "pg_ssl_mode invalide"),
        ("staging", {"pg_ssl_mode": "prefer"}, "pg_ssl_mode invalide"),
        ("staging", {"pg_ssl_mode": "require"}, "pg_ssl_mode invalide"),
        ("staging", {"event_consumer_group": "bad group name"}, "event_consumer_group invalide"),
        ("staging", {"base_domain": "example.com"}, "placeholder"),
        ("staging", {"base_domain": "localhost"}, "FQDN"),
        ("staging", {"api_hostname": "api.example.org"}, "placeholder"),
        ("staging", {"openai_base_url": "http://albert.api.etalab.gouv.fr/v1"}, "https://"),
        ("staging", {"openai_base_url": "https://127.0.0.1/v1"}, "IP non publique/globale"),
        ("staging", {"openai_base_url": "https://100.64.0.1/v1"}, "IP non publique/globale"),
        ("staging", {"openai_base_url": "https://0.0.0.0/v1"}, "IP non publique/globale"),
        (
            "staging",
            {
                "openai_base_url": _synthetic_basic_auth_url(
                    "https", "usr", "tok", "albert.api.etalab.gouv.fr/v1"
                )
            },
            "identifiants embarqués",
        ),
        ("staging", {"api_replicas": 0}, "api_replicas invalide"),
        ("staging", {"web_concurrency": 0}, "web_concurrency invalide"),
        ("staging", {"max_file_size": 0}, "max_file_size invalide"),
        ("staging", {"rate_limit_requests_per_minute": 0}, "rate_limit_requests_per_minute"),
        ("staging", {"rate_limit_requests_per_day": -5}, "rate_limit_requests_per_day"),
        ("staging", {"redis_worker_number": 0}, "redis_worker_number"),
        ("staging", {"worker_db_max_connections": 0}, "worker_db_max_connections"),
        ("staging", {"worker_cpu_request": ""}, "worker_cpu_request invalide"),
        ("staging", {"worker_cpu_request": "0"}, "worker_cpu_request invalide"),
        ("staging", {"worker_cpu_request": "0m"}, "worker_cpu_request invalide"),
        ("staging", {"worker_cpu_request": "50m"}, "worker_cpu_request invalide"),
        ("staging", {"worker_cpu_request": "-500m"}, "worker_cpu_request invalide"),
        ("staging", {"worker_cpu_request": "2Gi"}, "worker_cpu_request invalide"),
        ("staging", {"worker_cpu_request": "abc"}, "worker_cpu_request invalide"),
        ("staging", {"worker_cpu_request": " 1500m"}, "worker_cpu_request invalide"),
        ("staging", {"worker_cpu_request": True}, "worker_cpu_request invalide"),
        ("staging", {"worker_cpu_request": 1500}, "worker_cpu_request invalide"),
        ("staging", {"worker_cpu_request": "1\u0660\u0660m"}, "worker_cpu_request invalide"),
        ("staging", {"worker_cpu_request": "1500"}, "worker_cpu_request invalide"),
        ("staging", {"worker_cpu_request": "NaN"}, "worker_cpu_request invalide"),
        ("staging", {"worker_cpu_request": "Infinity"}, "worker_cpu_request invalide"),
        ("staging", {"worker_cpu_request": "1e3"}, "worker_cpu_request invalide"),
        ("staging", {"worker_cpu_request": "1500m\n"}, "worker_cpu_request invalide"),
        ("staging", {"worker_omp_num_threads": 0}, "worker_omp_num_threads invalide"),
        ("staging", {"worker_omp_num_threads": -1}, "worker_omp_num_threads invalide"),
        ("staging", {"worker_omp_num_threads": True}, "worker_omp_num_threads invalide"),
        ("staging", {"worker_omp_num_threads": 17}, "worker_omp_num_threads invalide"),
        ("staging", {"worker_omp_thread_limit": 0}, "worker_omp_thread_limit invalide"),
        ("staging", {"worker_omp_thread_limit": -1}, "worker_omp_thread_limit invalide"),
        ("staging", {"worker_omp_thread_limit": False}, "worker_omp_thread_limit invalide"),
        ("staging", {"worker_omp_thread_limit": 17}, "worker_omp_thread_limit invalide"),
        ("staging", {"keda_min_replicas": 0}, "keda_min_replicas invalide"),
        ("prod", {"keda_min_replicas": 1}, "keda_min_replicas invalide"),
        ("staging", {"keda_min_replicas": 4, "keda_max_replicas": 3}, "keda_max_replicas invalide"),
        ("staging", {"keda_lag_count": 0}, "keda_lag_count invalide"),
        ("staging", {"keda_polling_interval": 4}, "keda_polling_interval invalide"),
        ("staging", {"ppi_retention_days": 8}, "ppi_retention_days invalide"),
        ("staging", {"ppi_retention_days": 0}, "ppi_retention_days invalide"),
        ("staging", {"app_env": "shared"}, "app_env invalide"),
        ("staging", {"app_env": "Bad_App_Env"}, "app_env invalide"),
        ("staging", {"app_env": "staging-"}, "app_env invalide"),
        ("staging", {"base_url": "http://api.staging.document-ia.beta.gouv.fr"}, "https://"),
        (
            "staging",
            {
                "base_url": _synthetic_basic_auth_url(
                    "https", "usr", "tok", "api.staging.document-ia.beta.gouv.fr"
                )
            },
            "identifiants embarqués",
        ),
        ("staging", {"base_url": "https://100.64.0.1"}, "IP non publique/globale"),
        ("staging", {"qrdet_model_size": "n"}, "qrdet_model_size invalide"),
        ("staging", {"qrdet_model_size": "m"}, "qrdet_model_size invalide"),
        ("staging", {"qrdet_model_size": "l"}, "qrdet_model_size invalide"),
        ("staging", {"qrdet_model_size": "xl"}, "qrdet_model_size invalide"),
        ("staging", {"qrdet_model_size": ""}, "qrdet_model_size invalide"),
        ("staging", {"worker_drain_timeout_s": -1.0}, "worker_drain_timeout_s invalide"),
        ("staging", {"worker_drain_timeout_s": 301.0}, "worker_drain_timeout_s invalide"),
        ("staging", {"worker_drain_timeout_s": float("nan")}, "worker_drain_timeout_s invalide"),
        ("staging", {"worker_drain_timeout_s": float("inf")}, "worker_drain_timeout_s invalide"),
        ("staging", {"worker_drain_timeout_s": True}, "worker_drain_timeout_s invalide"),
        ("staging", {"worker_shutdown_timeout_s": 0.5}, "worker_shutdown_timeout_s invalide"),
        ("staging", {"worker_shutdown_timeout_s": 301.0}, "worker_shutdown_timeout_s invalide"),
        (
            "staging",
            {"worker_shutdown_timeout_s": float("nan")},
            "worker_shutdown_timeout_s invalide",
        ),
        ("staging", {"worker_shutdown_timeout_s": False}, "worker_shutdown_timeout_s invalide"),
        (
            "staging",
            {"worker_drain_timeout_s": 180.0, "worker_shutdown_timeout_s": 170.0},
            "worker_shutdown_timeout_s doit être >= worker_drain_timeout_s",
        ),
        # SEC-10 : digests obligatoires et overrides *_image interdits en prod
        ("prod", {"api_image_digest": None}, "api_image_digest manquant"),
        ("prod", {"worker_image_digest": None}, "worker_image_digest manquant"),
        ("prod", {"remove_ppi_image_digest": None}, "remove_ppi_image_digest manquant"),
        (
            "prod",
            {"replicate_analytics_image_digest": None},
            "replicate_analytics_image_digest manquant",
        ),
        (
            "prod",
            {"api_image": "rg.fr-par.scw.cloud/registry-documentia-shared/document-ia-api:v1.1.1"},
            "api_image invalide : les overrides",
        ),
        (
            "prod",
            {
                "api_image": (
                    "rg.fr-par.scw.cloud/registry-documentia-shared/document-ia-api"
                    "@sha256:" + "a" * 64
                )
            },
            "api_image invalide : les overrides",
        ),
        (
            "prod",
            {
                "worker_image": (
                    "rg.fr-par.scw.cloud/registry-documentia-shared/document-ia-worker"
                    "@sha256:" + "b" * 64
                )
            },
            "worker_image invalide : les overrides",
        ),
        (
            "prod",
            {
                "remove_ppi_image": (
                    "rg.fr-par.scw.cloud/registry-documentia-shared/document-ia-remove-ppi"
                    "@sha256:" + "c" * 64
                )
            },
            "remove_ppi_image invalide : les overrides",
        ),
        (
            "prod",
            {
                "replicate_analytics_image": (
                    "rg.fr-par.scw.cloud/registry-documentia-shared/document-ia-replicate-analytics"
                    "@sha256:" + "d" * 64
                )
            },
            "replicate_analytics_image invalide : les overrides",
        ),
        # SEC-10 : digests mal formés ou placeholder tout-zéro rejetés dans tous les environnements
        ("staging", {"api_image_digest": "sha256:" + "A" * 64}, "api_image_digest invalide"),
        ("prod", {"api_image_digest": "sha256:" + "A" * 64}, "api_image_digest invalide"),
        ("staging", {"worker_image_digest": "md5:" + "a" * 64}, "worker_image_digest invalide"),
        ("sandbox", {"remove_ppi_image_digest": "sha256:" + "a" * 63}, "remove_ppi_image_digest"),
        (
            "prod",
            {"replicate_analytics_image_digest": "sha256:" + "g" * 64},
            "replicate_analytics_image_digest invalide",
        ),
        ("staging", {"api_image_digest": "sha256:" + "0" * 64}, "placeholder tout-zéro"),
        ("sandbox", {"worker_image_digest": "sha256:" + "0" * 64}, "placeholder tout-zéro"),
        ("prod", {"remove_ppi_image_digest": "sha256:" + "0" * 64}, "placeholder tout-zéro"),
        (
            "staging",
            {
                "api_image": (
                    "rg.fr-par.scw.cloud/registry-documentia-shared/document-ia-api"
                    "@sha256:" + "0" * 64
                )
            },
            "placeholder tout-zéro",
        ),
        # SEC-10 : digests vides / blancs construits directement dans AppsStackConfig
        ("staging", {"api_image_digest": ""}, "api_image_digest invalide"),
        ("staging", {"worker_image_digest": "   "}, "worker_image_digest invalide"),
        ("prod", {"remove_ppi_image_digest": ""}, "remove_ppi_image_digest invalide"),
        ("prod", {"replicate_analytics_image_digest": "   "}, "replicate_analytics_image_digest"),
        # SEC-10 : exclusion mutuelle *_image / *_image_digest en non-prod
        (
            "staging",
            {
                "api_image": (
                    "rg.fr-par.scw.cloud/registry-documentia-shared/document-ia-api:staging-1"
                ),
                "api_image_digest": "sha256:" + "a" * 64,
            },
            "api_image et api_image_digest sont mutuellement exclusifs",
        ),
        (
            "sandbox",
            {
                "worker_image": (
                    "rg.fr-par.scw.cloud/registry-documentia-shared/document-ia-worker"
                    "@sha256:" + "b" * 64
                ),
                "worker_image_digest": "sha256:" + "c" * 64,
            },
            "worker_image et worker_image_digest sont mutuellement exclusifs",
        ),
    ],
)
def test_validate_apps_config_rejects_invalid_configs(
    env: str,
    overrides: dict[str, Any],
    match: str,
) -> None:
    """`validate_apps_config` rejette fail-closed toute configuration invalide ou risquée."""
    cfg = _valid_apps_config(
        env if env in {"staging", "sandbox", "prod"} else "staging", **overrides
    )
    with pytest.raises(ValueError, match=match):
        validate_apps_config(_apps_context(env), cfg)


@pytest.mark.parametrize("pg_ssl_mode", ["verify-ca", "verify-full"])
def test_validate_apps_config_accepts_supported_pg_ssl_modes(pg_ssl_mode: str) -> None:
    """`validate_apps_config` accepte exclusivement verify-ca et verify-full (SEC-06)."""
    cfg = _valid_apps_config("staging", pg_ssl_mode=pg_ssl_mode)
    api_host = validate_apps_config(_apps_context("staging"), cfg)
    assert api_host == "api.staging.document-ia.beta.gouv.fr"


@pytest.mark.parametrize("worker_cpu_request", ["100m", "1500m", "3000m", "0.5", "1", "1.5", "2"])
def test_validate_apps_config_accepts_valid_worker_cpu_quantities(worker_cpu_request: str) -> None:
    """`validate_apps_config` accepte les quantités CPU Kubernetes valides (>= 100m)."""
    cfg = _valid_apps_config("staging", worker_cpu_request=worker_cpu_request)
    api_host = validate_apps_config(_apps_context("staging"), cfg)
    assert api_host == "api.staging.document-ia.beta.gouv.fr"


def test_secret_validators_never_echo_sensitive_values() -> None:
    """Aucun validateur de secret n'expose la valeur secrète dans son message d'erreur."""
    bad_pepper = "SENSITIVE_PEPPER_LEAK_CHECK_999"
    with pytest.raises(ValueError, match="valeur masquée") as exc1:
        validate_pepper_secret(bad_pepper, "api_key_pepper_hash")
    assert bad_pepper not in str(exc1.value)

    bad_fernet = "SENSITIVE_FERNET_LEAK_CHECK_999"
    with pytest.raises(ValueError, match="valeur masquée") as exc2:
        validate_fernet_key(bad_fernet)
    assert bad_fernet not in str(exc2.value)

    bad_api_key = _synthetic_malformed_api_key("dia", "prod", "2", "SENSITIVEPREFIX", "BODY", "CHK")
    with pytest.raises(ValueError, match="valeur masquée") as exc3:
        validate_document_ia_api_key(bad_api_key, "staging")
    assert bad_api_key not in str(exc3.value)

    same_pepper = "SENSITIVE_DUP_PEPPER_" + "x" * 20
    with pytest.raises(ValueError, match="valeur masquée") as exc4:
        validate_distinct_peppers(same_pepper, same_pepper)
    assert same_pepper not in str(exc4.value)

    sentinel_pwd = "LEAK_CHECK_" + "URL_PWD_999"
    cred_url = _synthetic_basic_auth_url(
        "https", "admin", sentinel_pwd, "albert.api.etalab.gouv.fr/v1"
    )
    with pytest.raises(ValueError, match="valeur masquée") as exc5:
        validate_https_url(cred_url, "openai_base_url")
    assert sentinel_pwd not in str(exc5.value)


def test_resolve_api_hostname_and_image_overrides() -> None:
    """Résolution DNS staging/sandbox/prod, domaine personnalisé et digests `@sha256:`."""
    assert (
        resolve_api_hostname("staging", _valid_apps_config("staging"))
        == "api.staging.document-ia.beta.gouv.fr"
    )
    assert (
        resolve_api_hostname("prod", _valid_apps_config("prod")) == "api.document-ia.beta.gouv.fr"
    )
    custom = _valid_apps_config(
        "staging",
        base_domain="document-ia.numerique.gouv.fr",
        api_hostname="api-next.staging.document-ia.numerique.gouv.fr",
    )
    assert (
        resolve_api_hostname("staging", custom) == "api-next.staging.document-ia.numerique.gouv.fr"
    )

    digest = "sha256:" + "a" * 64
    pinned = f"rg.fr-par.scw.cloud/registry-documentia-shared/document-ia-api@{digest}"
    assert (
        resolve_workload_image(
            "rg.fr-par.scw.cloud/registry-documentia-shared",
            "document-ia-api",
            "v1.1.1",
            pinned,
        )
        == pinned
    )
    # Avec image_digest : format `<registry>/<image>:<version>@<digest>`
    assert (
        resolve_workload_image(
            "rg.fr-par.scw.cloud/registry-documentia-shared",
            "document-ia-api",
            "v1.1.1",
            None,
            digest,
        )
        == f"rg.fr-par.scw.cloud/registry-documentia-shared/document-ia-api:v1.1.1@{digest}"
    )
    # Sans digest en non-prod (`require_digest=False`) : `<registry>/<image>:<version>`
    assert (
        resolve_workload_image(
            "rg.fr-par.scw.cloud/registry-documentia-shared",
            "document-ia-api",
            "staging-372ed6e",
            None,
        )
        == "rg.fr-par.scw.cloud/registry-documentia-shared/document-ia-api:staging-372ed6e"
    )
    # `require_digest=True` : accepte `image_digest`, rejette absence de digest et tout override
    assert (
        resolve_workload_image(
            "rg.fr-par.scw.cloud/registry-documentia-shared",
            "document-ia-api",
            "v1.1.1",
            None,
            digest,
            require_digest=True,
        )
        == f"rg.fr-par.scw.cloud/registry-documentia-shared/document-ia-api:v1.1.1@{digest}"
    )
    with pytest.raises(ValueError, match="Digest OCI '@sha256:...' obligatoire"):
        resolve_workload_image(
            "rg.fr-par.scw.cloud/registry-documentia-shared",
            "document-ia-api",
            "v1.1.1",
            None,
            None,
            require_digest=True,
        )
    with pytest.raises(ValueError, match="Override d'image interdit"):
        resolve_workload_image(
            "rg.fr-par.scw.cloud/registry-documentia-shared",
            "document-ia-api",
            "v1.1.1",
            pinned,
            digest,
            require_digest=True,
        )
    # Exclusion mutuelle override + image_digest en non-prod (`require_digest=False`)
    with pytest.raises(ValueError, match="mutuellement exclusifs"):
        resolve_workload_image(
            "rg.fr-par.scw.cloud/registry-documentia-shared",
            "document-ia-api",
            "v1.1.1",
            pinned,
            digest,
            require_digest=False,
        )
    for bad_registry in (
        "",
        "https://rg.fr-par.scw.cloud/registry-documentia-shared",
        "rg.fr-par.scw.cloud/registry@sha256:" + "a" * 64,
        "rg.fr-par.scw.cloud/bad space",
        "rg.fr-par.scw.cloud/../escape",
        "rg.fr-par.scw.cloud//registry-documentia-shared",
    ):
        with pytest.raises(ValueError, match="registry_endpoint invalide"):
            resolve_workload_image(bad_registry, "document-ia-api", "v1.1.1", None, digest)


def test_staging_and_sandbox_accept_optional_digests_and_pin_when_provided() -> None:
    """`staging` et `sandbox` tolèrent l'absence de digest mais épinglent si renseignés."""
    for env in ("staging", "sandbox"):
        ctx = _apps_context(env)
        cfg_without = _valid_apps_config(env)
        assert validate_apps_config(ctx, cfg_without).endswith("document-ia.beta.gouv.fr")

        d_api = "sha256:" + "a" * 64
        cfg_with = _valid_apps_config(env, api_image_digest=d_api)
        assert validate_apps_config(ctx, cfg_with).endswith("document-ia.beta.gouv.fr")
        assert (
            resolve_workload_image(
                "rg.fr-par.scw.cloud/registry-documentia-shared",
                "document-ia-api",
                cfg_with.app_image_version,
                cfg_with.api_image,
                cfg_with.api_image_digest,
                require_digest=ctx.is_prod,
            )
            == f"rg.fr-par.scw.cloud/registry-documentia-shared/document-ia-api:v1.1.1@{d_api}"
        )


# ---------------------------------------------------------------------------
# 2. Matrice déclarative des secrets & helpers URL / Dockerconfig / Checksum
# ---------------------------------------------------------------------------


def test_secret_matrix_disjoint_and_validation_enforces_least_privilege() -> None:
    """ALLOWED et FORBIDDEN sont disjoints et `validate_secret_payload` rejette toute violation."""
    assert set(SECRET_ALLOWED_KEYS) == {
        "api",
        "worker",
        "redis-ca",
        "pg-main-ca",
        "pg-analytics-ca",
        "cron-ppi",
        "cron-analytics",
        "keda-redis",
    }
    for role, allowed in SECRET_ALLOWED_KEYS.items():
        forbidden = SECRET_FORBIDDEN_KEYS[role]
        assert not (allowed & forbidden), f"Chevauchement ALLOWED/FORBIDDEN sur {role}"

    # Certificats CA explicitement interdits dans les secrets envFrom (isolation stricte)
    for env_role in ("api", "worker", "cron-ppi", "cron-analytics", "keda-redis"):
        assert "redis-ca.crt" in SECRET_FORBIDDEN_KEYS[env_role]
        assert "pg-main-ca.crt" in SECRET_FORBIDDEN_KEYS[env_role]
        assert "pg-analytics-ca.crt" in SECRET_FORBIDDEN_KEYS[env_role]
    assert SECRET_ALLOWED_KEYS["redis-ca"] == frozenset({"redis-ca.crt"})
    assert SECRET_ALLOWED_KEYS["pg-main-ca"] == frozenset({"pg-main-ca.crt"})
    assert SECRET_ALLOWED_KEYS["pg-analytics-ca"] == frozenset({"pg-analytics-ca.crt"})

    with pytest.raises(ValueError, match="clés interdites"):
        validate_secret_payload(
            "api",
            {
                **{k: "val" for k in SECRET_ALLOWED_KEYS["api"]},
                "ANALYTICS_POSTGRESQL_URL": "postgresql://forbidden",
            },
        )

    with pytest.raises(ValueError, match="clés interdites"):
        validate_secret_payload(
            "api",
            {
                **{k: "val" for k in SECRET_ALLOWED_KEYS["api"]},
                "redis-ca.crt": DEFAULT_MOCK_REDIS_CA_CERT,
            },
        )

    with pytest.raises(ValueError, match="clés non autorisées"):
        validate_secret_payload(
            "cron-ppi",
            {
                "POSTGRESQL_URL": "postgresql://ok",
                "LOKI_BEARER_TOKEN": "tok",
                "EXTRA_UNKNOWN_KEY": "oops",
            },
        )

    with pytest.raises(ValueError, match="clés manquantes"):
        validate_secret_payload("cron-ppi", {"POSTGRESQL_URL": "postgresql://ok"})


def test_url_builders_dockerconfig_and_checksum_determinism() -> None:
    """Encodage percent des mots de passe, Redis TLS CA, dockerconfigjson et SHA-256."""
    pg_pwd = _synthetic_special_pwd(("p@ss", ":w/ord", "#1%!"))
    pg_url = build_postgresql_url(
        user="docia_staging_api",
        password=pg_pwd,
        host="172.16.4.10",
        port=5432,
        database="document_ia",
    )
    expected_pg_url = _synthetic_basic_auth_url(
        "postgresql",
        "docia_staging_api",
        "p%40ss%3Aw%2Ford%231%25%21",
        "172.16.4.10:5432/document_ia",
    )
    assert pg_url == expected_pg_url

    pg_url_db = build_postgresql_url(
        user="u",
        password="p",
        host="172.16.4.10",
        port=5432,
        database="doc/db?x=1",
    )
    assert pg_url_db.endswith("/doc%2Fdb%3Fx%3D1")

    redis_pwd = _synthetic_special_pwd(("r@d", ":s/1"))
    redis_url = build_redis_tls_url(
        username="docia_staging_redis",
        password=redis_pwd,
        host="172.16.4.20",
        port=6379,
    )
    expected_redis_url = _synthetic_basic_auth_url(
        "rediss",
        "docia_staging_redis",
        "r%40d%3As%2F1",
        "172.16.4.20:6379/0"
        "?ssl_ca_certs=/etc/ssl/redis/ca.crt&ssl_cert_reqs=required&ssl_check_hostname=true",
    )
    assert redis_url == expected_redis_url

    docker_cfg = json.loads(
        build_dockerconfigjson(
            registry_endpoint="rg.fr-par.scw.cloud/registry-documentia-shared",
            username="nologin",
            password="mock-scw-registry-password",
        )
    )
    assert "rg.fr-par.scw.cloud" in docker_cfg["auths"]
    auth_entry = docker_cfg["auths"]["rg.fr-par.scw.cloud"]
    assert auth_entry["username"] == "nologin"
    assert (
        base64.b64decode(auth_entry["auth"]).decode("utf-8") == "nologin:mock-scw-registry-password"
    )

    with pytest.raises(ValueError, match="sans schéma"):
        build_dockerconfigjson(
            registry_endpoint="https://rg.fr-par.scw.cloud/ns",
            username="nologin",
            password="pwd",
        )
    with pytest.raises(ValueError, match="valeur masquée"):
        build_dockerconfigjson(
            registry_endpoint="rg.fr-par.scw.cloud/ns",
            username="nologin",
            password="   ",
        )

    c1 = compute_secret_checksum({"B": "2", "A": "1"})
    c2 = compute_secret_checksum({"A": "1", "B": "2"})
    c3 = compute_secret_checksum({"A": "1", "B": "rotated"})
    assert len(c1) == 64
    assert c1 == c2
    assert c1 != c3


# ---------------------------------------------------------------------------
# 3. Construction complète de la stack `apps` (`staging` nominal)
# ---------------------------------------------------------------------------


def test_build_apps_stack_staging_nominal_complete_verification() -> None:
    """Vérifie secrets, durcissement, NetPol, CNP 2D-Doc, KEDA, CronJobs, Ingress et exports."""
    mocks = DocumentIAMocks()
    ctx = _apps_context("staging")
    cfg = _valid_apps_config("staging")

    async def _check() -> None:
        recorded_ignore_changes: dict[str, list[str]] = {}
        recorded_depends_on: dict[str, list[pulumi.Input[pulumi.Resource]]] = {}

        def _capture_options(
            args: pulumi.ResourceTransformationArgs,
        ) -> pulumi.ResourceTransformationResult | None:
            if args.opts.ignore_changes:
                recorded_ignore_changes[args.name] = list(args.opts.ignore_changes)
            if isinstance(args.opts.depends_on, list):
                recorded_depends_on[args.name] = list(args.opts.depends_on)
            return None

        pulumi.runtime.register_stack_transformation(_capture_options)

        resources = _build_default_stack(ctx, cfg)
        await _await_apps_resources(resources)

        # 0. Vérification explicite que les checksums de rollout ne sont PAS marqués [secret]
        for role, checksum_out in resources["secrets"].checksums.items():
            assert await is_output_secret(checksum_out) is False, (
                f"Le checksum de rollout {role!r} ne doit pas être marqué secret"
            )

        # 0bis. Vérification DAG depends_on (SEC-03 : NetPol & CNP créées avant workloads/Ingress)
        np_bundle = resources["network_policies"]
        assert np_bundle.cert_manager_http01 is not None
        for res_name, role_np in (
            ("deploy-api-documentia-staging", np_bundle.api),
            ("deploy-worker-documentia-staging", np_bundle.worker),
            ("cron-remove-ppi-documentia-staging", np_bundle.cron_ppi),
            ("cron-replicate-analytics-documentia-staging", np_bundle.cron_analytics),
        ):
            deps = recorded_depends_on.get(res_name, [])
            assert np_bundle.default_deny_all in deps
            assert np_bundle.allow_coredns_egress in deps
            assert role_np in deps

        # Worker dépend aussi de la CiliumNetworkPolicy 2D-Doc, redis-ca et pg-main-ca
        worker_deps = recorded_depends_on.get("deploy-worker-documentia-staging", [])
        assert np_bundle.worker_2ddoc_crl in worker_deps
        assert resources["secrets"].redis_ca_secret in worker_deps
        assert resources["secrets"].pg_main_ca_secret in worker_deps
        assert resources["secrets"].pg_analytics_ca_secret not in worker_deps

        # API dépend de docia-redis-ca-secret et docia-pg-main-ca-secret (zéro pg-analytics-ca)
        api_deps = recorded_depends_on.get("deploy-api-documentia-staging", [])
        assert resources["secrets"].redis_ca_secret in api_deps
        assert resources["secrets"].pg_main_ca_secret in api_deps
        assert resources["secrets"].pg_analytics_ca_secret not in api_deps

        # CronJobs : remove-ppi dépend de pg-main-ca seul ; replicate-analytics des 2 CA PG
        ppi_deps = recorded_depends_on.get("cron-remove-ppi-documentia-staging", [])
        assert resources["secrets"].pg_main_ca_secret in ppi_deps
        assert resources["secrets"].pg_analytics_ca_secret not in ppi_deps

        ana_deps = recorded_depends_on.get("cron-replicate-analytics-documentia-staging", [])
        assert resources["secrets"].pg_main_ca_secret in ana_deps
        assert resources["secrets"].pg_analytics_ca_secret in ana_deps

        # Ingress dépend de cert_manager_http01, tls_option et security_headers_middleware
        assert resources["ingress"] is not None
        ingress_deps = recorded_depends_on.get("ingress-documentia-staging", [])
        assert np_bundle.cert_manager_http01 in ingress_deps
        assert resources["ingress"].tls_option in ingress_deps
        assert resources["ingress"].security_headers_middleware in ingress_deps

        # 1. Outputs exportés (`stack_data` uniquement, ZERO `stack_secrets`)
        exported = get_exported_outputs()
        assert STACK_DATA_KEY in exported
        assert STACK_SECRETS_KEY not in exported
        stack_data_out = pulumi.Output.from_input(exported[STACK_DATA_KEY])
        assert await is_output_secret(stack_data_out) is False
        stack_data = await resolve_output(stack_data_out)
        assert set(stack_data.keys()) == set(AppsStackOutput.__annotations__)
        assert stack_data == {
            "env": "staging",
            "cluster_boundary": "staging",
            "namespace": "docia-staging",
            "api_url": "https://api.staging.document-ia.beta.gouv.fr",
        }

        # 2. Matrice des 5 Secrets par rôle + docia-redis-ca-secret + docia-registry-pull-secret
        k8s_secrets = {
            r.inputs["metadata"]["name"]: r.inputs
            for r in mocks.resources_by_type("kubernetes:core/v1:Secret")
        }
        assert set(k8s_secrets.keys()) == {
            "docia-api-secret",
            "docia-worker-secret",
            "docia-redis-ca-secret",
            "docia-pg-main-ca-secret",
            "docia-pg-analytics-ca-secret",
            "docia-cron-ppi-secret",
            "docia-cron-analytics-secret",
            "docia-keda-redis-secret",
            REGISTRY_PULL_SECRET_NAME,
        }
        assert "docia-cron-dbt-secret" not in k8s_secrets

        role_to_secret_name = {
            "api": "docia-api-secret",
            "worker": "docia-worker-secret",
            "redis-ca": "docia-redis-ca-secret",
            "pg-main-ca": "docia-pg-main-ca-secret",
            "pg-analytics-ca": "docia-pg-analytics-ca-secret",
            "cron-ppi": "docia-cron-ppi-secret",
            "cron-analytics": "docia-cron-analytics-secret",
            "keda-redis": "docia-keda-redis-secret",
        }
        unwrapped_secrets: dict[str, dict[str, str]] = {}
        for role, secret_name in role_to_secret_name.items():
            secret_obj = k8s_secrets[secret_name]
            assert secret_obj["metadata"]["namespace"] == "docia-staging"
            assert secret_obj["type"] == "Opaque"
            secret_data = _unwrap_pulumi_secret_map(secret_obj["stringData"])
            unwrapped_secrets[secret_name] = secret_data
            keys = set(secret_data.keys())
            assert keys == set(SECRET_ALLOWED_KEYS[role]), f"Clés inattendues sur {secret_name}"
            assert not (keys & SECRET_FORBIDDEN_KEYS[role]), f"Clé interdite sur {secret_name}"

        # Vérifications précises des contenus de secrets (moindre privilège & arbitrages)
        assert unwrapped_secrets["docia-api-secret"]["POSTGRESQL_URL"].startswith(
            "postgresql://docia_staging_api:"
        )
        assert "ANALYTICS_POSTGRESQL_URL" not in unwrapped_secrets["docia-api-secret"]
        assert "redis-ca.crt" not in unwrapped_secrets["docia-api-secret"]
        assert "redis-ca.crt" not in unwrapped_secrets["docia-worker-secret"]
        assert unwrapped_secrets["docia-redis-ca-secret"] == {
            "redis-ca.crt": DEFAULT_MOCK_REDIS_CA_CERT
        }
        assert unwrapped_secrets["docia-pg-main-ca-secret"] == {
            "pg-main-ca.crt": DEFAULT_MOCK_PG_CA_CERT
        }
        assert unwrapped_secrets["docia-pg-analytics-ca-secret"] == {
            "pg-analytics-ca.crt": DEFAULT_MOCK_PG_CA_CERT
        }
        assert "WEBHOOK_SECRET_ENCRYPTION_KEY" in unwrapped_secrets["docia-worker-secret"]
        assert unwrapped_secrets["docia-worker-secret"]["POSTGRESQL_URL"].startswith(
            "postgresql://docia_staging_worker:"
        )
        assert unwrapped_secrets["docia-worker-secret"]["REDIS_URL"].startswith("rediss://")
        assert (
            "ssl_ca_certs=/etc/ssl/redis/ca.crt&ssl_cert_reqs=required&ssl_check_hostname=true"
            in unwrapped_secrets["docia-worker-secret"]["REDIS_URL"]
        )
        assert unwrapped_secrets["docia-cron-analytics-secret"][
            "ANALYTICS_POSTGRESQL_URL"
        ].startswith("postgresql://docia_staging_analytics:")
        assert unwrapped_secrets["docia-keda-redis-secret"]["ca"] == DEFAULT_MOCK_REDIS_CA_CERT

        # Registry pull secret (`kubernetes.io/dockerconfigjson`)
        pull_secret = k8s_secrets[REGISTRY_PULL_SECRET_NAME]
        assert pull_secret["type"] == "kubernetes.io/dockerconfigjson"
        pull_data = _unwrap_pulumi_secret_map(pull_secret["stringData"])
        docker_cfg = json.loads(pull_data[".dockerconfigjson"])
        assert "rg.fr-par.scw.cloud" in docker_cfg["auths"]
        assert docker_cfg["auths"]["rg.fr-par.scw.cloud"]["username"] == "nologin"

        # 3. Deployments (API, Worker) — Durcissement, Env, Probes, Checksum
        deployments = {
            r.inputs["metadata"]["name"]: r.inputs
            for r in mocks.resources_by_type("kubernetes:apps/v1:Deployment")
        }
        assert set(deployments.keys()) == {
            "document-ia-api",
            "document-ia-worker",
        }

        # Durcissement commun + zéro secret en clair dans container.env + checksums SHA-256
        for dep_name, dep in deployments.items():
            tpl = dep["spec"]["template"]
            checksum = tpl["metadata"]["annotations"][SECRET_CHECKSUM_ANNOTATION]
            assert isinstance(checksum, str) and len(checksum) == 64
            ca_checksum = tpl["metadata"]["annotations"][REDIS_CA_CHECKSUM_ANNOTATION]
            assert isinstance(ca_checksum, str) and len(ca_checksum) == 64
            pg_ca_checksum = tpl["metadata"]["annotations"][PG_MAIN_CA_CHECKSUM_ANNOTATION]
            assert isinstance(pg_ca_checksum, str) and len(pg_ca_checksum) == 64
            assert PG_ANALYTICS_CA_CHECKSUM_ANNOTATION not in tpl["metadata"]["annotations"]

            pod_spec = tpl["spec"]
            assert pod_spec["automountServiceAccountToken"] is False
            assert pod_spec["imagePullSecrets"] == [{"name": REGISTRY_PULL_SECRET_NAME}]
            pod_sc = pod_spec["securityContext"]
            assert pod_sc["runAsNonRoot"] is True
            assert pod_sc["runAsUser"] == 10001
            assert pod_sc["runAsGroup"] == 10001
            assert pod_sc["fsGroup"] == 10001
            assert pod_sc["seccompProfile"] == {"type": "RuntimeDefault"}

            container = pod_spec["containers"][0]
            c_sc = container["securityContext"]
            assert c_sc["allowPrivilegeEscalation"] is False
            assert c_sc["readOnlyRootFilesystem"] is True
            assert c_sc["capabilities"] == {"drop": ["ALL"]}

            env_map = _env_list_to_dict(container["env"])
            assert not (set(env_map) & SENSITIVE_ENV_KEY_NAMES), (
                f"Clé sensible en clair dans {dep_name}.env"
            )
            mount_paths = {m["mountPath"] for m in container["volumeMounts"]}
            assert "/tmp" in mount_paths

            # Volume Redis CA monté exclusivement depuis docia-redis-ca-secret
            redis_ca_vols = [v for v in pod_spec["volumes"] if v["name"] == "redis-ca"]
            assert len(redis_ca_vols) == 1
            assert redis_ca_vols[0]["secret"]["secretName"] == "docia-redis-ca-secret"

            # Volume PG Main CA monté en RO (0444) ; zéro PG Analytics CA sur API/Worker
            pg_main_vols = [v for v in pod_spec["volumes"] if v["name"] == "pg-main-ca"]
            assert len(pg_main_vols) == 1
            assert pg_main_vols[0]["secret"]["secretName"] == "docia-pg-main-ca-secret"
            assert pg_main_vols[0]["secret"]["defaultMode"] == 0o444
            assert pg_main_vols[0]["secret"]["items"] == [
                {"key": "pg-main-ca.crt", "path": "ca.crt"}
            ]
            assert all(v["name"] != "pg-analytics-ca" for v in pod_spec["volumes"])
            assert any(
                m["name"] == "pg-main-ca"
                and m["mountPath"] == "/etc/ssl/postgres/main"
                and m["readOnly"] is True
                for m in container["volumeMounts"]
            )

        # Vérifications spécifiques document-ia-api
        api_dep = deployments["document-ia-api"]
        assert api_dep["spec"]["replicas"] == 1
        assert api_dep["spec"]["strategy"] == {
            "type": "RollingUpdate",
            "rollingUpdate": {"maxSurge": 0, "maxUnavailable": 1},
        }
        api_pod = api_dep["spec"]["template"]["spec"]
        assert api_pod["terminationGracePeriodSeconds"] == API_TERMINATION_GRACE_PERIOD_SECONDS
        assert api_pod["terminationGracePeriodSeconds"] == 75
        assert api_pod["nodeSelector"] == {"workload": "api-system"}
        api_container = api_pod["containers"][0]
        assert (
            api_container["image"]
            == "rg.fr-par.scw.cloud/registry-documentia-shared/document-ia-api:v1.1.1"
        )
        assert api_container["envFrom"] == [{"secretRef": {"name": "docia-api-secret"}}]
        api_env = _env_list_to_dict(api_container["env"])
        assert api_env["WEB_CONCURRENCY"] == "1"
        assert api_env["GUNICORN_CMD_ARGS"] == API_GUNICORN_CMD_ARGS
        assert api_env["GUNICORN_CMD_ARGS"] == "--graceful-timeout 65 --timeout 70"
        assert api_env["FORWARDED_ALLOW_IPS"] == API_FORWARDED_ALLOW_IPS
        assert api_env["FORWARDED_ALLOW_IPS"] == "100.64.0.0/10,127.0.0.1"
        assert api_env["FORWARDED_ALLOW_IPS"] != "*"
        assert api_env["AUTO_MIGRATE"] == "false"
        assert api_env["API_KEY_ALLOW_V1"] == "false"
        assert api_env["EVENT_CONSUMER_GROUP"] == "document-ia-worker-workflow"
        assert api_env["BASE_URL"] == "https://api.staging.document-ia.beta.gouv.fr"
        assert api_env["RATE_LIMIT_REQUESTS_PER_MINUTE"] == "100"
        assert api_env["RATE_LIMIT_REQUESTS_PER_DAY"] == "1000"
        assert api_env["POSTGRES_SSL_MODE"] == "verify-ca"
        assert api_env["POSTGRES_SSL_ROOT_CERT"] == "/etc/ssl/postgres/main/ca.crt"
        assert "ANALYTICS_POSTGRES_SCHEMA" not in api_env
        assert api_container["startupProbe"]["httpGet"] == {"path": "/api/v1/health", "port": 8000}
        assert api_container["startupProbe"]["failureThreshold"] == 36
        assert api_container["readinessProbe"]["httpGet"] == {
            "path": "/api/v1/health",
            "port": 8000,
        }
        assert api_container["livenessProbe"]["httpGet"] == {"path": "/api/v1/health", "port": 8000}
        assert any(
            m["mountPath"] == "/etc/ssl/redis" and m["readOnly"] is True
            for m in api_container["volumeMounts"]
        )

        # Vérifications spécifiques initContainer `migrate` sur document-ia-api
        api_init_containers = api_pod["initContainers"]
        assert len(api_init_containers) == 1
        migrate_container = api_init_containers[0]
        assert migrate_container["name"] == "migrate"
        assert migrate_container["image"] == api_container["image"]
        assert migrate_container["imagePullPolicy"] == "IfNotPresent"
        assert migrate_container["command"] == ["python", "-m", "document_ia_infra.data.migrate"]
        migrate_sc = migrate_container["securityContext"]
        assert migrate_sc["allowPrivilegeEscalation"] is False
        assert migrate_sc["readOnlyRootFilesystem"] is True
        assert migrate_sc["capabilities"] == {"drop": ["ALL"]}
        assert migrate_container["envFrom"] == [{"secretRef": {"name": "docia-api-secret"}}]
        migrate_env = _env_list_to_dict(migrate_container["env"])
        assert not (set(migrate_env) & SENSITIVE_ENV_KEY_NAMES), (
            "Clé sensible en clair dans initContainer migrate.env"
        )
        assert migrate_env["APP_ENV"] == "staging"
        assert migrate_env["API_KEY_VERSION"] == "2"
        assert migrate_env["API_KEY_ALLOW_V1"] == "false"
        assert migrate_env["POSTGRES_SSL_MODE"] == "verify-ca"
        assert migrate_env["POSTGRES_SSL_ROOT_CERT"] == "/etc/ssl/postgres/main/ca.crt"
        assert migrate_env["LOKI_URL"] == "https://logs.cockpit.fr-par.scw.cloud/loki/api/v1/push"
        assert migrate_env["LOKI_LOGGING_ENABLED"] == "true"
        assert migrate_container["resources"] == {
            "requests": {"cpu": "100m", "memory": "256Mi"},
            "limits": {"cpu": "500m", "memory": "512Mi"},
        }
        migrate_mount_paths = {m["mountPath"] for m in migrate_container["volumeMounts"]}
        assert migrate_mount_paths == {"/tmp", "/etc/ssl/postgres/main"}
        assert any(
            m["name"] == "pg-main-ca"
            and m["mountPath"] == "/etc/ssl/postgres/main"
            and m["readOnly"] is True
            for m in migrate_container["volumeMounts"]
        )

        # Vérifications spécifiques document-ia-worker
        worker_dep = deployments["document-ia-worker"]
        assert worker_dep["spec"]["replicas"] == cfg.keda_min_replicas
        assert worker_dep["spec"]["replicas"] == 1
        assert "spec.replicas" in recorded_ignore_changes.get(
            "deploy-worker-documentia-staging", []
        )
        worker_pod = worker_dep["spec"]["template"]["spec"]
        assert worker_pod["terminationGracePeriodSeconds"] == 180
        assert worker_pod["nodeSelector"] == {"workload": "worker"}
        assert worker_pod["tolerations"] == [
            {
                "key": "workload",
                "operator": "Equal",
                "value": "worker",
                "effect": "NoSchedule",
            }
        ]
        worker_container = worker_pod["containers"][0]
        assert worker_container["resources"] == {
            "requests": {"cpu": "1500m", "memory": "2Gi"},
            "limits": {"memory": "3Gi"},
        }
        assert "cpu" not in worker_container["resources"]["limits"]
        assert worker_container["envFrom"] == [{"secretRef": {"name": "docia-worker-secret"}}]
        worker_env = _env_list_to_dict(worker_container["env"])
        assert "TESSDATA_PREFIX" not in worker_env
        assert worker_env["WORKER_DRAIN_TIMEOUT_S"] == "150.0"
        assert worker_env["WORKER_SHUTDOWN_TIMEOUT_S"] == "170.0"
        assert worker_env["QRDET_MODEL_SIZE"] == "s"
        assert worker_env["EVENT_CONSUMER_GROUP"] == "document-ia-worker-workflow"
        assert worker_env["MALLOC_ARENA_MAX"] == "2"
        assert worker_env["OMP_NUM_THREADS"] == "2"
        assert worker_env["OMP_THREAD_LIMIT"] == "2"
        assert worker_env["MKL_NUM_THREADS"] == "2"
        assert worker_env["OPENBLAS_NUM_THREADS"] == "2"
        assert worker_env["NUMEXPR_NUM_THREADS"] == "2"
        assert worker_env["VECLIB_MAXIMUM_THREADS"] == "2"
        assert worker_env["OPENCV_FOR_THREADS_NUM"] == "2"
        assert worker_env["YOLO_OFFLINE"] == "true"
        assert worker_env["YOLO_CONFIG_DIR"] == "/tmp/Ultralytics"
        assert worker_env["POSTGRES_SSL_MODE"] == "verify-ca"
        assert worker_env["POSTGRES_SSL_ROOT_CERT"] == "/etc/ssl/postgres/main/ca.crt"
        assert "FORWARDED_ALLOW_IPS" not in worker_env

        # Services ClusterIP
        services = {
            r.inputs["metadata"]["name"]: r.inputs
            for r in mocks.resources_by_type("kubernetes:core/v1:Service")
        }
        assert set(services.keys()) == {"document-ia-api"}
        assert services["document-ia-api"]["spec"]["ports"][0]["port"] == 8000

        # 4. KEDA TriggerAuthentication & ScaledObject (TLS + CA + HPA behavior)
        trigger_auths = mocks.resources_by_type("kubernetes:keda.sh/v1alpha1:TriggerAuthentication")
        assert len(trigger_auths) == 1
        ta = trigger_auths[0].inputs
        assert ta["metadata"]["name"] == "docia-keda-redis-auth"
        assert ta["spec"]["secretTargetRef"] == [
            {"parameter": "username", "name": "docia-keda-redis-secret", "key": "username"},
            {"parameter": "password", "name": "docia-keda-redis-secret", "key": "password"},
            {"parameter": "ca", "name": "docia-keda-redis-secret", "key": "ca"},
        ]

        scaled_objects = mocks.resources_by_type("kubernetes:keda.sh/v1alpha1:ScaledObject")
        assert len(scaled_objects) == 1
        so = scaled_objects[0].inputs
        assert so["metadata"]["name"] == "document-ia-worker-scaler"
        assert so["spec"]["minReplicaCount"] == 1
        assert so["spec"]["maxReplicaCount"] == 3
        assert so["spec"]["pollingInterval"] == 30
        trigger = so["spec"]["triggers"][0]
        assert trigger["type"] == "redis-streams"
        assert trigger["metadata"] == {
            "address": "172.16.4.20:6379",
            "stream": "event_stream",
            "consumerGroup": "document-ia-worker-workflow",
            "lagCount": "10",
            "enableTLS": "true",
        }
        # Alignement strict EVENT_CONSUMER_GROUP entre API, Worker et KEDA
        assert trigger["metadata"]["consumerGroup"] == api_env["EVENT_CONSUMER_GROUP"]
        assert trigger["metadata"]["consumerGroup"] == worker_env["EVENT_CONSUMER_GROUP"]
        behavior = so["spec"]["advanced"]["horizontalPodAutoscalerConfig"]["behavior"]
        assert behavior["scaleUp"] == {
            "stabilizationWindowSeconds": 30,
            "policies": [{"type": "Pods", "value": 1, "periodSeconds": 120}],
        }
        assert behavior["scaleDown"] == {
            "stabilizationWindowSeconds": 300,
            "policies": [{"type": "Pods", "value": 1, "periodSeconds": 300}],
        }

        # 5. Exactement 2 CronJobs (ZERO dbt-transform, ZERO initContainer sur replicate-analytics)
        cronjobs = {
            r.inputs["metadata"]["name"]: r.inputs
            for r in mocks.resources_by_type("kubernetes:batch/v1:CronJob")
        }
        assert set(cronjobs.keys()) == {"remove-ppi", "replicate-analytics"}
        assert "dbt-transform" not in cronjobs

        ppi_cj = cronjobs["remove-ppi"]
        assert ppi_cj["spec"]["schedule"] == "0 3 * * *"
        assert ppi_cj["spec"]["timeZone"] == "Etc/UTC"
        assert ppi_cj["spec"]["concurrencyPolicy"] == "Forbid"
        ppi_job = ppi_cj["spec"]["jobTemplate"]["spec"]
        assert ppi_job["activeDeadlineSeconds"] == 1800
        ppi_pod = ppi_job["template"]["spec"]
        assert ppi_pod["nodeSelector"] == {"workload": "api-system"}
        assert ppi_pod["securityContext"]["runAsUser"] == 10001
        assert ppi_pod["containers"][0]["securityContext"]["readOnlyRootFilesystem"] is True
        assert ppi_pod["containers"][0]["securityContext"]["capabilities"] == {"drop": ["ALL"]}
        ppi_annotations = ppi_job["template"]["metadata"]["annotations"]
        assert len(ppi_annotations[PG_MAIN_CA_CHECKSUM_ANNOTATION]) == 64
        assert PG_ANALYTICS_CA_CHECKSUM_ANNOTATION not in ppi_annotations
        ppi_pg_vols = [v for v in ppi_pod["volumes"] if v["name"] == "pg-main-ca"]
        assert len(ppi_pg_vols) == 1
        assert ppi_pg_vols[0]["secret"]["secretName"] == "docia-pg-main-ca-secret"
        assert ppi_pg_vols[0]["secret"]["defaultMode"] == 0o444
        assert all(v["name"] != "pg-analytics-ca" for v in ppi_pod["volumes"])
        assert any(
            m["name"] == "pg-main-ca"
            and m["mountPath"] == "/etc/ssl/postgres/main"
            and m["readOnly"] is True
            for m in ppi_pod["containers"][0]["volumeMounts"]
        )
        ppi_env = _env_list_to_dict(ppi_pod["containers"][0]["env"])
        assert set(ppi_env.keys()) == {
            "APP_ENV",
            "EVENT_STORE_PPI_RETENTION_DAYS",
            "EVENT_STORE_PPI_BATCH_SIZE",
            "LOKI_URL",
            "LOKI_LOGGING_ENABLED",
            "POSTGRES_SSL_MODE",
            "POSTGRES_SSL_ROOT_CERT",
        }
        assert ppi_env["EVENT_STORE_PPI_RETENTION_DAYS"] == "7"
        assert ppi_env["POSTGRES_SSL_MODE"] == "verify-ca"
        assert ppi_env["POSTGRES_SSL_ROOT_CERT"] == "/etc/ssl/postgres/main/ca.crt"

        ana_cj = cronjobs["replicate-analytics"]
        assert ana_cj["spec"]["schedule"] == "0 5 * * *"
        assert ana_cj["spec"]["timeZone"] == "Etc/UTC"
        assert ana_cj["spec"]["concurrencyPolicy"] == "Forbid"
        ana_job = ana_cj["spec"]["jobTemplate"]["spec"]
        assert ana_job["activeDeadlineSeconds"] == 1800
        ana_pod = ana_job["template"]["spec"]
        assert "initContainers" not in ana_pod
        assert ana_pod["nodeSelector"] == {"workload": "api-system"}
        assert ana_pod["securityContext"]["runAsUser"] == 10001
        assert ana_pod["containers"][0]["securityContext"]["readOnlyRootFilesystem"] is True
        expected_ana_img = (
            "rg.fr-par.scw.cloud/registry-documentia-shared/document-ia-replicate-analytics:v1.1.1"
        )
        assert ana_pod["containers"][0]["image"] == expected_ana_img
        ana_annotations = ana_job["template"]["metadata"]["annotations"]
        assert len(ana_annotations[PG_MAIN_CA_CHECKSUM_ANNOTATION]) == 64
        assert len(ana_annotations[PG_ANALYTICS_CA_CHECKSUM_ANNOTATION]) == 64
        ana_vols_by_name = {v["name"]: v for v in ana_pod["volumes"]}
        assert ana_vols_by_name["pg-main-ca"]["secret"]["secretName"] == "docia-pg-main-ca-secret"
        assert ana_vols_by_name["pg-main-ca"]["secret"]["defaultMode"] == 0o444
        assert (
            ana_vols_by_name["pg-analytics-ca"]["secret"]["secretName"]
            == "docia-pg-analytics-ca-secret"
        )
        assert ana_vols_by_name["pg-analytics-ca"]["secret"]["defaultMode"] == 0o444
        assert any(
            m["name"] == "pg-main-ca"
            and m["mountPath"] == "/etc/ssl/postgres/main"
            and m["readOnly"] is True
            for m in ana_pod["containers"][0]["volumeMounts"]
        )
        assert any(
            m["name"] == "pg-analytics-ca"
            and m["mountPath"] == "/etc/ssl/postgres/analytics"
            and m["readOnly"] is True
            for m in ana_pod["containers"][0]["volumeMounts"]
        )
        ana_env = _env_list_to_dict(ana_pod["containers"][0]["env"])
        assert set(ana_env.keys()) == {
            "APP_ENV",
            "ANALYTICS_POSTGRES_SCHEMA",
            "ANALYTICS_EVENT_BATCH_SIZE",
            "LOKI_URL",
            "LOKI_LOGGING_ENABLED",
            "POSTGRES_SSL_MODE",
            "POSTGRES_SSL_ROOT_CERT",
            "ANALYTICS_POSTGRES_SSL_MODE",
            "ANALYTICS_POSTGRES_SSL_ROOT_CERT",
        }
        assert ana_env["ANALYTICS_POSTGRES_SCHEMA"] == "data_staging"
        assert ana_env["POSTGRES_SSL_MODE"] == "verify-ca"
        assert ana_env["POSTGRES_SSL_ROOT_CERT"] == "/etc/ssl/postgres/main/ca.crt"
        assert ana_env["ANALYTICS_POSTGRES_SSL_MODE"] == "verify-ca"
        assert ana_env["ANALYTICS_POSTGRES_SSL_ROOT_CERT"] == "/etc/ssl/postgres/analytics/ca.crt"

        # 6. NetworkPolicies : Default-Deny + CoreDNS + ACME HTTP-01 + 4 rôles (ZERO dbt)
        netpols = {
            r.inputs["metadata"]["name"]: r.inputs
            for r in mocks.resources_by_type("kubernetes:networking.k8s.io/v1:NetworkPolicy")
        }
        assert set(netpols.keys()) == {
            "default-deny-all",
            "allow-coredns-egress",
            "allow-cert-manager-http01-solver",
            "netpol-document-ia-api",
            "netpol-document-ia-worker",
            "netpol-cron-remove-ppi",
            "netpol-cron-replicate-analytics",
        }
        assert "netpol-cron-dbt-transform" not in netpols

        assert netpols["default-deny-all"]["spec"]["policyTypes"] == ["Ingress", "Egress"]
        assert netpols["default-deny-all"]["spec"]["podSelector"] == {}

        # Vérification QUAL-01 & QUAL-03 : solver ACME HTTP-01 (:8089) & podSelector Traefik
        expected_traefik_peer = {
            "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "traefik"}},
            "podSelector": {"matchLabels": {"app.kubernetes.io/name": "traefik"}},
        }
        acme_np = netpols["allow-cert-manager-http01-solver"]["spec"]
        assert acme_np["podSelector"] == {
            "matchLabels": {"acme.cert-manager.io/http01-solver": "true"}
        }
        assert acme_np["policyTypes"] == ["Ingress"]
        assert acme_np["ingress"] == [
            {
                "from": [expected_traefik_peer],
                "ports": [{"protocol": "TCP", "port": 8089}],
            }
        ]
        assert netpols["netpol-document-ia-api"]["spec"]["ingress"] == [
            {
                "from": [expected_traefik_peer],
                "ports": [{"protocol": "TCP", "port": 8000}],
            }
        ]

        # Extraction des CIDRs egress par rôle
        def _egress_cidrs(np_name: str) -> set[str]:
            cidrs: set[str] = set()
            for rule in netpols[np_name]["spec"].get("egress", []):
                for peer in rule.get("to", []):
                    ip_block = peer.get("ipBlock")
                    if ip_block:
                        cidrs.add(ip_block["cidr"])
            return cidrs

        def _egress_ports(np_name: str) -> set[int]:
            ports: set[int] = set()
            for rule in netpols[np_name]["spec"].get("egress", []):
                for port_entry in rule.get("ports", []):
                    ports.add(int(port_entry["port"]))
            return ports

        def _public_excepts(np_name: str) -> set[str]:
            for rule in netpols[np_name]["spec"].get("egress", []):
                for peer in rule.get("to", []):
                    ip_block = peer.get("ipBlock")
                    if ip_block and ip_block["cidr"] == "0.0.0.0/0":
                        return set(ip_block.get("except", []))
            return set()

        # Egress HTTPS 0.0.0.0/0 conservé sur api et worker uniquement (hors CIDRs privés)
        for role_np in ("netpol-document-ia-api", "netpol-document-ia-worker"):
            assert _public_excepts(role_np) == set(PRIVATE_EGRESS_EXCEPT_CIDRS), (
                f"CIDRs privés non exclus sur {role_np}"
            )
            assert "172.16.0.10/32" not in _egress_cidrs(role_np), (
                f"Violation isolation pg-analytics sur {role_np}"
            )

        # CronJobs : ZERO egress 0.0.0.0/0 / :443 en K8s NetPol (remplacé par CNP FQDN Loki)
        for cron_np in ("netpol-cron-remove-ppi", "netpol-cron-replicate-analytics"):
            assert "0.0.0.0/0" not in _egress_cidrs(cron_np), (
                f"Egress 0.0.0.0/0 interdit sur {cron_np}"
            )
            assert 443 not in _egress_ports(cron_np), (
                f"Egress :443 générique interdit sur {cron_np}"
            )
        assert "172.16.0.10/32" not in _egress_cidrs("netpol-cron-remove-ppi")
        assert "172.16.0.10/32" in _egress_cidrs("netpol-cron-replicate-analytics")

        # Redis autorisé uniquement sur api et worker
        assert "172.16.4.20/32" in _egress_cidrs("netpol-document-ia-api")
        assert "172.16.4.20/32" in _egress_cidrs("netpol-document-ia-worker")
        assert "172.16.4.20/32" not in _egress_cidrs("netpol-cron-remove-ppi")
        assert "172.16.4.20/32" not in _egress_cidrs("netpol-cron-replicate-analytics")

        # Worker K8s NetworkPolicy n'autorise PAS l'egress TCP :80 générique
        assert 80 not in _egress_ports("netpol-document-ia-worker")

        # 6bis. CiliumNetworkPolicies : 2D-Doc CRL (worker) + FQDN Loki (cron-ppi & cron-analytics)
        cnps = {
            r.inputs["metadata"]["name"]: r.inputs
            for r in mocks.resources_by_type("kubernetes:cilium.io/v2:CiliumNetworkPolicy")
        }
        assert set(cnps.keys()) == {
            WORKER_2DDOC_CRL_CNP_NAME,
            CRON_PPI_EGRESS_CNP_NAME,
            CRON_ANALYTICS_EGRESS_CNP_NAME,
        }
        expected_dns_proxy_rule = {
            "toEndpoints": [
                {
                    "matchLabels": {
                        "k8s:io.kubernetes.pod.namespace": "kube-system",
                        "k8s-app": "kube-dns",
                    }
                }
            ],
            "toPorts": [
                {
                    "ports": [
                        {"port": "53", "protocol": "UDP"},
                        {"port": "53", "protocol": "TCP"},
                    ],
                    "rules": {"dns": [{"matchPattern": "*"}]},
                }
            ],
        }
        cnp = cnps[WORKER_2DDOC_CRL_CNP_NAME]
        assert cnp["metadata"]["namespace"] == "docia-staging"
        assert cnp["spec"]["endpointSelector"] == {
            "matchLabels": {"app.kubernetes.io/name": "document-ia-worker"}
        }
        cnp_egress = cnp["spec"]["egress"]
        assert len(cnp_egress) == 2
        assert cnp_egress[0] == expected_dns_proxy_rule
        assert cnp_egress[1] == {
            "toFQDNs": [{"matchName": host} for host in TWO_D_DOC_CRL_HOSTS],
            "toPorts": [{"ports": [{"port": "80", "protocol": "TCP"}]}],
        }
        assert len(TWO_D_DOC_CRL_HOSTS) == 8

        for cnp_name, app_label in (
            (CRON_PPI_EGRESS_CNP_NAME, "document-ia-remove-ppi"),
            (CRON_ANALYTICS_EGRESS_CNP_NAME, "document-ia-replicate-analytics"),
        ):
            cron_cnp = cnps[cnp_name]
            assert cron_cnp["metadata"]["namespace"] == "docia-staging"
            assert cron_cnp["spec"]["endpointSelector"] == {
                "matchLabels": {"app.kubernetes.io/name": app_label}
            }
            assert cron_cnp["spec"]["egress"] == [
                expected_dns_proxy_rule,
                {
                    "toFQDNs": [{"matchName": "logs.cockpit.fr-par.scw.cloud"}],
                    "toPorts": [{"ports": [{"port": "443", "protocol": "TCP"}]}],
                },
            ]

        # 7. Traefik v3 TLSOption (ANSSI), Middleware (Security Headers) & Ingress
        tls_options = mocks.resources_by_type("kubernetes:traefik.io/v1alpha1:TLSOption")
        assert len(tls_options) == 1
        tls_opt = tls_options[0].inputs
        assert tls_opt["metadata"]["name"] == TLS_OPTION_NAME
        assert tls_opt["metadata"]["namespace"] == "docia-staging"
        assert tls_opt["spec"] == {
            "minVersion": "VersionTLS12",
            "sniStrict": True,
            "cipherSuites": list(ANSSI_TLS_CIPHER_SUITES),
        }

        middlewares = mocks.resources_by_type("kubernetes:traefik.io/v1alpha1:Middleware")
        assert len(middlewares) == 1
        mw = middlewares[0].inputs
        assert mw["metadata"]["name"] == SECURITY_HEADERS_MIDDLEWARE_NAME
        assert mw["metadata"]["namespace"] == "docia-staging"
        assert mw["spec"] == {
            "headers": {
                "stsSeconds": 31536000,
                "stsIncludeSubdomains": True,
                "forceSTSHeader": True,
                "contentTypeNosniff": True,
                "frameDeny": True,
                "referrerPolicy": "strict-origin-when-cross-origin",
            }
        }

        ingresses = mocks.resources_by_type("kubernetes:networking.k8s.io/v1:Ingress")
        assert len(ingresses) == 1
        ing = ingresses[0].inputs
        assert ing["metadata"]["name"] == "docia-ingress"
        assert ing["metadata"]["annotations"] == {
            "cert-manager.io/cluster-issuer": "letsencrypt-prod",
            "traefik.ingress.kubernetes.io/router.entrypoints": "websecure",
            "traefik.ingress.kubernetes.io/router.tls": "true",
            "traefik.ingress.kubernetes.io/router.tls.options": (
                "docia-staging-docia-tls-options@kubernetescrd"
            ),
            "traefik.ingress.kubernetes.io/router.middlewares": (
                "docia-staging-docia-security-headers@kubernetescrd"
            ),
        }
        assert ing["spec"]["ingressClassName"] == "traefik"
        rules_by_host = {r["host"]: r for r in ing["spec"]["rules"]}
        assert set(rules_by_host.keys()) == {"api.staging.document-ia.beta.gouv.fr"}
        assert (
            rules_by_host["api.staging.document-ia.beta.gouv.fr"]["http"]["paths"][0]["backend"][
                "service"
            ]["name"]
            == "document-ia-api"
        )
        tls_hosts = {host for entry in ing["spec"]["tls"] for host in entry["hosts"]}
        assert tls_hosts == {"api.staging.document-ia.beta.gouv.fr"}

    run_with_pulumi_mocks(mocks, _check, project="apps", stack="staging")


def test_secret_rotation_updates_pod_template_checksum() -> None:
    """La rotation d'un secret modifie l'annotation `docia.beta.gouv.fr/secret-checksum`."""
    checksums: list[str] = []

    for openai_key in ("mock-openai-v1", "mock-openai-v2"):
        mocks = DocumentIAMocks()
        ctx = _apps_context("staging")
        cfg = _valid_apps_config("staging", openai_api_key=openai_key)

        async def _run(
            c: AppsStackConfig = cfg,
            cur_ctx: InfraContext = ctx,
            cur_mocks: DocumentIAMocks = mocks,
        ) -> None:
            resources = _build_default_stack(cur_ctx, c)
            await _await_apps_resources(resources)
            worker_dep = next(
                r.inputs
                for r in cur_mocks.resources_by_type("kubernetes:apps/v1:Deployment")
                if r.inputs["metadata"]["name"] == "document-ia-worker"
            )
            checksums.append(
                worker_dep["spec"]["template"]["metadata"]["annotations"][
                    SECRET_CHECKSUM_ANNOTATION
                ]
            )

        run_with_pulumi_mocks(mocks, _run, project="apps", stack="staging")

    assert len(checksums) == 2
    assert checksums[0] != checksums[1]


def test_pg_ca_rotation_updates_expected_workload_checksums() -> None:
    """La rotation des CA PG Main et PG Analytics met à jour uniquement les checksums attendus."""
    main_v1 = "-----BEGIN CERTIFICATE-----\nMOCKPGMAINCAV1\n-----END CERTIFICATE-----"
    main_v2 = "-----BEGIN CERTIFICATE-----\nMOCKPGMAINCAV2\n-----END CERTIFICATE-----"
    analytics_v1 = "-----BEGIN CERTIFICATE-----\nMOCKPGANALYTICSCAV1\n-----END CERTIFICATE-----"
    analytics_v2 = "-----BEGIN CERTIFICATE-----\nMOCKPGANALYTICSCAV2\n-----END CERTIFICATE-----"

    def _collect_annotations(
        pg_main_ca_cert: str, pg_analytics_ca_cert: str
    ) -> dict[str, dict[str, str]]:
        mocks = DocumentIAMocks()
        ctx = _apps_context("staging")
        cfg = _valid_apps_config("staging")
        captured: dict[str, dict[str, str]] = {}

        async def _run() -> None:
            resources = _build_default_stack(
                ctx,
                cfg,
                data_sec=_mock_data_secrets("staging", pg_ca_certificate=pg_main_ca_cert),
                pg_ana_sec=_mock_pg_analytics_secrets(pg_ca_certificate=pg_analytics_ca_cert),
            )
            await _await_apps_resources(resources)
            for dep in mocks.resources_by_type("kubernetes:apps/v1:Deployment"):
                name = dep.inputs["metadata"]["name"]
                captured[name] = dict(dep.inputs["spec"]["template"]["metadata"]["annotations"])
            for cj in mocks.resources_by_type("kubernetes:batch/v1:CronJob"):
                name = cj.inputs["metadata"]["name"]
                captured[name] = dict(
                    cj.inputs["spec"]["jobTemplate"]["spec"]["template"]["metadata"]["annotations"]
                )

        run_with_pulumi_mocks(mocks, _run, project="apps", stack="staging")
        return captured

    baseline = _collect_annotations(main_v1, analytics_v1)
    rotated_main = _collect_annotations(main_v2, analytics_v1)
    rotated_analytics = _collect_annotations(main_v1, analytics_v2)

    all_workloads = (
        "document-ia-api",
        "document-ia-worker",
        "remove-ppi",
        "replicate-analytics",
    )
    main_only_workloads = (
        "document-ia-api",
        "document-ia-worker",
        "remove-ppi",
    )

    # Rotation PG Main CA : impacte PG_MAIN_CA_CHECKSUM_ANNOTATION sur les 4 workloads,
    # sans modifier PG_ANALYTICS_CA_CHECKSUM_ANNOTATION sur replicate-analytics.
    for workload in all_workloads:
        assert (
            rotated_main[workload][PG_MAIN_CA_CHECKSUM_ANNOTATION]
            != baseline[workload][PG_MAIN_CA_CHECKSUM_ANNOTATION]
        )
    assert (
        rotated_main["replicate-analytics"][PG_ANALYTICS_CA_CHECKSUM_ANNOTATION]
        == baseline["replicate-analytics"][PG_ANALYTICS_CA_CHECKSUM_ANNOTATION]
    )
    for workload in main_only_workloads:
        assert PG_ANALYTICS_CA_CHECKSUM_ANNOTATION not in rotated_main[workload]

    # Rotation PG Analytics CA : impacte uniquement PG_ANALYTICS_CA_CHECKSUM_ANNOTATION sur
    # replicate-analytics, sans modifier PG_MAIN_CA_CHECKSUM_ANNOTATION sur aucun workload.
    assert (
        rotated_analytics["replicate-analytics"][PG_ANALYTICS_CA_CHECKSUM_ANNOTATION]
        != baseline["replicate-analytics"][PG_ANALYTICS_CA_CHECKSUM_ANNOTATION]
    )
    for workload in all_workloads:
        assert (
            rotated_analytics[workload][PG_MAIN_CA_CHECKSUM_ANNOTATION]
            == baseline[workload][PG_MAIN_CA_CHECKSUM_ANNOTATION]
        )
    for workload in main_only_workloads:
        assert PG_ANALYTICS_CA_CHECKSUM_ANNOTATION not in rotated_analytics[workload]


# ---------------------------------------------------------------------------
# 4. Modes `prod`, `ingress_enabled=False` & overrides
# ---------------------------------------------------------------------------


def test_build_apps_stack_prod_sizing_and_apex_hostname() -> None:
    """En `prod`, API=1, worker replicas init=2, KEDA=2..5, rate limits 300/5000 et apex."""
    mocks = DocumentIAMocks()
    ctx = _apps_context("prod")
    cfg = _valid_apps_config("prod")

    async def _check() -> None:
        resources = _build_default_stack(ctx, cfg)
        await _await_apps_resources(resources)

        exported = get_exported_outputs()
        stack_data = await resolve_output(pulumi.Output.from_input(exported[STACK_DATA_KEY]))
        assert stack_data["api_url"] == "https://api.document-ia.beta.gouv.fr"
        assert stack_data["namespace"] == "docia-prod"

        deps = {
            r.inputs["metadata"]["name"]: r.inputs
            for r in mocks.resources_by_type("kubernetes:apps/v1:Deployment")
        }
        api_dep = deps["document-ia-api"]
        assert api_dep["spec"]["replicas"] == 1
        assert api_dep["spec"]["strategy"] == {
            "type": "RollingUpdate",
            "rollingUpdate": {"maxSurge": 0, "maxUnavailable": 1},
        }
        api_env = _env_list_to_dict(api_dep["spec"]["template"]["spec"]["containers"][0]["env"])
        assert api_env["RATE_LIMIT_REQUESTS_PER_MINUTE"] == "300"
        assert api_env["RATE_LIMIT_REQUESTS_PER_DAY"] == "5000"

        expected_prefix = "rg.fr-par.scw.cloud/registry-documentia-shared"
        assert (
            api_dep["spec"]["template"]["spec"]["containers"][0]["image"]
            == f"{expected_prefix}/document-ia-api:v1.1.1@{cfg.api_image_digest}"
        )

        worker_dep = deps["document-ia-worker"]
        assert worker_dep["spec"]["replicas"] == 2
        assert (
            worker_dep["spec"]["template"]["spec"]["containers"][0]["image"]
            == f"{expected_prefix}/document-ia-worker:v1.1.1@{cfg.worker_image_digest}"
        )

        cronjobs = {
            r.inputs["metadata"]["name"]: r.inputs
            for r in mocks.resources_by_type("kubernetes:batch/v1:CronJob")
        }
        assert (
            cronjobs["remove-ppi"]["spec"]["jobTemplate"]["spec"]["template"]["spec"]["containers"][
                0
            ]["image"]
            == f"{expected_prefix}/document-ia-remove-ppi:v1.1.1@{cfg.remove_ppi_image_digest}"
        )
        assert (
            cronjobs["replicate-analytics"]["spec"]["jobTemplate"]["spec"]["template"]["spec"][
                "containers"
            ][0]["image"]
            == f"{expected_prefix}/document-ia-replicate-analytics:v1.1.1"
            f"@{cfg.replicate_analytics_image_digest}"
        )

        so = mocks.resources_by_type("kubernetes:keda.sh/v1alpha1:ScaledObject")[0].inputs
        assert so["spec"]["minReplicaCount"] == 2
        assert so["spec"]["maxReplicaCount"] == 5

        ing = mocks.resources_by_type("kubernetes:networking.k8s.io/v1:Ingress")[0].inputs
        assert (
            ing["metadata"]["annotations"]["traefik.ingress.kubernetes.io/router.tls.options"]
            == "docia-prod-docia-tls-options@kubernetescrd"
        )
        assert (
            ing["metadata"]["annotations"]["traefik.ingress.kubernetes.io/router.middlewares"]
            == "docia-prod-docia-security-headers@kubernetescrd"
        )

    run_with_pulumi_mocks(mocks, _check, project="apps", stack="prod")


def test_build_apps_stack_ingress_disabled_and_pg_ssl_mode_override() -> None:
    """`ingress_enabled=False` n'émet aucun Ingress/TLSOption/Middleware ; `pg_ssl_mode` injecté."""
    mocks = DocumentIAMocks()
    ctx = _apps_context("sandbox")
    cfg = _valid_apps_config(
        "sandbox",
        ingress_enabled=False,
        pg_ssl_mode="verify-full",
        base_domain="document-ia.numerique.gouv.fr",
    )

    async def _check() -> None:
        resources = _build_default_stack(ctx, cfg)
        assert resources["ingress"] is None
        assert resources["network_policies"].cert_manager_http01 is None
        await _await_apps_resources(resources)

        assert mocks.resources_by_type("kubernetes:networking.k8s.io/v1:Ingress") == []
        assert mocks.resources_by_type("kubernetes:traefik.io/v1alpha1:TLSOption") == []
        assert mocks.resources_by_type("kubernetes:traefik.io/v1alpha1:Middleware") == []
        np_names = {
            r.inputs["metadata"]["name"]
            for r in mocks.resources_by_type("kubernetes:networking.k8s.io/v1:NetworkPolicy")
        }
        assert "allow-cert-manager-http01-solver" not in np_names
        api_dep = next(
            r.inputs
            for r in mocks.resources_by_type("kubernetes:apps/v1:Deployment")
            if r.inputs["metadata"]["name"] == "document-ia-api"
        )
        api_env = _env_list_to_dict(api_dep["spec"]["template"]["spec"]["containers"][0]["env"])
        assert api_env["POSTGRES_SSL_MODE"] == "verify-full"
        assert api_env["BASE_URL"] == "https://api.sandbox.document-ia.numerique.gouv.fr"

        ana_cj = next(
            r.inputs
            for r in mocks.resources_by_type("kubernetes:batch/v1:CronJob")
            if r.inputs["metadata"]["name"] == "replicate-analytics"
        )
        ana_env = _env_list_to_dict(
            ana_cj["spec"]["jobTemplate"]["spec"]["template"]["spec"]["containers"][0]["env"]
        )
        assert ana_env["POSTGRES_SSL_MODE"] == "verify-full"
        assert ana_env["ANALYTICS_POSTGRES_SSL_MODE"] == "verify-full"

    run_with_pulumi_mocks(mocks, _check, project="apps", stack="sandbox")


def test_build_apps_stack_custom_app_env_base_url_and_worker_params() -> None:
    """Vérifie la propagation de `app_env`, `base_url`, `api_key_allow_v1`, `qrdet` et timeouts."""
    mocks = DocumentIAMocks()
    ctx = _apps_context("staging")
    cfg = _valid_apps_config(
        "staging",
        app_env="preview",
        document_ia_api_key=_synthetic_api_key(env="preview"),
        base_url="https://custom.api.document-ia.numerique.gouv.fr",
        api_key_allow_v1=True,
        qrdet_model_size="s",
        worker_drain_timeout_s=120.0,
        worker_shutdown_timeout_s=140.0,
    )

    async def _check() -> None:
        resources = _build_default_stack(ctx, cfg)
        await _await_apps_resources(resources)

        deps = {
            r.inputs["metadata"]["name"]: r.inputs
            for r in mocks.resources_by_type("kubernetes:apps/v1:Deployment")
        }
        api_env = _env_list_to_dict(
            deps["document-ia-api"]["spec"]["template"]["spec"]["containers"][0]["env"]
        )
        worker_env = _env_list_to_dict(
            deps["document-ia-worker"]["spec"]["template"]["spec"]["containers"][0]["env"]
        )
        assert api_env["APP_ENV"] == "preview"
        assert api_env["BASE_URL"] == "https://custom.api.document-ia.numerique.gouv.fr"
        assert api_env["API_KEY_ALLOW_V1"] == "true"
        assert worker_env["APP_ENV"] == "preview"
        assert worker_env["QRDET_MODEL_SIZE"] == "s"
        assert worker_env["WORKER_DRAIN_TIMEOUT_S"] == "120.0"
        assert worker_env["WORKER_SHUTDOWN_TIMEOUT_S"] == "140.0"

        for cj in mocks.resources_by_type("kubernetes:batch/v1:CronJob"):
            cj_env = _env_list_to_dict(
                cj.inputs["spec"]["jobTemplate"]["spec"]["template"]["spec"]["containers"][0]["env"]
            )
            assert cj_env["APP_ENV"] == "preview"

    run_with_pulumi_mocks(mocks, _check, project="apps", stack="staging")


def test_build_apps_stack_custom_worker_cpu_and_threading_overrides() -> None:
    """Vérifie la propagation des overrides CPU/threading au Deployment `document-ia-worker`."""
    mocks = DocumentIAMocks()
    ctx = _apps_context("staging")
    cfg = _valid_apps_config(
        "staging",
        worker_cpu_request="3000m",
        worker_omp_num_threads=3,
        worker_omp_thread_limit=4,
    )

    async def _check() -> None:
        resources = _build_default_stack(ctx, cfg)
        await _await_apps_resources(resources)

        worker_dep = next(
            r.inputs
            for r in mocks.resources_by_type("kubernetes:apps/v1:Deployment")
            if r.inputs["metadata"]["name"] == "document-ia-worker"
        )
        worker_container = worker_dep["spec"]["template"]["spec"]["containers"][0]
        assert worker_container["resources"] == {
            "requests": {"cpu": "3000m", "memory": "2Gi"},
            "limits": {"memory": "3Gi"},
        }
        assert "cpu" not in worker_container["resources"]["limits"]
        worker_env = _env_list_to_dict(worker_container["env"])
        assert worker_env["OMP_NUM_THREADS"] == "3"
        assert worker_env["OMP_THREAD_LIMIT"] == "4"
        assert worker_env["MKL_NUM_THREADS"] == "3"
        assert worker_env["OPENBLAS_NUM_THREADS"] == "3"
        assert worker_env["NUMEXPR_NUM_THREADS"] == "3"
        assert worker_env["VECLIB_MAXIMUM_THREADS"] == "3"
        assert worker_env["OPENCV_FOR_THREADS_NUM"] == "3"

    run_with_pulumi_mocks(mocks, _check, project="apps", stack="staging")


def test_build_apps_stack_api_replicas_gt_one_keeps_default_rolling_update() -> None:
    """Avec `api_replicas > 1`, `document-ia-api` conserve `RollingUpdate` par défaut."""
    mocks = DocumentIAMocks()
    ctx = _apps_context("staging")
    cfg = _valid_apps_config("staging", api_replicas=2)

    async def _check() -> None:
        resources = _build_default_stack(ctx, cfg)
        await _await_apps_resources(resources)

        api_dep = next(
            r.inputs
            for r in mocks.resources_by_type("kubernetes:apps/v1:Deployment")
            if r.inputs["metadata"]["name"] == "document-ia-api"
        )
        assert api_dep["spec"]["replicas"] == 2
        assert api_dep["spec"].get("strategy") is None

    run_with_pulumi_mocks(mocks, _check, project="apps", stack="staging")


# ---------------------------------------------------------------------------
# 5. Rejets fail-closed des contrats amont & secrets Output invalides
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("data_overrides", "match"),
    [
        ({"redis_tls_enabled": False}, "redis_tls_enabled doit être True"),
        ({"pg_main_private_host": "203.0.113.10"}, "RFC 1918"),
        ({"redis_private_host": "198.51.100.20"}, "RFC 1918"),
        ({"analytics_db_private_host": "203.0.113.30"}, "RFC 1918"),
    ],
)
def test_build_apps_stack_rejects_invalid_upstream_data(
    data_overrides: dict[str, Any],
    match: str,
) -> None:
    """`build_apps_stack` échoue fail-closed si un contrat amont `DataStackOutput` est invalide."""
    mocks = DocumentIAMocks()
    ctx = _apps_context("staging")
    cfg = _valid_apps_config("staging")

    def _run() -> None:
        _build_default_stack(
            ctx,
            cfg,
            data_out=_mock_data_output("staging", **data_overrides),
        )

    with pytest.raises(ValueError, match=match):
        run_with_pulumi_mocks(mocks, _run, project="apps", stack="staging")


def test_build_apps_stack_rejects_invalid_output_secret_without_leaking() -> None:
    """Un secret fourni via `pulumi.Output.secret(...)` est validé sans jamais fuiter."""
    mocks = DocumentIAMocks()
    ctx = _apps_context("staging")
    leaked_sentinel = "SENSITIVE_OUTPUT_FERNET_LEAK_XYZ"
    cfg = _valid_apps_config(
        "staging",
        webhook_secret_encryption_key=pulumi.Output.secret(leaked_sentinel),
    )

    def _run() -> None:
        _build_default_stack(ctx, cfg)

    with pytest.raises(ValueError, match="webhook_secret_encryption_key invalide") as exc_info:
        run_with_pulumi_mocks(mocks, _run, project="apps", stack="staging")
    assert leaked_sentinel not in str(exc_info.value)


def test_build_apps_stack_rejects_identical_output_peppers_without_leaking() -> None:
    """Des peppers identiques fournis via `Output.secret` sont rejetés sans fuite."""
    mocks = DocumentIAMocks()
    ctx = _apps_context("staging")
    dup_pepper = "SENSITIVE_OUTPUT_DUP_PEPPER_" + "q" * 20
    cfg = _valid_apps_config(
        "staging",
        api_key_pepper_hash=pulumi.Output.secret(dup_pepper),
        api_key_pepper_chk=pulumi.Output.secret(dup_pepper),
    )

    def _run() -> None:
        _build_default_stack(ctx, cfg)

    with pytest.raises(ValueError, match="strictement distincts") as exc_info:
        run_with_pulumi_mocks(mocks, _run, project="apps", stack="staging")
    assert dup_pepper not in str(exc_info.value)


def test_build_apps_stack_rejects_non_https_upstream_urls() -> None:
    """`cockpit_loki_url` et `s3_endpoint_url` amont doivent être des URLs HTTPS publiques."""
    mocks1 = DocumentIAMocks()
    ctx = _apps_context("staging")
    cfg = _valid_apps_config("staging")
    bad_base = dict(_mock_base_output())
    bad_base["cockpit_loki_url"] = "http://logs.cockpit.fr-par.scw.cloud/loki/api/v1/push"

    def _run_bad_loki() -> None:
        _build_default_stack(ctx, cfg, base_out=cast(BaseStackOutput, bad_base))

    with pytest.raises(ValueError, match="cockpit_loki_url invalide"):
        run_with_pulumi_mocks(mocks1, _run_bad_loki, project="apps", stack="staging")

    mocks2 = DocumentIAMocks()

    def _run_bad_s3() -> None:
        _build_default_stack(
            ctx,
            cfg,
            data_out=_mock_data_output("staging", s3_endpoint_url="https://100.64.0.10"),
        )

    with pytest.raises(ValueError, match="s3_endpoint_url invalide"):
        run_with_pulumi_mocks(mocks2, _run_bad_s3, project="apps", stack="staging")


# ---------------------------------------------------------------------------
# 6. Validation des fichiers YAML `stacks/apps/Pulumi*.yaml` & StackReference
# ---------------------------------------------------------------------------


def test_pulumi_project_yaml_conforms_to_repo_standards() -> None:
    """`stacks/apps/Pulumi.yaml` respecte les conventions uv / pyright du dépôt."""
    project_yaml = yaml.safe_load((_REPO_ROOT / "stacks" / "apps" / "Pulumi.yaml").read_text())
    assert project_yaml["name"] == "apps"
    assert project_yaml["runtime"]["name"] == "python"
    assert project_yaml["runtime"]["options"]["toolchain"] == "uv"
    assert project_yaml["runtime"]["options"]["virtualenv"] == "../../.venv"
    assert project_yaml["runtime"]["options"]["typechecker"] == "pyright"


@pytest.mark.parametrize("env", ["staging", "sandbox", "prod"])
def test_pulumi_stack_yaml_files_have_no_plaintext_secrets_and_validate(env: str) -> None:
    """Chaque `Pulumi.<env>.yaml` ne contient aucun secret en clair et passe la validation."""
    yaml_path = _REPO_ROOT / "stacks" / "apps" / f"Pulumi.{env}.yaml"
    assert yaml_path.is_file(), f"Fichier manquant : {yaml_path}"

    raw = yaml.safe_load(yaml_path.read_text(encoding="utf-8"))
    assert isinstance(raw, dict)
    raw_config = raw.get("config")
    assert isinstance(raw_config, dict)

    secret_config_keys = {
        "openai_api_key",
        "api_key_pepper_hash",
        "api_key_pepper_chk",
        "webhook_secret_encryption_key",
        "document_ia_api_key",
        "registry_pull_password",
    }

    stripped: dict[str, Any] = {}
    for key, val in raw_config.items():
        assert key.startswith("apps:"), f"Clé hors namespace 'apps:' : {key}"
        short_key = key.removeprefix("apps:")
        if short_key in secret_config_keys:
            assert isinstance(val, dict) and "secure" in val, (
                f"Secret en clair détecté dans {yaml_path.name} pour {key}"
            )
        else:
            stripped[short_key] = val

    ctx = _apps_context(env)
    fake_secrets = _default_fake_secrets(env)

    cfg = load_apps_config(
        cast(pulumi.Config, _FakeConfig(stripped, fake_secrets)),
        env=env,
        is_prod=ctx.is_prod,
    )
    expected_base_urls = {
        "staging": "https://scw.staging.api.document-ia.beta.gouv.fr",
        "sandbox": "https://api.sandbox.document-ia.beta.gouv.fr",
        "prod": "https://api.document-ia.beta.gouv.fr",
    }
    assert cfg.app_env == env
    expected_image_versions = {
        "staging": "staging-372ed6e",
        "sandbox": "sandbox-739120f",
        "prod": "v1.1.1",
    }
    assert cfg.app_image_version == expected_image_versions[env]
    if env == "staging":
        assert cfg.api_image is not None and "@sha256:" in cfg.api_image
        assert cfg.worker_image is not None and "@sha256:" in cfg.worker_image
        assert cfg.remove_ppi_image is not None and "@sha256:" in cfg.remove_ppi_image
        assert (
            cfg.replicate_analytics_image is not None
            and "@sha256:" in cfg.replicate_analytics_image
        )
    assert cfg.base_url == expected_base_urls[env]
    assert cfg.api_key_allow_v1 is False
    assert cfg.worker_cpu_request == "1500m"
    assert cfg.worker_omp_num_threads == 2
    assert cfg.worker_omp_thread_limit == 2
    assert cfg.qrdet_model_size == "s"
    assert cfg.worker_drain_timeout_s == 150.0
    assert cfg.worker_shutdown_timeout_s == 170.0
    assert cfg.event_consumer_group == "document-ia-worker-workflow"
    assert cfg.web_concurrency == (2 if ctx.is_prod else 1)
    assert cfg.pg_ssl_mode == "verify-ca"
    if ctx.is_prod:
        assert cfg.api_replicas == 1
        assert cfg.keda_min_replicas == 2
        prod_digests = (
            cfg.api_image_digest,
            cfg.worker_image_digest,
            cfg.remove_ppi_image_digest,
            cfg.replicate_analytics_image_digest,
        )
        if any(d is None for d in prod_digests):
            # Garde-fou SEC-10 fail-closed actif tant que les 4 digests prod ne sont pas renseignés
            with pytest.raises(ValueError, match="image_digest manquant"):
                validate_apps_config(ctx, cfg)
            stripped_with_digests = dict(stripped)
            stripped_with_digests.setdefault("api_image_digest", "sha256:" + "1" * 64)
            stripped_with_digests.setdefault("worker_image_digest", "sha256:" + "2" * 64)
            stripped_with_digests.setdefault("remove_ppi_image_digest", "sha256:" + "3" * 64)
            stripped_with_digests.setdefault(
                "replicate_analytics_image_digest", "sha256:" + "4" * 64
            )
            cfg = load_apps_config(
                cast(pulumi.Config, _FakeConfig(stripped_with_digests, fake_secrets)),
                env=env,
                is_prod=ctx.is_prod,
            )
    api_host = validate_apps_config(ctx, cfg)
    assert api_host.endswith("document-ia.beta.gouv.fr")


def test_apps_stack_output_helper_resolves_contract() -> None:
    """`get_apps_stack_output` résout le contrat typé `AppsStackOutput`."""
    expected: AppsStackOutput = {
        "env": "staging",
        "cluster_boundary": "staging",
        "namespace": "docia-staging",
        "api_url": "https://api.staging.document-ia.beta.gouv.fr",
    }
    mocks = DocumentIAMocks(stack_outputs={"organization/apps/staging": expected})

    async def _check() -> None:
        resolved = await resolve_output(get_apps_stack_output("staging"))
        assert resolved == expected

    run_with_pulumi_mocks(mocks, _check, project="smoke", stack="staging")


def test_load_apps_config_empty_pg_ssl_mode_rejected_fail_closed() -> None:
    """Une chaîne vide explicite pour `pg_ssl_mode` n'est pas remplacée par défaut et échoue."""
    cfg = load_apps_config(
        cast(pulumi.Config, _FakeConfig({"pg_ssl_mode": "   "}, _default_fake_secrets("staging"))),
        env="staging",
        is_prod=False,
    )
    assert cfg.pg_ssl_mode == ""
    with pytest.raises(ValueError, match="pg_ssl_mode invalide"):
        validate_apps_config(_apps_context("staging"), cfg)


@pytest.mark.parametrize(
    "bad_cert",
    [
        "",
        "not-a-pem-APPS_PG_MAIN_LEAK_MARKER",
        "-----BEGIN CERTIFICATE-----\n   \n-----END CERTIFICATE-----",
    ],
)
def test_build_apps_stack_rejects_invalid_pg_main_ca_cert_without_leaking(bad_cert: str) -> None:
    """`build_apps_stack` rejette fail-closed un `pg_ca_certificate` invalide sans fuite."""
    mocks = DocumentIAMocks()
    ctx = _apps_context("staging")
    cfg = _valid_apps_config("staging")

    def _run() -> None:
        _build_default_stack(
            ctx,
            cfg,
            data_sec=_mock_data_secrets("staging", pg_ca_certificate=bad_cert),
        )

    with pytest.raises(ValueError, match="Certificat CA PEM invalide pour pg_main_ca_cert") as exc:
        run_with_pulumi_mocks(mocks, _run, project="apps", stack="staging")
    assert "APPS_PG_MAIN_LEAK_MARKER" not in str(exc.value)


@pytest.mark.parametrize(
    "bad_cert",
    [
        "",
        "not-a-pem-APPS_PG_ANA_LEAK_MARKER",
        "-----BEGIN CERTIFICATE-----\n   \n-----END CERTIFICATE-----",
    ],
)
def test_build_apps_stack_rejects_invalid_pg_analytics_ca_cert_without_leaking(
    bad_cert: str,
) -> None:
    """`build_apps_stack` rejette fail-closed une CA PG Analytics invalide sans fuite."""
    mocks = DocumentIAMocks()
    ctx = _apps_context("staging")
    cfg = _valid_apps_config("staging")

    def _run() -> None:
        _build_default_stack(
            ctx,
            cfg,
            pg_ana_sec=_mock_pg_analytics_secrets(pg_ca_certificate=bad_cert),
        )

    with pytest.raises(
        ValueError, match="Certificat CA PEM invalide pour pg_analytics_ca_cert"
    ) as exc:
        run_with_pulumi_mocks(mocks, _run, project="apps", stack="staging")
    assert "APPS_PG_ANA_LEAK_MARKER" not in str(exc.value)
