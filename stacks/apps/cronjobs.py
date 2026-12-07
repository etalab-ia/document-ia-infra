from __future__ import annotations

from dataclasses import dataclass

import pulumi
import pulumi_kubernetes as k8s

from apps.config import AppsStackConfig
from apps.network_policies import NetworkPoliciesBundle
from apps.secrets import REGISTRY_PULL_SECRET_NAME, SECRET_NAMES, AppSecretsBundle
from apps.workloads import (
    SECRET_CHECKSUM_ANNOTATION,
    build_container_security_context,
    build_empty_dir_volume,
    build_non_secret_env_vars,
    build_pod_security_context,
)
from infra_lib import InfraContext

CRON_TIME_ZONE = "Etc/UTC"
CRON_ACTIVE_DEADLINE_SECONDS = 1800
REMOVE_PPI_SCHEDULE = "0 3 * * *"
REPLICATE_ANALYTICS_SCHEDULE = "0 5 * * *"


@dataclass(frozen=True, slots=True)
class CronJobsBundle:
    """Les 2 CronJobs de `stacks/apps` (`dbt-transform` est isolé dans l'issue #28)."""

    remove_ppi: k8s.batch.v1.CronJob
    replicate_analytics: k8s.batch.v1.CronJob


def create_cronjobs(
    ctx: InfraContext,
    cfg: AppsStackConfig,
    *,
    namespace: pulumi.Input[str],
    remove_ppi_image: pulumi.Output[str],
    replicate_analytics_image: pulumi.Output[str],
    analytics_db_schema: pulumi.Output[str],
    loki_url: pulumi.Output[str],
    secrets: AppSecretsBundle,
    network_policies: NetworkPoliciesBundle,
    k8s_provider: k8s.Provider,
) -> CronJobsBundle:
    """Provisionne `remove-ppi` (03:00 UTC) et `replicate-analytics` (05:00 UTC)."""
    effective_app_env = cfg.app_env or ctx.env
    pull_secrets = [k8s.core.v1.LocalObjectReferenceArgs(name=REGISTRY_PULL_SECRET_NAME)]
    base_netpols: list[pulumi.Resource] = [
        network_policies.default_deny_all,
        network_policies.allow_coredns_egress,
    ]

    # ------------------------------------------------------------------
    # 1. remove-ppi (RGPD 7j — 03:00 UTC quotidien)
    # ------------------------------------------------------------------
    ppi_labels = ctx.k8s_labels("document-ia-remove-ppi")
    ppi_tmp_vol, ppi_tmp_mount = build_empty_dir_volume("tmp", "/tmp", "512Mi")

    ppi_env_map: dict[str, pulumi.Input[str]] = {
        "APP_ENV": effective_app_env,
        "EVENT_STORE_PPI_RETENTION_DAYS": str(cfg.ppi_retention_days),
        "EVENT_STORE_PPI_BATCH_SIZE": str(cfg.ppi_batch_size),
        "LOKI_URL": loki_url,
        "LOKI_LOGGING_ENABLED": "true",
    }
    if cfg.pg_ssl_mode is not None:
        ppi_env_map["POSTGRES_SSL_MODE"] = cfg.pg_ssl_mode

    remove_ppi = k8s.batch.v1.CronJob(
        ctx.resource_name("cron", "remove-ppi"),
        metadata=k8s.meta.v1.ObjectMetaArgs(
            name="remove-ppi",
            namespace=namespace,
            labels=ppi_labels,
        ),
        spec=k8s.batch.v1.CronJobSpecArgs(
            schedule=REMOVE_PPI_SCHEDULE,
            time_zone=CRON_TIME_ZONE,
            concurrency_policy="Forbid",
            successful_jobs_history_limit=3,
            failed_jobs_history_limit=3,
            job_template=k8s.batch.v1.JobTemplateSpecArgs(
                metadata=k8s.meta.v1.ObjectMetaArgs(labels=ppi_labels),
                spec=k8s.batch.v1.JobSpecArgs(
                    active_deadline_seconds=CRON_ACTIVE_DEADLINE_SECONDS,
                    backoff_limit=1,
                    template=k8s.core.v1.PodTemplateSpecArgs(
                        metadata=k8s.meta.v1.ObjectMetaArgs(
                            labels=ppi_labels,
                            annotations={
                                SECRET_CHECKSUM_ANNOTATION: secrets.checksums["cron-ppi"],
                            },
                        ),
                        spec=k8s.core.v1.PodSpecArgs(
                            restart_policy="Never",
                            automount_service_account_token=False,
                            security_context=build_pod_security_context(),
                            image_pull_secrets=pull_secrets,
                            node_selector={"workload": "api-system"},
                            containers=[
                                k8s.core.v1.ContainerArgs(
                                    name="remove-ppi",
                                    image=remove_ppi_image,
                                    image_pull_policy="IfNotPresent",
                                    security_context=build_container_security_context(),
                                    env_from=[
                                        k8s.core.v1.EnvFromSourceArgs(
                                            secret_ref=k8s.core.v1.SecretEnvSourceArgs(
                                                name=SECRET_NAMES["cron-ppi"]
                                            )
                                        )
                                    ],
                                    env=build_non_secret_env_vars(ppi_env_map),
                                    resources=k8s.core.v1.ResourceRequirementsArgs(
                                        requests={"cpu": "100m", "memory": "256Mi"},
                                        limits={"cpu": "500m", "memory": "512Mi"},
                                    ),
                                    volume_mounts=[ppi_tmp_mount],
                                )
                            ],
                            volumes=[ppi_tmp_vol],
                        ),
                    ),
                ),
            ),
        ),
        opts=pulumi.ResourceOptions(
            provider=k8s_provider,
            depends_on=[
                secrets.cron_ppi_secret,
                secrets.registry_pull_secret,
                *base_netpols,
                network_policies.cron_ppi,
            ],
        ),
    )

    # ------------------------------------------------------------------
    # 2. replicate-analytics (05:00 UTC quotidien, image légère dédiée, sans initContainer)
    # ------------------------------------------------------------------
    ana_labels = ctx.k8s_labels("document-ia-replicate-analytics")
    ana_tmp_vol, ana_tmp_mount = build_empty_dir_volume("tmp", "/tmp", "512Mi")

    ana_env_map: dict[str, pulumi.Input[str]] = {
        "APP_ENV": effective_app_env,
        "ANALYTICS_POSTGRES_SCHEMA": analytics_db_schema,
        "ANALYTICS_EVENT_BATCH_SIZE": str(cfg.analytics_event_batch_size),
        "LOKI_URL": loki_url,
        "LOKI_LOGGING_ENABLED": "true",
    }
    if cfg.pg_ssl_mode is not None:
        ana_env_map["POSTGRES_SSL_MODE"] = cfg.pg_ssl_mode
        ana_env_map["ANALYTICS_POSTGRES_SSL_MODE"] = cfg.pg_ssl_mode

    replicate_analytics = k8s.batch.v1.CronJob(
        ctx.resource_name("cron", "replicate-analytics"),
        metadata=k8s.meta.v1.ObjectMetaArgs(
            name="replicate-analytics",
            namespace=namespace,
            labels=ana_labels,
        ),
        spec=k8s.batch.v1.CronJobSpecArgs(
            schedule=REPLICATE_ANALYTICS_SCHEDULE,
            time_zone=CRON_TIME_ZONE,
            concurrency_policy="Forbid",
            successful_jobs_history_limit=3,
            failed_jobs_history_limit=3,
            job_template=k8s.batch.v1.JobTemplateSpecArgs(
                metadata=k8s.meta.v1.ObjectMetaArgs(labels=ana_labels),
                spec=k8s.batch.v1.JobSpecArgs(
                    active_deadline_seconds=CRON_ACTIVE_DEADLINE_SECONDS,
                    backoff_limit=1,
                    template=k8s.core.v1.PodTemplateSpecArgs(
                        metadata=k8s.meta.v1.ObjectMetaArgs(
                            labels=ana_labels,
                            annotations={
                                SECRET_CHECKSUM_ANNOTATION: secrets.checksums["cron-analytics"],
                            },
                        ),
                        spec=k8s.core.v1.PodSpecArgs(
                            restart_policy="Never",
                            automount_service_account_token=False,
                            security_context=build_pod_security_context(),
                            image_pull_secrets=pull_secrets,
                            node_selector={"workload": "api-system"},
                            containers=[
                                k8s.core.v1.ContainerArgs(
                                    name="replicate-analytics",
                                    image=replicate_analytics_image,
                                    image_pull_policy="IfNotPresent",
                                    security_context=build_container_security_context(),
                                    env_from=[
                                        k8s.core.v1.EnvFromSourceArgs(
                                            secret_ref=k8s.core.v1.SecretEnvSourceArgs(
                                                name=SECRET_NAMES["cron-analytics"]
                                            )
                                        )
                                    ],
                                    env=build_non_secret_env_vars(ana_env_map),
                                    resources=k8s.core.v1.ResourceRequirementsArgs(
                                        requests={"cpu": "250m", "memory": "512Mi"},
                                        limits={"cpu": "1000m", "memory": "1Gi"},
                                    ),
                                    volume_mounts=[ana_tmp_mount],
                                )
                            ],
                            volumes=[ana_tmp_vol],
                        ),
                    ),
                ),
            ),
        ),
        opts=pulumi.ResourceOptions(
            provider=k8s_provider,
            depends_on=[
                secrets.cron_analytics_secret,
                secrets.registry_pull_secret,
                *base_netpols,
                network_policies.cron_analytics,
            ],
        ),
    )

    return CronJobsBundle(
        remove_ppi=remove_ppi,
        replicate_analytics=replicate_analytics,
    )
