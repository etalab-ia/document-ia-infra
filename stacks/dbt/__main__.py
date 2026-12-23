from __future__ import annotations

import sys
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any, TypedDict

import pulumi
import pulumi_kubernetes as k8s

from infra_lib import PSA_RESTRICTED_LABELS, InfraContext, export_stack_data

_STACKS_DIR = str(Path(__file__).resolve().parent.parent)
if _STACKS_DIR not in sys.path:
    sys.path.append(_STACKS_DIR)

from base import BaseStackOutput, get_base_stack_output  # noqa: E402
from cluster import ClusterStackSecrets, get_cluster_stack_secrets  # noqa: E402
from dbt.config import (  # noqa: E402
    DbtStackConfig,
    load_dbt_config,
    resolve_dbt_image,
    validate_dbt_config,
    validate_https_url,
    validate_non_empty_secret,
    validate_rfc1918_host,
    validate_tcp_port,
)
from dbt.network_policies import (  # noqa: E402
    DbtNetworkPoliciesBundle,
    create_dbt_network_policies,
)
from dbt.outputs import DbtStackOutput  # noqa: E402
from dbt.secrets import (  # noqa: E402
    CRON_DBT_SECRET_NAME,
    REGISTRY_PULL_SECRET_NAME,
    SENSITIVE_ENV_KEY_NAMES,
    DbtSecretsBundle,
    create_dbt_secrets,
)
from network import NetworkStackSecrets, get_network_stack_secrets  # noqa: E402
from postgres_analytics import (  # noqa: E402
    PostgresAnalyticsStackOutput,
    PostgresAnalyticsStackSecrets,
    get_postgres_analytics_stack_output,
    get_postgres_analytics_stack_secrets,
)

DBT_TARGET_PROD = "prod"
DBT_SCHEMA_PROD = "dbt_prod"
DBT_CRONJOB_NAME = "dbt-transform"
DBT_COMPONENT_NAME = "document-ia-dbt-transform"
DBT_TRANSFORM_SCHEDULE = "30 5 * * *"
CRON_TIME_ZONE = "Etc/UTC"
CRON_STARTING_DEADLINE_SECONDS = 3600
CRON_ACTIVE_DEADLINE_SECONDS = 1800
CRON_TERMINATION_GRACE_PERIOD_SECONDS = 30
HARDENED_UID = 10001
HARDENED_GID = 10001
SECRET_CHECKSUM_ANNOTATION = "docia.beta.gouv.fr/secret-checksum"

_EXPECTED_OUTPUT_KEYS: frozenset[str] = frozenset(DbtStackOutput.__annotations__)


class DbtStackResources(TypedDict):
    """Ressources Pulumi et contrat exporté retournés par `build_dbt_stack`."""

    k8s_provider: k8s.Provider
    namespace: k8s.core.v1.Namespace
    secrets: DbtSecretsBundle
    network_policies: DbtNetworkPoliciesBundle
    cronjob: k8s.batch.v1.CronJob
    stack_data: dict[str, Any]


def _resolve_required_str(mapping: Mapping[str, object], key: str, source: str) -> str:
    value = mapping.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"Champ {key!r} absent ou vide dans {source} (reçu : {value!r}).")
    return value.strip()


def _resolve_required_secret(mapping: Mapping[str, object], key: str, source: str) -> str:
    value = mapping.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"Secret {key!r} absent ou vide dans {source} (valeur masquée).")
    return value.strip()


def _resolve_dbt_prod_schema(pg_ana_out: Mapping[str, object]) -> str:
    """Résout et impose strictement `dbt_schemas['prod'] == 'dbt_prod'` (`dbt_dev` interdit)."""
    raw_schemas = pg_ana_out.get("dbt_schemas")
    if not isinstance(raw_schemas, Mapping):
        raise ValueError(
            "Champ 'dbt_schemas' absent ou invalide dans PostgresAnalyticsStackOutput "
            "(attendu un dictionnaire contenant 'prod': 'dbt_prod')."
        )
    prod_schema = raw_schemas.get(DBT_TARGET_PROD)
    if not isinstance(prod_schema, str) or prod_schema.strip() != DBT_SCHEMA_PROD:
        raise ValueError(
            f"PostgresAnalyticsStackOutput.dbt_schemas['prod'] invalide : {prod_schema!r} "
            f"(seul {DBT_SCHEMA_PROD!r} est autorisé dans `stacks/dbt` ; 'dbt_dev' est interdit)."
        )
    return prod_schema.strip()


def _validate_secret_output(
    raw: str | pulumi.Output[str],
    validator: Callable[[object], str],
) -> pulumi.Output[str]:
    return pulumi.Output.secret(pulumi.Output.from_input(raw).apply(validator))


def build_non_secret_env_vars(
    values: Mapping[str, pulumi.Input[str]],
) -> list[k8s.core.v1.EnvVarArgs]:
    """Construit la liste `EnvVarArgs` en vérifiant l'absence totale de clé sensible en clair."""
    leaked = frozenset(values.keys()) & SENSITIVE_ENV_KEY_NAMES
    if leaked:
        raise ValueError(
            "Violation sécurité : des clés sensibles ne doivent jamais figurer en clair "
            f"dans `container.env` ({sorted(leaked)})."
        )
    return [k8s.core.v1.EnvVarArgs(name=key, value=val) for key, val in values.items()]


def build_dbt_stack(
    ctx: InfraContext,
    cfg: DbtStackConfig,
    *,
    base_output: pulumi.Output[BaseStackOutput],
    network_secrets: pulumi.Output[NetworkStackSecrets],
    pg_analytics_output: pulumi.Output[PostgresAnalyticsStackOutput],
    pg_analytics_secrets: pulumi.Output[PostgresAnalyticsStackSecrets],
    cluster_secrets: pulumi.Output[ClusterStackSecrets],
) -> DbtStackResources:
    """Construit la stack singleton Layer 4B `dbt` (`env=shared`) et exporte `stack_data`."""
    validate_dbt_config(ctx, cfg)

    # 1. Validation & extraction des contrats amont (base, network, postgres_analytics, cluster)
    registry_endpoint = base_output.apply(
        lambda out: _resolve_required_str(out, "registry_endpoint", "BaseStackOutput")
    )
    loki_url = base_output.apply(
        lambda out: validate_https_url(
            out.get("cockpit_loki_url"), "BaseStackOutput.cockpit_loki_url"
        )
    )
    loki_bearer_token = pulumi.Output.secret(
        network_secrets.apply(
            lambda sec: _resolve_required_secret(sec, "cockpit_loki_token", "NetworkStackSecrets")
        )
    )

    analytics_db_host = pg_analytics_output.apply(
        lambda out: validate_rfc1918_host(
            out.get("analytics_db_private_host"),
            "PostgresAnalyticsStackOutput.analytics_db_private_host",
        )
    )
    analytics_db_port = pg_analytics_output.apply(
        lambda out: validate_tcp_port(
            out.get("analytics_db_port"),
            "PostgresAnalyticsStackOutput.analytics_db_port",
        )
    )
    analytics_db_name = pg_analytics_output.apply(
        lambda out: _resolve_required_str(out, "analytics_db_name", "PostgresAnalyticsStackOutput")
    )
    dbt_db_user = pg_analytics_output.apply(
        lambda out: _resolve_required_str(out, "dbt_db_user", "PostgresAnalyticsStackOutput")
    )
    dbt_schema = pg_analytics_output.apply(_resolve_dbt_prod_schema)

    dbt_db_password = pulumi.Output.secret(
        pg_analytics_secrets.apply(
            lambda sec: _resolve_required_secret(
                sec, "dbt_db_password", "PostgresAnalyticsStackSecrets"
            )
        )
    )
    registry_pull_password = _validate_secret_output(
        cfg.registry_pull_password,
        lambda v: validate_non_empty_secret(v, "registry_pull_password"),
    )

    # 2. Provider Kubernetes alimenté par le kubeconfig chiffré du cluster hôte
    kubeconfig_secret = pulumi.Output.secret(
        cluster_secrets.apply(
            lambda sec: _resolve_required_secret(sec, "kubeconfig", "ClusterStackSecrets")
        )
    )
    k8s_provider = k8s.Provider(
        ctx.resource_name("k8s-provider"),
        kubeconfig=kubeconfig_secret,
    )

    # 3. Namespace dédié `docia-dbt` créé et géré par `stacks/dbt`
    namespace_resource = k8s.core.v1.Namespace(
        ctx.resource_name("ns", "dbt"),
        metadata=k8s.meta.v1.ObjectMetaArgs(
            name=cfg.namespace_name,
            labels={
                **ctx.k8s_labels("namespace-dbt"),
                **PSA_RESTRICTED_LABELS,
            },
        ),
        opts=pulumi.ResourceOptions(provider=k8s_provider),
    )

    # 4. Résolution de l'image OCI `docia-dbt`
    dbt_image = registry_endpoint.apply(
        lambda ep: resolve_dbt_image(
            ep, cfg.image_version, cfg.image, image_digest=cfg.image_digest
        )
    )

    # 5. Secrets K8s dans `docia-dbt` (`docia-cron-dbt-secret` + `docia-registry-pull-secret`)
    secrets_bundle = create_dbt_secrets(
        ctx,
        namespace=cfg.namespace_name,
        namespace_resource=namespace_resource,
        dbt_db_password=dbt_db_password,
        loki_bearer_token=loki_bearer_token,
        registry_endpoint=registry_endpoint,
        registry_pull_username=cfg.registry_pull_username,
        registry_pull_password=registry_pull_password,
        k8s_provider=k8s_provider,
    )

    # 6. NetworkPolicies Cilium / K8s dans `docia-dbt`
    network_policies = create_dbt_network_policies(
        ctx,
        namespace=cfg.namespace_name,
        namespace_resource=namespace_resource,
        analytics_db_host=analytics_db_host,
        analytics_db_port=analytics_db_port,
        loki_url=loki_url,
        k8s_provider=k8s_provider,
    )

    # 7. CronJob `dbt-transform` (05:30 UTC quotidien, 100 % in-VPC, durci UID 10001)
    dbt_labels = ctx.k8s_labels(DBT_COMPONENT_NAME)
    tmp_volume = k8s.core.v1.VolumeArgs(
        name="tmp",
        empty_dir=k8s.core.v1.EmptyDirVolumeSourceArgs(size_limit="512Mi"),
    )
    tmp_mount = k8s.core.v1.VolumeMountArgs(name="tmp", mount_path="/tmp")

    dbt_env_map: dict[str, pulumi.Input[str]] = {
        "APP_ENV": ctx.env,
        "DBT_TARGET": DBT_TARGET_PROD,
        "DBT_SCHEMA": dbt_schema,
        "DBT_HOST": analytics_db_host,
        "DBT_PORT": analytics_db_port.apply(str),
        "DBT_DBNAME": analytics_db_name,
        "DBT_USER": dbt_db_user,
        "DBT_SSLMODE": cfg.dbt_ssl_mode,
        "DBT_THREADS": str(cfg.dbt_threads),
        "DBT_TARGET_PATH": "/tmp/dbt-target",
        "DBT_LOG_PATH": "/tmp/dbt-logs",
        "HOME": "/tmp",
        "DBT_SEND_ANONYMOUS_USAGE_STATS": "false",
        "DBT_FRESHNESS_CHECK_ENABLED": "true" if cfg.freshness_check_enabled else "false",
        "DBT_FRESHNESS_MAX_AGE_HOURS": str(cfg.freshness_max_age_hours),
        "LOKI_URL": loki_url,
        "LOKI_LOGGING_ENABLED": "true",
        "LOKI_SERVICE_NAME": DBT_CRONJOB_NAME,
    }

    cronjob = k8s.batch.v1.CronJob(
        ctx.resource_name("cron", DBT_CRONJOB_NAME),
        metadata=k8s.meta.v1.ObjectMetaArgs(
            name=DBT_CRONJOB_NAME,
            namespace=cfg.namespace_name,
            labels=dbt_labels,
        ),
        spec=k8s.batch.v1.CronJobSpecArgs(
            schedule=DBT_TRANSFORM_SCHEDULE,
            time_zone=CRON_TIME_ZONE,
            starting_deadline_seconds=CRON_STARTING_DEADLINE_SECONDS,
            concurrency_policy="Forbid",
            successful_jobs_history_limit=3,
            failed_jobs_history_limit=3,
            job_template=k8s.batch.v1.JobTemplateSpecArgs(
                metadata=k8s.meta.v1.ObjectMetaArgs(labels=dbt_labels),
                spec=k8s.batch.v1.JobSpecArgs(
                    active_deadline_seconds=CRON_ACTIVE_DEADLINE_SECONDS,
                    backoff_limit=1,
                    template=k8s.core.v1.PodTemplateSpecArgs(
                        metadata=k8s.meta.v1.ObjectMetaArgs(
                            labels=dbt_labels,
                            annotations={
                                SECRET_CHECKSUM_ANNOTATION: secrets_bundle.cron_dbt_checksum,
                            },
                        ),
                        spec=k8s.core.v1.PodSpecArgs(
                            restart_policy="Never",
                            termination_grace_period_seconds=CRON_TERMINATION_GRACE_PERIOD_SECONDS,
                            automount_service_account_token=False,
                            security_context=k8s.core.v1.PodSecurityContextArgs(
                                run_as_non_root=True,
                                run_as_user=HARDENED_UID,
                                run_as_group=HARDENED_GID,
                                fs_group=HARDENED_GID,
                                seccomp_profile=k8s.core.v1.SeccompProfileArgs(
                                    type="RuntimeDefault"
                                ),
                            ),
                            image_pull_secrets=[
                                k8s.core.v1.LocalObjectReferenceArgs(name=REGISTRY_PULL_SECRET_NAME)
                            ],
                            node_selector={"workload": "api-system"},
                            containers=[
                                k8s.core.v1.ContainerArgs(
                                    name=DBT_CRONJOB_NAME,
                                    image=dbt_image,
                                    image_pull_policy="IfNotPresent",
                                    security_context=k8s.core.v1.SecurityContextArgs(
                                        allow_privilege_escalation=False,
                                        read_only_root_filesystem=True,
                                        capabilities=k8s.core.v1.CapabilitiesArgs(drop=["ALL"]),
                                    ),
                                    env_from=[
                                        k8s.core.v1.EnvFromSourceArgs(
                                            secret_ref=k8s.core.v1.SecretEnvSourceArgs(
                                                name=CRON_DBT_SECRET_NAME
                                            )
                                        )
                                    ],
                                    env=build_non_secret_env_vars(dbt_env_map),
                                    resources=k8s.core.v1.ResourceRequirementsArgs(
                                        requests={"cpu": "250m", "memory": "512Mi"},
                                        limits={"cpu": "1000m", "memory": "1Gi"},
                                    ),
                                    volume_mounts=[tmp_mount],
                                )
                            ],
                            volumes=[tmp_volume],
                        ),
                    ),
                ),
            ),
        ),
        opts=pulumi.ResourceOptions(
            provider=k8s_provider,
            depends_on=[
                namespace_resource,
                secrets_bundle.cron_dbt_secret,
                secrets_bundle.registry_pull_secret,
                network_policies.default_deny_all,
                network_policies.allow_coredns_egress,
                network_policies.cron_dbt,
                network_policies.cron_dbt_egress_fqdn,
            ],
        ),
    )

    # 8. Contrat exporté `DbtStackOutput` sous `stack_data` (ZERO `stack_secrets` exporté)
    stack_data: dict[str, Any] = {
        "env": ctx.env,
        "cluster_boundary": cfg.cluster_env,
        "namespace": cfg.namespace_name,
        "cronjob_name": DBT_CRONJOB_NAME,
        "dbt_target": DBT_TARGET_PROD,
        "dbt_schema": dbt_schema,
        "image": dbt_image,
    }
    if frozenset(stack_data) != _EXPECTED_OUTPUT_KEYS:
        raise RuntimeError(
            "Contrat DbtStackOutput rompu : "
            f"attendu={sorted(_EXPECTED_OUTPUT_KEYS)}, obtenu={sorted(stack_data)}"
        )

    export_stack_data(stack_data)

    return {
        "k8s_provider": k8s_provider,
        "namespace": namespace_resource,
        "secrets": secrets_bundle,
        "network_policies": network_policies,
        "cronjob": cronjob,
        "stack_data": stack_data,
    }


if __name__ == "__main__":
    _ctx = InfraContext.from_pulumi()
    _cfg = load_dbt_config(pulumi.Config())
    build_dbt_stack(
        _ctx,
        _cfg,
        base_output=get_base_stack_output(_cfg.base_env),
        network_secrets=get_network_stack_secrets(_cfg.network_env),
        pg_analytics_output=get_postgres_analytics_stack_output(_cfg.postgres_analytics_env),
        pg_analytics_secrets=get_postgres_analytics_stack_secrets(_cfg.postgres_analytics_env),
        cluster_secrets=get_cluster_stack_secrets(_cfg.cluster_env),
    )
