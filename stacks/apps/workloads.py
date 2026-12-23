from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass

import pulumi
import pulumi_kubernetes as k8s

from apps.config import AppsStackConfig
from apps.network_policies import NetworkPoliciesBundle
from apps.secrets import (
    PG_ANALYTICS_CA_MOUNT_DIR,
    PG_MAIN_CA_MOUNT_DIR,
    PG_MAIN_CA_MOUNT_PATH,
    REDIS_CA_MOUNT_DIR,
    REGISTRY_PULL_SECRET_NAME,
    SECRET_NAMES,
    SENSITIVE_ENV_KEY_NAMES,
    AppSecretsBundle,
)
from infra_lib import InfraContext

HARDENED_UID = 10001
HARDENED_GID = 10001
REDIS_CA_VOLUME_NAME = "redis-ca"
PG_MAIN_CA_VOLUME_NAME = "pg-main-ca"
PG_ANALYTICS_CA_VOLUME_NAME = "pg-analytics-ca"
SECRET_CHECKSUM_ANNOTATION = "docia.beta.gouv.fr/secret-checksum"
REDIS_CA_CHECKSUM_ANNOTATION = "docia.beta.gouv.fr/redis-ca-checksum"
PG_MAIN_CA_CHECKSUM_ANNOTATION = "docia.beta.gouv.fr/pg-main-ca-checksum"
PG_ANALYTICS_CA_CHECKSUM_ANNOTATION = "docia.beta.gouv.fr/pg-analytics-ca-checksum"

# Alignement graceful shutdown API sur SYNC_EXECUTION_MAX_WAIT_SECONDS="60" :
# Gunicorn laisse 65s de grâce aux requêtes en cours (timeout worker 70s) et Kubernetes
# attend 75s avant SIGKILL.
API_TERMINATION_GRACE_PERIOD_SECONDS = 75
API_GUNICORN_CMD_ARGS = "--graceful-timeout 65 --timeout 70"
# CIDR des pods Kapsule (Cilium CGNAT 100.64.0.0/10) + loopback : permet à Gunicorn /
# UvicornWorker de faire confiance aux headers X-Forwarded-Proto / X-Forwarded-For émis
# par Traefik (seul pair autorisé en Ingress sur :8000 par netpol-document-ia-api), afin
# que les redirections FastAPI (307 trailing-slash) conservent le schéma https://.
API_FORWARDED_ALLOW_IPS = "100.64.0.0/10,127.0.0.1"


@dataclass(frozen=True, slots=True)
class WorkloadsBundle:
    """Deployments et Services applicatifs provisionnés par `stacks/apps`."""

    api_deployment: k8s.apps.v1.Deployment
    api_service: k8s.core.v1.Service
    worker_deployment: k8s.apps.v1.Deployment


def build_pod_security_context() -> k8s.core.v1.PodSecurityContextArgs:
    """SecurityContext pod-level durci commun (UID/GID 10001, non-root, RuntimeDefault)."""
    return k8s.core.v1.PodSecurityContextArgs(
        run_as_non_root=True,
        run_as_user=HARDENED_UID,
        run_as_group=HARDENED_GID,
        fs_group=HARDENED_GID,
        seccomp_profile=k8s.core.v1.SeccompProfileArgs(type="RuntimeDefault"),
    )


def build_container_security_context() -> k8s.core.v1.SecurityContextArgs:
    """SecurityContext container-level durci commun (RO rootfs, no priv esc, drop ALL)."""
    return k8s.core.v1.SecurityContextArgs(
        allow_privilege_escalation=False,
        read_only_root_filesystem=True,
        capabilities=k8s.core.v1.CapabilitiesArgs(drop=["ALL"]),
    )


def build_empty_dir_volume(
    name: str,
    mount_path: str,
    size_limit: str,
) -> tuple[k8s.core.v1.VolumeArgs, k8s.core.v1.VolumeMountArgs]:
    """Construit une paire `(VolumeArgs, VolumeMountArgs)` pour un volume `emptyDir` borné."""
    volume = k8s.core.v1.VolumeArgs(
        name=name,
        empty_dir=k8s.core.v1.EmptyDirVolumeSourceArgs(size_limit=size_limit),
    )
    mount = k8s.core.v1.VolumeMountArgs(name=name, mount_path=mount_path)
    return volume, mount


def build_ca_volume(
    *,
    volume_name: str,
    secret_name: str,
    secret_key: str,
    mount_dir: str,
) -> tuple[k8s.core.v1.VolumeArgs, k8s.core.v1.VolumeMountArgs]:
    """Monte un certificat CA (`secret_key` -> `ca.crt`) en lecture seule (`0444`)."""
    volume = k8s.core.v1.VolumeArgs(
        name=volume_name,
        secret=k8s.core.v1.SecretVolumeSourceArgs(
            secret_name=secret_name,
            default_mode=0o444,
            items=[k8s.core.v1.KeyToPathArgs(key=secret_key, path="ca.crt")],
        ),
    )
    mount = k8s.core.v1.VolumeMountArgs(
        name=volume_name,
        mount_path=mount_dir,
        read_only=True,
    )
    return volume, mount


def build_redis_ca_volume(
    secret_name: str,
) -> tuple[k8s.core.v1.VolumeArgs, k8s.core.v1.VolumeMountArgs]:
    """Monte le certificat CA Redis (`redis-ca.crt`) en lecture seule sous `/etc/ssl/redis`."""
    return build_ca_volume(
        volume_name=REDIS_CA_VOLUME_NAME,
        secret_name=secret_name,
        secret_key="redis-ca.crt",
        mount_dir=REDIS_CA_MOUNT_DIR,
    )


def build_pg_main_ca_volume(
    secret_name: str,
) -> tuple[k8s.core.v1.VolumeArgs, k8s.core.v1.VolumeMountArgs]:
    """Monte la CA PostgreSQL Main (`pg-main-ca.crt`) en RO sous `/etc/ssl/postgres/main`."""
    return build_ca_volume(
        volume_name=PG_MAIN_CA_VOLUME_NAME,
        secret_name=secret_name,
        secret_key="pg-main-ca.crt",
        mount_dir=PG_MAIN_CA_MOUNT_DIR,
    )


def build_pg_analytics_ca_volume(
    secret_name: str,
) -> tuple[k8s.core.v1.VolumeArgs, k8s.core.v1.VolumeMountArgs]:
    """Monte la CA PG Analytics (`pg-analytics-ca.crt`) en RO sous `/etc/ssl/postgres/analytics`."""
    return build_ca_volume(
        volume_name=PG_ANALYTICS_CA_VOLUME_NAME,
        secret_name=secret_name,
        secret_key="pg-analytics-ca.crt",
        mount_dir=PG_ANALYTICS_CA_MOUNT_DIR,
    )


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


def create_workloads(
    ctx: InfraContext,
    cfg: AppsStackConfig,
    *,
    namespace: pulumi.Input[str],
    api_hostname: str,
    api_image: pulumi.Output[str],
    worker_image: pulumi.Output[str],
    s3_endpoint_url: pulumi.Output[str],
    s3_bucket_name: pulumi.Output[str],
    s3_region: pulumi.Output[str],
    loki_url: pulumi.Output[str],
    secrets: AppSecretsBundle,
    network_policies: NetworkPoliciesBundle,
    k8s_provider: k8s.Provider,
) -> WorkloadsBundle:
    """Provisionne `document-ia-api` et `document-ia-worker`."""
    effective_app_env = cfg.app_env or ctx.env
    effective_base_url = cfg.base_url if cfg.base_url is not None else f"https://{api_hostname}"
    pull_secrets = [k8s.core.v1.LocalObjectReferenceArgs(name=REGISTRY_PULL_SECRET_NAME)]
    base_netpols: list[pulumi.Resource] = [
        network_policies.default_deny_all,
        network_policies.allow_coredns_egress,
    ]

    # ------------------------------------------------------------------
    # 1. document-ia-api (Deployment + Service ClusterIP :8000)
    # ------------------------------------------------------------------
    api_labels = ctx.k8s_labels("document-ia-api")
    api_tmp_vol, api_tmp_mount = build_empty_dir_volume("tmp", "/tmp", "512Mi")
    api_ca_vol, api_ca_mount = build_redis_ca_volume(SECRET_NAMES["redis-ca"])
    api_pg_ca_vol, api_pg_ca_mount = build_pg_main_ca_volume(SECRET_NAMES["pg-main-ca"])

    api_env_map: dict[str, pulumi.Input[str]] = {
        "APP_ENV": effective_app_env,
        "HOST": "0.0.0.0",
        "PORT": "8000",
        "BASE_URL": effective_base_url,
        "WEB_CONCURRENCY": str(cfg.web_concurrency),
        "GUNICORN_CMD_ARGS": API_GUNICORN_CMD_ARGS,
        "FORWARDED_ALLOW_IPS": API_FORWARDED_ALLOW_IPS,
        "AUTO_MIGRATE": "false",
        "API_KEY_VERSION": "2",
        "API_KEY_ALLOW_V1": "true" if cfg.api_key_allow_v1 else "false",
        "MAX_FILE_SIZE": str(cfg.max_file_size),
        "FILE_ALLOW_INSECURE_HTTP": "false",
        "FILE_ALLOW_LOCAL_NETWORK": "false",
        "RATE_LIMIT_REQUESTS_PER_MINUTE": str(cfg.rate_limit_requests_per_minute),
        "RATE_LIMIT_REQUESTS_PER_DAY": str(cfg.rate_limit_requests_per_day),
        "SYNC_EXECUTION_TIMEOUT_SECONDS": "30",
        "SYNC_EXECUTION_MAX_WAIT_SECONDS": "60",
        "SYNC_EXECUTION_POLL_INTERVAL_MS": "250",
        "PUBLISH_RETRY_AFTER_SECONDS": "5",
        "PUBLISH_TIMEOUT_SECONDS": "5.0",
        "IDEMPOTENCY_KEY_TTL_SECONDS": "43200",
        "IDEMPOTENCY_LOCK_TTL_SECONDS": "60",
        "EVENT_STREAM_NAME": "event_stream",
        "EVENT_CONSUMER_GROUP": cfg.event_consumer_group,
        "WEBHOOK_STREAM_NAME": "webhook_stream",
        "WEBHOOK_CONSUMER_GROUP": "webhook_consumer",
        "S3_ENDPOINT_URL": s3_endpoint_url,
        "S3_BUCKET_NAME": s3_bucket_name,
        "S3_REGION_NAME": s3_region,
        "S3_USE_SSL": "true",
        "LOKI_URL": loki_url,
        "LOKI_LOGGING_ENABLED": "true",
        "POSTGRES_SSL_MODE": cfg.pg_ssl_mode,
        "POSTGRES_SSL_ROOT_CERT": PG_MAIN_CA_MOUNT_PATH,
    }

    api_migrate_env_map: dict[str, pulumi.Input[str]] = {
        "APP_ENV": effective_app_env,
        "API_KEY_VERSION": "2",
        "API_KEY_ALLOW_V1": "true" if cfg.api_key_allow_v1 else "false",
        "POSTGRES_SSL_MODE": cfg.pg_ssl_mode,
        "POSTGRES_SSL_ROOT_CERT": PG_MAIN_CA_MOUNT_PATH,
        "LOKI_URL": loki_url,
        "LOKI_LOGGING_ENABLED": "true",
    }

    api_deployment = k8s.apps.v1.Deployment(
        ctx.resource_name("deploy", "api"),
        metadata=k8s.meta.v1.ObjectMetaArgs(
            name="document-ia-api",
            namespace=namespace,
            labels=api_labels,
        ),
        spec=k8s.apps.v1.DeploymentSpecArgs(
            replicas=cfg.api_replicas,
            # Pour `api_replicas == 1`, `RollingUpdate` (`maxSurge=0, maxUnavailable=1`) évite
            # le deadlock `Insufficient memory` sur un pool `api-system` mono-nœud (la concurrence
            # de migration Alembic étant désormais gérée par l'`initContainer` `migrate` +
            # `pg_advisory_lock`, tout en évitant les erreurs de champ immutable lors des
            # transitions de stratégie Kubernetes), et conserve la stratégie Kubernetes par défaut
            # si `api_replicas > 1`.
            strategy=(
                k8s.apps.v1.DeploymentStrategyArgs(
                    type="RollingUpdate",
                    rolling_update=k8s.apps.v1.RollingUpdateDeploymentArgs(
                        max_surge=0,
                        max_unavailable=1,
                    ),
                )
                if cfg.api_replicas == 1
                else None
            ),
            selector=k8s.meta.v1.LabelSelectorArgs(
                match_labels={"app.kubernetes.io/name": "document-ia-api"}
            ),
            template=k8s.core.v1.PodTemplateSpecArgs(
                metadata=k8s.meta.v1.ObjectMetaArgs(
                    labels=api_labels,
                    annotations={
                        SECRET_CHECKSUM_ANNOTATION: secrets.checksums["api"],
                        REDIS_CA_CHECKSUM_ANNOTATION: secrets.checksums["redis-ca"],
                        PG_MAIN_CA_CHECKSUM_ANNOTATION: secrets.checksums["pg-main-ca"],
                    },
                ),
                spec=k8s.core.v1.PodSpecArgs(
                    automount_service_account_token=False,
                    termination_grace_period_seconds=API_TERMINATION_GRACE_PERIOD_SECONDS,
                    security_context=build_pod_security_context(),
                    image_pull_secrets=pull_secrets,
                    node_selector={"workload": "api-system"},
                    init_containers=[
                        k8s.core.v1.ContainerArgs(
                            name="migrate",
                            image=api_image,
                            image_pull_policy="IfNotPresent",
                            command=["python", "-m", "document_ia_infra.data.migrate"],
                            security_context=build_container_security_context(),
                            env_from=[
                                k8s.core.v1.EnvFromSourceArgs(
                                    secret_ref=k8s.core.v1.SecretEnvSourceArgs(
                                        name=SECRET_NAMES["api"]
                                    )
                                )
                            ],
                            env=build_non_secret_env_vars(api_migrate_env_map),
                            resources=k8s.core.v1.ResourceRequirementsArgs(
                                requests={"cpu": "100m", "memory": "256Mi"},
                                limits={"cpu": "500m", "memory": "512Mi"},
                            ),
                            volume_mounts=[api_tmp_mount, api_pg_ca_mount],
                        )
                    ],
                    containers=[
                        k8s.core.v1.ContainerArgs(
                            name="document-ia-api",
                            image=api_image,
                            image_pull_policy="IfNotPresent",
                            security_context=build_container_security_context(),
                            ports=[
                                k8s.core.v1.ContainerPortArgs(
                                    name="http",
                                    container_port=8000,
                                    protocol="TCP",
                                )
                            ],
                            env_from=[
                                k8s.core.v1.EnvFromSourceArgs(
                                    secret_ref=k8s.core.v1.SecretEnvSourceArgs(
                                        name=SECRET_NAMES["api"]
                                    )
                                )
                            ],
                            env=build_non_secret_env_vars(api_env_map),
                            resources=k8s.core.v1.ResourceRequirementsArgs(
                                requests={"cpu": "250m", "memory": "512Mi"},
                                limits={"cpu": "1000m", "memory": "1Gi"},
                            ),
                            startup_probe=k8s.core.v1.ProbeArgs(
                                http_get=k8s.core.v1.HTTPGetActionArgs(
                                    path="/api/v1/health",
                                    port=8000,
                                ),
                                period_seconds=5,
                                timeout_seconds=3,
                                failure_threshold=36,
                            ),
                            readiness_probe=k8s.core.v1.ProbeArgs(
                                http_get=k8s.core.v1.HTTPGetActionArgs(
                                    path="/api/v1/health",
                                    port=8000,
                                ),
                                period_seconds=10,
                                timeout_seconds=3,
                                failure_threshold=3,
                            ),
                            liveness_probe=k8s.core.v1.ProbeArgs(
                                http_get=k8s.core.v1.HTTPGetActionArgs(
                                    path="/api/v1/health",
                                    port=8000,
                                ),
                                period_seconds=20,
                                timeout_seconds=3,
                                failure_threshold=3,
                            ),
                            volume_mounts=[api_tmp_mount, api_ca_mount, api_pg_ca_mount],
                        )
                    ],
                    volumes=[api_tmp_vol, api_ca_vol, api_pg_ca_vol],
                ),
            ),
        ),
        opts=pulumi.ResourceOptions(
            provider=k8s_provider,
            depends_on=[
                secrets.api_secret,
                secrets.redis_ca_secret,
                secrets.pg_main_ca_secret,
                secrets.registry_pull_secret,
                *base_netpols,
                network_policies.api,
            ],
        ),
    )

    api_service = k8s.core.v1.Service(
        ctx.resource_name("svc", "api"),
        metadata=k8s.meta.v1.ObjectMetaArgs(
            name="document-ia-api",
            namespace=namespace,
            labels=api_labels,
        ),
        spec=k8s.core.v1.ServiceSpecArgs(
            type="ClusterIP",
            selector={"app.kubernetes.io/name": "document-ia-api"},
            ports=[
                k8s.core.v1.ServicePortArgs(
                    name="http",
                    protocol="TCP",
                    port=8000,
                    target_port=8000,
                )
            ],
        ),
        opts=pulumi.ResourceOptions(
            provider=k8s_provider,
            depends_on=[api_deployment],
        ),
    )

    # ------------------------------------------------------------------
    # 2. document-ia-worker (initialisé à keda_min_replicas ; KEDA pilote ensuite spec.replicas)
    # ------------------------------------------------------------------
    worker_labels = ctx.k8s_labels("document-ia-worker")
    worker_tmp_vol, worker_tmp_mount = build_empty_dir_volume("tmp", "/tmp", "1Gi")
    worker_ca_vol, worker_ca_mount = build_redis_ca_volume(SECRET_NAMES["redis-ca"])
    worker_pg_ca_vol, worker_pg_ca_mount = build_pg_main_ca_volume(SECRET_NAMES["pg-main-ca"])

    # Note : Ne PAS définir `TESSDATA_PREFIX` afin de conserver le chemin baked dans l'image Nix
    # (`/app/document-ia-worker/.models/tessdata`).
    worker_env_map: dict[str, pulumi.Input[str]] = {
        "APP_ENV": effective_app_env,
        "REDIS_WORKER_NUMBER": str(cfg.redis_worker_number),
        "WORKER_DB_MAX_CONNECTIONS": str(cfg.worker_db_max_connections),
        "WORKER_DRAIN_TIMEOUT_S": str(cfg.worker_drain_timeout_s),
        "WORKER_SHUTDOWN_TIMEOUT_S": str(cfg.worker_shutdown_timeout_s),
        "EVENT_STREAM_NAME": "event_stream",
        "EVENT_CONSUMER_GROUP": cfg.event_consumer_group,
        "WEBHOOK_STREAM_NAME": "webhook_stream",
        "EVENT_STREAM_RECLAIM_IDLE_MS": "90000",
        "STREAM_MAINTENANCE_ENABLED": "true",
        "STREAM_MAINTENANCE_INTERVAL_SECONDS": "60.0",
        "OPENAI_BASE_URL": cfg.openai_base_url,
        "OPENAI_TIMEOUT": "30",
        "OPENAI_MAX_RETRIES": "1",
        "LIGHT_ON_OCR_PARALLEL_CALLS": "3",
        "QRDET_MODEL_SIZE": cfg.qrdet_model_size,
        "YOLO_OFFLINE": "true",
        "YOLO_CONFIG_DIR": "/tmp/Ultralytics",
        "MALLOC_ARENA_MAX": "2",
        "OMP_NUM_THREADS": str(cfg.worker_omp_num_threads),
        "OMP_THREAD_LIMIT": str(cfg.worker_omp_thread_limit),
        "MKL_NUM_THREADS": str(cfg.worker_omp_num_threads),
        "OPENBLAS_NUM_THREADS": str(cfg.worker_omp_num_threads),
        "NUMEXPR_NUM_THREADS": str(cfg.worker_omp_num_threads),
        "VECLIB_MAXIMUM_THREADS": str(cfg.worker_omp_num_threads),
        "OPENCV_FOR_THREADS_NUM": str(cfg.worker_omp_num_threads),
        "TWO_D_DOC_CRL_REFRESH_ENABLED": "true",
        "MAX_FILE_SIZE": str(cfg.max_file_size),
        "FILE_ALLOW_INSECURE_HTTP": "false",
        "FILE_ALLOW_LOCAL_NETWORK": "false",
        "S3_ENDPOINT_URL": s3_endpoint_url,
        "S3_BUCKET_NAME": s3_bucket_name,
        "S3_REGION_NAME": s3_region,
        "S3_USE_SSL": "true",
        "LOKI_URL": loki_url,
        "LOKI_LOGGING_ENABLED": "true",
        "POSTGRES_SSL_MODE": cfg.pg_ssl_mode,
        "POSTGRES_SSL_ROOT_CERT": PG_MAIN_CA_MOUNT_PATH,
    }

    worker_deployment = k8s.apps.v1.Deployment(
        ctx.resource_name("deploy", "worker"),
        metadata=k8s.meta.v1.ObjectMetaArgs(
            name="document-ia-worker",
            namespace=namespace,
            labels=worker_labels,
        ),
        spec=k8s.apps.v1.DeploymentSpecArgs(
            replicas=cfg.keda_min_replicas,
            selector=k8s.meta.v1.LabelSelectorArgs(
                match_labels={"app.kubernetes.io/name": "document-ia-worker"}
            ),
            template=k8s.core.v1.PodTemplateSpecArgs(
                metadata=k8s.meta.v1.ObjectMetaArgs(
                    labels=worker_labels,
                    annotations={
                        SECRET_CHECKSUM_ANNOTATION: secrets.checksums["worker"],
                        REDIS_CA_CHECKSUM_ANNOTATION: secrets.checksums["redis-ca"],
                        PG_MAIN_CA_CHECKSUM_ANNOTATION: secrets.checksums["pg-main-ca"],
                    },
                ),
                spec=k8s.core.v1.PodSpecArgs(
                    automount_service_account_token=False,
                    termination_grace_period_seconds=180,
                    security_context=build_pod_security_context(),
                    image_pull_secrets=pull_secrets,
                    node_selector={"workload": "worker"},
                    tolerations=[
                        k8s.core.v1.TolerationArgs(
                            key="workload",
                            operator="Equal",
                            value="worker",
                            effect="NoSchedule",
                        )
                    ],
                    containers=[
                        k8s.core.v1.ContainerArgs(
                            name="document-ia-worker",
                            image=worker_image,
                            image_pull_policy="IfNotPresent",
                            security_context=build_container_security_context(),
                            env_from=[
                                k8s.core.v1.EnvFromSourceArgs(
                                    secret_ref=k8s.core.v1.SecretEnvSourceArgs(
                                        name=SECRET_NAMES["worker"]
                                    )
                                )
                            ],
                            env=build_non_secret_env_vars(worker_env_map),
                            # Pas de `limits.cpu` sur le pool `workers` dédié pour éviter
                            # le CFS throttling lors des bursts OCR/ML (PyTorch/OpenCV/Tesseract).
                            resources=k8s.core.v1.ResourceRequirementsArgs(
                                requests={"cpu": cfg.worker_cpu_request, "memory": "2Gi"},
                                limits={"memory": "3Gi"},
                            ),
                            volume_mounts=[worker_tmp_mount, worker_ca_mount, worker_pg_ca_mount],
                        )
                    ],
                    volumes=[worker_tmp_vol, worker_ca_vol, worker_pg_ca_vol],
                ),
            ),
        ),
        opts=pulumi.ResourceOptions(
            provider=k8s_provider,
            ignore_changes=["spec.replicas"],
            depends_on=[
                secrets.worker_secret,
                secrets.redis_ca_secret,
                secrets.pg_main_ca_secret,
                secrets.registry_pull_secret,
                *base_netpols,
                network_policies.worker,
                network_policies.worker_2ddoc_crl,
            ],
        ),
    )

    return WorkloadsBundle(
        api_deployment=api_deployment,
        api_service=api_service,
        worker_deployment=worker_deployment,
    )
