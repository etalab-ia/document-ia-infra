from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass

import pulumi
import pulumi_kubernetes as k8s

from apps.config import AppsStackConfig
from apps.network_policies import NetworkPoliciesBundle
from apps.secrets import (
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
SECRET_CHECKSUM_ANNOTATION = "docia.beta.gouv.fr/secret-checksum"

EVALS_ENTRYPOINT_COMMAND: tuple[str, ...] = (
    "sh",
    "-c",
    (
        "python -m document_ia_evals.utils.auth_secrets && "
        "exec streamlit run src/document_ia_evals/app.py "
        "--server.port=${PORT:-8501} --server.address=0.0.0.0"
    ),
)


@dataclass(frozen=True, slots=True)
class WorkloadsBundle:
    """Deployments et Services applicatifs provisionnés par `stacks/apps`."""

    api_deployment: k8s.apps.v1.Deployment
    api_service: k8s.core.v1.Service
    worker_deployment: k8s.apps.v1.Deployment
    evals_deployment: k8s.apps.v1.Deployment | None
    evals_service: k8s.core.v1.Service | None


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


def build_redis_ca_volume(
    secret_name: str,
) -> tuple[k8s.core.v1.VolumeArgs, k8s.core.v1.VolumeMountArgs]:
    """Monte le certificat CA Redis (`redis-ca.crt`) en lecture seule sous `/etc/ssl/redis`."""
    volume = k8s.core.v1.VolumeArgs(
        name=REDIS_CA_VOLUME_NAME,
        secret=k8s.core.v1.SecretVolumeSourceArgs(
            secret_name=secret_name,
            default_mode=0o444,
            items=[k8s.core.v1.KeyToPathArgs(key="redis-ca.crt", path="ca.crt")],
        ),
    )
    mount = k8s.core.v1.VolumeMountArgs(
        name=REDIS_CA_VOLUME_NAME,
        mount_path=REDIS_CA_MOUNT_DIR,
        read_only=True,
    )
    return volume, mount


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
    console_hostname: str,
    api_image: pulumi.Output[str],
    worker_image: pulumi.Output[str],
    evals_image: pulumi.Output[str],
    s3_endpoint_url: pulumi.Output[str],
    s3_bucket_name: pulumi.Output[str],
    s3_region: pulumi.Output[str],
    loki_url: pulumi.Output[str],
    secrets: AppSecretsBundle,
    network_policies: NetworkPoliciesBundle,
    k8s_provider: k8s.Provider,
) -> WorkloadsBundle:
    """Provisionne `document-ia-api`, `document-ia-worker` et (optionnel) `document-ia-evals`."""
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
    api_ca_vol, api_ca_mount = build_redis_ca_volume(SECRET_NAMES["api"])

    api_env_map: dict[str, pulumi.Input[str]] = {
        "APP_ENV": effective_app_env,
        "HOST": "0.0.0.0",
        "PORT": "8000",
        "BASE_URL": effective_base_url,
        "WEB_CONCURRENCY": str(cfg.web_concurrency),
        "AUTO_MIGRATE": "true",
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
    }
    if cfg.pg_ssl_mode is not None:
        api_env_map["POSTGRES_SSL_MODE"] = cfg.pg_ssl_mode

    api_deployment = k8s.apps.v1.Deployment(
        ctx.resource_name("deploy", "api"),
        metadata=k8s.meta.v1.ObjectMetaArgs(
            name="document-ia-api",
            namespace=namespace,
            labels=api_labels,
        ),
        spec=k8s.apps.v1.DeploymentSpecArgs(
            replicas=cfg.api_replicas,
            selector=k8s.meta.v1.LabelSelectorArgs(
                match_labels={"app.kubernetes.io/name": "document-ia-api"}
            ),
            template=k8s.core.v1.PodTemplateSpecArgs(
                metadata=k8s.meta.v1.ObjectMetaArgs(
                    labels=api_labels,
                    annotations={SECRET_CHECKSUM_ANNOTATION: secrets.checksums["api"]},
                ),
                spec=k8s.core.v1.PodSpecArgs(
                    automount_service_account_token=False,
                    security_context=build_pod_security_context(),
                    image_pull_secrets=pull_secrets,
                    node_selector={"workload": "api-system"},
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
                            volume_mounts=[api_tmp_mount, api_ca_mount],
                        )
                    ],
                    volumes=[api_tmp_vol, api_ca_vol],
                ),
            ),
        ),
        opts=pulumi.ResourceOptions(
            provider=k8s_provider,
            depends_on=[
                secrets.api_secret,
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
    # 2. document-ia-worker (Deployment sans replicas fixe ; KEDA gère le scaling)
    # ------------------------------------------------------------------
    worker_labels = ctx.k8s_labels("document-ia-worker")
    worker_tmp_vol, worker_tmp_mount = build_empty_dir_volume("tmp", "/tmp", "1Gi")
    worker_ca_vol, worker_ca_mount = build_redis_ca_volume(SECRET_NAMES["worker"])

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
        "OMP_NUM_THREADS": "1",
        "OMP_THREAD_LIMIT": "1",
        "MKL_NUM_THREADS": "1",
        "OPENBLAS_NUM_THREADS": "1",
        "NUMEXPR_NUM_THREADS": "1",
        "VECLIB_MAXIMUM_THREADS": "1",
        "OPENCV_FOR_THREADS_NUM": "1",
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
    }
    if cfg.pg_ssl_mode is not None:
        worker_env_map["POSTGRES_SSL_MODE"] = cfg.pg_ssl_mode

    worker_deployment = k8s.apps.v1.Deployment(
        ctx.resource_name("deploy", "worker"),
        metadata=k8s.meta.v1.ObjectMetaArgs(
            name="document-ia-worker",
            namespace=namespace,
            labels=worker_labels,
        ),
        spec=k8s.apps.v1.DeploymentSpecArgs(
            selector=k8s.meta.v1.LabelSelectorArgs(
                match_labels={"app.kubernetes.io/name": "document-ia-worker"}
            ),
            template=k8s.core.v1.PodTemplateSpecArgs(
                metadata=k8s.meta.v1.ObjectMetaArgs(
                    labels=worker_labels,
                    annotations={SECRET_CHECKSUM_ANNOTATION: secrets.checksums["worker"]},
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
                            resources=k8s.core.v1.ResourceRequirementsArgs(
                                requests={"cpu": "500m", "memory": "2Gi"},
                                limits={"cpu": "2000m", "memory": "3Gi"},
                            ),
                            volume_mounts=[worker_tmp_mount, worker_ca_mount],
                        )
                    ],
                    volumes=[worker_tmp_vol, worker_ca_vol],
                ),
            ),
        ),
        opts=pulumi.ResourceOptions(
            provider=k8s_provider,
            ignore_changes=["spec.replicas"],
            depends_on=[
                secrets.worker_secret,
                secrets.registry_pull_secret,
                *base_netpols,
                network_policies.worker,
            ],
        ),
    )

    # ------------------------------------------------------------------
    # 3. document-ia-evals (Conditionnel sur cfg.evals_enabled, ZERO accès DB)
    # ------------------------------------------------------------------
    evals_deployment: k8s.apps.v1.Deployment | None = None
    evals_service: k8s.core.v1.Service | None = None

    if cfg.evals_enabled:
        if secrets.evals_secret is None:
            raise RuntimeError(
                "Incohérence interne : docia-evals-secret absent alors que evals_enabled=True."
            )
        if network_policies.evals is None:
            raise RuntimeError(
                "Incohérence interne : netpol-document-ia-evals absente alors que "
                "evals_enabled=True."
            )
        evals_labels = ctx.k8s_labels("document-ia-evals")
        evals_tmp_vol, evals_tmp_mount = build_empty_dir_volume("tmp", "/tmp", "256Mi")
        evals_st_vol, evals_st_mount = build_empty_dir_volume(
            "streamlit-config",
            "/app/document-ia-evals/.streamlit",
            "16Mi",
        )
        evals_pdf_vol, evals_pdf_mount = build_empty_dir_volume(
            "review-pdfs",
            "/app/document-ia-evals/src/document_ia_evals/static/review-pdfs",
            "256Mi",
        )

        evals_env_map: dict[str, pulumi.Input[str]] = {
            "APP_ENV": effective_app_env,
            "PORT": "8501",
            "CONTAINER": "true",
            "AUTH_BYPASS_LOCAL": "false",
            "STREAMLIT_SERVER_ENABLE_STATIC_SERVING": "true",
            "ALLOW_INSECURE_REQUESTS": "false",
            "DOCUMENT_IA_BASE_URL": "http://document-ia-api:8000/",
            "PROCONNECT_CLIENT_ID": cfg.proconnect_client_id,
            "PROCONNECT_METADATA_URL": cfg.proconnect_metadata_url,
            "PROCONNECT_REDIRECT_URI": f"https://{console_hostname}/oauth2callback",
            "PROCONNECT_SCOPES": cfg.proconnect_scopes,
            "LOKI_URL": loki_url,
            "LOKI_LOGGING_ENABLED": "true",
        }

        evals_deployment = k8s.apps.v1.Deployment(
            ctx.resource_name("deploy", "evals"),
            metadata=k8s.meta.v1.ObjectMetaArgs(
                name="document-ia-evals",
                namespace=namespace,
                labels=evals_labels,
            ),
            spec=k8s.apps.v1.DeploymentSpecArgs(
                replicas=1,
                selector=k8s.meta.v1.LabelSelectorArgs(
                    match_labels={"app.kubernetes.io/name": "document-ia-evals"}
                ),
                template=k8s.core.v1.PodTemplateSpecArgs(
                    metadata=k8s.meta.v1.ObjectMetaArgs(
                        labels=evals_labels,
                        annotations={SECRET_CHECKSUM_ANNOTATION: secrets.checksums["evals"]},
                    ),
                    spec=k8s.core.v1.PodSpecArgs(
                        automount_service_account_token=False,
                        security_context=build_pod_security_context(),
                        image_pull_secrets=pull_secrets,
                        node_selector={"workload": "api-system"},
                        containers=[
                            k8s.core.v1.ContainerArgs(
                                name="document-ia-evals",
                                image=evals_image,
                                image_pull_policy="IfNotPresent",
                                command=list(EVALS_ENTRYPOINT_COMMAND),
                                security_context=build_container_security_context(),
                                ports=[
                                    k8s.core.v1.ContainerPortArgs(
                                        name="http",
                                        container_port=8501,
                                        protocol="TCP",
                                    )
                                ],
                                env_from=[
                                    k8s.core.v1.EnvFromSourceArgs(
                                        secret_ref=k8s.core.v1.SecretEnvSourceArgs(
                                            name=SECRET_NAMES["evals"]
                                        )
                                    )
                                ],
                                env=build_non_secret_env_vars(evals_env_map),
                                resources=k8s.core.v1.ResourceRequirementsArgs(
                                    requests={"cpu": "100m", "memory": "256Mi"},
                                    limits={"cpu": "500m", "memory": "1Gi"},
                                ),
                                readiness_probe=k8s.core.v1.ProbeArgs(
                                    http_get=k8s.core.v1.HTTPGetActionArgs(
                                        path="/_stcore/health",
                                        port=8501,
                                    ),
                                    period_seconds=10,
                                    timeout_seconds=3,
                                    failure_threshold=3,
                                ),
                                liveness_probe=k8s.core.v1.ProbeArgs(
                                    http_get=k8s.core.v1.HTTPGetActionArgs(
                                        path="/_stcore/health",
                                        port=8501,
                                    ),
                                    period_seconds=20,
                                    timeout_seconds=3,
                                    failure_threshold=3,
                                ),
                                volume_mounts=[
                                    evals_tmp_mount,
                                    evals_st_mount,
                                    evals_pdf_mount,
                                ],
                            )
                        ],
                        volumes=[evals_tmp_vol, evals_st_vol, evals_pdf_vol],
                    ),
                ),
            ),
            opts=pulumi.ResourceOptions(
                provider=k8s_provider,
                depends_on=[
                    secrets.evals_secret,
                    secrets.registry_pull_secret,
                    api_service,
                    *base_netpols,
                    network_policies.evals,
                ],
            ),
        )

        evals_service = k8s.core.v1.Service(
            ctx.resource_name("svc", "evals"),
            metadata=k8s.meta.v1.ObjectMetaArgs(
                name="document-ia-evals",
                namespace=namespace,
                labels=evals_labels,
            ),
            spec=k8s.core.v1.ServiceSpecArgs(
                type="ClusterIP",
                selector={"app.kubernetes.io/name": "document-ia-evals"},
                ports=[
                    k8s.core.v1.ServicePortArgs(
                        name="http",
                        protocol="TCP",
                        port=8501,
                        target_port=8501,
                    )
                ],
            ),
            opts=pulumi.ResourceOptions(
                provider=k8s_provider,
                depends_on=[evals_deployment],
            ),
        )

    return WorkloadsBundle(
        api_deployment=api_deployment,
        api_service=api_service,
        worker_deployment=worker_deployment,
        evals_deployment=evals_deployment,
        evals_service=evals_service,
    )
