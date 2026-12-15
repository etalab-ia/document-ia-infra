from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass

import pulumi
import pulumi_kubernetes as k8s

from evals.config import EvalsStackConfig
from evals.network_policies import EvalsNetworkPoliciesBundle
from evals.secrets import (
    EVALS_SECRET_NAME,
    REGISTRY_PULL_SECRET_NAME,
    SENSITIVE_ENV_KEY_NAMES,
    EvalsSecretsBundle,
)
from infra_lib import InfraContext

EVALS_APP_NAME = "document-ia-evals"
EVALS_PORT = 8501
EVALS_HEALTH_PATH = "/_stcore/health"
EVALS_TERMINATION_GRACE_PERIOD_SECONDS = 30
HARDENED_UID = 10001
HARDENED_GID = 10001
SECRET_CHECKSUM_ANNOTATION = "docia.beta.gouv.fr/secret-checksum"

EVALS_EMPTY_DIRS: tuple[tuple[str, str, str, str | None], ...] = (
    ("streamlit-config", "/app/document-ia-evals/.streamlit", "16Mi", "Memory"),
    (
        "review-pdfs",
        "/app/document-ia-evals/src/document_ia_evals/static/review-pdfs",
        "256Mi",
        None,
    ),
    ("evals-data", "/app/document-ia-evals/data", "256Mi", None),
    ("tmp", "/tmp", "256Mi", None),
    ("home", "/home/appuser", "64Mi", None),
)


@dataclass(frozen=True, slots=True)
class EvalsWorkloadsBundle:
    """Deployment et Service ClusterIP de la console Streamlit `document-ia-evals`."""

    deployment: k8s.apps.v1.Deployment
    service: k8s.core.v1.Service


def build_pod_security_context() -> k8s.core.v1.PodSecurityContextArgs:
    """SecurityContext pod-level durci (UID/GID/fsGroup 10001, non-root, RuntimeDefault)."""
    return k8s.core.v1.PodSecurityContextArgs(
        run_as_non_root=True,
        run_as_user=HARDENED_UID,
        run_as_group=HARDENED_GID,
        fs_group=HARDENED_GID,
        seccomp_profile=k8s.core.v1.SeccompProfileArgs(type="RuntimeDefault"),
    )


def build_container_security_context() -> k8s.core.v1.SecurityContextArgs:
    """SecurityContext container-level durci (RO rootfs, no priv esc, drop ALL)."""
    return k8s.core.v1.SecurityContextArgs(
        allow_privilege_escalation=False,
        read_only_root_filesystem=True,
        capabilities=k8s.core.v1.CapabilitiesArgs(drop=["ALL"]),
    )


def build_empty_dir_volume(
    name: str,
    mount_path: str,
    size_limit: str,
    medium: str | None = None,
) -> tuple[k8s.core.v1.VolumeArgs, k8s.core.v1.VolumeMountArgs]:
    """Construit une paire `(VolumeArgs, VolumeMountArgs)` pour un volume `emptyDir` borné."""
    volume = k8s.core.v1.VolumeArgs(
        name=name,
        empty_dir=k8s.core.v1.EmptyDirVolumeSourceArgs(size_limit=size_limit, medium=medium),
    )
    mount = k8s.core.v1.VolumeMountArgs(name=name, mount_path=mount_path)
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


def create_evals_workloads(
    ctx: InfraContext,
    cfg: EvalsStackConfig,
    *,
    namespace: str,
    namespace_resource: k8s.core.v1.Namespace,
    console_hostname: str,
    evals_image: pulumi.Output[str],
    loki_url: pulumi.Output[str],
    secrets: EvalsSecretsBundle,
    network_policies: EvalsNetworkPoliciesBundle,
    k8s_provider: k8s.Provider,
) -> EvalsWorkloadsBundle:
    """Provisionne le Deployment (`replicas=1`, `Recreate`) et le Service `document-ia-evals`."""
    evals_labels = ctx.k8s_labels(EVALS_APP_NAME)

    volumes: list[k8s.core.v1.VolumeArgs] = []
    volume_mounts: list[k8s.core.v1.VolumeMountArgs] = []
    for vol_name, mount_path, size_limit, medium in EVALS_EMPTY_DIRS:
        vol, mount = build_empty_dir_volume(vol_name, mount_path, size_limit, medium=medium)
        volumes.append(vol)
        volume_mounts.append(mount)

    evals_env_map: dict[str, pulumi.Input[str]] = {
        "APP_ENV": ctx.env,
        "PORT": str(EVALS_PORT),
        "ENABLE_EVALS": "true" if cfg.enable_evals else "false",
        "CONTAINER": "true",
        "AUTH_BYPASS_LOCAL": "false",
        "POSTGRES_SSL_MODE": cfg.pg_ssl_mode,
        "DOCUMENT_IA_BASE_URL": cfg.document_ia_base_url,
        "PROCONNECT_METADATA_URL": cfg.proconnect_metadata_url,
        "PROCONNECT_REDIRECT_URI": f"https://{console_hostname}/oauth2callback",
        "PROCONNECT_POST_LOGOUT_REDIRECT_URI": f"https://{console_hostname}/",
        "PROCONNECT_SCOPES": cfg.proconnect_scopes,
        "STREAMLIT_SERVER_ENABLE_STATIC_SERVING": "true",
        "STREAMLIT_BROWSER_GATHER_USAGE_STATS": "false",
        "LOKI_URL": loki_url,
        "LOKI_LOGGING_ENABLED": "true",
        "LOKI_SERVICE_NAME": EVALS_APP_NAME,
    }

    dependencies: list[pulumi.Resource] = [
        namespace_resource,
        secrets.evals_secret,
        secrets.registry_pull_secret,
        *network_policies.all_policies(),
    ]

    deployment = k8s.apps.v1.Deployment(
        ctx.resource_name("deploy", "evals"),
        metadata=k8s.meta.v1.ObjectMetaArgs(
            name=EVALS_APP_NAME,
            namespace=namespace,
            labels=evals_labels,
        ),
        spec=k8s.apps.v1.DeploymentSpecArgs(
            replicas=1,
            strategy=k8s.apps.v1.DeploymentStrategyArgs(type="Recreate"),
            selector=k8s.meta.v1.LabelSelectorArgs(
                match_labels={"app.kubernetes.io/name": EVALS_APP_NAME}
            ),
            template=k8s.core.v1.PodTemplateSpecArgs(
                metadata=k8s.meta.v1.ObjectMetaArgs(
                    labels=evals_labels,
                    annotations={
                        SECRET_CHECKSUM_ANNOTATION: secrets.evals_secret_checksum,
                    },
                ),
                spec=k8s.core.v1.PodSpecArgs(
                    automount_service_account_token=False,
                    termination_grace_period_seconds=EVALS_TERMINATION_GRACE_PERIOD_SECONDS,
                    security_context=build_pod_security_context(),
                    image_pull_secrets=[
                        k8s.core.v1.LocalObjectReferenceArgs(name=REGISTRY_PULL_SECRET_NAME)
                    ],
                    node_selector={"workload": "api-system"},
                    containers=[
                        k8s.core.v1.ContainerArgs(
                            name=EVALS_APP_NAME,
                            image=evals_image,
                            image_pull_policy="IfNotPresent",
                            security_context=build_container_security_context(),
                            ports=[
                                k8s.core.v1.ContainerPortArgs(
                                    name="http",
                                    container_port=EVALS_PORT,
                                    protocol="TCP",
                                )
                            ],
                            env_from=[
                                k8s.core.v1.EnvFromSourceArgs(
                                    secret_ref=k8s.core.v1.SecretEnvSourceArgs(
                                        name=EVALS_SECRET_NAME
                                    )
                                )
                            ],
                            env=build_non_secret_env_vars(evals_env_map),
                            resources=k8s.core.v1.ResourceRequirementsArgs(
                                requests={"cpu": "100m", "memory": "256Mi"},
                                limits={"cpu": "1000m", "memory": "1Gi"},
                            ),
                            startup_probe=k8s.core.v1.ProbeArgs(
                                http_get=k8s.core.v1.HTTPGetActionArgs(
                                    path=EVALS_HEALTH_PATH,
                                    port=EVALS_PORT,
                                ),
                                period_seconds=5,
                                timeout_seconds=3,
                                failure_threshold=36,
                            ),
                            readiness_probe=k8s.core.v1.ProbeArgs(
                                http_get=k8s.core.v1.HTTPGetActionArgs(
                                    path=EVALS_HEALTH_PATH,
                                    port=EVALS_PORT,
                                ),
                                period_seconds=10,
                                timeout_seconds=3,
                                failure_threshold=3,
                            ),
                            liveness_probe=k8s.core.v1.ProbeArgs(
                                http_get=k8s.core.v1.HTTPGetActionArgs(
                                    path=EVALS_HEALTH_PATH,
                                    port=EVALS_PORT,
                                ),
                                period_seconds=20,
                                timeout_seconds=3,
                                failure_threshold=3,
                            ),
                            volume_mounts=volume_mounts,
                        )
                    ],
                    volumes=volumes,
                ),
            ),
        ),
        opts=pulumi.ResourceOptions(
            provider=k8s_provider,
            depends_on=dependencies,
        ),
    )

    service = k8s.core.v1.Service(
        ctx.resource_name("svc", "evals"),
        metadata=k8s.meta.v1.ObjectMetaArgs(
            name=EVALS_APP_NAME,
            namespace=namespace,
            labels=evals_labels,
        ),
        spec=k8s.core.v1.ServiceSpecArgs(
            type="ClusterIP",
            selector={"app.kubernetes.io/name": EVALS_APP_NAME},
            ports=[
                k8s.core.v1.ServicePortArgs(
                    name="http",
                    protocol="TCP",
                    port=EVALS_PORT,
                    target_port=EVALS_PORT,
                )
            ],
        ),
        opts=pulumi.ResourceOptions(
            provider=k8s_provider,
            depends_on=[deployment],
        ),
    )

    return EvalsWorkloadsBundle(
        deployment=deployment,
        service=service,
    )
