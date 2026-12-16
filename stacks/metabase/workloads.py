from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from urllib.parse import urlparse

import pulumi
import pulumi_kubernetes as k8s

from infra_lib import InfraContext
from metabase.config import MetabaseStackConfig
from metabase.network_policies import MetabaseNetworkPoliciesBundle
from metabase.secrets import (
    METABASE_SECRET_NAME,
    OAUTH2_PROXY_SECRET_NAME,
    REGISTRY_PULL_SECRET_NAME,
    SENSITIVE_ENV_KEY_NAMES,
    MetabaseSecretsBundle,
)

METABASE_APP_NAME = "metabase"
METABASE_PORT = 3000
METABASE_HEALTH_PATH = "/api/health"
METABASE_TERMINATION_GRACE_PERIOD_SECONDS = 60

OAUTH2_PROXY_APP_NAME = "oauth2-proxy"
OAUTH2_PROXY_PDB_NAME = "oauth2-proxy-pdb"
OAUTH2_PROXY_PORT = 4180
OAUTH2_PROXY_HEALTH_PATH = "/ping"
OAUTH2_PROXY_TERMINATION_GRACE_PERIOD_SECONDS = 30

HARDENED_UID = 2000
HARDENED_GID = 2000
SECRET_CHECKSUM_ANNOTATION = "docia.beta.gouv.fr/secret-checksum"

METABASE_EMPTY_DIRS: tuple[tuple[str, str, str, str | None], ...] = (
    ("tmp", "/tmp", "512Mi", None),
)
OAUTH2_PROXY_EMPTY_DIRS: tuple[tuple[str, str, str, str | None], ...] = (
    ("tmp", "/tmp", "16Mi", "Memory"),
)


@dataclass(frozen=True, slots=True)
class MetabaseWorkloadsBundle:
    """Deployments, Services ClusterIP et PDB pour `metabase` et `oauth2-proxy`."""

    metabase_deployment: k8s.apps.v1.Deployment
    metabase_service: k8s.core.v1.Service
    oauth2_proxy_deployment: k8s.apps.v1.Deployment
    oauth2_proxy_service: k8s.core.v1.Service
    oauth2_proxy_pdb: k8s.policy.v1.PodDisruptionBudget # gitleaks:allow


def build_pod_security_context() -> k8s.core.v1.PodSecurityContextArgs:
    """SecurityContext pod-level durci (UID/GID/fsGroup 2000, non-root, RuntimeDefault)."""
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


def create_metabase_workloads(
    ctx: InfraContext,
    cfg: MetabaseStackConfig,
    *,
    namespace: str,
    namespace_resource: k8s.core.v1.Namespace,
    metabase_hostname: str,
    validated_email_domains: tuple[str, ...],
    metabase_image: pulumi.Output[str],
    oauth2_proxy_image: pulumi.Output[str],
    analytics_db_host: pulumi.Output[str],
    analytics_db_port: pulumi.Output[int],
    analytics_db_name: pulumi.Output[str],
    metabase_db_user: pulumi.Output[str],
    secrets: MetabaseSecretsBundle,
    network_policies: MetabaseNetworkPoliciesBundle,
    k8s_provider: k8s.Provider,
) -> MetabaseWorkloadsBundle:
    """Provisionne les Deployments, Services ClusterIP et PDB `metabase` et `oauth2-proxy`."""
    metabase_labels = ctx.k8s_labels(METABASE_APP_NAME)
    oauth2_labels = ctx.k8s_labels(OAUTH2_PROXY_APP_NAME)

    mb_volumes: list[k8s.core.v1.VolumeArgs] = []
    mb_volume_mounts: list[k8s.core.v1.VolumeMountArgs] = []
    for vol_name, mount_path, size_limit, medium in METABASE_EMPTY_DIRS:
        vol, mount = build_empty_dir_volume(vol_name, mount_path, size_limit, medium=medium)
        mb_volumes.append(vol)
        mb_volume_mounts.append(mount)

    o2p_volumes: list[k8s.core.v1.VolumeArgs] = []
    o2p_volume_mounts: list[k8s.core.v1.VolumeMountArgs] = []
    for vol_name, mount_path, size_limit, medium in OAUTH2_PROXY_EMPTY_DIRS:
        vol, mount = build_empty_dir_volume(vol_name, mount_path, size_limit, medium=medium)
        o2p_volumes.append(vol)
        o2p_volume_mounts.append(mount)

    metabase_db_uri = pulumi.Output.all(
        analytics_db_host,
        analytics_db_port,
        analytics_db_name,
    ).apply(lambda v: f"jdbc:postgresql://{v[0]}:{v[1]}/{v[2]}?sslmode=require")

    metabase_env_map: dict[str, pulumi.Input[str]] = {
        "MB_DB_CONNECTION_URI": metabase_db_uri,
        "MB_DB_USER": metabase_db_user,
        "MB_ANON_TRACKING_ENABLED": "false",
        "MB_PASSWORD_COMPLEXITY": "strong",
        "MB_PASSWORD_LENGTH": "12",
        "MB_SITE_URL": f"https://{metabase_hostname}",
        "MB_JETTY_PORT": str(METABASE_PORT),
        "MB_PLUGINS_DIR": "/tmp/metabase-plugins",
        "HOME": "/tmp",
        "JAVA_OPTS": "-Djava.io.tmpdir=/tmp -Duser.home=/tmp -XX:MaxRAMPercentage=65.0",
    }

    proconnect_host = urlparse(cfg.proconnect_issuer_url).hostname
    if not proconnect_host:
        raise ValueError(
            "Impossible d'extraire le hostname de proconnect_issuer_url pour "
            "OAUTH2_PROXY_WHITELIST_DOMAINS."
        )
    whitelist_domains = (
        metabase_hostname
        if proconnect_host == metabase_hostname
        else f"{metabase_hostname},{proconnect_host}"
    )

    oauth2_proxy_env_map: dict[str, pulumi.Input[str]] = {
        "OAUTH2_PROXY_PROVIDER": "oidc",
        "OAUTH2_PROXY_OIDC_ISSUER_URL": cfg.proconnect_issuer_url,
        "OAUTH2_PROXY_SCOPE": " ".join(cfg.proconnect_scopes.split()),
        "OAUTH2_PROXY_CODE_CHALLENGE_METHOD": "S256",
        "OAUTH2_PROXY_PROMPT": "login",
        "OAUTH2_PROXY_EMAIL_DOMAINS": ",".join(validated_email_domains),
        "OAUTH2_PROXY_REDIRECT_URL": f"https://{metabase_hostname}/oauth2/callback",
        "OAUTH2_PROXY_HTTP_ADDRESS": f"0.0.0.0:{OAUTH2_PROXY_PORT}",
        "OAUTH2_PROXY_UPSTREAMS": "static://202",
        "OAUTH2_PROXY_REVERSE_PROXY": "true",
        "OAUTH2_PROXY_SET_XAUTHREQUEST": "true",
        "OAUTH2_PROXY_COOKIE_DOMAINS": metabase_hostname,
        "OAUTH2_PROXY_COOKIE_SECURE": "true",
        "OAUTH2_PROXY_COOKIE_HTTPONLY": "true",
        "OAUTH2_PROXY_COOKIE_SAMESITE": "lax",
        "OAUTH2_PROXY_COOKIE_EXPIRE": "8h",
        "OAUTH2_PROXY_COOKIE_REFRESH": "0",
        "OAUTH2_PROXY_WHITELIST_DOMAINS": whitelist_domains,
        "OAUTH2_PROXY_SKIP_PROVIDER_BUTTON": "true",
    }

    metabase_deps: list[pulumi.Resource] = [
        namespace_resource,
        secrets.metabase_secret,
        secrets.registry_pull_secret,
        *network_policies.all_policies(),
    ]

    metabase_deployment = k8s.apps.v1.Deployment(
        ctx.resource_name("deploy", "metabase"),
        metadata=k8s.meta.v1.ObjectMetaArgs(
            name=METABASE_APP_NAME,
            namespace=namespace,
            labels=metabase_labels,
        ),
        spec=k8s.apps.v1.DeploymentSpecArgs(
            replicas=1,
            strategy=k8s.apps.v1.DeploymentStrategyArgs(type="Recreate"),
            selector=k8s.meta.v1.LabelSelectorArgs(
                match_labels={"app.kubernetes.io/name": METABASE_APP_NAME}
            ),
            template=k8s.core.v1.PodTemplateSpecArgs(
                metadata=k8s.meta.v1.ObjectMetaArgs(
                    labels=metabase_labels,
                    annotations={
                        SECRET_CHECKSUM_ANNOTATION: secrets.metabase_secret_checksum,
                    },
                ),
                spec=k8s.core.v1.PodSpecArgs(
                    automount_service_account_token=False,
                    termination_grace_period_seconds=METABASE_TERMINATION_GRACE_PERIOD_SECONDS,
                    security_context=build_pod_security_context(),
                    image_pull_secrets=[
                        k8s.core.v1.LocalObjectReferenceArgs(name=REGISTRY_PULL_SECRET_NAME)
                    ],
                    node_selector={"workload": "api-system"},
                    containers=[
                        k8s.core.v1.ContainerArgs(
                            name=METABASE_APP_NAME,
                            image=metabase_image,
                            image_pull_policy="IfNotPresent",
                            security_context=build_container_security_context(),
                            ports=[
                                k8s.core.v1.ContainerPortArgs(
                                    name="http",
                                    container_port=METABASE_PORT,
                                    protocol="TCP",
                                )
                            ],
                            env_from=[
                                k8s.core.v1.EnvFromSourceArgs(
                                    secret_ref=k8s.core.v1.SecretEnvSourceArgs(
                                        name=METABASE_SECRET_NAME
                                    )
                                )
                            ],
                            env=build_non_secret_env_vars(metabase_env_map),
                            resources=k8s.core.v1.ResourceRequirementsArgs(
                                requests={"cpu": "250m", "memory": "1Gi"},
                                limits={"cpu": "2000m", "memory": "2Gi"},
                            ),
                            startup_probe=k8s.core.v1.ProbeArgs(
                                http_get=k8s.core.v1.HTTPGetActionArgs(
                                    path=METABASE_HEALTH_PATH,
                                    port=METABASE_PORT,
                                ),
                                period_seconds=10,
                                timeout_seconds=5,
                                failure_threshold=30,
                            ),
                            readiness_probe=k8s.core.v1.ProbeArgs(
                                http_get=k8s.core.v1.HTTPGetActionArgs(
                                    path=METABASE_HEALTH_PATH,
                                    port=METABASE_PORT,
                                ),
                                period_seconds=10,
                                timeout_seconds=5,
                                failure_threshold=3,
                            ),
                            liveness_probe=k8s.core.v1.ProbeArgs(
                                http_get=k8s.core.v1.HTTPGetActionArgs(
                                    path=METABASE_HEALTH_PATH,
                                    port=METABASE_PORT,
                                ),
                                period_seconds=20,
                                timeout_seconds=5,
                                failure_threshold=3,
                            ),
                            volume_mounts=mb_volume_mounts,
                        )
                    ],
                    volumes=mb_volumes,
                ),
            ),
        ),
        opts=pulumi.ResourceOptions(
            provider=k8s_provider,
            depends_on=metabase_deps,
        ),
    )

    metabase_service = k8s.core.v1.Service(
        ctx.resource_name("svc", "metabase"),
        metadata=k8s.meta.v1.ObjectMetaArgs(
            name=METABASE_APP_NAME,
            namespace=namespace,
            labels=metabase_labels,
        ),
        spec=k8s.core.v1.ServiceSpecArgs(
            type="ClusterIP",
            selector={"app.kubernetes.io/name": METABASE_APP_NAME},
            ports=[
                k8s.core.v1.ServicePortArgs(
                    name="http",
                    protocol="TCP",
                    port=METABASE_PORT,
                    target_port=METABASE_PORT,
                )
            ],
        ),
        opts=pulumi.ResourceOptions(
            provider=k8s_provider,
            depends_on=[metabase_deployment],
        ),
    )

    oauth2_deps: list[pulumi.Resource] = [
        namespace_resource,
        secrets.oauth2_proxy_secret,
        secrets.registry_pull_secret,
        *network_policies.all_policies(),
    ]

    oauth2_proxy_deployment = k8s.apps.v1.Deployment(
        ctx.resource_name("deploy", "oauth2-proxy"),
        metadata=k8s.meta.v1.ObjectMetaArgs(
            name=OAUTH2_PROXY_APP_NAME,
            namespace=namespace,
            labels=oauth2_labels,
        ),
        spec=k8s.apps.v1.DeploymentSpecArgs(
            replicas=2,
            strategy=k8s.apps.v1.DeploymentStrategyArgs(type="RollingUpdate"),
            selector=k8s.meta.v1.LabelSelectorArgs(
                match_labels={"app.kubernetes.io/name": OAUTH2_PROXY_APP_NAME}
            ),
            template=k8s.core.v1.PodTemplateSpecArgs(
                metadata=k8s.meta.v1.ObjectMetaArgs(
                    labels=oauth2_labels,
                    annotations={
                        SECRET_CHECKSUM_ANNOTATION: secrets.oauth2_proxy_secret_checksum,
                    },
                ),
                spec=k8s.core.v1.PodSpecArgs(
                    automount_service_account_token=False,
                    termination_grace_period_seconds=OAUTH2_PROXY_TERMINATION_GRACE_PERIOD_SECONDS,
                    security_context=build_pod_security_context(),
                    image_pull_secrets=[
                        k8s.core.v1.LocalObjectReferenceArgs(name=REGISTRY_PULL_SECRET_NAME)
                    ],
                    node_selector={"workload": "api-system"},
                    containers=[
                        k8s.core.v1.ContainerArgs(
                            name=OAUTH2_PROXY_APP_NAME,
                            image=oauth2_proxy_image,
                            image_pull_policy="IfNotPresent",
                            security_context=build_container_security_context(),
                            ports=[
                                k8s.core.v1.ContainerPortArgs(
                                    name="http",
                                    container_port=OAUTH2_PROXY_PORT,
                                    protocol="TCP",
                                )
                            ],
                            env_from=[
                                k8s.core.v1.EnvFromSourceArgs(
                                    secret_ref=k8s.core.v1.SecretEnvSourceArgs(
                                        name=OAUTH2_PROXY_SECRET_NAME
                                    )
                                )
                            ],
                            env=build_non_secret_env_vars(oauth2_proxy_env_map),
                            resources=k8s.core.v1.ResourceRequirementsArgs(
                                requests={"cpu": "50m", "memory": "64Mi"},
                                limits={"cpu": "200m", "memory": "128Mi"},
                            ),
                            readiness_probe=k8s.core.v1.ProbeArgs(
                                http_get=k8s.core.v1.HTTPGetActionArgs(
                                    path=OAUTH2_PROXY_HEALTH_PATH,
                                    port=OAUTH2_PROXY_PORT,
                                ),
                                period_seconds=10,
                                timeout_seconds=3,
                                failure_threshold=3,
                            ),
                            liveness_probe=k8s.core.v1.ProbeArgs(
                                http_get=k8s.core.v1.HTTPGetActionArgs(
                                    path=OAUTH2_PROXY_HEALTH_PATH,
                                    port=OAUTH2_PROXY_PORT,
                                ),
                                period_seconds=20,
                                timeout_seconds=3,
                                failure_threshold=3,
                            ),
                            volume_mounts=o2p_volume_mounts,
                        )
                    ],
                    volumes=o2p_volumes,
                ),
            ),
        ),
        opts=pulumi.ResourceOptions(
            provider=k8s_provider,
            depends_on=oauth2_deps,
        ),
    )

    oauth2_proxy_service = k8s.core.v1.Service(
        ctx.resource_name("svc", "oauth2-proxy"),
        metadata=k8s.meta.v1.ObjectMetaArgs(
            name=OAUTH2_PROXY_APP_NAME,
            namespace=namespace,
            labels=oauth2_labels,
        ),
        spec=k8s.core.v1.ServiceSpecArgs(
            type="ClusterIP",
            selector={"app.kubernetes.io/name": OAUTH2_PROXY_APP_NAME},
            ports=[
                k8s.core.v1.ServicePortArgs(
                    name="http",
                    protocol="TCP",
                    port=OAUTH2_PROXY_PORT,
                    target_port=OAUTH2_PROXY_PORT,
                )
            ],
        ),
        opts=pulumi.ResourceOptions(
            provider=k8s_provider,
            depends_on=[oauth2_proxy_deployment],
        ),
    )

    oauth2_proxy_pdb = k8s.policy.v1.PodDisruptionBudget(
        ctx.resource_name("pdb", "oauth2-proxy"),
        metadata=k8s.meta.v1.ObjectMetaArgs(
            name=OAUTH2_PROXY_PDB_NAME,
            namespace=namespace,
            labels=oauth2_labels,
        ),
        spec=k8s.policy.v1.PodDisruptionBudgetSpecArgs(
            min_available=1,
            selector=k8s.meta.v1.LabelSelectorArgs(
                match_labels={"app.kubernetes.io/name": OAUTH2_PROXY_APP_NAME}
            ),
        ),
        opts=pulumi.ResourceOptions(
            provider=k8s_provider,
            depends_on=[oauth2_proxy_deployment],
        ),
    )

    return MetabaseWorkloadsBundle(
        metabase_deployment=metabase_deployment,
        metabase_service=metabase_service,
        oauth2_proxy_deployment=oauth2_proxy_deployment,
        oauth2_proxy_service=oauth2_proxy_service,
        oauth2_proxy_pdb=oauth2_proxy_pdb,
    )
