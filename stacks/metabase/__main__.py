from __future__ import annotations

import sys
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any, TypedDict

import pulumi
import pulumi_kubernetes as k8s

from infra_lib import InfraContext, export_stack_data

_STACKS_DIR = str(Path(__file__).resolve().parent.parent)
if _STACKS_DIR not in sys.path:
    sys.path.append(_STACKS_DIR)

from base import BaseStackOutput, get_base_stack_output  # noqa: E402
from cluster import (  # noqa: E402
    ClusterStackSecrets,
    get_cluster_stack_secrets,
)
from cluster_addons import (  # noqa: E402
    ClusterAddonsStackOutput,
    get_cluster_addons_stack_output,
)
from metabase.config import (  # noqa: E402
    MetabaseStackConfig,
    load_metabase_config,
    resolve_metabase_image,
    resolve_oauth2_proxy_image,
    validate_fqdn,
    validate_metabase_config,
    validate_non_empty_secret,
    validate_oauth2_proxy_cookie_secret,
    validate_rfc1918_host,
    validate_tcp_port,
)
from metabase.ingress import MetabaseIngressBundle, create_metabase_ingress  # noqa: E402
from metabase.network_policies import (  # noqa: E402
    MetabaseNetworkPoliciesBundle,
    create_metabase_network_policies,
)
from metabase.outputs import MetabaseStackOutput  # noqa: E402
from metabase.secrets import MetabaseSecretsBundle, create_metabase_secrets  # noqa: E402
from metabase.workloads import MetabaseWorkloadsBundle, create_metabase_workloads  # noqa: E402
from postgres_analytics import (  # noqa: E402
    PostgresAnalyticsStackOutput,
    PostgresAnalyticsStackSecrets,
    get_postgres_analytics_stack_output,
    get_postgres_analytics_stack_secrets,
)

_EXPECTED_OUTPUT_KEYS: frozenset[str] = frozenset(MetabaseStackOutput.__annotations__)


class MetabaseStackResources(TypedDict):
    """Ressources Pulumi et contrat exporté retournés par `build_metabase_stack`."""

    k8s_provider: k8s.Provider
    namespace: k8s.core.v1.Namespace
    secrets: MetabaseSecretsBundle
    network_policies: MetabaseNetworkPoliciesBundle
    workloads: MetabaseWorkloadsBundle
    ingress: MetabaseIngressBundle | None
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


def _validate_secret_output(
    raw: str | pulumi.Output[str],
    validator: Callable[[object], str],
) -> pulumi.Output[str]:
    return pulumi.Output.secret(pulumi.Output.from_input(raw).apply(validator))


def build_metabase_stack(
    ctx: InfraContext,
    cfg: MetabaseStackConfig,
    *,
    base_output: pulumi.Output[BaseStackOutput],
    postgres_analytics_output: pulumi.Output[PostgresAnalyticsStackOutput],
    postgres_analytics_secrets: pulumi.Output[PostgresAnalyticsStackSecrets],
    cluster_output: pulumi.Output[ClusterAddonsStackOutput],
    cluster_secrets: pulumi.Output[ClusterStackSecrets],
) -> MetabaseStackResources:
    """Construit la stack singleton Layer 4D `metabase` (`env=shared`) et exporte `stack_data`."""
    validated_email_domains = validate_metabase_config(ctx, cfg)
    metabase_hostname = validate_fqdn(cfg.metabase_hostname, "metabase_hostname")

    # 1. Validation & extraction des contrats amont (base, postgres_analytics, cluster)
    registry_endpoint = base_output.apply(
        lambda out: _resolve_required_str(out, "registry_endpoint", "BaseStackOutput")
    )

    analytics_db_host = postgres_analytics_output.apply(
        lambda out: validate_rfc1918_host(
            out.get("analytics_db_private_host"),
            "PostgresAnalyticsStackOutput.analytics_db_private_host",
        )
    )
    analytics_db_port = postgres_analytics_output.apply(
        lambda out: validate_tcp_port(
            out.get("analytics_db_port"),
            "PostgresAnalyticsStackOutput.analytics_db_port",
        )
    )
    analytics_db_name = postgres_analytics_output.apply(
        lambda out: _resolve_required_str(out, "analytics_db_name", "PostgresAnalyticsStackOutput")
    )
    metabase_db_user = postgres_analytics_output.apply(
        lambda out: _resolve_required_str(out, "metabase_db_user", "PostgresAnalyticsStackOutput")
    )
    metabase_db_password = pulumi.Output.secret(
        postgres_analytics_secrets.apply(
            lambda sec: _resolve_required_secret(
                sec, "metabase_db_password", "PostgresAnalyticsStackSecrets"
            )
        )
    )

    ingress_class_name = cluster_output.apply(
        lambda out: _resolve_required_str(out, "ingress_class_name", "ClusterAddonsStackOutput")
    )
    cert_manager_issuer_name = cluster_output.apply(
        lambda out: _resolve_required_str(
            out, "cert_manager_issuer_name", "ClusterAddonsStackOutput"
        )
    )

    # Validation des secrets de configuration Pulumi (fail-closed)
    proconnect_client_id = _validate_secret_output(
        cfg.proconnect_client_id,
        lambda v: validate_non_empty_secret(v, "proconnect_client_id"),
    )
    proconnect_client_secret = _validate_secret_output(
        cfg.proconnect_client_secret,
        lambda v: validate_non_empty_secret(v, "proconnect_client_secret"),
    )
    oauth2_proxy_cookie_secret = _validate_secret_output(
        cfg.oauth2_proxy_cookie_secret,
        validate_oauth2_proxy_cookie_secret,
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

    # 3. Namespace dédié `docia-metabase` créé et géré par `stacks/metabase`
    namespace_resource = k8s.core.v1.Namespace(
        ctx.resource_name("ns", "metabase"),
        metadata=k8s.meta.v1.ObjectMetaArgs(
            name=cfg.namespace_name,
            labels={
                **ctx.k8s_labels("namespace-metabase"),
                "pod-security.kubernetes.io/enforce": "restricted",
                "pod-security.kubernetes.io/audit": "restricted",
                "pod-security.kubernetes.io/warn": "restricted",
            },
        ),
        opts=pulumi.ResourceOptions(provider=k8s_provider),
    )

    # 4. Résolution des images OCI pinnées par digest `@sha256:` dans `registry-documentia-shared`
    metabase_image = registry_endpoint.apply(
        lambda ep: resolve_metabase_image(
            ep,
            cfg.metabase_version,
            cfg.metabase_image_digest,
            override=cfg.metabase_image,
        )
    )
    oauth2_proxy_image = registry_endpoint.apply(
        lambda ep: resolve_oauth2_proxy_image(
            ep,
            cfg.oauth2_proxy_version,
            cfg.oauth2_proxy_image_digest,
            override=cfg.oauth2_proxy_image,
        )
    )

    # 5. Secrets K8s isolés (`docia-metabase-registry-pull`, `docia-metabase-secret`,
    #    `docia-oauth2-proxy-secret`) + `MB_ENCRYPTION_SECRET_KEY` protégée
    secrets_bundle = create_metabase_secrets(
        ctx,
        namespace=cfg.namespace_name,
        namespace_resource=namespace_resource,
        metabase_db_password=metabase_db_password,
        proconnect_issuer_url=cfg.proconnect_issuer_url,
        metabase_hostname=metabase_hostname,
        proconnect_client_id=proconnect_client_id,
        proconnect_client_secret=proconnect_client_secret,
        oauth2_proxy_cookie_secret=oauth2_proxy_cookie_secret,
        registry_endpoint=registry_endpoint,
        registry_pull_username=cfg.registry_pull_username,
        registry_pull_password=registry_pull_password,
        k8s_provider=k8s_provider,
    )

    # 6. NetworkPolicies Cilium / K8s dans `docia-metabase`
    network_policies = create_metabase_network_policies(
        ctx,
        namespace=cfg.namespace_name,
        namespace_resource=namespace_resource,
        analytics_db_host=analytics_db_host,
        analytics_db_port=analytics_db_port,
        ingress_enabled=cfg.ingress_enabled,
        k8s_provider=k8s_provider,
    )

    # 7. Deployments + Services (`metabase` + `oauth2-proxy`, durcis non-root, pool `api-system`)
    workloads = create_metabase_workloads(
        ctx,
        cfg,
        namespace=cfg.namespace_name,
        namespace_resource=namespace_resource,
        metabase_hostname=metabase_hostname,
        validated_email_domains=validated_email_domains,
        metabase_image=metabase_image,
        oauth2_proxy_image=oauth2_proxy_image,
        analytics_db_host=analytics_db_host,
        analytics_db_port=analytics_db_port,
        analytics_db_name=analytics_db_name,
        metabase_db_user=metabase_db_user,
        secrets=secrets_bundle,
        network_policies=network_policies,
        k8s_provider=k8s_provider,
    )

    # 8. Exposition Traefik v3 Option 1B (`ForwardAuth` + 2/3 Ingresses)
    ingress_bundle = create_metabase_ingress(
        ctx,
        cfg,
        namespace=cfg.namespace_name,
        namespace_resource=namespace_resource,
        ingress_class_name=ingress_class_name,
        cert_manager_issuer_name=cert_manager_issuer_name,
        metabase_hostname=metabase_hostname,
        metabase_service=workloads.metabase_service,
        oauth2_proxy_service=workloads.oauth2_proxy_service,
        network_policies=network_policies,
        k8s_provider=k8s_provider,
    )

    # 9. Contrat exporté `MetabaseStackOutput` sous `stack_data` (ZERO `stack_secrets` exporté)
    stack_data: dict[str, Any] = {
        "env": ctx.env,
        "cluster_boundary": cfg.cluster_env,
        "namespace": cfg.namespace_name,
        "metabase_url": f"https://{metabase_hostname}" if cfg.ingress_enabled else None,
        "metabase_image": metabase_image,
        "oauth2_proxy_image": oauth2_proxy_image,
        "public_dashboards_enabled": cfg.public_dashboards_enabled,
        "proconnect_email_domains": list(validated_email_domains),
    }
    if frozenset(stack_data) != _EXPECTED_OUTPUT_KEYS:
        raise RuntimeError(
            "Contrat MetabaseStackOutput rompu : "
            f"attendu={sorted(_EXPECTED_OUTPUT_KEYS)}, obtenu={sorted(stack_data)}"
        )

    export_stack_data(stack_data)

    return {
        "k8s_provider": k8s_provider,
        "namespace": namespace_resource,
        "secrets": secrets_bundle,
        "network_policies": network_policies,
        "workloads": workloads,
        "ingress": ingress_bundle,
        "stack_data": stack_data,
    }


if __name__ == "__main__":
    _ctx = InfraContext.from_pulumi()
    _cfg = load_metabase_config(pulumi.Config())
    build_metabase_stack(
        _ctx,
        _cfg,
        base_output=get_base_stack_output(_cfg.base_env),
        postgres_analytics_output=get_postgres_analytics_stack_output(_cfg.postgres_analytics_env),
        postgres_analytics_secrets=get_postgres_analytics_stack_secrets(
            _cfg.postgres_analytics_env
        ),
        cluster_output=get_cluster_addons_stack_output(_cfg.cluster_env),
        cluster_secrets=get_cluster_stack_secrets(_cfg.cluster_env),
    )
