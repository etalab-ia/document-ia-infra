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
from cluster import (  # noqa: E402
    ClusterStackSecrets,
    get_cluster_stack_secrets,
)
from cluster_addons import (  # noqa: E402
    ClusterAddonsStackOutput,
    get_cluster_addons_stack_output,
)
from data import (  # noqa: E402
    DataStackOutput,
    DataStackSecrets,
    get_data_stack_output,
    get_data_stack_secrets,
)
from evals.config import (  # noqa: E402
    EvalsStackConfig,
    load_evals_config,
    resolve_evals_image,
    validate_evals_config,
    validate_fqdn,
    validate_https_url,
    validate_non_empty_secret,
    validate_proconnect_cookie_secret,
    validate_rfc1918_host,
    validate_tcp_port,
)
from evals.ingress import EvalsIngressBundle, create_evals_ingress  # noqa: E402
from evals.network_policies import (  # noqa: E402
    EvalsNetworkPoliciesBundle,
    create_evals_network_policies,
)
from evals.outputs import EvalsStackOutput  # noqa: E402
from evals.secrets import EvalsSecretsBundle, create_evals_secrets  # noqa: E402
from evals.workloads import EvalsWorkloadsBundle, create_evals_workloads  # noqa: E402
from network import NetworkStackSecrets, get_network_stack_secrets  # noqa: E402

_EXPECTED_OUTPUT_KEYS: frozenset[str] = frozenset(EvalsStackOutput.__annotations__)


class EvalsStackResources(TypedDict):
    """Ressources Pulumi et contrat exporté retournés par `build_evals_stack`."""

    k8s_provider: k8s.Provider
    namespace: k8s.core.v1.Namespace
    secrets: EvalsSecretsBundle
    network_policies: EvalsNetworkPoliciesBundle
    workloads: EvalsWorkloadsBundle
    ingress: EvalsIngressBundle | None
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


def build_evals_stack(
    ctx: InfraContext,
    cfg: EvalsStackConfig,
    *,
    base_output: pulumi.Output[BaseStackOutput],
    network_secrets: pulumi.Output[NetworkStackSecrets],
    data_output: pulumi.Output[DataStackOutput],
    data_secrets: pulumi.Output[DataStackSecrets],
    cluster_output: pulumi.Output[ClusterAddonsStackOutput],
    cluster_secrets: pulumi.Output[ClusterStackSecrets],
) -> EvalsStackResources:
    """Construit la stack singleton Layer 4C `evals` (`env=shared`) et exporte `stack_data`."""
    validate_evals_config(ctx, cfg)
    console_hostname = validate_fqdn(cfg.console_hostname, "console_hostname")

    # 1. Validation & extraction des contrats amont (base, network, data, cluster)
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

    pg_main_host = data_output.apply(
        lambda out: validate_rfc1918_host(
            out.get("pg_main_private_host"),
            "DataStackOutput.pg_main_private_host",
        )
    )
    pg_main_port = data_output.apply(
        lambda out: validate_tcp_port(
            out.get("pg_main_port"),
            "DataStackOutput.pg_main_port",
        )
    )
    pg_evals_db_name = data_output.apply(
        lambda out: _resolve_required_str(out, "pg_main_evals_db_name", "DataStackOutput")
    )
    pg_evals_user = data_output.apply(
        lambda out: _resolve_required_str(out, "pg_main_evals_user", "DataStackOutput")
    )
    pg_evals_password = pulumi.Output.secret(
        data_secrets.apply(
            lambda sec: _resolve_required_secret(sec, "pg_main_evals_password", "DataStackSecrets")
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
    proconnect_cookie_secret = _validate_secret_output(
        cfg.proconnect_cookie_secret,
        validate_proconnect_cookie_secret,
    )
    document_ia_api_key = _validate_secret_output(
        cfg.document_ia_api_key,
        lambda v: validate_non_empty_secret(v, "document_ia_api_key"),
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

    # 3. Namespace dédié `docia-evals` créé et géré par `stacks/evals`
    namespace_resource = k8s.core.v1.Namespace(
        ctx.resource_name("ns", "evals"),
        metadata=k8s.meta.v1.ObjectMetaArgs(
            name=cfg.namespace_name,
            labels={
                **ctx.k8s_labels("namespace-evals"),
                **PSA_RESTRICTED_LABELS,
            },
        ),
        opts=pulumi.ResourceOptions(provider=k8s_provider),
    )

    # 4. Résolution de l'image OCI `document-ia-evals`
    evals_image = registry_endpoint.apply(
        lambda ep: resolve_evals_image(
            ep, cfg.image_version, cfg.image, image_digest=cfg.image_digest
        )
    )

    # 5. Secrets K8s dans `docia-evals` (`docia-evals-secret` + `docia-registry-pull-secret`)
    secrets_bundle = create_evals_secrets(
        ctx,
        namespace=cfg.namespace_name,
        namespace_resource=namespace_resource,
        pg_main_host=pg_main_host,
        pg_main_port=pg_main_port,
        pg_evals_db_name=pg_evals_db_name,
        pg_evals_user=pg_evals_user,
        pg_evals_password=pg_evals_password,
        pg_ssl_mode=cfg.pg_ssl_mode,
        proconnect_client_id=proconnect_client_id,
        proconnect_client_secret=proconnect_client_secret,
        proconnect_cookie_secret=proconnect_cookie_secret,
        document_ia_api_key=document_ia_api_key,
        loki_bearer_token=loki_bearer_token,
        registry_endpoint=registry_endpoint,
        registry_pull_username=cfg.registry_pull_username,
        registry_pull_password=registry_pull_password,
        k8s_provider=k8s_provider,
    )

    # 6. NetworkPolicies Cilium / K8s dans `docia-evals`
    network_policies = create_evals_network_policies(
        ctx,
        namespace=cfg.namespace_name,
        namespace_resource=namespace_resource,
        pg_main_host=pg_main_host,
        pg_main_port=pg_main_port,
        ingress_enabled=cfg.ingress_enabled,
        k8s_provider=k8s_provider,
    )

    # 7. Deployment + Service `document-ia-evals` (1 replica, Recreate, durci UID 10001)
    workloads = create_evals_workloads(
        ctx,
        cfg,
        namespace=cfg.namespace_name,
        namespace_resource=namespace_resource,
        console_hostname=console_hostname,
        evals_image=evals_image,
        loki_url=loki_url,
        secrets=secrets_bundle,
        network_policies=network_policies,
        k8s_provider=k8s_provider,
    )

    # 8. Exposition Traefik v3 (TLSOption ANSSI + Middleware SAMEORIGIN + Ingress HTTPS)
    ingress_bundle = create_evals_ingress(
        ctx,
        cfg,
        namespace=cfg.namespace_name,
        namespace_resource=namespace_resource,
        ingress_class_name=ingress_class_name,
        cert_manager_issuer_name=cert_manager_issuer_name,
        console_hostname=console_hostname,
        evals_service=workloads.service,
        network_policies=network_policies,
        k8s_provider=k8s_provider,
    )

    # 9. Contrat exporté `EvalsStackOutput` sous `stack_data` (ZERO `stack_secrets` exporté)
    stack_data: dict[str, Any] = {
        "env": ctx.env,
        "cluster_boundary": cfg.cluster_env,
        "data_env": cfg.data_env,
        "namespace": cfg.namespace_name,
        "console_url": f"https://{console_hostname}" if cfg.ingress_enabled else None,
        "image": evals_image,
        "db_name": pg_evals_db_name,
        "db_user": pg_evals_user,
        "enable_evals": cfg.enable_evals,
    }
    if frozenset(stack_data) != _EXPECTED_OUTPUT_KEYS:
        raise RuntimeError(
            "Contrat EvalsStackOutput rompu : "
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
    _cfg = load_evals_config(pulumi.Config())
    build_evals_stack(
        _ctx,
        _cfg,
        base_output=get_base_stack_output(_cfg.base_env),
        network_secrets=get_network_stack_secrets(_cfg.network_env),
        data_output=get_data_stack_output(_cfg.data_env),
        data_secrets=get_data_stack_secrets(_cfg.data_env),
        cluster_output=get_cluster_addons_stack_output(_cfg.cluster_env),
        cluster_secrets=get_cluster_stack_secrets(_cfg.cluster_env),
    )
