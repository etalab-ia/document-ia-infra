from __future__ import annotations

from dataclasses import dataclass

import pulumi
import pulumi_kubernetes as k8s

from infra_lib import (
    CILIUM_API_VERSION,
    InfraContext,
    build_cilium_dns_proxy_egress_rule,
    build_cilium_fqdn_https_egress_rule,
    extract_https_hostname,
)

CRON_DBT_EGRESS_CNP_NAME = "cnp-cron-dbt-transform-egress"


@dataclass(frozen=True, slots=True)
class DbtNetworkPoliciesBundle:
    """Ensemble des `NetworkPolicy` K8s et `CiliumNetworkPolicy` dans `docia-dbt`."""

    default_deny_all: k8s.networking.v1.NetworkPolicy
    allow_coredns_egress: k8s.networking.v1.NetworkPolicy
    cron_dbt: k8s.networking.v1.NetworkPolicy
    cron_dbt_egress_fqdn: k8s.apiextensions.CustomResource


def _private_host_egress_rule(
    host_ip: pulumi.Output[str],
    port: pulumi.Output[int],
) -> k8s.networking.v1.NetworkPolicyEgressRuleArgs:
    """Règle egress stricte `<private_ip>/32` sur un port TCP dédié."""
    return k8s.networking.v1.NetworkPolicyEgressRuleArgs(
        to=[
            k8s.networking.v1.NetworkPolicyPeerArgs(
                ip_block=k8s.networking.v1.IPBlockArgs(
                    cidr=host_ip.apply(lambda ip: f"{ip}/32"),
                )
            )
        ],
        ports=[k8s.networking.v1.NetworkPolicyPortArgs(protocol="TCP", port=port)],
    )


def create_dbt_network_policies(
    ctx: InfraContext,
    *,
    namespace: str,
    namespace_resource: k8s.core.v1.Namespace,
    analytics_db_host: pulumi.Output[str],
    analytics_db_port: pulumi.Output[int],
    loki_url: pulumi.Output[str],
    k8s_provider: k8s.Provider,
) -> DbtNetworkPoliciesBundle:
    """Provisionne Default-Deny, CoreDNS, `netpol-cron-dbt-transform` et la CNP FQDN Loki."""
    opts = pulumi.ResourceOptions(
        provider=k8s_provider,
        depends_on=[namespace_resource],
    )

    # 1. Default-Deny global (Ingress + Egress sur tous les pods du namespace `docia-dbt`)
    default_deny_all = k8s.networking.v1.NetworkPolicy(
        ctx.resource_name("netpol", "default-deny"),
        metadata=k8s.meta.v1.ObjectMetaArgs(
            name="default-deny-all",
            namespace=namespace,
            labels=ctx.k8s_labels("netpol-default-deny"),
        ),
        spec=k8s.networking.v1.NetworkPolicySpecArgs(
            pod_selector=k8s.meta.v1.LabelSelectorArgs(),
            policy_types=["Ingress", "Egress"],
        ),
        opts=opts,
    )

    # 2. Autorisation DNS CoreDNS (UDP + TCP :53 vers kube-system / kube-dns)
    allow_coredns_egress = k8s.networking.v1.NetworkPolicy(
        ctx.resource_name("netpol", "coredns"),
        metadata=k8s.meta.v1.ObjectMetaArgs(
            name="allow-coredns-egress",
            namespace=namespace,
            labels=ctx.k8s_labels("netpol-coredns"),
        ),
        spec=k8s.networking.v1.NetworkPolicySpecArgs(
            pod_selector=k8s.meta.v1.LabelSelectorArgs(),
            policy_types=["Egress"],
            egress=[
                k8s.networking.v1.NetworkPolicyEgressRuleArgs(
                    to=[
                        k8s.networking.v1.NetworkPolicyPeerArgs(
                            namespace_selector=k8s.meta.v1.LabelSelectorArgs(
                                match_labels={"kubernetes.io/metadata.name": "kube-system"}
                            ),
                            pod_selector=k8s.meta.v1.LabelSelectorArgs(
                                match_labels={"k8s-app": "kube-dns"}
                            ),
                        )
                    ],
                    ports=[
                        k8s.networking.v1.NetworkPolicyPortArgs(protocol="UDP", port=53),
                        k8s.networking.v1.NetworkPolicyPortArgs(protocol="TCP", port=53),
                    ],
                )
            ],
        ),
        opts=opts,
    )

    # 3. CronJob dbt-transform : 0 Ingress ; Egress PG Analytics (/32:port) uniquement en K8s NetPol
    cron_dbt = k8s.networking.v1.NetworkPolicy(
        ctx.resource_name("netpol", "cron-dbt"),
        metadata=k8s.meta.v1.ObjectMetaArgs(
            name="netpol-cron-dbt-transform",
            namespace=namespace,
            labels=ctx.k8s_labels("document-ia-dbt-transform"),
        ),
        spec=k8s.networking.v1.NetworkPolicySpecArgs(
            pod_selector=k8s.meta.v1.LabelSelectorArgs(
                match_labels={"app.kubernetes.io/name": "document-ia-dbt-transform"}
            ),
            policy_types=["Ingress", "Egress"],
            ingress=[],
            egress=[
                _private_host_egress_rule(analytics_db_host, analytics_db_port),
            ],
        ),
        opts=opts,
    )

    # 4. CronJob dbt-transform CiliumNetworkPolicy : Egress HTTPS :443 strictement limité à Loki
    loki_hostname = loki_url.apply(
        lambda url: extract_https_hostname(url, "BaseStackOutput.cockpit_loki_url")
    )
    cron_dbt_egress_fqdn = k8s.apiextensions.CustomResource(
        ctx.resource_name("cnp", "cron-dbt-egress"),
        api_version=CILIUM_API_VERSION,
        kind="CiliumNetworkPolicy",
        metadata=k8s.meta.v1.ObjectMetaArgs(
            name=CRON_DBT_EGRESS_CNP_NAME,
            namespace=namespace,
            labels=ctx.k8s_labels("document-ia-dbt-transform"),
        ),
        spec=loki_hostname.apply(
            lambda host: {
                "endpointSelector": {
                    "matchLabels": {"app.kubernetes.io/name": "document-ia-dbt-transform"},
                },
                "egress": [
                    build_cilium_dns_proxy_egress_rule(),
                    build_cilium_fqdn_https_egress_rule(match_names=(host,)),
                ],
            }
        ),
        opts=opts,
    )

    return DbtNetworkPoliciesBundle(
        default_deny_all=default_deny_all,
        allow_coredns_egress=allow_coredns_egress,
        cron_dbt=cron_dbt,
        cron_dbt_egress_fqdn=cron_dbt_egress_fqdn,
    )
