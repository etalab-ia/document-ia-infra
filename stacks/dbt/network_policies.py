from __future__ import annotations

from dataclasses import dataclass

import pulumi
import pulumi_kubernetes as k8s

from infra_lib import InfraContext

# Plages réseau privées / réservées systématiquement exclues de l'egress public `:443`
# (RFC 1918, CGNAT RFC 6598, Link-Local / Cloud Metadata 169.254.0.0/16).
PRIVATE_EGRESS_EXCEPT_CIDRS: tuple[str, ...] = (
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "100.64.0.0/10",
    "169.254.0.0/16",
)


@dataclass(frozen=True, slots=True)
class DbtNetworkPoliciesBundle:
    """Les 3 `NetworkPolicy` Cilium/K8s créées dans le namespace dédié `docia-dbt`."""

    default_deny_all: k8s.networking.v1.NetworkPolicy
    allow_coredns_egress: k8s.networking.v1.NetworkPolicy
    cron_dbt: k8s.networking.v1.NetworkPolicy


def _public_https_egress_rule() -> k8s.networking.v1.NetworkPolicyEgressRuleArgs:
    """Règle egress HTTPS `:443` vers Internet public (Cockpit Loki), excluant les CIDRs privés."""
    return k8s.networking.v1.NetworkPolicyEgressRuleArgs(
        to=[
            k8s.networking.v1.NetworkPolicyPeerArgs(
                ip_block=k8s.networking.v1.IPBlockArgs(
                    cidr="0.0.0.0/0",
                    except_=list(PRIVATE_EGRESS_EXCEPT_CIDRS),
                )
            )
        ],
        ports=[k8s.networking.v1.NetworkPolicyPortArgs(protocol="TCP", port=443)],
    )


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
    k8s_provider: k8s.Provider,
) -> DbtNetworkPoliciesBundle:
    """Provisionne `default-deny-all`, `allow-coredns-egress` et `netpol-cron-dbt-transform`."""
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

    # 3. CronJob dbt-transform : 0 Ingress ; Egress PG Analytics (/32:port) + :443 public (Loki)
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
                _public_https_egress_rule(),
            ],
        ),
        opts=opts,
    )

    return DbtNetworkPoliciesBundle(
        default_deny_all=default_deny_all,
        allow_coredns_egress=allow_coredns_egress,
        cron_dbt=cron_dbt,
    )
