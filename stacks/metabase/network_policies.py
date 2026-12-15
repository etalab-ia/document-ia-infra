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
class MetabaseNetworkPoliciesBundle:
    """Ensemble des `NetworkPolicy` Cilium/K8s créées dans `docia-metabase`."""

    default_deny_all: k8s.networking.v1.NetworkPolicy
    allow_coredns_egress: k8s.networking.v1.NetworkPolicy
    cert_manager_http01: k8s.networking.v1.NetworkPolicy | None
    metabase: k8s.networking.v1.NetworkPolicy
    oauth2_proxy: k8s.networking.v1.NetworkPolicy

    def all_policies(self) -> list[k8s.networking.v1.NetworkPolicy]:
        policies: list[k8s.networking.v1.NetworkPolicy] = [
            self.default_deny_all,
            self.allow_coredns_egress,
            self.metabase,
            self.oauth2_proxy,
        ]
        if self.cert_manager_http01 is not None:
            policies.append(self.cert_manager_http01)
        return policies


def _public_https_egress_rule() -> k8s.networking.v1.NetworkPolicyEgressRuleArgs:
    """Règle egress HTTPS `:443` vers Internet public (ProConnect OIDC), sans CIDRs privés."""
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


def _traefik_ingress_rule(target_port: int) -> k8s.networking.v1.NetworkPolicyIngressRuleArgs:
    """Autorise le trafic entrant uniquement depuis les pods Traefik vers `target_port`."""
    return k8s.networking.v1.NetworkPolicyIngressRuleArgs(
        from_=[
            k8s.networking.v1.NetworkPolicyPeerArgs(
                namespace_selector=k8s.meta.v1.LabelSelectorArgs(
                    match_labels={"kubernetes.io/metadata.name": "traefik"}
                ),
                pod_selector=k8s.meta.v1.LabelSelectorArgs(
                    match_labels={"app.kubernetes.io/name": "traefik"}
                ),
            )
        ],
        ports=[k8s.networking.v1.NetworkPolicyPortArgs(protocol="TCP", port=target_port)],
    )


def create_metabase_network_policies(
    ctx: InfraContext,
    *,
    namespace: str,
    namespace_resource: k8s.core.v1.Namespace,
    analytics_db_host: pulumi.Output[str],
    analytics_db_port: pulumi.Output[int],
    ingress_enabled: bool,
    k8s_provider: k8s.Provider,
) -> MetabaseNetworkPoliciesBundle:
    """Provisionne Default-Deny, CoreDNS, solver ACME HTTP-01, netpol metabase et oauth2-proxy."""
    opts = pulumi.ResourceOptions(
        provider=k8s_provider,
        depends_on=[namespace_resource],
    )

    # 1. Default-Deny global (Ingress + Egress sur tous les pods de `docia-metabase`)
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

    # 3. Autorisation du solver ACME HTTP-01 de cert-manager (:8089 depuis Traefik uniquement)
    cert_manager_http01_policy: k8s.networking.v1.NetworkPolicy | None = None
    if ingress_enabled:
        cert_manager_http01_policy = k8s.networking.v1.NetworkPolicy(
            ctx.resource_name("netpol", "cert-manager-http01"),
            metadata=k8s.meta.v1.ObjectMetaArgs(
                name="allow-cert-manager-http01-solver",
                namespace=namespace,
                labels=ctx.k8s_labels("netpol-cert-manager-http01"),
            ),
            spec=k8s.networking.v1.NetworkPolicySpecArgs(
                pod_selector=k8s.meta.v1.LabelSelectorArgs(
                    match_labels={"acme.cert-manager.io/http01-solver": "true"}
                ),
                policy_types=["Ingress"],
                ingress=[_traefik_ingress_rule(8089)],
            ),
            opts=opts,
        )

    # 4. Metabase : Ingress Traefik :3000 uniquement ; Egress PG Analytics /32:port uniquement
    #    (ZERO egress Internet, ZERO Redis, ZERO PG Main)
    metabase_policy = k8s.networking.v1.NetworkPolicy(
        ctx.resource_name("netpol", "metabase"),
        metadata=k8s.meta.v1.ObjectMetaArgs(
            name="netpol-metabase",
            namespace=namespace,
            labels=ctx.k8s_labels("metabase"),
        ),
        spec=k8s.networking.v1.NetworkPolicySpecArgs(
            pod_selector=k8s.meta.v1.LabelSelectorArgs(
                match_labels={"app.kubernetes.io/name": "metabase"}
            ),
            policy_types=["Ingress", "Egress"],
            ingress=[_traefik_ingress_rule(3000)],
            egress=[
                _private_host_egress_rule(analytics_db_host, analytics_db_port),
            ],
        ),
        opts=opts,
    )

    # 5. oauth2-proxy : Ingress Traefik :4180 uniquement ; Egress HTTPS :443 public (ProConnect)
    #    (ZERO accès RFC 1918 / link-local / PG Analytics)
    oauth2_proxy_policy = k8s.networking.v1.NetworkPolicy(
        ctx.resource_name("netpol", "oauth2-proxy"),
        metadata=k8s.meta.v1.ObjectMetaArgs(
            name="netpol-oauth2-proxy",
            namespace=namespace,
            labels=ctx.k8s_labels("oauth2-proxy"),
        ),
        spec=k8s.networking.v1.NetworkPolicySpecArgs(
            pod_selector=k8s.meta.v1.LabelSelectorArgs(
                match_labels={"app.kubernetes.io/name": "oauth2-proxy"}
            ),
            policy_types=["Ingress", "Egress"],
            ingress=[_traefik_ingress_rule(4180)],
            egress=[
                _public_https_egress_rule(),
            ],
        ),
        opts=opts,
    )

    return MetabaseNetworkPoliciesBundle(
        default_deny_all=default_deny_all,
        allow_coredns_egress=allow_coredns_egress,
        cert_manager_http01=cert_manager_http01_policy,
        metabase=metabase_policy,
        oauth2_proxy=oauth2_proxy_policy,
    )
