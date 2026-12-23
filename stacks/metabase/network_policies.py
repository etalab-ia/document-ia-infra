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

OAUTH2_PROXY_EGRESS_CNP_NAME = "cnp-oauth2-proxy-egress"


@dataclass(frozen=True, slots=True)
class MetabaseNetworkPoliciesBundle:
    """Ensemble des `NetworkPolicy` K8s et `CiliumNetworkPolicy` créées dans `docia-metabase`."""

    default_deny_all: k8s.networking.v1.NetworkPolicy
    allow_coredns_egress: k8s.networking.v1.NetworkPolicy
    cert_manager_http01: k8s.networking.v1.NetworkPolicy | None
    metabase: k8s.networking.v1.NetworkPolicy
    oauth2_proxy: k8s.networking.v1.NetworkPolicy
    oauth2_proxy_egress_fqdn: k8s.apiextensions.CustomResource

    def all_policies(
        self,
    ) -> list[k8s.networking.v1.NetworkPolicy | k8s.apiextensions.CustomResource]:
        policies: list[k8s.networking.v1.NetworkPolicy | k8s.apiextensions.CustomResource] = [
            self.default_deny_all,
            self.allow_coredns_egress,
            self.metabase,
            self.oauth2_proxy,
            self.oauth2_proxy_egress_fqdn,
        ]
        if self.cert_manager_http01 is not None:
            policies.append(self.cert_manager_http01)
        return policies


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
    proconnect_issuer_url: str,
    ingress_enabled: bool,
    k8s_provider: k8s.Provider,
) -> MetabaseNetworkPoliciesBundle:
    """Provisionne Default-Deny, CoreDNS, ACME HTTP-01, netpol metabase/oauth2-proxy et CNP."""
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

    # 5. oauth2-proxy : Ingress Traefik :4180 uniquement en K8s NetPol (0 egress privé / 0.0.0.0/0)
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
            egress=[],
        ),
        opts=opts,
    )

    # 5bis. oauth2-proxy CiliumNetworkPolicy : Egress HTTPS :443 strictement limité à ProConnect
    proconnect_hostname = extract_https_hostname(
        proconnect_issuer_url, "metabase:proconnect_issuer_url"
    )
    oauth2_proxy_egress_fqdn = k8s.apiextensions.CustomResource(
        ctx.resource_name("cnp", "oauth2-proxy-egress"),
        api_version=CILIUM_API_VERSION,
        kind="CiliumNetworkPolicy",
        metadata=k8s.meta.v1.ObjectMetaArgs(
            name=OAUTH2_PROXY_EGRESS_CNP_NAME,
            namespace=namespace,
            labels=ctx.k8s_labels("oauth2-proxy"),
        ),
        spec={
            "endpointSelector": {
                "matchLabels": {"app.kubernetes.io/name": "oauth2-proxy"},
            },
            "egress": [
                build_cilium_dns_proxy_egress_rule(),
                build_cilium_fqdn_https_egress_rule(match_names=(proconnect_hostname,)),
            ],
        },
        opts=opts,
    )

    return MetabaseNetworkPoliciesBundle(
        default_deny_all=default_deny_all,
        allow_coredns_egress=allow_coredns_egress,
        cert_manager_http01=cert_manager_http01_policy,
        metabase=metabase_policy,
        oauth2_proxy=oauth2_proxy_policy,
        oauth2_proxy_egress_fqdn=oauth2_proxy_egress_fqdn,
    )
