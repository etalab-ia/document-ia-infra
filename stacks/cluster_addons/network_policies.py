from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

import pulumi
import pulumi_kubernetes as k8s

from infra_lib import InfraContext

CILIUM_API_VERSION = "cilium.io/v2"

# Plages réseau privées / réservées systématiquement exclues de l'egress public `:443`
# (RFC 1918, CGNAT RFC 6598, Link-Local / Cloud Metadata 169.254.0.0/16).
PRIVATE_EGRESS_EXCEPT_CIDRS: tuple[str, ...] = (
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "100.64.0.0/10",
    "169.254.0.0/16",
)

TRAEFIK_CNP_NAME = "cnp-traefik-kube-apiserver"
CERT_MANAGER_CNP_NAME = "cnp-cert-manager-kube-apiserver"
KEDA_CNP_NAME = "cnp-keda-kube-apiserver"
MONITORING_CNP_NAME = "cnp-monitoring-k8s"
ARC_SYSTEMS_CNP_NAME = "cnp-arc-systems-kube-apiserver"

_TRAEFIK_NAMESPACE = "traefik"
_CERT_MANAGER_NAMESPACE = "cert-manager"
_KEDA_NAMESPACE = "keda"
_MONITORING_NAMESPACE = "monitoring"
_ARC_SYSTEMS_NAMESPACE = "arc-systems"


@dataclass(frozen=True, slots=True)
class SystemNamespaceNetPolBundle:
    """Ensemble des 3 `NetworkPolicy` K8s + 1 `CiliumNetworkPolicy` d'un namespace système."""

    default_deny_all: k8s.networking.v1.NetworkPolicy
    allow_coredns_egress: k8s.networking.v1.NetworkPolicy
    workload_policy: k8s.networking.v1.NetworkPolicy
    cilium_policy: k8s.apiextensions.CustomResource

    def all_policies(
        self,
    ) -> list[k8s.networking.v1.NetworkPolicy | k8s.apiextensions.CustomResource]:
        return [
            self.default_deny_all,
            self.allow_coredns_egress,
            self.workload_policy,
            self.cilium_policy,
        ]


@dataclass(frozen=True, slots=True)
class ClusterAddonsNetworkPoliciesBundle:
    """Ensemble des NetworkPolicies système provisionnées par `stacks/cluster_addons`."""

    traefik: SystemNamespaceNetPolBundle
    cert_manager: SystemNamespaceNetPolBundle
    keda: SystemNamespaceNetPolBundle
    monitoring: SystemNamespaceNetPolBundle | None = None

    def all_policies(
        self,
    ) -> list[k8s.networking.v1.NetworkPolicy | k8s.apiextensions.CustomResource]:
        policies: list[k8s.networking.v1.NetworkPolicy | k8s.apiextensions.CustomResource] = [
            *self.traefik.all_policies(),
            *self.cert_manager.all_policies(),
            *self.keda.all_policies(),
        ]
        if self.monitoring is not None:
            policies.extend(self.monitoring.all_policies())
        return policies


def _default_deny_all_policy(
    ctx: InfraContext,
    *,
    resource_suffix: str,
    namespace: str,
    component: str,
    opts: pulumi.ResourceOptions,
) -> k8s.networking.v1.NetworkPolicy:
    """Crée une `NetworkPolicy` `default-deny-all` (Ingress + Egress) pour un namespace système."""
    return k8s.networking.v1.NetworkPolicy(
        ctx.resource_name("netpol", resource_suffix),
        metadata=k8s.meta.v1.ObjectMetaArgs(
            name="default-deny-all",
            namespace=namespace,
            labels=ctx.k8s_labels(component),
        ),
        spec=k8s.networking.v1.NetworkPolicySpecArgs(
            pod_selector=k8s.meta.v1.LabelSelectorArgs(),
            policy_types=["Ingress", "Egress"],
        ),
        opts=opts,
    )


def _allow_coredns_egress_policy(
    ctx: InfraContext,
    *,
    resource_suffix: str,
    namespace: str,
    component: str,
    opts: pulumi.ResourceOptions,
) -> k8s.networking.v1.NetworkPolicy:
    """Crée une `NetworkPolicy` `allow-coredns-egress` vers `kube-system/kube-dns` (:53)."""
    return k8s.networking.v1.NetworkPolicy(
        ctx.resource_name("netpol", resource_suffix),
        metadata=k8s.meta.v1.ObjectMetaArgs(
            name="allow-coredns-egress",
            namespace=namespace,
            labels=ctx.k8s_labels(component),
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


def _public_https_egress_rule() -> k8s.networking.v1.NetworkPolicyEgressRuleArgs:
    """Règle egress HTTPS `:443` vers Internet public, excluant tous les CIDRs privés."""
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


def _kube_apiserver_egress_cnp_rule() -> dict[str, Any]:
    """Règle Cilium `toEntities: ['kube-apiserver']` TCP `443`/`6443` (Kapsule control plane)."""
    return {
        "toEntities": ["kube-apiserver"],
        "toPorts": [
            {
                "ports": [
                    {"port": "443", "protocol": "TCP"},
                    {"port": "6443", "protocol": "TCP"},
                ]
            }
        ],
    }


def create_traefik_network_policies(
    ctx: InfraContext,
    *,
    target_envs: Sequence[str],
    traefik_release: k8s.helm.v3.Release,
    k8s_provider: k8s.Provider,
) -> SystemNamespaceNetPolBundle:
    """Provisionne Default-Deny, CoreDNS, `netpol-traefik` et CNP API Server dans `traefik`."""
    netpol_opts = ctx.protect_options(
        opts=pulumi.ResourceOptions(
            provider=k8s_provider,
            depends_on=[traefik_release],
        )
    )

    default_deny_all = _default_deny_all_policy(
        ctx,
        resource_suffix="traefik-default-deny",
        namespace=_TRAEFIK_NAMESPACE,
        component="traefik",
        opts=netpol_opts,
    )
    allow_coredns_egress = _allow_coredns_egress_policy(
        ctx,
        resource_suffix="traefik-coredns",
        namespace=_TRAEFIK_NAMESPACE,
        component="traefik",
        opts=netpol_opts,
    )

    egress_rules: list[k8s.networking.v1.NetworkPolicyEgressRuleArgs] = [
        k8s.networking.v1.NetworkPolicyEgressRuleArgs(
            to=[
                k8s.networking.v1.NetworkPolicyPeerArgs(
                    namespace_selector=k8s.meta.v1.LabelSelectorArgs(
                        match_labels={"kubernetes.io/metadata.name": f"docia-{target_env}"}
                    )
                )
            ],
            ports=[
                k8s.networking.v1.NetworkPolicyPortArgs(protocol="TCP", port=8000),
                k8s.networking.v1.NetworkPolicyPortArgs(protocol="TCP", port=8089),
            ],
        )
        for target_env in target_envs
    ]
    egress_rules.extend(
        [
            k8s.networking.v1.NetworkPolicyEgressRuleArgs(
                to=[
                    k8s.networking.v1.NetworkPolicyPeerArgs(
                        namespace_selector=k8s.meta.v1.LabelSelectorArgs(
                            match_labels={"kubernetes.io/metadata.name": "docia-evals"}
                        )
                    )
                ],
                ports=[
                    k8s.networking.v1.NetworkPolicyPortArgs(protocol="TCP", port=8501),
                    k8s.networking.v1.NetworkPolicyPortArgs(protocol="TCP", port=8089),
                ],
            ),
            k8s.networking.v1.NetworkPolicyEgressRuleArgs(
                to=[
                    k8s.networking.v1.NetworkPolicyPeerArgs(
                        namespace_selector=k8s.meta.v1.LabelSelectorArgs(
                            match_labels={"kubernetes.io/metadata.name": "docia-metabase"}
                        )
                    )
                ],
                ports=[
                    k8s.networking.v1.NetworkPolicyPortArgs(protocol="TCP", port=3000),
                    k8s.networking.v1.NetworkPolicyPortArgs(protocol="TCP", port=4180),
                    k8s.networking.v1.NetworkPolicyPortArgs(protocol="TCP", port=8089),
                ],
            ),
        ]
    )

    workload_policy = k8s.networking.v1.NetworkPolicy(
        ctx.resource_name("netpol", "traefik"),
        metadata=k8s.meta.v1.ObjectMetaArgs(
            name="netpol-traefik",
            namespace=_TRAEFIK_NAMESPACE,
            labels=ctx.k8s_labels("traefik"),
        ),
        spec=k8s.networking.v1.NetworkPolicySpecArgs(
            pod_selector=k8s.meta.v1.LabelSelectorArgs(),
            policy_types=["Ingress", "Egress"],
            ingress=[
                k8s.networking.v1.NetworkPolicyIngressRuleArgs(
                    ports=[
                        k8s.networking.v1.NetworkPolicyPortArgs(protocol="TCP", port=8000),
                        k8s.networking.v1.NetworkPolicyPortArgs(protocol="TCP", port=8443),
                    ]
                )
            ],
            egress=egress_rules,
        ),
        opts=netpol_opts,
    )

    cilium_policy = k8s.apiextensions.CustomResource(
        ctx.resource_name("cnp", "traefik-apiserver"),
        api_version=CILIUM_API_VERSION,
        kind="CiliumNetworkPolicy",
        metadata=k8s.meta.v1.ObjectMetaArgs(
            name=TRAEFIK_CNP_NAME,
            namespace=_TRAEFIK_NAMESPACE,
            labels=ctx.k8s_labels("traefik"),
        ),
        spec={
            "endpointSelector": {},
            "egress": [_kube_apiserver_egress_cnp_rule()],
        },
        opts=netpol_opts,
    )

    return SystemNamespaceNetPolBundle(
        default_deny_all=default_deny_all,
        allow_coredns_egress=allow_coredns_egress,
        workload_policy=workload_policy,
        cilium_policy=cilium_policy,
    )


def create_cert_manager_network_policies(
    ctx: InfraContext,
    *,
    lb_public_ip: pulumi.Output[str],
    cert_manager_release: k8s.helm.v3.Release,
    k8s_provider: k8s.Provider,
) -> SystemNamespaceNetPolBundle:
    """Provisionne Default-Deny, CoreDNS, `netpol-cert-manager` et CNP dans `cert-manager`."""
    netpol_opts = ctx.protect_options(
        opts=pulumi.ResourceOptions(
            provider=k8s_provider,
            depends_on=[cert_manager_release],
        )
    )

    default_deny_all = _default_deny_all_policy(
        ctx,
        resource_suffix="cert-manager-default-deny",
        namespace=_CERT_MANAGER_NAMESPACE,
        component="cert-manager",
        opts=netpol_opts,
    )
    allow_coredns_egress = _allow_coredns_egress_policy(
        ctx,
        resource_suffix="cert-manager-coredns",
        namespace=_CERT_MANAGER_NAMESPACE,
        component="cert-manager",
        opts=netpol_opts,
    )

    workload_policy = k8s.networking.v1.NetworkPolicy(
        ctx.resource_name("netpol", "cert-manager"),
        metadata=k8s.meta.v1.ObjectMetaArgs(
            name="netpol-cert-manager",
            namespace=_CERT_MANAGER_NAMESPACE,
            labels=ctx.k8s_labels("cert-manager"),
        ),
        spec=k8s.networking.v1.NetworkPolicySpecArgs(
            pod_selector=k8s.meta.v1.LabelSelectorArgs(),
            policy_types=["Ingress", "Egress"],
            ingress=[
                k8s.networking.v1.NetworkPolicyIngressRuleArgs(
                    from_=[
                        k8s.networking.v1.NetworkPolicyPeerArgs(
                            pod_selector=k8s.meta.v1.LabelSelectorArgs()
                        )
                    ],
                    ports=[k8s.networking.v1.NetworkPolicyPortArgs(protocol="TCP", port=10250)],
                )
            ],
            egress=[
                # 1. Intra-namespace TCP :10250 (startupapicheck / controller -> webhook)
                k8s.networking.v1.NetworkPolicyEgressRuleArgs(
                    to=[
                        k8s.networking.v1.NetworkPolicyPeerArgs(
                            pod_selector=k8s.meta.v1.LabelSelectorArgs()
                        )
                    ],
                    ports=[k8s.networking.v1.NetworkPolicyPortArgs(protocol="TCP", port=10250)],
                ),
                # 2. HTTPS public :443 (ACME Let's Encrypt) — anti-SSRF
                _public_https_egress_rule(),
                # 3. HTTP :80 strictement vers le LB public (ACME HTTP-01 self-check)
                k8s.networking.v1.NetworkPolicyEgressRuleArgs(
                    to=[
                        k8s.networking.v1.NetworkPolicyPeerArgs(
                            ip_block=k8s.networking.v1.IPBlockArgs(
                                cidr=lb_public_ip.apply(lambda ip: f"{ip}/32"),
                            )
                        )
                    ],
                    ports=[k8s.networking.v1.NetworkPolicyPortArgs(protocol="TCP", port=80)],
                ),
            ],
        ),
        opts=netpol_opts,
    )

    cilium_policy = k8s.apiextensions.CustomResource(
        ctx.resource_name("cnp", "cert-manager-apiserver"),
        api_version=CILIUM_API_VERSION,
        kind="CiliumNetworkPolicy",
        metadata=k8s.meta.v1.ObjectMetaArgs(
            name=CERT_MANAGER_CNP_NAME,
            namespace=_CERT_MANAGER_NAMESPACE,
            labels=ctx.k8s_labels("cert-manager"),
        ),
        spec={
            "endpointSelector": {},
            "ingress": [
                {
                    "fromEntities": ["kube-apiserver", "host", "remote-node"],
                    "toPorts": [
                        {
                            "ports": [
                                {"port": "10250", "protocol": "TCP"},
                            ]
                        }
                    ],
                }
            ],
            "egress": [_kube_apiserver_egress_cnp_rule()],
        },
        opts=netpol_opts,
    )

    return SystemNamespaceNetPolBundle(
        default_deny_all=default_deny_all,
        allow_coredns_egress=allow_coredns_egress,
        workload_policy=workload_policy,
        cilium_policy=cilium_policy,
    )


def create_keda_network_policies(
    ctx: InfraContext,
    *,
    private_subnet_cidr: pulumi.Output[str],
    keda_release: k8s.helm.v3.Release,
    k8s_provider: k8s.Provider,
) -> SystemNamespaceNetPolBundle:
    """Provisionne Default-Deny, CoreDNS, `netpol-keda` et CNP API Server dans `keda`."""
    netpol_opts = ctx.protect_options(
        opts=pulumi.ResourceOptions(
            provider=k8s_provider,
            depends_on=[keda_release],
        )
    )

    default_deny_all = _default_deny_all_policy(
        ctx,
        resource_suffix="keda-default-deny",
        namespace=_KEDA_NAMESPACE,
        component="keda",
        opts=netpol_opts,
    )
    allow_coredns_egress = _allow_coredns_egress_policy(
        ctx,
        resource_suffix="keda-coredns",
        namespace=_KEDA_NAMESPACE,
        component="keda",
        opts=netpol_opts,
    )

    workload_policy = k8s.networking.v1.NetworkPolicy(
        ctx.resource_name("netpol", "keda"),
        metadata=k8s.meta.v1.ObjectMetaArgs(
            name="netpol-keda",
            namespace=_KEDA_NAMESPACE,
            labels=ctx.k8s_labels("keda"),
        ),
        spec=k8s.networking.v1.NetworkPolicySpecArgs(
            pod_selector=k8s.meta.v1.LabelSelectorArgs(),
            policy_types=["Ingress", "Egress"],
            ingress=[
                # Trafic intra-namespace (gRPC :9666, metrics :8080)
                k8s.networking.v1.NetworkPolicyIngressRuleArgs(
                    from_=[
                        k8s.networking.v1.NetworkPolicyPeerArgs(
                            pod_selector=k8s.meta.v1.LabelSelectorArgs()
                        )
                    ]
                )
            ],
            egress=[
                # 1. Trafic intra-namespace
                k8s.networking.v1.NetworkPolicyEgressRuleArgs(
                    to=[
                        k8s.networking.v1.NetworkPolicyPeerArgs(
                            pod_selector=k8s.meta.v1.LabelSelectorArgs()
                        )
                    ]
                ),
                # 2. Managed Redis TLS sur le Private Network uniquement (TCP :6379)
                k8s.networking.v1.NetworkPolicyEgressRuleArgs(
                    to=[
                        k8s.networking.v1.NetworkPolicyPeerArgs(
                            ip_block=k8s.networking.v1.IPBlockArgs(cidr=private_subnet_cidr)
                        )
                    ],
                    ports=[k8s.networking.v1.NetworkPolicyPortArgs(protocol="TCP", port=6379)],
                ),
            ],
        ),
        opts=netpol_opts,
    )

    cilium_policy = k8s.apiextensions.CustomResource(
        ctx.resource_name("cnp", "keda-apiserver"),
        api_version=CILIUM_API_VERSION,
        kind="CiliumNetworkPolicy",
        metadata=k8s.meta.v1.ObjectMetaArgs(
            name=KEDA_CNP_NAME,
            namespace=_KEDA_NAMESPACE,
            labels=ctx.k8s_labels("keda"),
        ),
        spec={
            "endpointSelector": {},
            "ingress": [
                {
                    "fromEntities": ["kube-apiserver", "host", "remote-node"],
                    "toPorts": [
                        {
                            "ports": [
                                {"port": "6443", "protocol": "TCP"},
                                {"port": "9443", "protocol": "TCP"},
                            ]
                        }
                    ],
                }
            ],
            "egress": [_kube_apiserver_egress_cnp_rule()],
        },
        opts=netpol_opts,
    )

    return SystemNamespaceNetPolBundle(
        default_deny_all=default_deny_all,
        allow_coredns_egress=allow_coredns_egress,
        workload_policy=workload_policy,
        cilium_policy=cilium_policy,
    )


def create_monitoring_network_policies(
    ctx: InfraContext,
    *,
    monitoring_namespace: k8s.core.v1.Namespace,
    k8s_provider: k8s.Provider,
) -> SystemNamespaceNetPolBundle:
    """Provisionne Default-Deny, CoreDNS, `netpol-monitoring` et CNP dans `monitoring`."""
    netpol_opts = ctx.protect_options(
        opts=pulumi.ResourceOptions(
            provider=k8s_provider,
            depends_on=[monitoring_namespace],
        )
    )

    default_deny_all = _default_deny_all_policy(
        ctx,
        resource_suffix="monitoring-default-deny",
        namespace=_MONITORING_NAMESPACE,
        component="monitoring",
        opts=netpol_opts,
    )
    allow_coredns_egress = _allow_coredns_egress_policy(
        ctx,
        resource_suffix="monitoring-coredns",
        namespace=_MONITORING_NAMESPACE,
        component="monitoring",
        opts=netpol_opts,
    )

    workload_policy = k8s.networking.v1.NetworkPolicy(
        ctx.resource_name("netpol", "monitoring"),
        metadata=k8s.meta.v1.ObjectMetaArgs(
            name="netpol-monitoring",
            namespace=_MONITORING_NAMESPACE,
            labels=ctx.k8s_labels("monitoring"),
        ),
        spec=k8s.networking.v1.NetworkPolicySpecArgs(
            pod_selector=k8s.meta.v1.LabelSelectorArgs(),
            policy_types=["Ingress", "Egress"],
            ingress=[
                # Trafic intra-namespace (Alloy clustering :12345, scrape kube-state-metrics)
                k8s.networking.v1.NetworkPolicyIngressRuleArgs(
                    from_=[
                        k8s.networking.v1.NetworkPolicyPeerArgs(
                            pod_selector=k8s.meta.v1.LabelSelectorArgs()
                        )
                    ]
                )
            ],
            egress=[
                # 1. Trafic intra-namespace
                k8s.networking.v1.NetworkPolicyEgressRuleArgs(
                    to=[
                        k8s.networking.v1.NetworkPolicyPeerArgs(
                            pod_selector=k8s.meta.v1.LabelSelectorArgs()
                        )
                    ]
                ),
                # 2. HTTPS public :443 (Scaleway Cockpit Metrics remote-write) — anti-SSRF
                _public_https_egress_rule(),
            ],
        ),
        opts=netpol_opts,
    )

    cilium_policy = k8s.apiextensions.CustomResource(
        ctx.resource_name("cnp", "monitoring-k8s"),
        api_version=CILIUM_API_VERSION,
        kind="CiliumNetworkPolicy",
        metadata=k8s.meta.v1.ObjectMetaArgs(
            name=MONITORING_CNP_NAME,
            namespace=_MONITORING_NAMESPACE,
            labels=ctx.k8s_labels("monitoring"),
        ),
        spec={
            "endpointSelector": {},
            "egress": [
                _kube_apiserver_egress_cnp_rule(),
                {
                    "toEntities": ["host", "remote-node"],
                    "toPorts": [
                        {
                            "ports": [
                                {"port": "10250", "protocol": "TCP"},
                            ]
                        }
                    ],
                },
            ],
        },
        opts=netpol_opts,
    )

    return SystemNamespaceNetPolBundle(
        default_deny_all=default_deny_all,
        allow_coredns_egress=allow_coredns_egress,
        workload_policy=workload_policy,
        cilium_policy=cilium_policy,
    )


def create_arc_systems_network_policies(
    ctx: InfraContext,
    *,
    systems_namespace: k8s.core.v1.Namespace,
    k8s_provider: k8s.Provider,
) -> SystemNamespaceNetPolBundle:
    """Provisionne Default-Deny, CoreDNS, `netpol-arc-systems` et CNP dans `arc-systems`."""
    netpol_opts = ctx.protect_options(
        opts=pulumi.ResourceOptions(
            provider=k8s_provider,
            depends_on=[systems_namespace],
        )
    )

    default_deny_all = _default_deny_all_policy(
        ctx,
        resource_suffix="arc-sys-default-deny",
        namespace=_ARC_SYSTEMS_NAMESPACE,
        component="arc-systems",
        opts=netpol_opts,
    )
    allow_coredns_egress = _allow_coredns_egress_policy(
        ctx,
        resource_suffix="arc-sys-coredns",
        namespace=_ARC_SYSTEMS_NAMESPACE,
        component="arc-systems",
        opts=netpol_opts,
    )

    workload_policy = k8s.networking.v1.NetworkPolicy(
        ctx.resource_name("netpol", "arc-systems"),
        metadata=k8s.meta.v1.ObjectMetaArgs(
            name="netpol-arc-systems",
            namespace=_ARC_SYSTEMS_NAMESPACE,
            labels=ctx.k8s_labels("arc-systems"),
        ),
        spec=k8s.networking.v1.NetworkPolicySpecArgs(
            pod_selector=k8s.meta.v1.LabelSelectorArgs(),
            policy_types=["Ingress", "Egress"],
            ingress=[],
            egress=[_public_https_egress_rule()],
        ),
        opts=netpol_opts,
    )

    cilium_policy = k8s.apiextensions.CustomResource(
        ctx.resource_name("cnp", "arc-sys-apiserver"),
        api_version=CILIUM_API_VERSION,
        kind="CiliumNetworkPolicy",
        metadata=k8s.meta.v1.ObjectMetaArgs(
            name=ARC_SYSTEMS_CNP_NAME,
            namespace=_ARC_SYSTEMS_NAMESPACE,
            labels=ctx.k8s_labels("arc-systems"),
        ),
        spec={
            "endpointSelector": {},
            "egress": [_kube_apiserver_egress_cnp_rule()],
        },
        opts=netpol_opts,
    )

    return SystemNamespaceNetPolBundle(
        default_deny_all=default_deny_all,
        allow_coredns_egress=allow_coredns_egress,
        workload_policy=workload_policy,
        cilium_policy=cilium_policy,
    )
