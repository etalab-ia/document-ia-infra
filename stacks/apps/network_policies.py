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

# Plages réseau privées / réservées systématiquement exclues de l'egress public `:443`
# (RFC 1918, CGNAT RFC 6598, Link-Local / Cloud Metadata 169.254.0.0/16).
PRIVATE_EGRESS_EXCEPT_CIDRS: tuple[str, ...] = (
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "100.64.0.0/10",
    "169.254.0.0/16",
)

WORKER_2DDOC_CRL_CNP_NAME = "cnp-document-ia-worker-2ddoc-crl"
CRON_PPI_EGRESS_CNP_NAME = "cnp-cron-remove-ppi-egress"
CRON_ANALYTICS_EGRESS_CNP_NAME = "cnp-cron-replicate-analytics-egress"

# Liste stricte des 8 hôtes ANTS / autorités 2D-Doc autorisés en egress HTTP `:80`
# pour le rafraîchissement des CRL par `document-ia-worker`.
TWO_D_DOC_CRL_HOSTS: tuple[str, ...] = (
    "crl.ants.gouv.fr",
    "crl.pki-2ddoc.ariadnext.fr",
    "pki-g2.ariadnext.fr",
    "pki-g3.ariadnext.fr",
    "crl.certigna.fr",
    "crl.dhimyotis.com",
    "pki2.sunnystamp.com",
    "pki3.sunnystamp.com",
)


@dataclass(frozen=True, slots=True)
class NetworkPoliciesBundle:
    """Ensemble des `NetworkPolicy` K8s et `CiliumNetworkPolicy` créées dans le namespace."""

    default_deny_all: k8s.networking.v1.NetworkPolicy
    allow_coredns_egress: k8s.networking.v1.NetworkPolicy
    cert_manager_http01: k8s.networking.v1.NetworkPolicy | None
    api: k8s.networking.v1.NetworkPolicy
    worker: k8s.networking.v1.NetworkPolicy
    worker_2ddoc_crl: k8s.apiextensions.CustomResource
    cron_ppi: k8s.networking.v1.NetworkPolicy
    cron_ppi_egress_fqdn: k8s.apiextensions.CustomResource
    cron_analytics: k8s.networking.v1.NetworkPolicy
    cron_analytics_egress_fqdn: k8s.apiextensions.CustomResource

    def all_policies(
        self,
    ) -> list[k8s.networking.v1.NetworkPolicy | k8s.apiextensions.CustomResource]:
        policies: list[k8s.networking.v1.NetworkPolicy | k8s.apiextensions.CustomResource] = [
            self.default_deny_all,
            self.allow_coredns_egress,
            self.api,
            self.worker,
            self.worker_2ddoc_crl,
            self.cron_ppi,
            self.cron_ppi_egress_fqdn,
            self.cron_analytics,
            self.cron_analytics_egress_fqdn,
        ]
        if self.cert_manager_http01 is not None:
            policies.append(self.cert_manager_http01)
        return policies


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


def create_network_policies(
    ctx: InfraContext,
    *,
    namespace: pulumi.Input[str],
    pg_main_host: pulumi.Output[str],
    pg_main_port: pulumi.Output[int],
    redis_host: pulumi.Output[str],
    redis_port: pulumi.Output[int],
    analytics_db_host: pulumi.Output[str],
    analytics_db_port: pulumi.Output[int],
    loki_url: pulumi.Output[str],
    ingress_enabled: bool,
    k8s_provider: k8s.Provider,
) -> NetworkPoliciesBundle:
    """Provisionne Default-Deny, CoreDNS, solver ACME HTTP-01, politiques par rôle et CNPs."""
    opts = pulumi.ResourceOptions(provider=k8s_provider)

    # 1. Default-Deny global (Ingress + Egress sur tous les pods du namespace)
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

    # 4. API : Ingress Traefik :8000 ; Egress PG Main + Redis + :443 public
    api_policy = k8s.networking.v1.NetworkPolicy(
        ctx.resource_name("netpol", "api"),
        metadata=k8s.meta.v1.ObjectMetaArgs(
            name="netpol-document-ia-api",
            namespace=namespace,
            labels=ctx.k8s_labels("document-ia-api"),
        ),
        spec=k8s.networking.v1.NetworkPolicySpecArgs(
            pod_selector=k8s.meta.v1.LabelSelectorArgs(
                match_labels={"app.kubernetes.io/name": "document-ia-api"}
            ),
            policy_types=["Ingress", "Egress"],
            ingress=[_traefik_ingress_rule(8000)],
            egress=[
                _private_host_egress_rule(pg_main_host, pg_main_port),
                _private_host_egress_rule(redis_host, redis_port),
                _public_https_egress_rule(),
            ],
        ),
        opts=opts,
    )

    # 5. Worker : 0 Ingress ; Egress PG Main + Redis + :443 public (anti-SSRF, ZERO :80 générique)
    worker_policy = k8s.networking.v1.NetworkPolicy(
        ctx.resource_name("netpol", "worker"),
        metadata=k8s.meta.v1.ObjectMetaArgs(
            name="netpol-document-ia-worker",
            namespace=namespace,
            labels=ctx.k8s_labels("document-ia-worker"),
        ),
        spec=k8s.networking.v1.NetworkPolicySpecArgs(
            pod_selector=k8s.meta.v1.LabelSelectorArgs(
                match_labels={"app.kubernetes.io/name": "document-ia-worker"}
            ),
            policy_types=["Ingress", "Egress"],
            ingress=[],
            egress=[
                _private_host_egress_rule(pg_main_host, pg_main_port),
                _private_host_egress_rule(redis_host, redis_port),
                _public_https_egress_rule(),
            ],
        ),
        opts=opts,
    )

    # 5bis. Worker CiliumNetworkPolicy : Egress TCP :80 strictement limité aux 8 hôtes CRL 2D-Doc.
    # Inclut la règle proxy DNS kube-dns (matchPattern "*") requise par Cilium pour peupler son
    # cache FQDN y compris lors de résolutions CNAME.
    worker_2ddoc_crl_policy = k8s.apiextensions.CustomResource(
        ctx.resource_name("cnp", "worker-2ddoc-crl"),
        api_version=CILIUM_API_VERSION,
        kind="CiliumNetworkPolicy",
        metadata=k8s.meta.v1.ObjectMetaArgs(
            name=WORKER_2DDOC_CRL_CNP_NAME,
            namespace=namespace,
            labels=ctx.k8s_labels("document-ia-worker"),
        ),
        spec={
            "endpointSelector": {
                "matchLabels": {"app.kubernetes.io/name": "document-ia-worker"},
            },
            "egress": [
                build_cilium_dns_proxy_egress_rule(),
                {
                    "toFQDNs": [{"matchName": host} for host in TWO_D_DOC_CRL_HOSTS],
                    "toPorts": [
                        {
                            "ports": [{"port": "80", "protocol": "TCP"}],
                        }
                    ],
                },
            ],
        },
        opts=opts,
    )

    loki_hostname = loki_url.apply(
        lambda url: extract_https_hostname(url, "BaseStackOutput.cockpit_loki_url")
    )

    # 6. CronJob remove-ppi : 0 Ingress ; Egress PG Main privé (/32:port) uniquement en K8s NetPol
    cron_ppi_policy = k8s.networking.v1.NetworkPolicy(
        ctx.resource_name("netpol", "cron-ppi"),
        metadata=k8s.meta.v1.ObjectMetaArgs(
            name="netpol-cron-remove-ppi",
            namespace=namespace,
            labels=ctx.k8s_labels("document-ia-remove-ppi"),
        ),
        spec=k8s.networking.v1.NetworkPolicySpecArgs(
            pod_selector=k8s.meta.v1.LabelSelectorArgs(
                match_labels={"app.kubernetes.io/name": "document-ia-remove-ppi"}
            ),
            policy_types=["Ingress", "Egress"],
            ingress=[],
            egress=[
                _private_host_egress_rule(pg_main_host, pg_main_port),
            ],
        ),
        opts=opts,
    )

    # 6bis. CronJob remove-ppi CiliumNetworkPolicy : Egress HTTPS :443 strictement limité à Loki
    cron_ppi_egress_fqdn_policy = k8s.apiextensions.CustomResource(
        ctx.resource_name("cnp", "cron-ppi-egress"),
        api_version=CILIUM_API_VERSION,
        kind="CiliumNetworkPolicy",
        metadata=k8s.meta.v1.ObjectMetaArgs(
            name=CRON_PPI_EGRESS_CNP_NAME,
            namespace=namespace,
            labels=ctx.k8s_labels("document-ia-remove-ppi"),
        ),
        spec=loki_hostname.apply(
            lambda host: {
                "endpointSelector": {
                    "matchLabels": {"app.kubernetes.io/name": "document-ia-remove-ppi"},
                },
                "egress": [
                    build_cilium_dns_proxy_egress_rule(),
                    build_cilium_fqdn_https_egress_rule(match_names=(host,)),
                ],
            }
        ),
        opts=opts,
    )

    # 7. CronJob replicate-analytics : 0 Ingress ; Egress PG Main + PG Analytics privés (/32:port)
    #    SEUL workload autorisé à joindre `pg-analytics` (/32:5432).
    cron_analytics_policy = k8s.networking.v1.NetworkPolicy(
        ctx.resource_name("netpol", "cron-analytics"),
        metadata=k8s.meta.v1.ObjectMetaArgs(
            name="netpol-cron-replicate-analytics",
            namespace=namespace,
            labels=ctx.k8s_labels("document-ia-replicate-analytics"),
        ),
        spec=k8s.networking.v1.NetworkPolicySpecArgs(
            pod_selector=k8s.meta.v1.LabelSelectorArgs(
                match_labels={"app.kubernetes.io/name": "document-ia-replicate-analytics"}
            ),
            policy_types=["Ingress", "Egress"],
            ingress=[],
            egress=[
                _private_host_egress_rule(pg_main_host, pg_main_port),
                _private_host_egress_rule(analytics_db_host, analytics_db_port),
            ],
        ),
        opts=opts,
    )

    # 7bis. CronJob replicate-analytics CiliumNetworkPolicy : Egress HTTPS :443 limité à Loki
    cron_analytics_egress_fqdn_policy = k8s.apiextensions.CustomResource(
        ctx.resource_name("cnp", "cron-analytics-egress"),
        api_version=CILIUM_API_VERSION,
        kind="CiliumNetworkPolicy",
        metadata=k8s.meta.v1.ObjectMetaArgs(
            name=CRON_ANALYTICS_EGRESS_CNP_NAME,
            namespace=namespace,
            labels=ctx.k8s_labels("document-ia-replicate-analytics"),
        ),
        spec=loki_hostname.apply(
            lambda host: {
                "endpointSelector": {
                    "matchLabels": {"app.kubernetes.io/name": "document-ia-replicate-analytics"},
                },
                "egress": [
                    build_cilium_dns_proxy_egress_rule(),
                    build_cilium_fqdn_https_egress_rule(match_names=(host,)),
                ],
            }
        ),
        opts=opts,
    )

    return NetworkPoliciesBundle(
        default_deny_all=default_deny_all,
        allow_coredns_egress=allow_coredns_egress,
        cert_manager_http01=cert_manager_http01_policy,
        api=api_policy,
        worker=worker_policy,
        worker_2ddoc_crl=worker_2ddoc_crl_policy,
        cron_ppi=cron_ppi_policy,
        cron_ppi_egress_fqdn=cron_ppi_egress_fqdn_policy,
        cron_analytics=cron_analytics_policy,
        cron_analytics_egress_fqdn=cron_analytics_egress_fqdn_policy,
    )
