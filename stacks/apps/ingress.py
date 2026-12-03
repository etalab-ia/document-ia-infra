from __future__ import annotations

import pulumi
import pulumi_kubernetes as k8s

from apps.config import AppsStackConfig
from apps.network_policies import NetworkPoliciesBundle
from infra_lib import InfraContext


def _build_service_rule(
    *,
    hostname: str,
    service_name: str,
    service_port: int,
) -> k8s.networking.v1.IngressRuleArgs:
    return k8s.networking.v1.IngressRuleArgs(
        host=hostname,
        http=k8s.networking.v1.HTTPIngressRuleValueArgs(
            paths=[
                k8s.networking.v1.HTTPIngressPathArgs(
                    path="/",
                    path_type="Prefix",
                    backend=k8s.networking.v1.IngressBackendArgs(
                        service=k8s.networking.v1.IngressServiceBackendArgs(
                            name=service_name,
                            port=k8s.networking.v1.ServiceBackendPortArgs(number=service_port),
                        )
                    ),
                )
            ]
        ),
    )


def create_ingress(
    ctx: InfraContext,
    cfg: AppsStackConfig,
    *,
    namespace: pulumi.Input[str],
    ingress_class_name: pulumi.Output[str],
    cert_manager_issuer_name: pulumi.Output[str],
    api_hostname: str,
    console_hostname: str,
    api_service: k8s.core.v1.Service,
    evals_service: k8s.core.v1.Service | None,
    network_policies: NetworkPoliciesBundle,
    k8s_provider: k8s.Provider,
) -> k8s.networking.v1.Ingress | None:
    """Provisionne l'Ingress Traefik HTTPS exclusif (`websecure`) + cert-manager ACME HTTP-01."""
    if not cfg.ingress_enabled:
        return None

    tls_entries: list[k8s.networking.v1.IngressTLSArgs] = [
        k8s.networking.v1.IngressTLSArgs(
            hosts=[api_hostname],
            secret_name=f"docia-{ctx.env}-api-tls",
        )
    ]
    rules: list[k8s.networking.v1.IngressRuleArgs] = [
        _build_service_rule(
            hostname=api_hostname,
            service_name="document-ia-api",
            service_port=8000,
        )
    ]
    dependencies: list[pulumi.Resource] = [api_service]
    if network_policies.cert_manager_http01 is not None:
        dependencies.append(network_policies.cert_manager_http01)

    if cfg.evals_enabled:
        if evals_service is None:
            raise RuntimeError(
                "Incohérence interne : evals_service absent alors que evals_enabled=True."
            )
        tls_entries.append(
            k8s.networking.v1.IngressTLSArgs(
                hosts=[console_hostname],
                secret_name=f"docia-{ctx.env}-console-tls",
            )
        )
        rules.append(
            _build_service_rule(
                hostname=console_hostname,
                service_name="document-ia-evals",
                service_port=8501,
            )
        )
        dependencies.append(evals_service)

    return k8s.networking.v1.Ingress(
        ctx.resource_name("ingress"),
        metadata=k8s.meta.v1.ObjectMetaArgs(
            name="docia-ingress",
            namespace=namespace,
            labels=ctx.k8s_labels("ingress"),
            annotations={
                "cert-manager.io/cluster-issuer": cert_manager_issuer_name,
                # Force le routage exclusif sur websecure (:443) pour préserver la redirection
                # globale web -> websecure (priority: 1) de Traefik et les challenges ACME HTTP-01.
                "traefik.ingress.kubernetes.io/router.entrypoints": "websecure",
                "traefik.ingress.kubernetes.io/router.tls": "true",
            },
        ),
        spec=k8s.networking.v1.IngressSpecArgs(
            ingress_class_name=ingress_class_name,
            tls=tls_entries,
            rules=rules,
        ),
        opts=pulumi.ResourceOptions(
            provider=k8s_provider,
            depends_on=dependencies,
        ),
    )
