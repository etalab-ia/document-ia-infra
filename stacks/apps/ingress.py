from __future__ import annotations

from dataclasses import dataclass

import pulumi
import pulumi_kubernetes as k8s

from apps.config import AppsStackConfig
from apps.network_policies import NetworkPoliciesBundle
from infra_lib import InfraContext

TRAEFIK_API_VERSION = "traefik.io/v1alpha1"
TLS_OPTION_NAME = "docia-tls-options"
SECURITY_HEADERS_MIDDLEWARE_NAME = "docia-security-headers"

# Suites cryptographiques TLS 1.2 ECDHE AEAD conformes aux recommandations ANSSI.
ANSSI_TLS_CIPHER_SUITES: tuple[str, ...] = (
    "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
    "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
    "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
    "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
)


@dataclass(frozen=True, slots=True)
class IngressBundle:
    """Ressources d'exposition Traefik v3 : `TLSOption`, `Middleware` et `Ingress` HTTPS."""

    ingress: k8s.networking.v1.Ingress
    tls_option: k8s.apiextensions.CustomResource
    security_headers_middleware: k8s.apiextensions.CustomResource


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
    api_service: k8s.core.v1.Service,
    network_policies: NetworkPoliciesBundle,
    k8s_provider: k8s.Provider,
) -> IngressBundle | None:
    """Provisionne `TLSOption` (ANSSI), `Middleware` (Security Headers) et l'Ingress Traefik."""
    if not cfg.ingress_enabled:
        return None

    labels = ctx.k8s_labels("ingress")
    crd_opts = pulumi.ResourceOptions(provider=k8s_provider)

    # Créés dans le même namespace (`docia-<env>`) car `strictTLSOptions: True` est actif
    # dans `stacks/cluster`.
    tls_option = k8s.apiextensions.CustomResource(
        ctx.resource_name("traefik-tls", "options"),
        api_version=TRAEFIK_API_VERSION,
        kind="TLSOption",
        metadata=k8s.meta.v1.ObjectMetaArgs(
            name=TLS_OPTION_NAME,
            namespace=namespace,
            labels=labels,
        ),
        spec={
            "minVersion": "VersionTLS12",
            "sniStrict": True,
            "cipherSuites": list(ANSSI_TLS_CIPHER_SUITES),
        },
        opts=crd_opts,
    )

    security_headers_middleware = k8s.apiextensions.CustomResource(
        ctx.resource_name("traefik-mw", "security-headers"),
        api_version=TRAEFIK_API_VERSION,
        kind="Middleware",
        metadata=k8s.meta.v1.ObjectMetaArgs(
            name=SECURITY_HEADERS_MIDDLEWARE_NAME,
            namespace=namespace,
            labels=labels,
        ),
        spec={
            "headers": {
                "stsSeconds": 31536000,
                "stsIncludeSubdomains": True,
                "forceSTSHeader": True,
                "contentTypeNosniff": True,
                "frameDeny": True,
                "referrerPolicy": "strict-origin-when-cross-origin",
            }
        },
        opts=crd_opts,
    )

    ns_output = pulumi.Output.from_input(namespace)
    tls_options_annotation = ns_output.apply(lambda ns: f"{ns}-{TLS_OPTION_NAME}@kubernetescrd")
    middlewares_annotation = ns_output.apply(
        lambda ns: f"{ns}-{SECURITY_HEADERS_MIDDLEWARE_NAME}@kubernetescrd"
    )

    dependencies: list[pulumi.Resource] = [
        api_service,
        tls_option,
        security_headers_middleware,
    ]
    if network_policies.cert_manager_http01 is not None:
        dependencies.append(network_policies.cert_manager_http01)

    ingress = k8s.networking.v1.Ingress(
        ctx.resource_name("ingress"),
        metadata=k8s.meta.v1.ObjectMetaArgs(
            name="docia-ingress",
            namespace=namespace,
            labels=labels,
            annotations={
                "cert-manager.io/cluster-issuer": cert_manager_issuer_name,
                # Force le routage exclusif sur websecure (:443) pour préserver la redirection
                # globale web -> websecure (priority: 1) de Traefik et les challenges ACME HTTP-01.
                "traefik.ingress.kubernetes.io/router.entrypoints": "websecure",
                "traefik.ingress.kubernetes.io/router.tls": "true",
                "traefik.ingress.kubernetes.io/router.tls.options": tls_options_annotation,
                "traefik.ingress.kubernetes.io/router.middlewares": middlewares_annotation,
            },
        ),
        spec=k8s.networking.v1.IngressSpecArgs(
            ingress_class_name=ingress_class_name,
            tls=[
                k8s.networking.v1.IngressTLSArgs(
                    hosts=[api_hostname],
                    secret_name=f"docia-{ctx.env}-api-tls",
                )
            ],
            rules=[
                _build_service_rule(
                    hostname=api_hostname,
                    service_name="document-ia-api",
                    service_port=8000,
                )
            ],
        ),
        opts=pulumi.ResourceOptions(
            provider=k8s_provider,
            depends_on=dependencies,
        ),
    )

    return IngressBundle(
        ingress=ingress,
        tls_option=tls_option,
        security_headers_middleware=security_headers_middleware,
    )
