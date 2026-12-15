from __future__ import annotations

from dataclasses import dataclass

import pulumi
import pulumi_kubernetes as k8s

from evals.config import EvalsStackConfig
from evals.network_policies import EvalsNetworkPoliciesBundle
from evals.workloads import EVALS_APP_NAME, EVALS_PORT
from infra_lib import InfraContext

TRAEFIK_API_VERSION = "traefik.io/v1alpha1"
TLS_OPTION_NAME = "docia-tls-options"
SECURITY_HEADERS_MIDDLEWARE_NAME = "docia-security-headers"
EVALS_INGRESS_NAME = "docia-evals-ingress"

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
class EvalsIngressBundle:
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


def create_evals_ingress(
    ctx: InfraContext,
    cfg: EvalsStackConfig,
    *,
    namespace: str,
    namespace_resource: k8s.core.v1.Namespace,
    ingress_class_name: pulumi.Output[str],
    cert_manager_issuer_name: pulumi.Output[str],
    console_hostname: str,
    evals_service: k8s.core.v1.Service,
    network_policies: EvalsNetworkPoliciesBundle,
    k8s_provider: k8s.Provider,
) -> EvalsIngressBundle | None:
    """Provisionne `TLSOption` (ANSSI), `Middleware` (`SAMEORIGIN`) et l'Ingress Traefik."""
    if not cfg.ingress_enabled:
        return None

    labels = ctx.k8s_labels("ingress-evals")
    crd_opts = pulumi.ResourceOptions(
        provider=k8s_provider,
        depends_on=[namespace_resource],
    )

    # Créés dans le même namespace (`docia-evals`) car `strictTLSOptions: True` est actif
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

    # `customFrameOptionsValue: "SAMEORIGIN"` (au lieu de `frameDeny: true`) pour autoriser
    # l'aperçu PDF interne servi par Streamlit depuis le même domaine.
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
                "customFrameOptionsValue": "SAMEORIGIN",
                "contentSecurityPolicy": "frame-ancestors 'self'",
                "permissionsPolicy": "camera=(), microphone=(), geolocation=()",
                "referrerPolicy": "strict-origin-when-cross-origin",
            }
        },
        opts=crd_opts,
    )

    tls_options_annotation = f"{namespace}-{TLS_OPTION_NAME}@kubernetescrd"
    middlewares_annotation = f"{namespace}-{SECURITY_HEADERS_MIDDLEWARE_NAME}@kubernetescrd"

    dependencies: list[pulumi.Resource] = [
        evals_service,
        tls_option,
        security_headers_middleware,
    ]
    if network_policies.cert_manager_http01 is not None:
        dependencies.append(network_policies.cert_manager_http01)

    ingress = k8s.networking.v1.Ingress(
        ctx.resource_name("ingress", "evals"),
        metadata=k8s.meta.v1.ObjectMetaArgs(
            name=EVALS_INGRESS_NAME,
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
                    hosts=[console_hostname],
                    secret_name=f"docia-{ctx.env}-evals-tls",
                )
            ],
            rules=[
                _build_service_rule(
                    hostname=console_hostname,
                    service_name=EVALS_APP_NAME,
                    service_port=EVALS_PORT,
                )
            ],
        ),
        opts=pulumi.ResourceOptions(
            provider=k8s_provider,
            depends_on=dependencies,
        ),
    )

    return EvalsIngressBundle(
        ingress=ingress,
        tls_option=tls_option,
        security_headers_middleware=security_headers_middleware,
    )
