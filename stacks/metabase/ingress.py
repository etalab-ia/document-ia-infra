from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

import pulumi
import pulumi_kubernetes as k8s

from infra_lib import InfraContext
from metabase.config import MetabaseStackConfig
from metabase.network_policies import MetabaseNetworkPoliciesBundle
from metabase.workloads import (
    METABASE_APP_NAME,
    METABASE_PORT,
    OAUTH2_PROXY_APP_NAME,
    OAUTH2_PROXY_PORT,
)

TRAEFIK_API_VERSION = "traefik.io/v1alpha1"
TLS_OPTION_NAME = "docia-tls-options"
SECURITY_HEADERS_MIDDLEWARE_NAME = "docia-security-headers"
STRIP_AUTH_HEADERS_MIDDLEWARE_NAME = "docia-strip-auth-headers"
OAUTH2_FORWARDAUTH_MIDDLEWARE_NAME = "docia-oauth2-forwardauth"

METABASE_INGRESS_NAME = "docia-metabase-ingress"
METABASE_OAUTH2_INGRESS_NAME = "docia-metabase-oauth2-ingress"
METABASE_PUBLIC_INGRESS_NAME = "docia-metabase-public-ingress"

# Routes publiques Metabase exposées sans ForwardAuth lorsque `public_dashboards_enabled=True`.
# Préfixes stricts sans regex `.*` : immunisé contre CVE-2025-54576.
METABASE_PUBLIC_PATHS: tuple[str, ...] = (
    "/public",
    "/api/public",
    "/app/assets",
    "/app/dist",
    "/app/locales",
    "/app/img",
    "/app/fonts",
    "/favicon.ico",
)
METABASE_PUBLIC_EXACT_PATHS: frozenset[str] = frozenset({"/favicon.ico"})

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
class MetabaseIngressBundle:
    """Ressources Traefik v3 Option 1B : TLSOption, Middlewares ForwardAuth et 2/3 Ingresses."""

    tls_option: k8s.apiextensions.CustomResource
    security_headers_middleware: k8s.apiextensions.CustomResource
    strip_auth_headers_middleware: k8s.apiextensions.CustomResource
    oauth2_forwardauth_middleware: k8s.apiextensions.CustomResource
    protected_ingress: k8s.networking.v1.Ingress
    oauth2_ingress: k8s.networking.v1.Ingress
    public_ingress: k8s.networking.v1.Ingress | None


def _build_paths_rule(
    *,
    hostname: str,
    paths: Sequence[str],
    service_name: str,
    service_port: int,
    exact_paths: frozenset[str] = frozenset(),
) -> k8s.networking.v1.IngressRuleArgs:
    return k8s.networking.v1.IngressRuleArgs(
        host=hostname,
        http=k8s.networking.v1.HTTPIngressRuleValueArgs(
            paths=[
                k8s.networking.v1.HTTPIngressPathArgs(
                    path=path,
                    path_type="Exact" if path in exact_paths else "Prefix",
                    backend=k8s.networking.v1.IngressBackendArgs(
                        service=k8s.networking.v1.IngressServiceBackendArgs(
                            name=service_name,
                            port=k8s.networking.v1.ServiceBackendPortArgs(number=service_port),
                        )
                    ),
                )
                for path in paths
            ]
        ),
    )


def create_metabase_ingress(
    ctx: InfraContext,
    cfg: MetabaseStackConfig,
    *,
    namespace: str,
    namespace_resource: k8s.core.v1.Namespace,
    ingress_class_name: pulumi.Output[str],
    cert_manager_issuer_name: pulumi.Output[str],
    metabase_hostname: str,
    metabase_service: k8s.core.v1.Service,
    oauth2_proxy_service: k8s.core.v1.Service,
    network_policies: MetabaseNetworkPoliciesBundle,
    k8s_provider: k8s.Provider,
) -> MetabaseIngressBundle | None:
    """Provisionne TLSOption ANSSI, Middlewares ForwardAuth et les Ingresses Traefik v3."""
    if not cfg.ingress_enabled:
        return None

    labels = ctx.k8s_labels("ingress-metabase")
    crd_opts = pulumi.ResourceOptions(
        provider=k8s_provider,
        depends_on=[namespace_resource],
    )

    # 1. TLSOption ANSSI dans `docia-metabase` (`strictTLSOptions: True` actif sur Traefik)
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

    # 2. En-têtes de sécurité HTTP (SAMEORIGIN pour embeds internes Metabase)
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

    # 2b. Défense en profondeur anti-spoofing d'en-têtes d'authentification sur l'Ingress public
    strip_auth_headers_middleware = k8s.apiextensions.CustomResource(
        ctx.resource_name("traefik-mw", "strip-auth-headers"),
        api_version=TRAEFIK_API_VERSION,
        kind="Middleware",
        metadata=k8s.meta.v1.ObjectMetaArgs(
            name=STRIP_AUTH_HEADERS_MIDDLEWARE_NAME,
            namespace=namespace,
            labels=labels,
        ),
        spec={
            "headers": {
                "customRequestHeaders": {
                    "X-Auth-Request-User": "",
                    "X-Auth-Request-Email": "",
                    "X-Forwarded-User": "",
                    "X-Forwarded-Email": "",
                }
            }
        },
        opts=crd_opts,
    )

    # 3. Middleware ForwardAuth natif Traefik -> oauth2-proxy /
    #    Avec OAUTH2_PROXY_UPSTREAMS=static://202 et OAUTH2_PROXY_SKIP_PROVIDER_BUTTON=true :
    #    retourne 202 si la session cookie ProConnect est valide, sinon 302 direct vers ProConnect
    #    (sans jamais intercepter les 401 applicatifs renvoyés par Metabase).
    oauth2_forwardauth_middleware = k8s.apiextensions.CustomResource(
        ctx.resource_name("traefik-mw", "oauth2-forwardauth"),
        api_version=TRAEFIK_API_VERSION,
        kind="Middleware",
        metadata=k8s.meta.v1.ObjectMetaArgs(
            name=OAUTH2_FORWARDAUTH_MIDDLEWARE_NAME,
            namespace=namespace,
            labels=labels,
        ),
        spec={
            "forwardAuth": {
                "address": (
                    f"http://{OAUTH2_PROXY_APP_NAME}.{namespace}.svc.cluster.local:"
                    f"{OAUTH2_PROXY_PORT}/"
                ),
                "trustForwardHeader": True,
                "authResponseHeaders": [
                    "X-Auth-Request-User",
                    "X-Auth-Request-Email",
                    "Set-Cookie",
                ],
            }
        },
        opts=pulumi.ResourceOptions(
            provider=k8s_provider,
            depends_on=[namespace_resource, oauth2_proxy_service],
        ),
    )

    tls_secret_name = f"docia-{ctx.env}-metabase-tls"
    tls_options_ref = f"{namespace}-{TLS_OPTION_NAME}@kubernetescrd"
    sec_headers_ref = f"{namespace}-{SECURITY_HEADERS_MIDDLEWARE_NAME}@kubernetescrd"
    strip_auth_headers_ref = f"{namespace}-{STRIP_AUTH_HEADERS_MIDDLEWARE_NAME}@kubernetescrd"
    oauth2_forwardauth_ref = f"{namespace}-{OAUTH2_FORWARDAUTH_MIDDLEWARE_NAME}@kubernetescrd"

    protected_middlewares = f"{sec_headers_ref},{oauth2_forwardauth_ref}"
    public_middlewares = f"{sec_headers_ref},{strip_auth_headers_ref}"

    shared_tls = [
        k8s.networking.v1.IngressTLSArgs(
            hosts=[metabase_hostname],
            secret_name=tls_secret_name,
        )
    ]

    common_deps: list[pulumi.Resource] = [
        metabase_service,
        oauth2_proxy_service,
        tls_option,
        security_headers_middleware,
        strip_auth_headers_middleware,
        oauth2_forwardauth_middleware,
    ]
    if network_policies.cert_manager_http01 is not None:
        common_deps.append(network_policies.cert_manager_http01)

    ingress_opts = pulumi.ResourceOptions(
        provider=k8s_provider,
        depends_on=common_deps,
    )

    # 4. Ingress protégé (/) -> metabase:3000 derrière SecurityHeaders + ForwardAuth
    #    Porte l'annotation cert-manager.io/cluster-issuer (un seul contrôleur pour le secret TLS).
    protected_ingress = k8s.networking.v1.Ingress(
        ctx.resource_name("ingress", "metabase"),
        metadata=k8s.meta.v1.ObjectMetaArgs(
            name=METABASE_INGRESS_NAME,
            namespace=namespace,
            labels=labels,
            annotations={
                "cert-manager.io/cluster-issuer": cert_manager_issuer_name,
                "traefik.ingress.kubernetes.io/router.entrypoints": "websecure",
                "traefik.ingress.kubernetes.io/router.tls": "true",
                "traefik.ingress.kubernetes.io/router.tls.options": tls_options_ref,
                "traefik.ingress.kubernetes.io/router.middlewares": protected_middlewares,
            },
        ),
        spec=k8s.networking.v1.IngressSpecArgs(
            ingress_class_name=ingress_class_name,
            tls=shared_tls,
            rules=[
                _build_paths_rule(
                    hostname=metabase_hostname,
                    paths=["/"],
                    service_name=METABASE_APP_NAME,
                    service_port=METABASE_PORT,
                )
            ],
        ),
        opts=ingress_opts,
    )

    # 5. Ingress OAuth2 (/oauth2) -> oauth2-proxy:4180 (SANS ForwardAuth pour éviter la boucle)
    oauth2_ingress = k8s.networking.v1.Ingress(
        ctx.resource_name("ingress", "metabase-oauth2"),
        metadata=k8s.meta.v1.ObjectMetaArgs(
            name=METABASE_OAUTH2_INGRESS_NAME,
            namespace=namespace,
            labels=labels,
            annotations={
                "traefik.ingress.kubernetes.io/router.entrypoints": "websecure",
                "traefik.ingress.kubernetes.io/router.tls": "true",
                "traefik.ingress.kubernetes.io/router.tls.options": tls_options_ref,
                "traefik.ingress.kubernetes.io/router.middlewares": sec_headers_ref,
            },
        ),
        spec=k8s.networking.v1.IngressSpecArgs(
            ingress_class_name=ingress_class_name,
            tls=shared_tls,
            rules=[
                _build_paths_rule(
                    hostname=metabase_hostname,
                    paths=["/oauth2"],
                    service_name=OAUTH2_PROXY_APP_NAME,
                    service_port=OAUTH2_PROXY_PORT,
                )
            ],
        ),
        opts=ingress_opts,
    )

    # 6. Ingress dashboards publics (conditionnel, SANS ForwardAuth, préfixes stricts sans regex)
    public_ingress: k8s.networking.v1.Ingress | None = None
    if cfg.public_dashboards_enabled:
        public_ingress = k8s.networking.v1.Ingress(
            ctx.resource_name("ingress", "metabase-public"),
            metadata=k8s.meta.v1.ObjectMetaArgs(
                name=METABASE_PUBLIC_INGRESS_NAME,
                namespace=namespace,
                labels=labels,
                annotations={
                    "traefik.ingress.kubernetes.io/router.entrypoints": "websecure",
                    "traefik.ingress.kubernetes.io/router.tls": "true",
                    "traefik.ingress.kubernetes.io/router.tls.options": tls_options_ref,
                    "traefik.ingress.kubernetes.io/router.middlewares": public_middlewares,
                },
            ),
            spec=k8s.networking.v1.IngressSpecArgs(
                ingress_class_name=ingress_class_name,
                tls=shared_tls,
                rules=[
                    _build_paths_rule(
                        hostname=metabase_hostname,
                        paths=METABASE_PUBLIC_PATHS,
                        service_name=METABASE_APP_NAME,
                        service_port=METABASE_PORT,
                        exact_paths=METABASE_PUBLIC_EXACT_PATHS,
                    )
                ],
            ),
            opts=ingress_opts,
        )

    return MetabaseIngressBundle(
        tls_option=tls_option,
        security_headers_middleware=security_headers_middleware,
        strip_auth_headers_middleware=strip_auth_headers_middleware,
        oauth2_forwardauth_middleware=oauth2_forwardauth_middleware,
        protected_ingress=protected_ingress,
        oauth2_ingress=oauth2_ingress,
        public_ingress=public_ingress,
    )
