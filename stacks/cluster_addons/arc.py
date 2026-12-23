from __future__ import annotations

import ipaddress
import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any, TypeIs

import pulumi
import pulumi_kubernetes as k8s

from cluster_addons.network_policies import (
    PRIVATE_EGRESS_EXCEPT_CIDRS as PRIVATE_EGRESS_EXCEPT_CIDRS,
)
from cluster_addons.network_policies import (
    SystemNamespaceNetPolBundle,
    create_arc_systems_network_policies,
)
from infra_lib import (
    CILIUM_API_VERSION,
    KAPSULE_APISERVER_PORT,
    PSA_RESTRICTED_LABELS,
    InfraContext,
    build_cilium_dns_proxy_egress_rule,
    build_cilium_fqdn_https_egress_rule,
    extract_kapsule_apiserver_hostname,
    validate_fqdn_match_name,
)

_ARC_CONTROLLER_CHART = (
    "oci://ghcr.io/actions/actions-runner-controller-charts/gha-runner-scale-set-controller"
)
_ARC_SCALE_SET_CHART = "oci://ghcr.io/actions/actions-runner-controller-charts/gha-runner-scale-set"

DEFAULT_ARC_CHART_VERSION = "0.15.1"
DEFAULT_ARC_RUNNER_IMAGE = (
    "ghcr.io/actions/actions-runner:2.338.2"
    "@sha256:6d0b2d80d80f143f77dcb676e50920100bbb547e39e883454d57f45ab8c31300"
)
DEFAULT_ARC_GITHUB_CONFIG_URL = "https://github.com/etalab-ia/document-ia-infra"
DEFAULT_ARC_MIN_RUNNERS = 0
DEFAULT_ARC_MAX_RUNNERS = 2
_MAX_ARC_RUNNERS_CAP = 5

_ARC_SYSTEMS_NAMESPACE = "arc-systems"
_ARC_RUNNERS_NAMESPACE = "arc-runners"
_ARC_CONTROLLER_SA_NAME = "arc-controller"
_ARC_GITHUB_APP_SECRET_NAME = "arc-github-app-secret"
_HELM_TIMEOUT_SECONDS = 600

ARC_K8S_APISERVER_CNP_NAME = "cnp-arc-runners-k8s-apiserver"
ARC_HTTPS_EGRESS_CNP_NAME = "cnp-arc-https-egress"

# Allowlist FQDN stricte autorisée en egress HTTPS `:443` pour les runners ARC éphémères.
ARC_HTTPS_EGRESS_MATCH_NAMES: tuple[str, ...] = (
    # GitHub & Actions Runtime
    "github.com",
    "api.github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
    "raw.githubusercontent.com",
    "codeload.github.com",
    "ghcr.io",
    "pkg-containers.githubusercontent.com",
    "uploads.github.com",
    # Scaleway API, S3 State, Cockpit, Registry
    "api.scaleway.com",
    "s3.fr-par.scw.cloud",
    "rg.fr-par.scw.cloud",
    # Python / uv / PyPI
    "pypi.org",
    "files.pythonhosted.org",
    "astral.sh",
    "releases.astral.sh",
    # Pulumi CLI & Plugins
    "get.pulumi.com",
    "api.pulumi.com",
    "releases.pulumi.com",
    # Helm Charts (cluster_addons)
    "traefik.github.io",
    "charts.jetstack.io",
    "kedacore.github.io",
    "grafana.github.io",
)

ARC_HTTPS_EGRESS_MATCH_PATTERNS: tuple[str, ...] = (
    # GitHub & Actions Runtime
    "*.actions.githubusercontent.com",
    "*.blob.core.windows.net",
    # Scaleway S3 & Cockpit
    "*.s3.fr-par.scw.cloud",
    "*.cockpit.fr-par.scw.cloud",
)

_PLACEHOLDER_DIGEST = "0" * 64

_RFC1918_NETWORKS: tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
)

_HELM_VERSION_RE = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)(?:-[0-9A-Za-z.-]+)?$")
_RUNNER_IMAGE_RE = re.compile(
    r"^ghcr\.io/actions/actions-runner:[0-9]+\.[0-9]+\.[0-9]+@sha256:([0-9a-f]{64})$"
)
_GITHUB_CONFIG_URL_RE = re.compile(r"^https://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)$")
_DNS_RFC1123_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?$")
_POSITIVE_INT_ID_RE = re.compile(r"^[1-9][0-9]{0,19}$")

_PEM_DASHES = "-" * 5
_PEM_MARKERS: tuple[tuple[str, str], ...] = (
    (
        f"{_PEM_DASHES}BEGIN RSA PRIVATE KEY{_PEM_DASHES}",
        f"{_PEM_DASHES}END RSA PRIVATE KEY{_PEM_DASHES}",
    ),
    (
        f"{_PEM_DASHES}BEGIN PRIVATE KEY{_PEM_DASHES}",
        f"{_PEM_DASHES}END PRIVATE KEY{_PEM_DASHES}",
    ),
)


@dataclass(frozen=True, slots=True)
class ArcConfig:
    """Configuration du contrôleur GitHub Actions Runner Controller (ARC) scale-to-zero."""

    enabled: bool = False
    controller_chart_version: str = DEFAULT_ARC_CHART_VERSION
    scale_set_chart_version: str = DEFAULT_ARC_CHART_VERSION
    runner_image: str = DEFAULT_ARC_RUNNER_IMAGE
    github_config_url: str = DEFAULT_ARC_GITHUB_CONFIG_URL
    runner_scale_set_name: str | None = None
    min_runners: int = DEFAULT_ARC_MIN_RUNNERS
    max_runners: int = DEFAULT_ARC_MAX_RUNNERS
    analytics_subnet_cidr: str | None = None
    github_app_id: str | None = None
    github_app_installation_id: str | None = None
    github_app_private_key: pulumi.Output[str] | None = field(default=None, repr=False)
    arc_extra_egress_fqdns: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class ArcNetworkPoliciesBundle:
    """Ensemble des `NetworkPolicy` et `CiliumNetworkPolicy` créées dans `arc-runners`."""

    default_deny_all: k8s.networking.v1.NetworkPolicy
    allow_coredns_egress: k8s.networking.v1.NetworkPolicy
    arc_runners: k8s.networking.v1.NetworkPolicy
    k8s_apiserver_fqdn: k8s.apiextensions.CustomResource
    https_egress_fqdn: k8s.apiextensions.CustomResource

    def all_policies(
        self,
    ) -> list[k8s.networking.v1.NetworkPolicy | k8s.apiextensions.CustomResource]:
        return [
            self.default_deny_all,
            self.allow_coredns_egress,
            self.arc_runners,
            self.k8s_apiserver_fqdn,
            self.https_egress_fqdn,
        ]


@dataclass(frozen=True, slots=True)
class ArcResourcesBundle:
    """Ensemble des ressources Pulumi provisionnées pour ARC dans `stacks/cluster_addons`."""

    systems_namespace: k8s.core.v1.Namespace
    runners_namespace: k8s.core.v1.Namespace
    github_app_secret: k8s.core.v1.Secret
    controller_release: k8s.helm.v3.Release
    scale_set_release: k8s.helm.v3.Release
    network_policies: ArcNetworkPoliciesBundle
    systems_network_policies: SystemNamespaceNetPolBundle
    runner_scale_set_name: str


def _is_strict_int(value: object) -> TypeIs[int]:
    """Retourne True uniquement pour les vrais entiers (exclut les booléens)."""
    return isinstance(value, int) and not isinstance(value, bool)


def _validate_helm_version(version: str, chart_name: str) -> None:
    """Valide qu'une version de chart Helm OCI est pinnée en SemVer (jamais 'latest' ni vide)."""
    if not isinstance(version, str) or not _HELM_VERSION_RE.fullmatch(version.strip()):
        raise ValueError(
            f"Version Helm ARC invalide pour {chart_name!r} : {version!r} "
            "(attendu : version SemVer explicite pinnée, ex. '0.15.1')."
        )


def _validate_analytics_subnet_cidr(raw_cidr: object, *, env: str) -> str:
    """Valide `arc_analytics_subnet_cidr` (RFC 1918 strict, autorisé uniquement en `prod`)."""
    if env != "prod":
        raise ValueError(
            "Garde-fou environnement : arc_analytics_subnet_cidr est uniquement autorisé en "
            f"'prod' (rejeté en {env!r} : seul le déploiement 'prod' exécute "
            "postgres_analytics)."
        )
    if not isinstance(raw_cidr, str) or not raw_cidr.strip() or "/" not in raw_cidr:
        raise ValueError(
            f"arc_analytics_subnet_cidr invalide : {raw_cidr!r} "
            "(attendu : CIDR IPv4 RFC 1918 strict, ex. '172.16.0.0/24')."
        )
    try:
        network = ipaddress.IPv4Network(raw_cidr.strip(), strict=True)
    except (ipaddress.AddressValueError, ipaddress.NetmaskValueError, ValueError) as exc:
        raise ValueError(
            f"arc_analytics_subnet_cidr invalide : {raw_cidr!r} "
            "(attendu : CIDR IPv4 RFC 1918 strict sans bits d'hôte)."
        ) from exc
    if not any(network.subnet_of(rfc1918) for rfc1918 in _RFC1918_NETWORKS):
        raise ValueError(
            f"arc_analytics_subnet_cidr doit appartenir à une plage RFC 1918 : {network}."
        )
    return str(network)


def _validate_pem_private_key(raw_pem: object) -> str:
    """Valide une clé privée PEM (PKCS#1 ou PKCS#8) sans jamais exposer sa valeur."""
    if not isinstance(raw_pem, str):
        raise ValueError(
            "arc_github_app_private_key invalide : clé privée PEM requise (valeur masquée)."
        )
    normalized = raw_pem.replace("\r\n", "\n").strip()
    if not normalized:
        raise ValueError(
            "arc_github_app_private_key invalide : clé privée PEM vide (valeur masquée)."
        )
    lines = [line.strip() for line in normalized.splitlines() if line.strip()]
    if len(lines) < 3:
        raise ValueError(
            "arc_github_app_private_key invalide : en-tête, corps et pied PEM requis "
            "(PKCS#1 ou PKCS#8, valeur masquée)."
        )
    header, footer = lines[0], lines[-1]
    body_lines = lines[1:-1]
    if (header, footer) not in _PEM_MARKERS:
        raise ValueError(
            "arc_github_app_private_key invalide : format PEM attendu PKCS#1 "
            "(RSA PRIVATE KEY) ou PKCS#8 (PRIVATE KEY) avec correspondance exacte "
            "en-tête/pied (valeur masquée)."
        )
    if any(line.startswith("-----") for line in body_lines) or not "".join(body_lines):
        raise ValueError(
            "arc_github_app_private_key invalide : corps PEM vide ou malformé (valeur masquée)."
        )
    return f"{normalized}\n"


def _validate_arc_extra_egress_fqdns(raw_fqdns: object) -> tuple[str, ...]:
    """Valide et normalise `arc_extra_egress_fqdns` (liste de FQDNs stricts sans wildcards)."""
    if isinstance(raw_fqdns, (str, bytes)) or not isinstance(raw_fqdns, Sequence):
        raise ValueError("arc_extra_egress_fqdns doit être une liste de FQDNs stricts (list[str]).")
    normalized: list[str] = []
    for idx, entry in enumerate(raw_fqdns):
        if not isinstance(entry, str):
            raise ValueError(
                f"arc_extra_egress_fqdns[{idx}] invalide : chaîne FQDN attendue (reçu : {entry!r})."
            )
        normalized.append(validate_fqdn_match_name(entry, f"arc_extra_egress_fqdns[{idx}]"))
    return tuple(dict.fromkeys(normalized))


def load_arc_config(config: pulumi.Config) -> ArcConfig:
    """Charge la configuration ARC typée depuis `pulumi.Config`."""
    raw_enabled = config.get_bool("arc_enabled")
    enabled = False if raw_enabled is None else raw_enabled

    raw_controller_ver = config.get("arc_controller_chart_version")
    controller_chart_version = (
        DEFAULT_ARC_CHART_VERSION if raw_controller_ver is None else raw_controller_ver.strip()
    )

    raw_scale_set_ver = config.get("arc_scale_set_chart_version")
    scale_set_chart_version = (
        DEFAULT_ARC_CHART_VERSION if raw_scale_set_ver is None else raw_scale_set_ver.strip()
    )

    raw_runner_image = config.get("arc_runner_image")
    runner_image = (
        DEFAULT_ARC_RUNNER_IMAGE if raw_runner_image is None else raw_runner_image.strip()
    )

    raw_github_url = config.get("arc_github_config_url")
    github_config_url = (
        DEFAULT_ARC_GITHUB_CONFIG_URL if raw_github_url is None else raw_github_url.strip()
    )

    raw_scale_set_name = config.get("arc_runner_scale_set_name")
    runner_scale_set_name = None if raw_scale_set_name is None else raw_scale_set_name.strip()

    raw_min_runners = config.get_int("arc_min_runners")
    min_runners = DEFAULT_ARC_MIN_RUNNERS if raw_min_runners is None else raw_min_runners

    raw_max_runners = config.get_int("arc_max_runners")
    max_runners = DEFAULT_ARC_MAX_RUNNERS if raw_max_runners is None else raw_max_runners

    raw_analytics_cidr = config.get("arc_analytics_subnet_cidr")
    analytics_subnet_cidr = None if raw_analytics_cidr is None else raw_analytics_cidr.strip()

    raw_app_id = config.get("arc_github_app_id")
    github_app_id = None if raw_app_id is None else raw_app_id.strip()

    raw_installation_id = config.get("arc_github_app_installation_id")
    github_app_installation_id = (
        None if raw_installation_id is None else raw_installation_id.strip()
    )

    github_app_private_key = config.get_secret("arc_github_app_private_key")

    raw_extra_fqdns = config.get_object("arc_extra_egress_fqdns")
    arc_extra_egress_fqdns = _validate_arc_extra_egress_fqdns(
        () if raw_extra_fqdns is None else raw_extra_fqdns
    )

    return ArcConfig(
        enabled=enabled,
        controller_chart_version=controller_chart_version,
        scale_set_chart_version=scale_set_chart_version,
        runner_image=runner_image,
        github_config_url=github_config_url,
        runner_scale_set_name=runner_scale_set_name,
        min_runners=min_runners,
        max_runners=max_runners,
        analytics_subnet_cidr=analytics_subnet_cidr,
        github_app_id=github_app_id,
        github_app_installation_id=github_app_installation_id,
        github_app_private_key=github_app_private_key,
        arc_extra_egress_fqdns=arc_extra_egress_fqdns,
    )


def validate_arc_config(ctx: InfraContext, cfg: ArcConfig) -> str | None:
    """Valide les garde-fous plan-time fail-closed d'ARC.

    Les paramètres statiques sont validés systématiquement, même lorsque `cfg.enabled=False`.
    Les identifiants GitHub App ne sont exigés et validés que lorsque `cfg.enabled=True`.

    Retourne le nom résolu du RunnerScaleSet lorsque `cfg.enabled=True`, sinon `None`.
    """
    if not isinstance(cfg.enabled, bool):
        raise ValueError(f"arc_enabled doit être un booléen (reçu : {cfg.enabled!r}).")

    _validate_helm_version(cfg.controller_chart_version, "gha-runner-scale-set-controller")
    _validate_helm_version(cfg.scale_set_chart_version, "gha-runner-scale-set")

    if not isinstance(cfg.runner_image, str):
        raise ValueError(
            f"arc_runner_image invalide : {cfg.runner_image!r} "
            "(attendu : ghcr.io/actions/actions-runner:<semver>@sha256:<digest>)."
        )
    image_match = _RUNNER_IMAGE_RE.fullmatch(cfg.runner_image.strip())
    if image_match is None or image_match.group(1) == _PLACEHOLDER_DIGEST:
        raise ValueError(
            f"arc_runner_image invalide : {cfg.runner_image!r} "
            "(attendu : image officielle ghcr.io/actions/actions-runner:<semver> "
            "pinnée par digest @sha256 non nul)."
        )

    if not isinstance(cfg.github_config_url, str):
        raise ValueError(
            f"arc_github_config_url invalide : {cfg.github_config_url!r} "
            "(attendu : URL HTTPS GitHub 'https://github.com/<owner>/<repo>')."
        )
    github_url_match = _GITHUB_CONFIG_URL_RE.fullmatch(cfg.github_config_url.strip())
    if github_url_match is None or any(
        segment in {".", ".."} for segment in github_url_match.groups()
    ):
        raise ValueError(
            f"arc_github_config_url invalide : {cfg.github_config_url!r} "
            "(attendu : URL HTTPS GitHub 'https://github.com/<owner>/<repo>')."
        )

    if (
        not _is_strict_int(cfg.min_runners)
        or not _is_strict_int(cfg.max_runners)
        or cfg.min_runners < 0
        or cfg.max_runners < 1
        or cfg.min_runners > cfg.max_runners
        or cfg.max_runners > _MAX_ARC_RUNNERS_CAP
    ):
        raise ValueError(
            "Bornes runners ARC invalides : attendu "
            f"0 <= arc_min_runners <= arc_max_runners <= {_MAX_ARC_RUNNERS_CAP} "
            f"et arc_max_runners >= 1 (reçu : min={cfg.min_runners!r}, max={cfg.max_runners!r})."
        )

    if cfg.analytics_subnet_cidr is not None:
        _validate_analytics_subnet_cidr(cfg.analytics_subnet_cidr, env=ctx.env)

    _validate_arc_extra_egress_fqdns(cfg.arc_extra_egress_fqdns)

    normalized_scale_set_name: str | None = None
    if cfg.runner_scale_set_name is not None:
        if not isinstance(cfg.runner_scale_set_name, str) or not _DNS_RFC1123_RE.fullmatch(
            cfg.runner_scale_set_name.strip()
        ):
            raise ValueError(
                f"arc_runner_scale_set_name invalide : {cfg.runner_scale_set_name!r} "
                "(attendu : label DNS RFC 1123 minuscule [a-z0-9-], 1 à 32 caractères)."
            )
        normalized_scale_set_name = cfg.runner_scale_set_name.strip()

    if not cfg.enabled:
        return None

    resolved_scale_set_name = (
        normalized_scale_set_name
        if normalized_scale_set_name is not None
        else f"docia-arc-{ctx.env}"
    )
    if not _DNS_RFC1123_RE.fullmatch(resolved_scale_set_name):
        raise ValueError(
            f"Nom de RunnerScaleSet résolu invalide : {resolved_scale_set_name!r} "
            "(attendu : label DNS RFC 1123 minuscule [a-z0-9-], 1 à 32 caractères)."
        )

    if not isinstance(cfg.github_app_id, str) or not _POSITIVE_INT_ID_RE.fullmatch(
        cfg.github_app_id.strip()
    ):
        raise ValueError(
            "arc_github_app_id requis et doit être un entier positif lorsque arc_enabled=True "
            f"(reçu : {cfg.github_app_id!r})."
        )

    if not isinstance(cfg.github_app_installation_id, str) or not _POSITIVE_INT_ID_RE.fullmatch(
        cfg.github_app_installation_id.strip()
    ):
        raise ValueError(
            "arc_github_app_installation_id requis et doit être un entier positif lorsque "
            f"arc_enabled=True (reçu : {cfg.github_app_installation_id!r})."
        )

    if cfg.github_app_private_key is None:
        raise ValueError(
            "arc_github_app_private_key (secret Pulumi) est requis lorsque arc_enabled=True."
        )

    return resolved_scale_set_name


def _build_arc_controller_values() -> dict[str, Any]:
    """Construit les values Helm du contrôleur ARC (`api-system`, non-root, RO rootfs)."""
    return {
        "replicaCount": 1,
        "serviceAccount": {
            "create": True,
            "name": _ARC_CONTROLLER_SA_NAME,
        },
        "nodeSelector": {"workload": "api-system"},
        "flags": {
            "logLevel": "info",
            "logFormat": "json",
            "watchSingleNamespace": _ARC_RUNNERS_NAMESPACE,
        },
        "podSecurityContext": {
            "runAsNonRoot": True,
            "seccompProfile": {"type": "RuntimeDefault"},
        },
        "securityContext": {
            "allowPrivilegeEscalation": False,
            "readOnlyRootFilesystem": True,
            "capabilities": {"drop": ["ALL"]},
        },
        "resources": {
            "requests": {"cpu": "50m", "memory": "64Mi"},
            "limits": {"cpu": "250m", "memory": "256Mi"},
        },
    }


def _build_arc_scale_set_values(
    cfg: ArcConfig,
    runner_scale_set_name: str,
) -> dict[str, Any]:
    """Construit les values Helm du RunnerScaleSet ARC (0 secret, 0 DinD, hardening D7)."""
    return {
        "githubConfigUrl": cfg.github_config_url.strip(),
        "githubConfigSecret": _ARC_GITHUB_APP_SECRET_NAME,
        "runnerScaleSetName": runner_scale_set_name,
        "minRunners": cfg.min_runners,
        "maxRunners": cfg.max_runners,
        "controllerServiceAccount": {
            "namespace": _ARC_SYSTEMS_NAMESPACE,
            "name": _ARC_CONTROLLER_SA_NAME,
        },
        "listenerTemplate": {
            "spec": {
                "nodeSelector": {"workload": "api-system"},
                "securityContext": {
                    "runAsNonRoot": True,
                    "seccompProfile": {"type": "RuntimeDefault"},
                },
                "containers": [
                    {
                        "name": "listener",
                        "securityContext": {
                            "allowPrivilegeEscalation": False,
                            "readOnlyRootFilesystem": True,
                            "capabilities": {"drop": ["ALL"]},
                        },
                        "resources": {
                            "requests": {"cpu": "25m", "memory": "32Mi"},
                            "limits": {"cpu": "100m", "memory": "128Mi"},
                        },
                    }
                ],
            }
        },
        "template": {
            "spec": {
                "automountServiceAccountToken": False,
                "nodeSelector": {"workload": "worker"},
                "tolerations": [
                    {
                        "key": "workload",
                        "operator": "Equal",
                        "value": "worker",
                        "effect": "NoSchedule",
                    }
                ],
                "securityContext": {
                    "runAsNonRoot": True,
                    "runAsUser": 1001,
                    "runAsGroup": 1001,
                    "fsGroup": 1001,
                    "seccompProfile": {"type": "RuntimeDefault"},
                },
                "containers": [
                    {
                        "name": "runner",
                        "image": cfg.runner_image.strip(),
                        "command": ["/home/runner/run.sh"],
                        "securityContext": {
                            "allowPrivilegeEscalation": False,
                            "capabilities": {"drop": ["ALL"]},
                        },
                        "resources": {
                            "requests": {"cpu": "250m", "memory": "512Mi"},
                            "limits": {"cpu": "1000m", "memory": "2Gi"},
                        },
                    }
                ],
            }
        },
    }


def _create_arc_network_policies(
    ctx: InfraContext,
    *,
    runners_namespace: k8s.core.v1.Namespace,
    private_subnet_cidr: pulumi.Output[str],
    apiserver_url: pulumi.Output[str],
    analytics_subnet_cidr: str | None,
    extra_egress_fqdns: tuple[str, ...],
    k8s_provider: k8s.Provider,
) -> ArcNetworkPoliciesBundle:
    """Provisionne les 3 NetPols K8s + 2 CNPs (`:6443` et `:443`) dans `arc-runners`."""
    netpol_opts = ctx.protect_options(
        opts=pulumi.ResourceOptions(
            provider=k8s_provider,
            depends_on=[runners_namespace],
        )
    )

    default_deny_all = k8s.networking.v1.NetworkPolicy(
        ctx.resource_name("netpol", "arc-default-deny"),
        metadata=k8s.meta.v1.ObjectMetaArgs(
            name="default-deny-all",
            namespace=_ARC_RUNNERS_NAMESPACE,
            labels=ctx.k8s_labels("arc-runners"),
        ),
        spec=k8s.networking.v1.NetworkPolicySpecArgs(
            pod_selector=k8s.meta.v1.LabelSelectorArgs(),
            policy_types=["Ingress", "Egress"],
        ),
        opts=netpol_opts,
    )

    allow_coredns_egress = k8s.networking.v1.NetworkPolicy(
        ctx.resource_name("netpol", "arc-coredns"),
        metadata=k8s.meta.v1.ObjectMetaArgs(
            name="allow-coredns-egress",
            namespace=_ARC_RUNNERS_NAMESPACE,
            labels=ctx.k8s_labels("arc-runners"),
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
        opts=netpol_opts,
    )

    egress_rules: list[k8s.networking.v1.NetworkPolicyEgressRuleArgs] = [
        # 1. PostgreSQL privé de l'environnement courant (pg-main :5432)
        k8s.networking.v1.NetworkPolicyEgressRuleArgs(
            to=[
                k8s.networking.v1.NetworkPolicyPeerArgs(
                    ip_block=k8s.networking.v1.IPBlockArgs(cidr=private_subnet_cidr)
                )
            ],
            ports=[k8s.networking.v1.NetworkPolicyPortArgs(protocol="TCP", port=5432)],
        ),
    ]
    if analytics_subnet_cidr is not None:
        # 2. PostgreSQL analytics (prod uniquement : pg-analytics :5432)
        egress_rules.append(
            k8s.networking.v1.NetworkPolicyEgressRuleArgs(
                to=[
                    k8s.networking.v1.NetworkPolicyPeerArgs(
                        ip_block=k8s.networking.v1.IPBlockArgs(cidr=analytics_subnet_cidr)
                    )
                ],
                ports=[k8s.networking.v1.NetworkPolicyPortArgs(protocol="TCP", port=5432)],
            )
        )

    arc_runners = k8s.networking.v1.NetworkPolicy(
        ctx.resource_name("netpol", "arc-runners"),
        metadata=k8s.meta.v1.ObjectMetaArgs(
            name="netpol-arc-runners",
            namespace=_ARC_RUNNERS_NAMESPACE,
            labels=ctx.k8s_labels("arc-runners"),
        ),
        spec=k8s.networking.v1.NetworkPolicySpecArgs(
            pod_selector=k8s.meta.v1.LabelSelectorArgs(),
            policy_types=["Ingress", "Egress"],
            ingress=[],
            egress=egress_rules,
        ),
        opts=netpol_opts,
    )

    # 4. CiliumNetworkPolicy FQDN : Egress TCP :6443 strictement limité au FQDN de l'API Server
    # Kapsule du cluster (SEC-04), avec règle proxy DNS kube-dns (matchPattern "*") requise
    # par Cilium pour peupler son cache FQDN.
    apiserver_hostname = apiserver_url.apply(extract_kapsule_apiserver_hostname)
    k8s_apiserver_fqdn = k8s.apiextensions.CustomResource(
        ctx.resource_name("cnp", "arc-k8s-apiserver"),
        api_version=CILIUM_API_VERSION,
        kind="CiliumNetworkPolicy",
        metadata=k8s.meta.v1.ObjectMetaArgs(
            name=ARC_K8S_APISERVER_CNP_NAME,
            namespace=_ARC_RUNNERS_NAMESPACE,
            labels=ctx.k8s_labels("arc-runners"),
        ),
        spec=apiserver_hostname.apply(
            lambda host: {
                "endpointSelector": {},
                "egress": [
                    build_cilium_dns_proxy_egress_rule(),
                    {
                        "toFQDNs": [{"matchName": host}],
                        "toPorts": [
                            {
                                "ports": [{"port": str(KAPSULE_APISERVER_PORT), "protocol": "TCP"}],
                            }
                        ],
                    },
                ],
            }
        ),
        opts=netpol_opts,
    )

    # 5. CiliumNetworkPolicy FQDN : Egress HTTPS :443 strictement limité à l'allowlist ARC
    # (GitHub, Scaleway, PyPI/uv, Pulumi, Helm repos) + FQDNs supplémentaires configurés.
    https_egress_fqdn = k8s.apiextensions.CustomResource(
        ctx.resource_name("cnp", "arc-https-egress"),
        api_version=CILIUM_API_VERSION,
        kind="CiliumNetworkPolicy",
        metadata=k8s.meta.v1.ObjectMetaArgs(
            name=ARC_HTTPS_EGRESS_CNP_NAME,
            namespace=_ARC_RUNNERS_NAMESPACE,
            labels=ctx.k8s_labels("arc-runners"),
        ),
        spec={
            "endpointSelector": {},
            "egress": [
                build_cilium_dns_proxy_egress_rule(),
                build_cilium_fqdn_https_egress_rule(
                    match_names=(*ARC_HTTPS_EGRESS_MATCH_NAMES, *extra_egress_fqdns),
                    match_patterns=ARC_HTTPS_EGRESS_MATCH_PATTERNS,
                ),
            ],
        },
        opts=netpol_opts,
    )

    return ArcNetworkPoliciesBundle(
        default_deny_all=default_deny_all,
        allow_coredns_egress=allow_coredns_egress,
        arc_runners=arc_runners,
        k8s_apiserver_fqdn=k8s_apiserver_fqdn,
        https_egress_fqdn=https_egress_fqdn,
    )


def create_arc_resources(
    ctx: InfraContext,
    cfg: ArcConfig,
    *,
    private_subnet_cidr: pulumi.Output[str],
    apiserver_url: pulumi.Output[str],
    k8s_provider: k8s.Provider,
) -> ArcResourcesBundle:
    """Provisionne le contrôleur ARC, le RunnerScaleSet éphémère, le Secret et les NetPols."""
    runner_scale_set_name = validate_arc_config(ctx, cfg)
    if (
        not cfg.enabled
        or runner_scale_set_name is None
        or cfg.github_app_id is None
        or cfg.github_app_installation_id is None
        or cfg.github_app_private_key is None
    ):
        raise ValueError(
            "create_arc_resources requiert arc_enabled=True et des identifiants GitHub App valides."
        )

    normalized_analytics_cidr = (
        _validate_analytics_subnet_cidr(cfg.analytics_subnet_cidr, env=ctx.env)
        if cfg.analytics_subnet_cidr is not None
        else None
    )
    normalized_extra_fqdns = _validate_arc_extra_egress_fqdns(cfg.arc_extra_egress_fqdns)

    # 1. Namespaces dédiés `arc-systems` (controller/listener) et `arc-runners` (pods éphémères)
    systems_namespace = k8s.core.v1.Namespace(
        ctx.resource_name("ns", _ARC_SYSTEMS_NAMESPACE),
        metadata=k8s.meta.v1.ObjectMetaArgs(
            name=_ARC_SYSTEMS_NAMESPACE,
            labels={
                **ctx.k8s_labels("arc-systems"),
                **PSA_RESTRICTED_LABELS,
            },
        ),
        opts=ctx.protect_options(opts=pulumi.ResourceOptions(provider=k8s_provider)),
    )
    runners_namespace = k8s.core.v1.Namespace(
        ctx.resource_name("ns", _ARC_RUNNERS_NAMESPACE),
        metadata=k8s.meta.v1.ObjectMetaArgs(
            name=_ARC_RUNNERS_NAMESPACE,
            labels={
                **ctx.k8s_labels("arc-runners"),
                **PSA_RESTRICTED_LABELS,
            },
        ),
        opts=ctx.protect_options(opts=pulumi.ResourceOptions(provider=k8s_provider)),
    )

    # 2. Secret GitHub App chiffré (rotation libre `protect=False`, jamais dans Helm values)
    validated_private_key = pulumi.Output.secret(
        cfg.github_app_private_key.apply(_validate_pem_private_key)
    )
    github_app_secret = k8s.core.v1.Secret(
        ctx.resource_name("arc-github-app-secret"),
        metadata=k8s.meta.v1.ObjectMetaArgs(
            name=_ARC_GITHUB_APP_SECRET_NAME,
            namespace=_ARC_RUNNERS_NAMESPACE,
            labels=ctx.k8s_labels("arc-runners"),
        ),
        type="Opaque",
        string_data=pulumi.Output.secret(
            {
                "github_app_id": cfg.github_app_id.strip(),
                "github_app_installation_id": cfg.github_app_installation_id.strip(),
                "github_app_private_key": validated_private_key,
            }
        ),
        opts=ctx.protect_options(
            protect=False,
            opts=pulumi.ResourceOptions(
                provider=k8s_provider,
                depends_on=[runners_namespace],
            ),
        ),
    )

    # 3. NetworkPolicies + CiliumNetworkPolicy dans `arc-runners` et `arc-systems`
    network_policies = _create_arc_network_policies(
        ctx,
        runners_namespace=runners_namespace,
        private_subnet_cidr=private_subnet_cidr,
        apiserver_url=apiserver_url,
        analytics_subnet_cidr=normalized_analytics_cidr,
        extra_egress_fqdns=normalized_extra_fqdns,
        k8s_provider=k8s_provider,
    )
    systems_network_policies = create_arc_systems_network_policies(
        ctx,
        systems_namespace=systems_namespace,
        k8s_provider=k8s_provider,
    )

    # 4. Release Helm OCI : gha-runner-scale-set-controller dans `arc-systems`
    controller_release = k8s.helm.v3.Release(
        ctx.resource_name("arc-controller"),
        name="arc-controller",
        chart=_ARC_CONTROLLER_CHART,
        version=cfg.controller_chart_version.strip(),
        namespace=_ARC_SYSTEMS_NAMESPACE,
        create_namespace=False,
        atomic=True,
        cleanup_on_fail=True,
        timeout=_HELM_TIMEOUT_SECONDS,
        values=_build_arc_controller_values(),
        opts=ctx.protect_options(
            opts=pulumi.ResourceOptions(
                provider=k8s_provider,
                depends_on=[
                    systems_namespace,
                    runners_namespace,
                    *systems_network_policies.all_policies(),
                ],
            )
        ),
    )

    # 5. Release Helm OCI : gha-runner-scale-set dans `arc-runners`
    scale_set_release = k8s.helm.v3.Release(
        ctx.resource_name("arc-scale-set"),
        name=runner_scale_set_name,
        chart=_ARC_SCALE_SET_CHART,
        version=cfg.scale_set_chart_version.strip(),
        namespace=_ARC_RUNNERS_NAMESPACE,
        create_namespace=False,
        atomic=True,
        cleanup_on_fail=True,
        timeout=_HELM_TIMEOUT_SECONDS,
        values=_build_arc_scale_set_values(cfg, runner_scale_set_name),
        opts=ctx.protect_options(
            opts=pulumi.ResourceOptions(
                provider=k8s_provider,
                depends_on=[
                    runners_namespace,
                    github_app_secret,
                    controller_release,
                    network_policies.default_deny_all,
                    network_policies.allow_coredns_egress,
                    network_policies.arc_runners,
                    network_policies.k8s_apiserver_fqdn,
                    network_policies.https_egress_fqdn,
                ],
            )
        ),
    )

    return ArcResourcesBundle(
        systems_namespace=systems_namespace,
        runners_namespace=runners_namespace,
        github_app_secret=github_app_secret,
        controller_release=controller_release,
        scale_set_release=scale_set_release,
        network_policies=network_policies,
        systems_network_policies=systems_network_policies,
        runner_scale_set_name=runner_scale_set_name,
    )
