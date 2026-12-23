from __future__ import annotations

import json
from pathlib import Path
from typing import Any, cast

import pulumi
import pytest
import yaml
from pulumi.runtime.rpc import is_rpc_secret, unwrap_rpc_secret

from cluster import ClusterStackOutput, ClusterStackSecrets
from cluster_addons import ClusterAddonsStackOutput, get_cluster_addons_stack_output
from cluster_addons.__main__ import (
    ClusterAddonsStackConfig,
    ClusterAddonsStackResources,
    _parse_lb_reserved_ip_id,
    _validate_rfc1918_cidr,
    build_cluster_addons_stack,
    load_cluster_addons_config,
    validate_cluster_addons_config,
)
from cluster_addons.arc import (
    ARC_HTTPS_EGRESS_CNP_NAME,
    ARC_HTTPS_EGRESS_MATCH_NAMES,
    ARC_HTTPS_EGRESS_MATCH_PATTERNS,
    ARC_K8S_APISERVER_CNP_NAME,
    CILIUM_API_VERSION,
    DEFAULT_ARC_CHART_VERSION,
    DEFAULT_ARC_GITHUB_CONFIG_URL,
    DEFAULT_ARC_RUNNER_IMAGE,
    PRIVATE_EGRESS_EXCEPT_CIDRS,
    ArcConfig,
    _validate_pem_private_key,
    load_arc_config,
    validate_arc_config,
)
from cluster_addons.network_policies import (
    ARC_SYSTEMS_CNP_NAME,
    CERT_MANAGER_CNP_NAME,
    KEDA_CNP_NAME,
    MONITORING_CNP_NAME,
    TRAEFIK_CNP_NAME,
)
from infra_lib import (
    PSA_RESTRICTED_LABELS,
    STACK_DATA_KEY,
    InfraContext,
    extract_kapsule_apiserver_hostname,
)
from network import NetworkStackOutput, NetworkStackSecrets
from pulumi_mocks import (
    DocumentIAMocks,
    get_exported_outputs,
    is_output_secret,
    resolve_output,
    run_with_pulumi_mocks,
)

_PROJECT_ID = "11111111-2222-4333-8444-555555555555"
_LB_IP_UUID = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
_REPO_ROOT = Path(__file__).resolve().parent.parent


def _synthetic_pem(kind: str = "RSA PRIVATE KEY", body: str = "MIIEpAIBAAKCAQEAtest") -> str:
    """Construit un bloc PEM synthétique de test sans embarquer de clé réelle."""
    dashes = "-" * 5
    return f"{dashes}BEGIN {kind}{dashes}\n{body}\n{dashes}END {kind}{dashes}\n"


def _addons_context(env: str, *, project_id: str = _PROJECT_ID) -> InfraContext:
    return InfraContext(
        env=env,
        stack_name="cluster_addons",
        project_id=project_id,
        region="fr-par",
        zone="fr-par-1",
    )


def _mock_cluster_output(env: str = "staging") -> ClusterStackOutput:
    return {
        "boundary": env,
        "kapsule_cluster_id": f"fr-par/k8s-documentia-{env}-id",
        "kapsule_version": "1.37",
        "apiserver_url": f"https://k8s-documentia-{env}.api.k8s.fr-par.scw.cloud:6443",
        "api_system_pool_id": f"fr-par/pool-api-system-{env}-id",
        "workers_pool_id": f"fr-par/pool-workers-{env}-id",
    }


def _mock_cluster_secrets() -> ClusterStackSecrets:
    return {"kubeconfig": "apiVersion: v1\nkind: Config\nclusters: []\n"}


def _mock_network_output(
    env: str = "staging",
    *,
    zone: str = "fr-par-1",
    private_subnet_cidr: str | None = None,
    lb_reserved_ip_id: str | None = None,
    lb_public_ip: str = "203.0.113.20",
) -> NetworkStackOutput:
    default_cidr = {
        "staging": "172.16.4.0/22",
        "sandbox": "172.16.8.0/22",
        "prod": "172.16.12.0/22",
    }.get(env, "172.16.4.0/22")
    return {
        "boundary": env,
        "region": "fr-par",
        "zone": zone,
        "vpc_id": "fr-par/vpc-documentia-shared-id",
        "private_network_id": f"fr-par/pn-documentia-{env}-id",
        "private_subnet_cidr": private_subnet_cidr or default_cidr,
        "pgw_id": f"{zone}/pgw-documentia-{env}-id",
        "pgw_network_id": f"{zone}/pgw-net-documentia-{env}-id",
        "pgw_public_ip": "198.51.100.10",
        "pgw_bastion_enabled": False,
        "pgw_bastion_host_key": None,
        "lb_reserved_ip_id": lb_reserved_ip_id or f"{zone}/{_LB_IP_UUID}",
        "lb_public_ip": lb_public_ip,
        "cockpit_loki_url": "https://logs.cockpit.fr-par.scw.cloud/loki/api/v1/push",
        "cockpit_metrics_url": "https://metrics.cockpit.fr-par.scw.cloud/api/v1/push",
    }


def _mock_network_secrets(env: str = "staging") -> NetworkStackSecrets:
    return {
        "cockpit_loki_token": f"mock-cockpit-token-loki-push-documentia-{env}",
        "cockpit_metrics_token": f"mock-cockpit-token-metrics-push-documentia-{env}",
    }


class _FakeConfig:
    """Stub minimal de `pulumi.Config` pour tester `load_cluster_addons_config` hors runtime."""

    def __init__(self, values: dict[str, Any], secrets: dict[str, str] | None = None) -> None:
        self._values = values
        self._secrets = secrets or {}

    def get(self, key: str) -> str | None:
        val = self._values.get(key)
        return str(val) if val is not None else None

    def get_bool(self, key: str) -> bool | None:
        val = self._values.get(key)
        if val is None:
            return None
        if isinstance(val, bool):
            return val
        return str(val).lower() == "true"

    def get_int(self, key: str) -> int | None:
        val = self._values.get(key)
        return None if val is None else int(val)

    def get_object(self, key: str) -> Any:
        return self._values.get(key)

    def get_secret(self, key: str) -> pulumi.Output[str] | None:
        if key not in self._secrets:
            return None
        return pulumi.Output.secret(self._secrets[key])


async def _await_cluster_addons_resources(resources: ClusterAddonsStackResources) -> None:
    """Attend l'enregistrement complet de toutes les ressources Pulumi Layer 3B."""
    for ns in resources["namespaces"].values():
        await resolve_output(ns.id)
    await resolve_output(resources["traefik_release"].id)
    await resolve_output(resources["cert_manager_release"].id)
    await resolve_output(resources["cluster_issuer_prod"].id)
    if resources["cluster_issuer_staging"] is not None:
        await resolve_output(resources["cluster_issuer_staging"].id)
    await resolve_output(resources["keda_release"].id)
    if resources["monitoring_namespace"] is not None:
        await resolve_output(resources["monitoring_namespace"].id)
    if resources["cockpit_metrics_secret"] is not None:
        await resolve_output(resources["cockpit_metrics_secret"].id)
    for netpol in resources["network_policies"].all_policies():
        await resolve_output(netpol.id)
    if resources["k8s_monitoring_release"] is not None:
        await resolve_output(resources["k8s_monitoring_release"].id)
    if resources["arc"] is not None:
        arc = resources["arc"]
        await resolve_output(arc.systems_namespace.id)
        await resolve_output(arc.runners_namespace.id)
        await resolve_output(arc.github_app_secret.id)
        for netpol in arc.network_policies.all_policies():
            await resolve_output(netpol.id)
        for netpol in arc.systems_network_policies.all_policies():
            await resolve_output(netpol.id)
        await resolve_output(arc.controller_release.id)
        await resolve_output(arc.scale_set_release.id)


# =============================================================================
# 1. Chargement & validation plan-time Layer 3B (`stacks/cluster_addons`)
# =============================================================================


def test_load_cluster_addons_config_applies_defaults_by_env() -> None:
    """`load_cluster_addons_config` applique les valeurs arbitrées par défaut (non-prod vs prod)."""
    non_prod = load_cluster_addons_config(
        cast(pulumi.Config, _FakeConfig({})),
        env="staging",
        is_prod=False,
    )
    assert non_prod.cluster_env == "staging"
    assert non_prod.network_env == "staging"
    assert non_prod.lb_type == "LB-S"
    assert non_prod.lb_timeout_server == "120s"
    assert non_prod.traefik_replicas == 1
    assert non_prod.traefik_chart_version == "43.0.0"
    assert non_prod.cert_manager_chart_version == "v1.21.3"
    assert non_prod.cert_manager_enable_staging_issuer is False
    assert non_prod.acme_email == "document.ia.admin@beta.gouv.fr"
    assert non_prod.keda_chart_version == "2.21.1"
    assert non_prod.metrics_enabled is True
    assert non_prod.k8s_monitoring_chart_version == "4.6.2"
    assert non_prod.target_envs is None

    prod = load_cluster_addons_config(
        cast(pulumi.Config, _FakeConfig({})),
        env="prod",
        is_prod=True,
    )
    assert prod.cluster_env == "prod"
    assert prod.network_env == "prod"
    assert prod.lb_type == "LB-GP-M"
    assert prod.traefik_replicas == 2
    assert prod.acme_email == "document.ia.admin@beta.gouv.fr"
    assert prod.cert_manager_enable_staging_issuer is False


def test_load_cluster_addons_config_parses_target_envs_and_rejects_bad_types() -> None:
    """`load_cluster_addons_config` lit `target_envs` et rejette les types invalides."""
    cfg = load_cluster_addons_config(
        cast(pulumi.Config, _FakeConfig({"target_envs": ["staging", "sandbox"]})),
        env="staging",
        is_prod=False,
    )
    assert cfg.target_envs == ("staging", "sandbox")

    with pytest.raises(ValueError, match="liste de noms"):
        load_cluster_addons_config(
            cast(pulumi.Config, _FakeConfig({"target_envs": {"env": "staging"}})),
            env="staging",
        )

    with pytest.raises(ValueError, match="de type str"):
        load_cluster_addons_config(
            cast(pulumi.Config, _FakeConfig({"target_envs": [123]})),
            env="staging",
        )


def test_load_cluster_addons_config_preserves_explicit_empty_network_env() -> None:
    """Un `network_env=""` explicite n'est pas masqué par `env` et échoue en validation."""
    cfg = load_cluster_addons_config(
        cast(pulumi.Config, _FakeConfig({"network_env": ""})),
        env="staging",
        is_prod=False,
    )
    assert cfg.network_env == ""
    with pytest.raises(ValueError, match="network_env invalide"):
        validate_cluster_addons_config(_addons_context("staging"), cfg)


@pytest.mark.parametrize(
    ("env", "cfg", "expected_envs"),
    [
        (
            "staging",
            ClusterAddonsStackConfig(cluster_env="staging", network_env="staging"),
            ("staging",),
        ),
        (
            "sandbox",
            ClusterAddonsStackConfig(cluster_env="sandbox", network_env="sandbox"),
            ("sandbox",),
        ),
        (
            "prod",
            ClusterAddonsStackConfig(
                cluster_env="prod",
                network_env="prod",
                lb_type="LB-GP-M",
                traefik_replicas=2,
            ),
            ("prod",),
        ),
        (
            "staging",
            ClusterAddonsStackConfig(
                cluster_env="staging",
                network_env="staging",
                target_envs=("staging", "sandbox", "staging"),
            ),
            ("staging", "sandbox"),
        ),
    ],
)
def test_validate_cluster_addons_config_accepts_valid_configs(
    env: str,
    cfg: ClusterAddonsStackConfig,
    expected_envs: tuple[str, ...],
) -> None:
    """`validate_cluster_addons_config` accepte les configs valides et déduplique `target_envs`."""
    assert validate_cluster_addons_config(_addons_context(env), cfg) == expected_envs


@pytest.mark.parametrize(
    ("env", "cfg", "match"),
    [
        ("shared", ClusterAddonsStackConfig(), "env='shared'"),
        ("Prod_Bad", ClusterAddonsStackConfig(), "Nom d'environnement invalide"),
        ("staging", ClusterAddonsStackConfig(cluster_env="BAD_ENV"), "cluster_env invalide"),
        ("staging", ClusterAddonsStackConfig(cluster_env="shared"), "cluster_env invalide"),
        ("staging", ClusterAddonsStackConfig(network_env="BAD_ENV"), "network_env invalide"),
        ("staging", ClusterAddonsStackConfig(network_env="shared"), "network_env invalide"),
        ("staging", ClusterAddonsStackConfig(lb_type="LB-UNKNOWN"), "Load Balancer"),
        (
            "prod",
            ClusterAddonsStackConfig(
                cluster_env="prod",
                network_env="prod",
                lb_type="LB-S",
                traefik_replicas=2,
            ),
            "lb_type='LB-S' est interdit en 'prod'",
        ),
        ("staging", ClusterAddonsStackConfig(lb_timeout_server="0s"), "lb_timeout_server"),
        ("staging", ClusterAddonsStackConfig(lb_timeout_server="120"), "lb_timeout_server"),
        ("staging", ClusterAddonsStackConfig(traefik_replicas=0), "traefik_replicas"),
        (
            "prod",
            ClusterAddonsStackConfig(
                cluster_env="prod",
                network_env="prod",
                lb_type="LB-GP-M",
                traefik_replicas=1,
            ),
            "traefik_replicas invalide",
        ),
        ("staging", ClusterAddonsStackConfig(traefik_chart_version="latest"), "Version Helm"),
        ("staging", ClusterAddonsStackConfig(cert_manager_chart_version=""), "Version Helm"),
        ("staging", ClusterAddonsStackConfig(keda_chart_version="*"), "Version Helm"),
        ("staging", ClusterAddonsStackConfig(acme_email="not-an-email"), "acme_email invalide"),
        ("staging", ClusterAddonsStackConfig(acme_email="ops@example.com"), "domaine placeholder"),
        (
            "staging",
            ClusterAddonsStackConfig(acme_email="ops@sub.example.com"),
            "domaine placeholder",
        ),
        (
            "staging",
            ClusterAddonsStackConfig(acme_email="ops@mail.localhost"),
            "domaine placeholder",
        ),
        ("staging", ClusterAddonsStackConfig(target_envs=()), "séquence non vide"),
        (
            "staging",
            ClusterAddonsStackConfig(target_envs=("shared",)),
            "environnement cible invalide",
        ),
    ],
)
def test_validate_cluster_addons_config_rejects_invalid_configs(
    env: str,
    cfg: ClusterAddonsStackConfig,
    match: str,
) -> None:
    """`validate_cluster_addons_config` rejette fail-closed toute config Layer 3B invalide."""
    with pytest.raises(ValueError, match=match):
        validate_cluster_addons_config(_addons_context(env), cfg)


@pytest.mark.parametrize(
    ("overrides", "match"),
    [
        ({"k8s_monitoring_chart_version": "latest"}, "Version Helm invalide.*k8s-monitoring"),
        ({"k8s_monitoring_chart_version": ""}, "Version Helm invalide.*k8s-monitoring"),
        ({"metrics_enabled": "yes"}, "metrics_enabled doit être un booléen"),
    ],
)
def test_validate_cluster_addons_config_rejects_invalid_metrics_config(
    overrides: dict[str, Any],
    match: str,
) -> None:
    """`validate_cluster_addons_config` rejette version `k8s-monitoring` ou flag invalide."""
    ctx = _addons_context("staging")
    cfg = ClusterAddonsStackConfig(cluster_env="staging", network_env="staging", **overrides)
    with pytest.raises(ValueError, match=match):
        validate_cluster_addons_config(ctx, cfg)


# =============================================================================
# 2. Helpers de parsing amont (UUID LB, CIDR RFC 1918, apiserver_url)
# =============================================================================


def test_extract_apiserver_hostname_valid_and_invalid() -> None:
    assert (
        extract_kapsule_apiserver_hostname("https://abc-123.api.k8s.fr-par.scw.cloud:6443")
        == "abc-123.api.k8s.fr-par.scw.cloud"
    )
    for bad in (
        "",
        "http://abc.api.k8s.fr-par.scw.cloud:6443",
        "https://abc.api.k8s.fr-par.scw.cloud:443",
        "https://203.0.113.10:6443",
        "https://*.api.k8s.fr-par.scw.cloud:6443",
        "https://abc.api.k8s.fr-par.scw.cloud:6443/path",
    ):
        with pytest.raises(ValueError, match="apiserver_url"):
            extract_kapsule_apiserver_hostname(bad)


def test_parse_lb_reserved_ip_id_extracts_zone_and_bare_uuid() -> None:
    """`_parse_lb_reserved_ip_id` extrait `(zone, uuid)` et valide la cohérence régionale."""
    assert _parse_lb_reserved_ip_id(
        f"fr-par-2/{_LB_IP_UUID.upper()}", "fr-par-1", region="fr-par"
    ) == (
        "fr-par-2",
        _LB_IP_UUID,
    )
    assert _parse_lb_reserved_ip_id(_LB_IP_UUID, "fr-par-1", region="fr-par") == (
        "fr-par-1",
        _LB_IP_UUID,
    )
    with pytest.raises(ValueError, match="incohérente avec la région"):
        _parse_lb_reserved_ip_id(f"nl-ams-1/{_LB_IP_UUID}", "fr-par-1", region="fr-par")


@pytest.mark.parametrize(
    "raw_id",
    [
        "",
        None,
        "fr-par-1/00000000-0000-0000-0000-000000000000",
        "fr-par-1/not-a-uuid",
        "badzone/aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
        "fr-par-1/extra/aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
    ],
)
def test_parse_lb_reserved_ip_id_rejects_invalid_values(raw_id: Any) -> None:
    """`_parse_lb_reserved_ip_id` rejette tout ID malformé ou UUID nul."""
    with pytest.raises(ValueError):
        _parse_lb_reserved_ip_id(raw_id, "fr-par-1")


def test_validate_rfc1918_cidr_accepts_private_and_rejects_public() -> None:
    """`_validate_rfc1918_cidr` valide les CIDRs privés stricts et rejette les CIDRs publics."""
    assert _validate_rfc1918_cidr("172.16.4.0/22") == "172.16.4.0/22"
    assert _validate_rfc1918_cidr("10.0.0.0/16") == "10.0.0.0/16"

    for invalid in ("203.0.113.0/24", "172.16.4.1/22", "172.16.4.0", "", None):
        with pytest.raises(ValueError):
            _validate_rfc1918_cidr(invalid)


# =============================================================================
# 3. Construction Layer 3B : Traefik, cert-manager, KEDA (`staging` & `prod`)
# =============================================================================


def test_build_cluster_addons_stack_staging_nominal() -> None:
    """Vérifie ressources, annotations CCM, Helm charts, options et exports en `staging`."""
    mocks = DocumentIAMocks()
    ctx = _addons_context("staging")
    cfg = load_cluster_addons_config(
        cast(pulumi.Config, _FakeConfig({})), env="staging", is_prod=False
    )
    net_out = _mock_network_output("staging", zone="fr-par-1", private_subnet_cidr="172.16.4.0/22")
    net_sec = _mock_network_secrets("staging")

    async def _check() -> None:
        recorded_depends_on: dict[str, list[pulumi.Input[pulumi.Resource]]] = {}

        def _capture_options(
            args: pulumi.ResourceTransformationArgs,
        ) -> pulumi.ResourceTransformationResult | None:
            deps = args.opts.depends_on
            if isinstance(deps, list):
                recorded_depends_on[args.name] = list(deps)
            return None

        pulumi.runtime.register_stack_transformation(_capture_options)

        resources = build_cluster_addons_stack(
            ctx,
            cfg,
            pulumi.Output.from_input(_mock_cluster_output("staging")),
            pulumi.Output.secret(_mock_cluster_secrets()),
            pulumi.Output.from_input(net_out),
            network_secrets=pulumi.Output.secret(net_sec),
        )

        # protect=False en staging sur toutes les ressources Layer 3B
        assert resources["namespaces"]["staging"]._protect is False  # type: ignore[attr-defined]
        assert resources["traefik_release"]._protect is False  # type: ignore[attr-defined]
        assert resources["cert_manager_release"]._protect is False  # type: ignore[attr-defined]
        assert resources["cluster_issuer_prod"]._protect is False  # type: ignore[attr-defined]
        assert resources["keda_release"]._protect is False  # type: ignore[attr-defined]

        # Dépendances explicites depends_on
        assert recorded_depends_on.get("issuer-prod-documentia-staging") == [
            resources["cert_manager_release"],
        ]

        # Résolution des outputs exportés (0 kubeconfig dans stack_data)
        exported = get_exported_outputs()
        assert STACK_DATA_KEY in exported
        stack_data_out = pulumi.Output.from_input(exported[STACK_DATA_KEY])
        assert await is_output_secret(stack_data_out) is False
        stack_data = await resolve_output(stack_data_out)

        assert set(stack_data.keys()) == set(ClusterAddonsStackOutput.__annotations__)
        assert "kubeconfig" not in stack_data
        assert stack_data["boundary"] == "staging"
        assert stack_data["ingress_class_name"] == "traefik"
        assert stack_data["cert_manager_issuer_name"] == "letsencrypt-prod"
        assert stack_data["load_balancer_ip"] == "203.0.113.20"
        assert stack_data["namespaces"] == {"staging": "docia-staging"}
        assert stack_data["arc_runner_scale_set_name"] is None
        assert resources["arc"] is None

        await _await_cluster_addons_resources(resources)
        assert resources["cluster_issuer_staging"] is None

        # 1. Namespaces applicatif + monitoring
        ns_resources = mocks.resources_by_type("kubernetes:core/v1:Namespace")
        assert len(ns_resources) == 2
        ns_by_name = {ns.inputs["metadata"]["name"]: ns.inputs["metadata"] for ns in ns_resources}
        assert set(ns_by_name) == {"docia-staging", "monitoring"}
        assert ns_by_name["docia-staging"]["labels"] == {
            **ctx.k8s_labels("namespace"),
            **PSA_RESTRICTED_LABELS,
        }
        assert ns_by_name["monitoring"]["labels"] == ctx.k8s_labels("monitoring")

        # 2. Helm Releases (Traefik, cert-manager, KEDA, k8s-monitoring)
        releases = mocks.resources_by_type("kubernetes:helm.sh/v3:Release")
        assert len(releases) == 4
        releases_by_chart = {r.inputs["chart"]: r.inputs for r in releases}

        traefik = releases_by_chart["traefik"]
        assert traefik["version"] == "43.0.0"
        assert traefik["namespace"] == "traefik"
        assert traefik["createNamespace"] is True
        assert traefik["atomic"] is True
        assert traefik["cleanupOnFail"] is True
        assert traefik["timeout"] == 600
        assert traefik["repositoryOpts"]["repo"] == "https://traefik.github.io/charts"

        t_values = traefik["values"]
        assert t_values["deployment"] == {"replicas": 1}
        assert t_values["nodeSelector"] == {"workload": "api-system"}
        assert t_values["api"] == {"dashboard": False}
        assert t_values["ingressClass"] == {
            "enabled": True,
            "isDefaultClass": True,
            "name": "traefik",
        }
        assert t_values["core"] == {"strictTLSOptions": True}
        assert t_values["service"]["spec"] == {"externalTrafficPolicy": "Local"}
        assert "podDisruptionBudget" not in t_values
        assert "topologySpreadConstraints" not in t_values

        annotations = t_values["service"]["annotations"]
        assert annotations["service.beta.kubernetes.io/scw-loadbalancer-zone"] == "fr-par-1"
        assert annotations["service.beta.kubernetes.io/scw-loadbalancer-ip-ids"] == _LB_IP_UUID
        assert "/" not in annotations["service.beta.kubernetes.io/scw-loadbalancer-ip-ids"]
        assert annotations["service.beta.kubernetes.io/scw-loadbalancer-type"] == "LB-S"
        assert (
            annotations["service.beta.kubernetes.io/scw-loadbalancer-proxy-protocol-v2"] == "true"
        )
        assert annotations["service.beta.kubernetes.io/scw-loadbalancer-use-hostname"] == "true"
        assert annotations["service.beta.kubernetes.io/scw-loadbalancer-timeout-server"] == "120s"
        assert (
            annotations["service.beta.kubernetes.io/scw-loadbalancer-target-node-labels"]
            == "workload=api-system"
        )

        ports = t_values["ports"]
        assert ports["web"]["proxyProtocol"] == {
            "trustedIPs": ["172.16.4.0/22"],
            "insecure": False,
        }
        assert ports["websecure"]["proxyProtocol"] == {
            "trustedIPs": ["172.16.4.0/22"],
            "insecure": False,
        }
        assert ports["web"]["http"]["redirections"]["entryPoint"] == {
            "to": "websecure",
            "scheme": "https",
            "permanent": True,
            "priority": 1,
        }

        cm = releases_by_chart["cert-manager"]
        assert cm["version"] == "v1.21.3"
        assert cm["namespace"] == "cert-manager"
        assert cm["createNamespace"] is True
        assert cm["atomic"] is True
        assert cm["cleanupOnFail"] is True
        assert cm["repositoryOpts"]["repo"] == "https://charts.jetstack.io"
        assert cm["values"] == {
            "crds": {"enabled": True, "keep": True},
            "global": {"nodeSelector": {"workload": "api-system"}},
        }

        keda = releases_by_chart["keda"]
        assert keda["version"] == "2.21.1"
        assert keda["namespace"] == "keda"
        assert keda["createNamespace"] is True
        assert keda["atomic"] is True
        assert keda["cleanupOnFail"] is True
        assert keda["repositoryOpts"]["repo"] == "https://kedacore.github.io/charts"
        assert keda["values"] == {"nodeSelector": {"workload": "api-system"}}

        # 3. ClusterIssuer letsencrypt-prod uniquement
        issuers = mocks.resources_by_type("kubernetes:cert-manager.io/v1:ClusterIssuer")
        assert len(issuers) == 1
        issuer = issuers[0].inputs
        assert issuer["metadata"]["name"] == "letsencrypt-prod"
        assert issuer["spec"]["acme"]["server"] == "https://acme-v02.api.letsencrypt.org/directory"
        assert issuer["spec"]["acme"]["email"] == "document.ia.admin@beta.gouv.fr"
        assert issuer["spec"]["acme"]["privateKeySecretRef"] == {
            "name": "letsencrypt-prod-account-key"
        }
        assert issuer["spec"]["acme"]["solvers"] == [
            {"http01": {"ingress": {"ingressClassName": "traefik"}}}
        ]

    run_with_pulumi_mocks(mocks, _check, project="cluster_addons", stack="staging")


def test_build_cluster_addons_stack_prod_nominal_and_protect_enabled() -> None:
    """Vérifie le dimensionnement `prod` (`LB-GP-M`, Traefik HA, PDB, `protect=True`)."""
    mocks = DocumentIAMocks()
    ctx = _addons_context("prod")
    cfg = load_cluster_addons_config(cast(pulumi.Config, _FakeConfig({})), env="prod", is_prod=True)
    net_out = _mock_network_output("prod", zone="fr-par-1", private_subnet_cidr="172.16.12.0/22")
    net_sec = _mock_network_secrets("prod")

    async def _check() -> None:
        resources = build_cluster_addons_stack(
            ctx,
            cfg,
            pulumi.Output.from_input(_mock_cluster_output("prod")),
            pulumi.Output.secret(_mock_cluster_secrets()),
            pulumi.Output.from_input(net_out),
            network_secrets=pulumi.Output.secret(net_sec),
        )
        await _await_cluster_addons_resources(resources)

        # protect=True sur les opérateurs plateforme & namespaces en prod ; protect=False sur Secret
        assert resources["monitoring_namespace"] is not None
        assert resources["monitoring_namespace"]._protect is True  # type: ignore[attr-defined]
        assert resources["cockpit_metrics_secret"] is not None
        assert resources["cockpit_metrics_secret"]._protect is False  # type: ignore[attr-defined]
        assert resources["k8s_monitoring_release"] is not None
        assert resources["k8s_monitoring_release"]._protect is True  # type: ignore[attr-defined]
        assert resources["namespaces"]["prod"]._protect is True  # type: ignore[attr-defined]
        assert resources["traefik_release"]._protect is True  # type: ignore[attr-defined]
        assert resources["cert_manager_release"]._protect is True  # type: ignore[attr-defined]
        assert resources["cluster_issuer_prod"]._protect is True  # type: ignore[attr-defined]
        assert resources["keda_release"]._protect is True  # type: ignore[attr-defined]

        traefik = next(
            r.inputs
            for r in mocks.resources_by_type("kubernetes:helm.sh/v3:Release")
            if r.inputs["chart"] == "traefik"
        )
        t_values = traefik["values"]
        assert t_values["deployment"] == {"replicas": 2}
        assert t_values["api"] == {"dashboard": False}
        assert t_values["service"]["spec"] == {"externalTrafficPolicy": "Local"}
        assert t_values["podDisruptionBudget"] == {"enabled": True, "minAvailable": 1}
        assert t_values["topologySpreadConstraints"] == [
            {
                "maxSkew": 1,
                "topologyKey": "kubernetes.io/hostname",
                "whenUnsatisfiable": "DoNotSchedule",
                "labelSelector": {
                    "matchLabels": {
                        "app.kubernetes.io/name": "traefik",
                    }
                },
            }
        ]
        assert (
            t_values["service"]["annotations"]["service.beta.kubernetes.io/scw-loadbalancer-type"]
            == "LB-GP-M"
        )
        assert t_values["ports"]["web"]["proxyProtocol"]["trustedIPs"] == ["172.16.12.0/22"]

    run_with_pulumi_mocks(mocks, _check, project="cluster_addons", stack="prod")


def test_build_cluster_addons_stack_optional_staging_issuer_and_multi_namespaces() -> None:
    """Vérifie le support optionnel de `letsencrypt-staging` et des namespaces multiples."""
    mocks = DocumentIAMocks()
    ctx = _addons_context("staging")
    cfg = ClusterAddonsStackConfig(
        cluster_env="staging",
        network_env="staging",
        cert_manager_enable_staging_issuer=True,
        target_envs=("staging", "sandbox"),
    )

    async def _check() -> None:
        resources = build_cluster_addons_stack(
            ctx,
            cfg,
            pulumi.Output.from_input(_mock_cluster_output("staging")),
            pulumi.Output.secret(_mock_cluster_secrets()),
            pulumi.Output.from_input(_mock_network_output("staging")),
            network_secrets=pulumi.Output.secret(_mock_network_secrets("staging")),
        )
        assert resources["cluster_issuer_staging"] is not None
        assert resources["cluster_issuer_staging"]._protect is False  # type: ignore[attr-defined]
        await _await_cluster_addons_resources(resources)

        issuers = {
            r.inputs["metadata"]["name"]: r.inputs
            for r in mocks.resources_by_type("kubernetes:cert-manager.io/v1:ClusterIssuer")
        }
        assert set(issuers.keys()) == {"letsencrypt-prod", "letsencrypt-staging"}
        assert (
            issuers["letsencrypt-staging"]["spec"]["acme"]["server"]
            == "https://acme-staging-v02.api.letsencrypt.org/directory"
        )

        namespaces = {
            r.inputs["metadata"]["name"]: r.inputs["metadata"]["labels"]
            for r in mocks.resources_by_type("kubernetes:core/v1:Namespace")
        }
        assert set(namespaces.keys()) == {"docia-staging", "docia-sandbox", "monitoring"}
        assert namespaces["docia-staging"]["docia.beta.gouv.fr/env"] == "staging"
        assert namespaces["docia-sandbox"]["docia.beta.gouv.fr/env"] == "sandbox"

        exported = get_exported_outputs()
        stack_data = await resolve_output(pulumi.Output.from_input(exported[STACK_DATA_KEY]))
        assert stack_data["namespaces"] == {
            "staging": "docia-staging",
            "sandbox": "docia-sandbox",
        }

    run_with_pulumi_mocks(mocks, _check, project="cluster_addons", stack="staging")


@pytest.mark.parametrize(
    ("overrides", "match"),
    [
        ({"private_subnet_cidr": "203.0.113.0/24"}, "RFC 1918"),
        ({"lb_public_ip": "not-an-ip"}, "Adresse IPv4 invalide"),
    ],
)
def test_build_cluster_addons_stack_rejects_invalid_upstream_network_output(
    overrides: dict[str, Any],
    match: str,
) -> None:
    """`build_cluster_addons_stack` échoue proprement si `NetworkStackOutput` amont est invalide."""
    mocks = DocumentIAMocks()
    ctx = _addons_context("staging")
    cfg = ClusterAddonsStackConfig(cluster_env="staging", network_env="staging")
    bad_net_out: dict[str, Any] = dict(_mock_network_output("staging"))
    bad_net_out.update(overrides)

    async def _check() -> None:
        resources = build_cluster_addons_stack(
            ctx,
            cfg,
            pulumi.Output.from_input(_mock_cluster_output("staging")),
            pulumi.Output.secret(_mock_cluster_secrets()),
            pulumi.Output.from_input(cast(NetworkStackOutput, bad_net_out)),
            network_secrets=pulumi.Output.secret(_mock_network_secrets("staging")),
        )
        await _await_cluster_addons_resources(resources)
        await resolve_output(pulumi.Output.from_input(resources["stack_data"]))

    with pytest.raises(ValueError, match=match):
        run_with_pulumi_mocks(mocks, _check, project="cluster_addons", stack="staging")


# =============================================================================
# 4. Collecte des métriques Kubernetes (`grafana/k8s-monitoring` -> Cockpit)
# =============================================================================


def test_build_cluster_addons_stack_metrics_enabled_invariants_and_zero_secret_in_helm_values() -> (
    None
):
    """Vérifie Secret K8s, absence de token en clair dans Helm values et scheduling api-system."""
    mocks = DocumentIAMocks()
    ctx = _addons_context("staging")
    cfg = load_cluster_addons_config(
        cast(pulumi.Config, _FakeConfig({})), env="staging", is_prod=False
    )
    net_out = _mock_network_output("staging")
    net_sec = _mock_network_secrets("staging")

    async def _check() -> None:
        recorded_depends_on: dict[str, list[pulumi.Input[pulumi.Resource]]] = {}

        def _capture_options(
            args: pulumi.ResourceTransformationArgs,
        ) -> pulumi.ResourceTransformationResult | None:
            deps = args.opts.depends_on
            if isinstance(deps, list):
                recorded_depends_on[args.name] = list(deps)
            return None

        pulumi.runtime.register_stack_transformation(_capture_options)

        resources = build_cluster_addons_stack(
            ctx,
            cfg,
            pulumi.Output.from_input(_mock_cluster_output("staging")),
            pulumi.Output.secret(_mock_cluster_secrets()),
            pulumi.Output.from_input(net_out),
            network_secrets=pulumi.Output.secret(net_sec),
        )
        await _await_cluster_addons_resources(resources)

        assert resources["monitoring_namespace"] is not None
        assert resources["cockpit_metrics_secret"] is not None
        assert resources["k8s_monitoring_release"] is not None

        # Dépendances explicites Namespace -> Secret -> Helm Release
        assert recorded_depends_on.get("cockpit-metrics-secret-documentia-staging") == [
            resources["monitoring_namespace"],
        ]
        monitoring_netpols = resources["network_policies"].monitoring
        assert monitoring_netpols is not None
        assert recorded_depends_on.get("k8s-monitoring-documentia-staging") == [
            resources["monitoring_namespace"],
            resources["cockpit_metrics_secret"],
            *monitoring_netpols.all_policies(),
        ]

        # Secret K8s Opaque dans `monitoring` avec `bearerToken`
        secrets = mocks.resources_by_type("kubernetes:core/v1:Secret")
        assert len(secrets) == 1
        sec = secrets[0].inputs
        assert sec["metadata"]["name"] == "cockpit-metrics-push-secret"
        assert sec["metadata"]["namespace"] == "monitoring"
        assert sec["metadata"]["labels"] == ctx.k8s_labels("monitoring")
        assert sec["type"] == "Opaque"
        assert is_rpc_secret(sec["stringData"]) is True
        assert unwrap_rpc_secret(sec["stringData"]) == {
            "bearerToken": net_sec["cockpit_metrics_token"]
        }

        # Release Helm `k8s-monitoring`
        releases = {
            r.inputs["chart"]: r.inputs
            for r in mocks.resources_by_type("kubernetes:helm.sh/v3:Release")
        }
        assert "k8s-monitoring" in releases
        km = releases["k8s-monitoring"]
        assert km["name"] == "k8s-monitoring"
        assert km["version"] == "4.6.2"
        assert km["namespace"] == "monitoring"
        assert km["createNamespace"] is False
        assert km["atomic"] is True
        assert km["cleanupOnFail"] is True
        assert km["timeout"] == 600
        assert km["repositoryOpts"]["repo"] == "https://grafana.github.io/helm-charts"

        vals = km["values"]
        assert vals["cluster"] == {"name": "docia-staging"}
        assert vals["global"] == {"scrapeInterval": "60s"}

        dest = vals["destinations"]["cockpitMetrics"]
        assert dest["type"] == "prometheus"
        assert dest["url"] == "https://metrics.cockpit.fr-par.scw.cloud/api/v1/push"
        assert dest["auth"] == {"type": "bearerToken", "bearerTokenKey": "bearerToken"}
        assert dest["secret"] == {
            "create": False,
            "name": "cockpit-metrics-push-secret",
            "namespace": "monitoring",
        }
        assert dest["extraLabels"] == {"env": "staging"}

        # Schéma Helm v4.6.2 : empreinte minimale, 0 DaemonSet sur workers, scheduling api-system
        cm = vals["clusterMetrics"]
        assert cm == {"enabled": True, "collector": "alloy-metrics"}
        for forbidden_v3_key in (
            "node-exporter",
            "windows-exporter",
            "opencost",
            "kepler",
            "kube-state-metrics",
        ):
            assert forbidden_v3_key not in cm
        assert "alloy-metrics" not in vals
        assert "podLogs" not in vals

        assert vals["collectors"] == {
            "alloy-metrics": {
                "presets": ["clustered", "statefulset"],
                "alloy": {
                    "resources": {
                        "requests": {"cpu": "50m", "memory": "128Mi"},
                        "limits": {"cpu": "500m", "memory": "512Mi"},
                    },
                },
                "controller": {
                    "nodeSelector": {"workload": "api-system"},
                },
            }
        }
        assert vals["telemetryServices"] == {
            "kube-state-metrics": {
                "deploy": True,
                "nodeSelector": {"workload": "api-system"},
                "resources": {
                    "requests": {"cpu": "25m", "memory": "64Mi"},
                    "limits": {"cpu": "200m", "memory": "256Mi"},
                },
            },
            "node-exporter": {"deploy": False},
            "windows-exporter": {"deploy": False},
            "opencost": {"deploy": False},
            "kepler": {"deploy": False},
        }
        assert vals["alloy-operator"] == {
            "deploy": True,
            "nodeSelector": {"workload": "api-system"},
            "resources": {
                "requests": {"cpu": "25m", "memory": "64Mi"},
                "limits": {"cpu": "200m", "memory": "256Mi"},
            },
            "waitForAlloyRemoval": {
                "nodeSelector": {
                    "kubernetes.io/os": "linux",
                    "workload": "api-system",
                },
            },
        }
        assert vals["hostMetrics"] == {"enabled": False}
        assert vals["costMetrics"] == {"enabled": False}
        assert vals["podLogsViaLoki"] == {"enabled": False}
        assert vals["podLogsViaOpenTelemetry"] == {"enabled": False}
        assert vals["podLogsViaKubernetesApi"] == {"enabled": False}
        assert vals["podLogsObjects"] == {"enabled": False}
        assert vals["clusterEvents"] == {"enabled": False}
        assert vals["applicationObservability"] == {"enabled": False}
        assert vals["autoInstrumentation"] == {"enabled": False}

        # Zéro fuite de token en clair dans les Helm values
        serialized_values = json.dumps(vals)
        assert net_sec["cockpit_metrics_token"] not in serialized_values
        assert net_sec["cockpit_loki_token"] not in serialized_values

    run_with_pulumi_mocks(mocks, _check, project="cluster_addons", stack="staging")


def test_build_cluster_addons_stack_metrics_disabled_skips_monitoring_resources() -> None:
    """Lorsque `metrics_enabled=False`, aucune ressource monitoring n'est provisionnée."""
    mocks = DocumentIAMocks()
    ctx = _addons_context("staging")
    cfg = ClusterAddonsStackConfig(
        cluster_env="staging", network_env="staging", metrics_enabled=False
    )

    async def _check() -> None:
        resources = build_cluster_addons_stack(
            ctx,
            cfg,
            pulumi.Output.from_input(_mock_cluster_output("staging")),
            pulumi.Output.secret(_mock_cluster_secrets()),
            pulumi.Output.from_input(_mock_network_output("staging")),
            network_secrets=None,
        )
        await _await_cluster_addons_resources(resources)

        assert resources["monitoring_namespace"] is None
        assert resources["cockpit_metrics_secret"] is None
        assert resources["k8s_monitoring_release"] is None

        ns_names = {
            ns.inputs["metadata"]["name"]
            for ns in mocks.resources_by_type("kubernetes:core/v1:Namespace")
        }
        assert ns_names == {"docia-staging"}
        assert mocks.resources_by_type("kubernetes:core/v1:Secret") == []
        charts = {
            r.inputs["chart"] for r in mocks.resources_by_type("kubernetes:helm.sh/v3:Release")
        }
        assert charts == {"traefik", "cert-manager", "keda"}

    run_with_pulumi_mocks(mocks, _check, project="cluster_addons", stack="staging")


def test_build_cluster_addons_stack_metrics_enabled_requires_network_secrets_fail_closed() -> None:
    """`metrics_enabled=True` sans `network_secrets` échoue immédiatement (fail-closed)."""
    mocks = DocumentIAMocks()
    ctx = _addons_context("staging")
    cfg = ClusterAddonsStackConfig(
        cluster_env="staging", network_env="staging", metrics_enabled=True
    )

    def _check() -> None:
        with pytest.raises(ValueError, match="network_secrets est requis"):
            build_cluster_addons_stack(
                ctx,
                cfg,
                pulumi.Output.from_input(_mock_cluster_output("staging")),
                pulumi.Output.secret(_mock_cluster_secrets()),
                pulumi.Output.from_input(_mock_network_output("staging")),
                network_secrets=None,
            )

    run_with_pulumi_mocks(mocks, _check, project="cluster_addons", stack="staging")


@pytest.mark.parametrize(
    ("bad_url", "match"),
    [
        ("http://metrics.cockpit.fr-par.scw.cloud/api/v1/push", "HTTPS strict"),
        ("https://user:pass@metrics.cockpit.fr-par.scw.cloud/api/v1/push", "identifiants"),
        ("", "URL HTTPS Cockpit non vide"),
        ("https://evil.example.com/api/v1/push", "anti-SSRF"),
        ("https://metrics.cockpit.nl-ams.scw.cloud/api/v1/push", "anti-SSRF"),
        ("https://metrics.cockpit.fr-par.scw.cloud:8443/api/v1/push", "port HTTPS standard"),
        ("https://metrics.cockpit.fr-par.scw.cloud/api/v1/push?token=abc", "query string"),
        ("https://metrics.cockpit.fr-par.scw.cloud/%2e%2e/secret", "Chemin invalide"),
        ("https://metrics.cockpit.fr-par.scw.cloud", "/api/v1/push"),
        ("https://metrics.cockpit.fr-par.scw.cloud/api/v1/query", "/api/v1/push"),
    ],
)
def test_build_cluster_addons_stack_rejects_invalid_cockpit_metrics_url(
    bad_url: str,
    match: str,
) -> None:
    """Rejette toute URL `cockpit_metrics_url` non HTTPS, vide ou hors allowlist anti-SSRF."""
    mocks = DocumentIAMocks()
    ctx = _addons_context("staging")
    cfg = ClusterAddonsStackConfig(
        cluster_env="staging", network_env="staging", metrics_enabled=True
    )
    bad_net_out: dict[str, Any] = dict(_mock_network_output("staging"))
    bad_net_out["cockpit_metrics_url"] = bad_url

    async def _check() -> None:
        resources = build_cluster_addons_stack(
            ctx,
            cfg,
            pulumi.Output.from_input(_mock_cluster_output("staging")),
            pulumi.Output.secret(_mock_cluster_secrets()),
            pulumi.Output.from_input(cast(NetworkStackOutput, bad_net_out)),
            network_secrets=pulumi.Output.secret(_mock_network_secrets("staging")),
        )
        await _await_cluster_addons_resources(resources)

    with pytest.raises(ValueError, match=match):
        run_with_pulumi_mocks(mocks, _check, project="cluster_addons", stack="staging")


def test_build_cluster_addons_stack_rejects_empty_cockpit_metrics_token() -> None:
    """Rejette un `cockpit_metrics_token` vide dans `NetworkStackSecrets` sans écho."""
    mocks = DocumentIAMocks()
    ctx = _addons_context("staging")
    cfg = ClusterAddonsStackConfig(
        cluster_env="staging", network_env="staging", metrics_enabled=True
    )
    bad_sec: NetworkStackSecrets = {
        "cockpit_loki_token": "mock-loki-token",
        "cockpit_metrics_token": "   ",
    }

    async def _check() -> None:
        resources = build_cluster_addons_stack(
            ctx,
            cfg,
            pulumi.Output.from_input(_mock_cluster_output("staging")),
            pulumi.Output.secret(_mock_cluster_secrets()),
            pulumi.Output.from_input(_mock_network_output("staging")),
            network_secrets=pulumi.Output.secret(bad_sec),
        )
        await _await_cluster_addons_resources(resources)

    with pytest.raises(ValueError, match="cockpit_metrics_token.*valeur masquée"):
        run_with_pulumi_mocks(mocks, _check, project="cluster_addons", stack="staging")


# =============================================================================
# 5. Runners GitHub Actions éphémères (ARC scale-to-zero + CNP FQDN `:6443`)
# =============================================================================


def test_load_arc_config_defaults_and_overrides() -> None:
    """`load_arc_config` applique les valeurs épinglées par défaut et lit les overrides/secrets."""
    default_cfg = load_arc_config(cast(pulumi.Config, _FakeConfig({})))
    assert default_cfg.enabled is False
    assert default_cfg.controller_chart_version == DEFAULT_ARC_CHART_VERSION
    assert default_cfg.scale_set_chart_version == DEFAULT_ARC_CHART_VERSION
    assert default_cfg.runner_image == DEFAULT_ARC_RUNNER_IMAGE
    assert default_cfg.github_config_url == DEFAULT_ARC_GITHUB_CONFIG_URL
    assert default_cfg.runner_scale_set_name is None
    assert default_cfg.min_runners == 0
    assert default_cfg.max_runners == 2
    assert default_cfg.analytics_subnet_cidr is None
    assert default_cfg.github_app_id is None
    assert default_cfg.github_app_installation_id is None
    assert default_cfg.github_app_private_key is None

    mocks = DocumentIAMocks()
    pem = _synthetic_pem()

    async def _check() -> None:
        cfg = load_arc_config(
            cast(
                pulumi.Config,
                _FakeConfig(
                    {
                        "arc_enabled": "true",
                        "arc_controller_chart_version": "0.15.1",
                        "arc_scale_set_chart_version": "0.15.1",
                        "arc_runner_scale_set_name": "custom-arc-staging",
                        "arc_min_runners": "0",
                        "arc_max_runners": "3",
                        "arc_analytics_subnet_cidr": "172.16.0.0/24",
                        "arc_github_app_id": "123456",
                        "arc_github_app_installation_id": "7890123",
                    },
                    secrets={"arc_github_app_private_key": pem},
                ),
            )
        )
        assert cfg.enabled is True
        assert cfg.runner_scale_set_name == "custom-arc-staging"
        assert cfg.max_runners == 3
        assert cfg.analytics_subnet_cidr == "172.16.0.0/24"
        assert cfg.github_app_id == "123456"
        assert cfg.github_app_installation_id == "7890123"
        assert cfg.github_app_private_key is not None
        assert await is_output_secret(cfg.github_app_private_key) is True
        assert await resolve_output(cfg.github_app_private_key) == pem

    run_with_pulumi_mocks(mocks, _check, project="cluster_addons", stack="staging")


def test_build_cluster_addons_stack_arc_staging_nominal() -> None:
    """Vérifie ARC complet sur `staging` (hardening D7, 3 NetPols + CNP FQDN `:6443`, 0 leak)."""
    mocks = DocumentIAMocks()
    ctx = _addons_context("staging")
    pem_sentinel = "SYNTHETIC_PEM_BODY_STAGING_SENTINEL_12345"
    pem = _synthetic_pem("RSA PRIVATE KEY", pem_sentinel)
    net_out = _mock_network_output("staging", zone="fr-par-1", private_subnet_cidr="172.16.4.0/22")
    net_sec = _mock_network_secrets("staging")

    async def _check() -> None:
        recorded_depends_on: dict[str, list[pulumi.Input[pulumi.Resource]]] = {}

        def _capture_options(
            args: pulumi.ResourceTransformationArgs,
        ) -> pulumi.ResourceTransformationResult | None:
            deps = args.opts.depends_on
            if isinstance(deps, list):
                recorded_depends_on[args.name] = list(deps)
            return None

        pulumi.runtime.register_stack_transformation(_capture_options)

        cfg = ClusterAddonsStackConfig(
            cluster_env="staging",
            network_env="staging",
            arc=ArcConfig(
                enabled=True,
                analytics_subnet_cidr=None,
                github_app_id="123456",
                github_app_installation_id="98765432",
                github_app_private_key=pulumi.Output.secret(pem),
            ),
        )
        resources = build_cluster_addons_stack(
            ctx,
            cfg,
            pulumi.Output.from_input(_mock_cluster_output("staging")),
            pulumi.Output.secret(_mock_cluster_secrets()),
            pulumi.Output.from_input(net_out),
            network_secrets=pulumi.Output.secret(net_sec),
        )
        await _await_cluster_addons_resources(resources)

        arc = resources["arc"]
        assert arc is not None
        assert arc.runner_scale_set_name == "docia-arc-staging"

        # protect=False en staging
        assert arc.systems_namespace._protect is False  # type: ignore[attr-defined]
        assert arc.runners_namespace._protect is False  # type: ignore[attr-defined]
        assert arc.github_app_secret._protect is False  # type: ignore[attr-defined]
        assert arc.controller_release._protect is False  # type: ignore[attr-defined]
        assert arc.scale_set_release._protect is False  # type: ignore[attr-defined]
        for netpol in arc.network_policies.all_policies():
            assert netpol._protect is False  # type: ignore[attr-defined]
        for netpol in arc.systems_network_policies.all_policies():
            assert netpol._protect is False  # type: ignore[attr-defined]

        # Dépendances explicites (incluant NetPols arc-systems et arc-runners)
        assert recorded_depends_on.get("arc-github-app-secret-documentia-staging") == [
            arc.runners_namespace,
        ]
        assert recorded_depends_on.get("arc-controller-documentia-staging") == [
            arc.systems_namespace,
            arc.runners_namespace,
            *arc.systems_network_policies.all_policies(),
        ]
        assert recorded_depends_on.get("arc-scale-set-documentia-staging") == [
            arc.runners_namespace,
            arc.github_app_secret,
            arc.controller_release,
            arc.network_policies.default_deny_all,
            arc.network_policies.allow_coredns_egress,
            arc.network_policies.arc_runners,
            arc.network_policies.k8s_apiserver_fqdn,
            arc.network_policies.https_egress_fqdn,
        ]

        # 1. Namespaces `arc-systems` et `arc-runners`
        ns_by_name = {
            ns.inputs["metadata"]["name"]: ns.inputs["metadata"]
            for ns in mocks.resources_by_type("kubernetes:core/v1:Namespace")
        }
        assert {"arc-systems", "arc-runners"}.issubset(ns_by_name.keys())
        assert ns_by_name["arc-systems"]["labels"] == {
            **ctx.k8s_labels("arc-systems"),
            **PSA_RESTRICTED_LABELS,
        }
        assert ns_by_name["arc-runners"]["labels"] == {
            **ctx.k8s_labels("arc-runners"),
            **PSA_RESTRICTED_LABELS,
        }

        # 2. Secret K8s `arc-github-app-secret` chiffré via Output.secret
        secrets_by_name = {
            s.inputs["metadata"]["name"]: s.inputs
            for s in mocks.resources_by_type("kubernetes:core/v1:Secret")
        }
        assert "arc-github-app-secret" in secrets_by_name
        arc_secret = secrets_by_name["arc-github-app-secret"]
        assert arc_secret["metadata"]["namespace"] == "arc-runners"
        assert arc_secret["type"] == "Opaque"
        assert is_rpc_secret(arc_secret["stringData"]) is True
        unwrapped = unwrap_rpc_secret(arc_secret["stringData"])
        assert unwrapped["github_app_id"] == "123456"
        assert unwrapped["github_app_installation_id"] == "98765432"
        assert unwrapped["github_app_private_key"] == pem

        # 3. Releases Helm OCI (sans `repositoryOpts`, 0 secret en clair dans `values`)
        releases_by_name = {
            r.inputs["name"]: r.inputs
            for r in mocks.resources_by_type("kubernetes:helm.sh/v3:Release")
        }
        ctrl = releases_by_name["arc-controller"]
        assert ctrl["chart"] == (
            "oci://ghcr.io/actions/actions-runner-controller-charts/gha-runner-scale-set-controller"
        )
        assert ctrl["version"] == "0.15.1"
        assert ctrl["namespace"] == "arc-systems"
        assert ctrl["createNamespace"] is False
        assert ctrl["atomic"] is True
        assert ctrl["cleanupOnFail"] is True
        assert ctrl["timeout"] == 600
        assert ctrl.get("repositoryOpts") is None
        ctrl_vals = ctrl["values"]
        assert ctrl_vals["replicaCount"] == 1
        assert ctrl_vals["serviceAccount"] == {"create": True, "name": "arc-controller"}
        assert ctrl_vals["nodeSelector"] == {"workload": "api-system"}
        assert ctrl_vals["flags"] == {
            "logLevel": "info",
            "logFormat": "json",
            "watchSingleNamespace": "arc-runners",
        }
        assert ctrl_vals["podSecurityContext"] == {
            "runAsNonRoot": True,
            "seccompProfile": {"type": "RuntimeDefault"},
        }
        assert ctrl_vals["securityContext"] == {
            "allowPrivilegeEscalation": False,
            "readOnlyRootFilesystem": True,
            "capabilities": {"drop": ["ALL"]},
        }
        assert ctrl_vals["resources"] == {
            "requests": {"cpu": "50m", "memory": "64Mi"},
            "limits": {"cpu": "250m", "memory": "256Mi"},
        }

        ss = releases_by_name["docia-arc-staging"]
        assert ss["chart"] == (
            "oci://ghcr.io/actions/actions-runner-controller-charts/gha-runner-scale-set"
        )
        assert ss["version"] == "0.15.1"
        assert ss["namespace"] == "arc-runners"
        assert ss["createNamespace"] is False
        assert ss["atomic"] is True
        assert ss["cleanupOnFail"] is True
        assert ss["timeout"] == 600
        assert ss.get("repositoryOpts") is None

        ss_vals = ss["values"]
        assert ss_vals["githubConfigUrl"] == DEFAULT_ARC_GITHUB_CONFIG_URL
        assert ss_vals["githubConfigSecret"] == "arc-github-app-secret"
        assert ss_vals["runnerScaleSetName"] == "docia-arc-staging"
        assert ss_vals["minRunners"] == 0
        assert ss_vals["maxRunners"] == 2
        assert ss_vals["controllerServiceAccount"] == {
            "namespace": "arc-systems",
            "name": "arc-controller",
        }
        assert "containerMode" not in ss_vals

        # ListenerTemplate sur `api-system`
        listener_spec = ss_vals["listenerTemplate"]["spec"]
        assert listener_spec["nodeSelector"] == {"workload": "api-system"}
        assert listener_spec["securityContext"] == {
            "runAsNonRoot": True,
            "seccompProfile": {"type": "RuntimeDefault"},
        }
        assert listener_spec["containers"] == [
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
        ]

        # Pod runner éphémère sur `workload=worker` + toleration + hardening D7
        runner_spec = ss_vals["template"]["spec"]
        assert runner_spec["automountServiceAccountToken"] is False
        assert runner_spec["nodeSelector"] == {"workload": "worker"}
        assert runner_spec["tolerations"] == [
            {
                "key": "workload",
                "operator": "Equal",
                "value": "worker",
                "effect": "NoSchedule",
            }
        ]
        assert runner_spec["securityContext"] == {
            "runAsNonRoot": True,
            "runAsUser": 1001,
            "runAsGroup": 1001,
            "fsGroup": 1001,
            "seccompProfile": {"type": "RuntimeDefault"},
        }
        runner_container = runner_spec["containers"][0]
        assert runner_container["name"] == "runner"
        assert runner_container["image"] == DEFAULT_ARC_RUNNER_IMAGE
        assert runner_container["securityContext"] == {
            "allowPrivilegeEscalation": False,
            "capabilities": {"drop": ["ALL"]},
        }
        assert runner_container["resources"] == {
            "requests": {"cpu": "250m", "memory": "512Mi"},
            "limits": {"cpu": "1000m", "memory": "2Gi"},
        }

        # Zéro fuite de clé privée dans les Helm values
        assert pem_sentinel not in json.dumps(ctrl_vals)
        assert pem_sentinel not in json.dumps(ss_vals)

        # 4. 3 NetworkPolicies K8s dans `arc-runners`
        netpols = {
            np.inputs["metadata"]["name"]: np.inputs
            for np in mocks.resources_by_type("kubernetes:networking.k8s.io/v1:NetworkPolicy")
            if np.inputs["metadata"]["namespace"] == "arc-runners"
        }
        assert set(netpols.keys()) == {
            "default-deny-all",
            "allow-coredns-egress",
            "netpol-arc-runners",
        }
        for np_inputs in netpols.values():
            assert np_inputs["metadata"]["namespace"] == "arc-runners"

        assert netpols["default-deny-all"]["spec"]["policyTypes"] == ["Ingress", "Egress"]
        assert netpols["allow-coredns-egress"]["spec"]["policyTypes"] == ["Egress"]

        runners_spec = netpols["netpol-arc-runners"]["spec"]
        assert runners_spec["policyTypes"] == ["Ingress", "Egress"]
        assert runners_spec["ingress"] == []
        egress = runners_spec["egress"]
        assert len(egress) == 1
        assert egress[0] == {
            "to": [{"ipBlock": {"cidr": "172.16.4.0/22"}}],
            "ports": [{"protocol": "TCP", "port": 5432}],
        }

        # 5. 2 CiliumNetworkPolicies FQDN dans `arc-runners` (`:6443` SEC-04 + `:443` SEC-13)
        cnps = {
            r.inputs["metadata"]["name"]: r
            for r in mocks.resources
            if r.type_token == "kubernetes:cilium.io/v2:CiliumNetworkPolicy"
            and r.inputs["metadata"]["namespace"] == "arc-runners"
        }
        assert set(cnps.keys()) == {ARC_K8S_APISERVER_CNP_NAME, ARC_HTTPS_EGRESS_CNP_NAME}

        cnp_api = cnps[ARC_K8S_APISERVER_CNP_NAME]
        assert cnp_api.inputs["apiVersion"] == CILIUM_API_VERSION
        assert cnp_api.inputs["metadata"]["namespace"] == "arc-runners"
        spec = cnp_api.inputs["spec"]
        assert spec["endpointSelector"] == {}
        assert len(spec["egress"]) == 2
        assert spec["egress"][0]["toPorts"][0]["rules"]["dns"] == [{"matchPattern": "*"}]
        assert spec["egress"][1]["toFQDNs"] == [
            {"matchName": "k8s-documentia-staging.api.k8s.fr-par.scw.cloud"}
        ]
        assert spec["egress"][1]["toPorts"] == [{"ports": [{"port": "6443", "protocol": "TCP"}]}]

        cnp_https = cnps[ARC_HTTPS_EGRESS_CNP_NAME]
        assert cnp_https.inputs["apiVersion"] == CILIUM_API_VERSION
        assert cnp_https.inputs["metadata"]["namespace"] == "arc-runners"
        https_spec = cnp_https.inputs["spec"]
        assert https_spec["endpointSelector"] == {}
        assert len(https_spec["egress"]) == 2
        assert https_spec["egress"][0]["toPorts"][0]["rules"]["dns"] == [{"matchPattern": "*"}]
        expected_to_fqdns = [{"matchName": name} for name in ARC_HTTPS_EGRESS_MATCH_NAMES] + [
            {"matchPattern": pat} for pat in ARC_HTTPS_EGRESS_MATCH_PATTERNS
        ]
        assert https_spec["egress"][1] == {
            "toFQDNs": expected_to_fqdns,
            "toPorts": [{"ports": [{"port": "443", "protocol": "TCP"}]}],
        }

        # 6. Export stack_data strict (0 kubeconfig, 0 PEM)
        exported = get_exported_outputs()
        stack_data_out = pulumi.Output.from_input(exported[STACK_DATA_KEY])
        assert await is_output_secret(stack_data_out) is False
        stack_data = await resolve_output(stack_data_out)
        assert set(stack_data.keys()) == set(ClusterAddonsStackOutput.__annotations__)
        assert "kubeconfig" not in stack_data
        assert stack_data["arc_runner_scale_set_name"] == "docia-arc-staging"
        assert pem_sentinel not in json.dumps(stack_data)

    run_with_pulumi_mocks(mocks, _check, project="cluster_addons", stack="staging")


def test_build_cluster_addons_stack_arc_prod_nominal_and_protect_enabled() -> None:
    """Vérifie ARC en `prod` (analytics CIDR, `protect=True` sauf Secret, PKCS#8, CNP :6443)."""
    mocks = DocumentIAMocks()
    ctx = _addons_context("prod")
    pem = _synthetic_pem("PRIVATE KEY", "SYNTHETIC_PEM_BODY_PROD_TEST")
    net_out = _mock_network_output("prod", zone="fr-par-1", private_subnet_cidr="172.16.12.0/22")
    net_sec = _mock_network_secrets("prod")

    async def _check() -> None:
        cfg = ClusterAddonsStackConfig(
            cluster_env="prod",
            network_env="prod",
            lb_type="LB-GP-M",
            traefik_replicas=2,
            arc=ArcConfig(
                enabled=True,
                analytics_subnet_cidr="172.16.0.0/24",
                github_app_id="654321",
                github_app_installation_id="11223344",
                github_app_private_key=pulumi.Output.secret(pem),
            ),
        )
        resources = build_cluster_addons_stack(
            ctx,
            cfg,
            pulumi.Output.from_input(_mock_cluster_output("prod")),
            pulumi.Output.secret(_mock_cluster_secrets()),
            pulumi.Output.from_input(net_out),
            network_secrets=pulumi.Output.secret(net_sec),
        )
        await _await_cluster_addons_resources(resources)

        arc = resources["arc"]
        assert arc is not None
        assert arc.runner_scale_set_name == "docia-arc-prod"

        # protect=True en prod sur namespaces, releases Helm et 4 NetPols ; protect=False sur Secret
        assert arc.systems_namespace._protect is True  # type: ignore[attr-defined]
        assert arc.runners_namespace._protect is True  # type: ignore[attr-defined]
        assert arc.github_app_secret._protect is False  # type: ignore[attr-defined]
        assert arc.controller_release._protect is True  # type: ignore[attr-defined]
        assert arc.scale_set_release._protect is True  # type: ignore[attr-defined]
        for netpol in arc.network_policies.all_policies():
            assert netpol._protect is True  # type: ignore[attr-defined]
        for netpol in arc.systems_network_policies.all_policies():
            assert netpol._protect is True  # type: ignore[attr-defined]

        # Egress `:5432` vers `private_subnet_cidr` et `analytics_subnet_cidr` en prod
        netpol_runners = next(
            np.inputs
            for np in mocks.resources_by_type("kubernetes:networking.k8s.io/v1:NetworkPolicy")
            if np.inputs["metadata"]["name"] == "netpol-arc-runners"
        )
        egress = netpol_runners["spec"]["egress"]
        assert len(egress) == 2
        assert egress[0] == {
            "to": [{"ipBlock": {"cidr": "172.16.12.0/22"}}],
            "ports": [{"protocol": "TCP", "port": 5432}],
        }
        assert egress[1] == {
            "to": [{"ipBlock": {"cidr": "172.16.0.0/24"}}],
            "ports": [{"protocol": "TCP", "port": 5432}],
        }

        # CNP FQDN `:6443` cible uniquement le cluster `prod` + CNP FQDN `:443`
        cnps = {
            r.inputs["metadata"]["name"]: r
            for r in mocks.resources
            if r.type_token == "kubernetes:cilium.io/v2:CiliumNetworkPolicy"
            and r.inputs["metadata"]["namespace"] == "arc-runners"
        }
        assert set(cnps.keys()) == {ARC_K8S_APISERVER_CNP_NAME, ARC_HTTPS_EGRESS_CNP_NAME}
        assert cnps[ARC_K8S_APISERVER_CNP_NAME].inputs["spec"]["egress"][1]["toFQDNs"] == [
            {"matchName": "k8s-documentia-prod.api.k8s.fr-par.scw.cloud"}
        ]

        exported = get_exported_outputs()
        stack_data = await resolve_output(pulumi.Output.from_input(exported[STACK_DATA_KEY]))
        assert stack_data["arc_runner_scale_set_name"] == "docia-arc-prod"

    run_with_pulumi_mocks(mocks, _check, project="cluster_addons", stack="prod")


def test_build_cluster_addons_stack_arc_sandbox_nominal() -> None:
    """Vérifie ARC en `sandbox` (`docia-arc-sandbox`, `protect=False`, sans egress analytics)."""
    mocks = DocumentIAMocks()
    ctx = _addons_context("sandbox")
    pem = _synthetic_pem("PRIVATE KEY", "SYNTHETIC_PEM_BODY_SANDBOX_TEST")
    net_out = _mock_network_output("sandbox", zone="fr-par-1", private_subnet_cidr="172.16.8.0/22")
    net_sec = _mock_network_secrets("sandbox")

    async def _check() -> None:
        cfg = ClusterAddonsStackConfig(
            cluster_env="sandbox",
            network_env="sandbox",
            arc=ArcConfig(
                enabled=True,
                analytics_subnet_cidr=None,
                github_app_id="654321",
                github_app_installation_id="11223344",
                github_app_private_key=pulumi.Output.secret(pem),
            ),
        )
        resources = build_cluster_addons_stack(
            ctx,
            cfg,
            pulumi.Output.from_input(_mock_cluster_output("sandbox")),
            pulumi.Output.secret(_mock_cluster_secrets()),
            pulumi.Output.from_input(net_out),
            network_secrets=pulumi.Output.secret(net_sec),
        )
        await _await_cluster_addons_resources(resources)

        arc = resources["arc"]
        assert arc is not None
        assert arc.runner_scale_set_name == "docia-arc-sandbox"

        # protect=False en sandbox sur toutes les ressources ARC
        assert arc.systems_namespace._protect is False  # type: ignore[attr-defined]
        assert arc.runners_namespace._protect is False  # type: ignore[attr-defined]
        assert arc.github_app_secret._protect is False  # type: ignore[attr-defined]
        assert arc.controller_release._protect is False  # type: ignore[attr-defined]
        assert arc.scale_set_release._protect is False  # type: ignore[attr-defined]
        for netpol in arc.network_policies.all_policies():
            assert netpol._protect is False  # type: ignore[attr-defined]

        # Egress K8s NetPol limité à `private_subnet_cidr:5432` (pas de 0.0.0.0/0 ni 172.16.0.0/24)
        netpol_runners = next(
            np.inputs
            for np in mocks.resources_by_type("kubernetes:networking.k8s.io/v1:NetworkPolicy")
            if np.inputs["metadata"]["name"] == "netpol-arc-runners"
        )
        egress = netpol_runners["spec"]["egress"]
        assert len(egress) == 1
        assert egress[0] == {
            "to": [{"ipBlock": {"cidr": "172.16.8.0/22"}}],
            "ports": [{"protocol": "TCP", "port": 5432}],
        }
        assert "172.16.0.0/24" not in json.dumps(egress)

        exported = get_exported_outputs()
        stack_data = await resolve_output(pulumi.Output.from_input(exported[STACK_DATA_KEY]))
        assert stack_data["arc_runner_scale_set_name"] == "docia-arc-sandbox"

    run_with_pulumi_mocks(mocks, _check, project="cluster_addons", stack="sandbox")


@pytest.mark.parametrize(
    ("env", "arc_cfg", "match"),
    [
        (
            "staging",
            ArcConfig(enabled=False, controller_chart_version="latest"),
            "Version Helm ARC",
        ),
        ("staging", ArcConfig(enabled=False, controller_chart_version=""), "Version Helm ARC"),
        ("staging", ArcConfig(enabled=False, scale_set_chart_version="latest"), "Version Helm ARC"),
        (
            "staging",
            ArcConfig(enabled=False, runner_image="ghcr.io/actions/actions-runner:2.338.2"),
            "arc_runner_image invalide",
        ),
        (
            "staging",
            ArcConfig(
                enabled=False,
                runner_image="ghcr.io/actions/actions-runner:2.338.2@sha256:" + "0" * 64,
            ),
            "arc_runner_image invalide",
        ),
        (
            "staging",
            ArcConfig(
                enabled=False,
                runner_image="docker.io/evil/actions-runner:2.338.2@sha256:" + "a" * 64,
            ),
            "arc_runner_image invalide",
        ),
        (
            "staging",
            ArcConfig(enabled=False, github_config_url="http://github.com/etalab-ia/repo"),
            "arc_github_config_url invalide",
        ),
        (
            "staging",
            ArcConfig(enabled=False, github_config_url="https://gitlab.com/etalab-ia/repo"),
            "arc_github_config_url invalide",
        ),
        (
            "staging",
            ArcConfig(enabled=False, github_config_url="https://github.com/etalab-ia"),
            "arc_github_config_url invalide",
        ),
        (
            "staging",
            ArcConfig(enabled=False, github_config_url="https://github.com/etalab-ia/."),
            "arc_github_config_url invalide",
        ),
        (
            "staging",
            ArcConfig(enabled=False, github_config_url="https://github.com/etalab-ia/.."),
            "arc_github_config_url invalide",
        ),
        (
            "staging",
            ArcConfig(enabled=False, github_config_url="https://github.com/./document-ia-infra"),
            "arc_github_config_url invalide",
        ),
        (
            "staging",
            ArcConfig(enabled=False, github_config_url="https://github.com/../document-ia-infra"),
            "arc_github_config_url invalide",
        ),
        ("staging", ArcConfig(enabled=False, min_runners=-1), "Bornes runners ARC"),
        ("staging", ArcConfig(enabled=False, max_runners=0), "Bornes runners ARC"),
        ("staging", ArcConfig(enabled=False, max_runners=6), "Bornes runners ARC"),
        ("staging", ArcConfig(enabled=False, min_runners=3, max_runners=2), "Bornes runners ARC"),
        ("staging", ArcConfig(enabled=False, min_runners=True), "Bornes runners ARC"),
        (
            "prod",
            ArcConfig(enabled=False, analytics_subnet_cidr="203.0.113.0/24"),
            "RFC 1918",
        ),
        (
            "prod",
            ArcConfig(enabled=False, analytics_subnet_cidr="172.16.0.1/24"),
            "arc_analytics_subnet_cidr invalide",
        ),
        (
            "prod",
            ArcConfig(enabled=False, analytics_subnet_cidr="not-a-cidr"),
            "arc_analytics_subnet_cidr invalide",
        ),
        (
            "staging",
            ArcConfig(enabled=False, analytics_subnet_cidr="172.16.0.0/24"),
            "uniquement autorisé en 'prod'",
        ),
        (
            "sandbox",
            ArcConfig(enabled=False, analytics_subnet_cidr="172.16.0.0/24"),
            "uniquement autorisé en 'prod'",
        ),
        (
            "staging",
            ArcConfig(enabled=False, runner_scale_set_name="INVALID_NAME"),
            "arc_runner_scale_set_name invalide",
        ),
        (
            "staging",
            ArcConfig(enabled=False, runner_scale_set_name=""),
            "arc_runner_scale_set_name invalide",
        ),
    ],
)
def test_validate_arc_config_enforces_static_guardrails_even_when_disabled(
    env: str,
    arc_cfg: ArcConfig,
    match: str,
) -> None:
    """Les paramètres statiques ARC sont validés fail-closed même lorsque `arc_enabled=False`."""
    with pytest.raises(ValueError, match=match):
        validate_arc_config(_addons_context(env), arc_cfg)


def test_validate_arc_config_skips_github_app_credentials_when_disabled() -> None:
    """Lorsque `arc_enabled=False`, les identifiants GitHub App ne sont ni exigés ni validés."""
    cfg = ArcConfig(
        enabled=False,
        github_app_id="not-a-number",
        github_app_installation_id="",
        github_app_private_key=None,
    )
    assert validate_arc_config(_addons_context("staging"), cfg) is None


@pytest.mark.parametrize(
    ("app_id", "install_id", "has_key", "match"),
    [
        (None, "12345", True, "arc_github_app_id requis"),
        ("", "12345", True, "arc_github_app_id requis"),
        ("0", "12345", True, "arc_github_app_id requis"),
        ("abc", "12345", True, "arc_github_app_id requis"),
        ("12345", None, True, "arc_github_app_installation_id requis"),
        ("12345", "0", True, "arc_github_app_installation_id requis"),
        ("12345", "xyz", True, "arc_github_app_installation_id requis"),
        ("12345", "67890", False, "arc_github_app_private_key.*requis"),
    ],
)
def test_validate_arc_config_requires_valid_github_app_credentials_when_enabled(
    app_id: str | None,
    install_id: str | None,
    has_key: bool,
    match: str,
) -> None:
    """Lorsque `arc_enabled=True`, les identifiants GitHub App invalides ou absents échouent."""
    mocks = DocumentIAMocks()

    def _check() -> None:
        cfg = ArcConfig(
            enabled=True,
            github_app_id=app_id,
            github_app_installation_id=install_id,
            github_app_private_key=pulumi.Output.secret(_synthetic_pem()) if has_key else None,
        )
        with pytest.raises(ValueError, match=match):
            validate_arc_config(_addons_context("staging"), cfg)

    run_with_pulumi_mocks(mocks, _check, project="cluster_addons", stack="staging")


def test_validate_pem_private_key_accepts_pkcs1_pkcs8_and_never_leaks_secret() -> None:
    """`_validate_pem_private_key` accepte PKCS#1/PKCS#8 et ne fuit jamais la valeur en erreur."""
    pkcs1 = _synthetic_pem("RSA PRIVATE KEY", "LINE1\r\nLINE2")
    pkcs8 = _synthetic_pem("PRIVATE KEY", "LINE1\nLINE2")
    assert _validate_pem_private_key(pkcs1).endswith("\n")
    assert _validate_pem_private_key(pkcs8).endswith("\n")

    sentinel = "ULTRA_SECRET_PEM_SENTINEL_DO_NOT_LEAK_999"
    dashes = "-" * 5
    invalid_pems: list[Any] = [
        None,
        "",
        "   ",
        sentinel,
        f"{dashes}BEGIN RSA PRIVATE KEY{dashes}\n{sentinel}\n{dashes}END PRIVATE KEY{dashes}",
        f"{dashes}BEGIN PRIVATE KEY{dashes}\n{sentinel}\n{dashes}END RSA PRIVATE KEY{dashes}",
        f"{dashes}BEGIN CERTIFICATE{dashes}\n{sentinel}\n{dashes}END CERTIFICATE{dashes}",
        f"{dashes}BEGIN RSA PRIVATE KEY{dashes}\n{dashes}END RSA PRIVATE KEY{dashes}",
    ]
    for bad in invalid_pems:
        with pytest.raises(ValueError) as exc_info:
            _validate_pem_private_key(bad)
        assert sentinel not in str(exc_info.value)

    # Validation également déclenchée dans build_cluster_addons_stack via `.apply(...)` sans fuite
    mocks = DocumentIAMocks()
    ctx = _addons_context("staging")

    async def _check() -> None:
        cfg = ClusterAddonsStackConfig(
            cluster_env="staging",
            network_env="staging",
            arc=ArcConfig(
                enabled=True,
                github_app_id="123456",
                github_app_installation_id="98765432",
                github_app_private_key=pulumi.Output.secret(sentinel),
            ),
        )
        resources = build_cluster_addons_stack(
            ctx,
            cfg,
            pulumi.Output.from_input(_mock_cluster_output("staging")),
            pulumi.Output.secret(_mock_cluster_secrets()),
            pulumi.Output.from_input(_mock_network_output("staging")),
            network_secrets=pulumi.Output.secret(_mock_network_secrets("staging")),
        )
        await _await_cluster_addons_resources(resources)

    with pytest.raises(ValueError, match="valeur masquée") as exc_info:
        run_with_pulumi_mocks(mocks, _check, project="cluster_addons", stack="staging")
    assert sentinel not in str(exc_info.value)


def test_arc_config_repr_hides_private_key() -> None:
    """`repr(ArcConfig(...))` masque `github_app_private_key` (défense en profondeur)."""
    assert "github_app_private_key" not in repr(ArcConfig())

    mocks = DocumentIAMocks()
    sentinel = "ULTRA_SECRET_REPR_SENTINEL_12345"

    def _check() -> None:
        cfg = ArcConfig(
            enabled=True,
            github_app_id="123456",
            github_app_installation_id="7890123",
            github_app_private_key=pulumi.Output.secret(_synthetic_pem(body=sentinel)),
        )
        rendered = repr(cfg)
        assert "github_app_private_key" not in rendered
        assert sentinel not in rendered

    run_with_pulumi_mocks(mocks, _check, project="cluster_addons", stack="staging")


def test_arc_config_strips_whitespace_on_scale_set_name_and_github_app_ids() -> None:
    """`.strip()` est appliqué uniformément sur scale_set_name, app_id et installation_id."""
    mocks = DocumentIAMocks()
    ctx = _addons_context("staging")
    pem = _synthetic_pem()

    async def _check() -> None:
        arc_cfg = ArcConfig(
            enabled=True,
            runner_scale_set_name="  custom-arc-staging  ",
            github_app_id="  123456  ",
            github_app_installation_id="  98765432  ",
            github_app_private_key=pulumi.Output.secret(pem),
        )
        assert validate_arc_config(ctx, arc_cfg) == "custom-arc-staging"

        resources = build_cluster_addons_stack(
            ctx,
            ClusterAddonsStackConfig(cluster_env="staging", network_env="staging", arc=arc_cfg),
            pulumi.Output.from_input(_mock_cluster_output("staging")),
            pulumi.Output.secret(_mock_cluster_secrets()),
            pulumi.Output.from_input(_mock_network_output("staging")),
            network_secrets=pulumi.Output.secret(_mock_network_secrets("staging")),
        )
        await _await_cluster_addons_resources(resources)

        arc = resources["arc"]
        assert arc is not None
        assert arc.runner_scale_set_name == "custom-arc-staging"

        secrets_by_name = {
            s.inputs["metadata"]["name"]: s.inputs
            for s in mocks.resources_by_type("kubernetes:core/v1:Secret")
        }
        arc_secret = secrets_by_name["arc-github-app-secret"]
        assert is_rpc_secret(arc_secret["stringData"]) is True
        unwrapped = unwrap_rpc_secret(arc_secret["stringData"])
        assert unwrapped["github_app_id"] == "123456"
        assert unwrapped["github_app_installation_id"] == "98765432"

        releases_by_name = {
            r.inputs["name"]: r.inputs
            for r in mocks.resources_by_type("kubernetes:helm.sh/v3:Release")
        }
        assert "custom-arc-staging" in releases_by_name
        assert releases_by_name["custom-arc-staging"]["values"]["runnerScaleSetName"] == (
            "custom-arc-staging"
        )

    run_with_pulumi_mocks(mocks, _check, project="cluster_addons", stack="staging")


# =============================================================================
# 6. Helper StackReference & validation `stacks/cluster_addons/Pulumi.*.yaml`
# =============================================================================


def test_get_cluster_addons_stack_output_helper() -> None:
    expected: ClusterAddonsStackOutput = {
        "boundary": "staging",
        "ingress_class_name": "traefik",
        "cert_manager_issuer_name": "letsencrypt-prod",
        "load_balancer_ip": "203.0.113.20",
        "namespaces": {"staging": "docia-staging"},
        "arc_runner_scale_set_name": "docia-arc-staging",
    }
    mocks = DocumentIAMocks(stack_outputs={"organization/cluster_addons/staging": expected})

    async def _run() -> None:
        out = await resolve_output(get_cluster_addons_stack_output("staging"))
        assert out == expected

    run_with_pulumi_mocks(mocks, _run, project="apps", stack="staging")


@pytest.mark.parametrize("env", ["staging", "sandbox", "prod"])
def test_cluster_addons_pulumi_yaml_configs_are_valid(env: str) -> None:
    """Chaque `Pulumi.<env>.yaml` de `stacks/cluster_addons` est valide et sans secret en clair."""
    yaml_path = _REPO_ROOT / "stacks" / "cluster_addons" / f"Pulumi.{env}.yaml"
    assert yaml_path.is_file(), f"Fichier manquant : {yaml_path}"

    raw = yaml.safe_load(yaml_path.read_text(encoding="utf-8"))
    assert isinstance(raw, dict)
    raw_cfg = raw.get("config")
    assert isinstance(raw_cfg, dict)

    stripped: dict[str, Any] = {}
    secrets: dict[str, str] = {}
    for key, val in raw_cfg.items():
        assert key.startswith("cluster_addons:"), f"Clé hors namespace 'cluster_addons:' : {key}"
        short_key = key.removeprefix("cluster_addons:")
        if isinstance(val, dict) and set(val.keys()) == {"secure"}:
            assert isinstance(val["secure"], str) and val["secure"].startswith("v1:")
            secrets[short_key] = (
                _synthetic_pem()
                if short_key == "arc_github_app_private_key"
                else "synthetic-secret"
            )
        else:
            stripped[short_key] = val

    assert "arc_github_app_private_key" not in stripped, (
        "cluster_addons:arc_github_app_private_key ne doit jamais être en clair dans Pulumi.*.yaml"
    )
    assert "arc_github_app_private_key" in secrets

    ctx = _addons_context(env)

    async def _run() -> None:
        fake = cast(pulumi.Config, _FakeConfig(stripped, secrets=secrets))
        cfg = load_cluster_addons_config(fake, env=env, is_prod=ctx.is_prod)
        assert cfg.acme_email == "document.ia.admin@beta.gouv.fr"
        if ctx.is_prod:
            assert cfg.traefik_replicas == 2
        assert cfg.arc.enabled is True
        assert cfg.arc.github_app_id
        assert cfg.arc.github_app_installation_id
        assert cfg.arc.controller_chart_version == DEFAULT_ARC_CHART_VERSION
        assert cfg.arc.scale_set_chart_version == DEFAULT_ARC_CHART_VERSION
        assert cfg.arc.runner_image == DEFAULT_ARC_RUNNER_IMAGE
        assert cfg.arc.github_config_url == DEFAULT_ARC_GITHUB_CONFIG_URL
        assert cfg.arc.min_runners == 0
        assert cfg.arc.max_runners == 2
        if env == "prod":
            assert cfg.arc.analytics_subnet_cidr == "172.16.0.0/24"
        else:
            assert cfg.arc.analytics_subnet_cidr is None
        assert validate_cluster_addons_config(ctx, cfg) == (env,)

    run_with_pulumi_mocks(DocumentIAMocks(), _run, project="cluster_addons", stack=env)


def test_prod_arc_analytics_subnet_cidr_matches_base_shared_yaml() -> None:
    """`arc_analytics_subnet_cidr` en prod égale `base`, absent en staging/sandbox."""
    base_yaml = _REPO_ROOT / "stacks" / "base" / "Pulumi.shared.yaml"
    prod_yaml = _REPO_ROOT / "stacks" / "cluster_addons" / "Pulumi.prod.yaml"
    staging_yaml = _REPO_ROOT / "stacks" / "cluster_addons" / "Pulumi.staging.yaml"
    sandbox_yaml = _REPO_ROOT / "stacks" / "cluster_addons" / "Pulumi.sandbox.yaml"

    base_raw = yaml.safe_load(base_yaml.read_text(encoding="utf-8"))
    prod_raw = yaml.safe_load(prod_yaml.read_text(encoding="utf-8"))
    staging_raw = yaml.safe_load(staging_yaml.read_text(encoding="utf-8"))
    sandbox_raw = yaml.safe_load(sandbox_yaml.read_text(encoding="utf-8"))
    assert isinstance(base_raw, dict) and isinstance(base_raw.get("config"), dict)
    assert isinstance(prod_raw, dict) and isinstance(prod_raw.get("config"), dict)
    assert isinstance(staging_raw, dict) and isinstance(staging_raw.get("config"), dict)
    assert isinstance(sandbox_raw, dict) and isinstance(sandbox_raw.get("config"), dict)

    base_cidr = base_raw["config"].get("base:analytics_subnet_cidr")
    prod_cidr = prod_raw["config"].get("cluster_addons:arc_analytics_subnet_cidr")
    assert base_cidr == "172.16.0.0/24"
    assert prod_cidr == base_cidr
    assert "cluster_addons:arc_analytics_subnet_cidr" not in staging_raw["config"]
    assert "cluster_addons:arc_analytics_subnet_cidr" not in sandbox_raw["config"]


def test_arc_private_key_uses_distinct_salts_and_ciphertexts_per_stack() -> None:
    """Les 3 stacks cluster_addons utilisent des `encryptionsalt` et ciphertexts `v1:` distincts."""
    salts: list[str] = []
    ciphertexts: list[str] = []

    for env in ("staging", "sandbox", "prod"):
        stack_yaml = _REPO_ROOT / "stacks" / "cluster_addons" / f"Pulumi.{env}.yaml"
        raw = yaml.safe_load(stack_yaml.read_text(encoding="utf-8"))
        assert isinstance(raw, dict)
        salt = raw.get("encryptionsalt")
        assert isinstance(salt, str) and salt.startswith("v1:")
        salts.append(salt)

        config = raw.get("config")
        assert isinstance(config, dict)
        secret_entry = config.get("cluster_addons:arc_github_app_private_key")
        assert isinstance(secret_entry, dict)
        secure_val = secret_entry.get("secure")
        assert isinstance(secure_val, str) and secure_val.startswith("v1:")
        ciphertexts.append(secure_val)

    assert len(set(salts)) == 3
    assert len(set(ciphertexts)) == 3


# =============================================================================
# 7. SEC-09 : NetworkPolicies & CiliumNetworkPolicies des 5 namespaces système
# =============================================================================


def test_system_network_policies_all_five_namespaces_invariants() -> None:
    """Vérifie les 3 NetPols K8s + 1 CNP sur les 5 namespaces système et les invariants négatifs."""
    mocks = DocumentIAMocks()
    ctx = _addons_context("staging")
    pem = _synthetic_pem()
    net_out = _mock_network_output(
        "staging",
        zone="fr-par-1",
        private_subnet_cidr="172.16.4.0/22",
        lb_public_ip="203.0.113.42",
    )
    net_sec = _mock_network_secrets("staging")

    async def _check() -> None:
        recorded_depends_on: dict[str, list[pulumi.Input[pulumi.Resource]]] = {}

        def _capture_options(
            args: pulumi.ResourceTransformationArgs,
        ) -> pulumi.ResourceTransformationResult | None:
            deps = args.opts.depends_on
            if isinstance(deps, list):
                recorded_depends_on[args.name] = list(deps)
            return None

        pulumi.runtime.register_stack_transformation(_capture_options)

        cfg = ClusterAddonsStackConfig(
            cluster_env="staging",
            network_env="staging",
            metrics_enabled=True,
            arc=ArcConfig(
                enabled=True,
                github_app_id="123456",
                github_app_installation_id="98765432",
                github_app_private_key=pulumi.Output.secret(pem),
            ),
        )
        resources = build_cluster_addons_stack(
            ctx,
            cfg,
            pulumi.Output.from_input(_mock_cluster_output("staging")),
            pulumi.Output.secret(_mock_cluster_secrets()),
            pulumi.Output.from_input(net_out),
            network_secrets=pulumi.Output.secret(net_sec),
        )
        await _await_cluster_addons_resources(resources)

        # 0. Aucune ressource Namespace Pulumi pour les namespaces Helm (traefik/cert-manager/keda)
        managed_ns_names = {
            ns.inputs["metadata"]["name"]
            for ns in mocks.resources_by_type("kubernetes:core/v1:Namespace")
        }
        assert managed_ns_names.isdisjoint({"traefik", "cert-manager", "keda"})

        # Indexation par (namespace, name)
        netpols_by_key = {
            (np.inputs["metadata"]["namespace"], np.inputs["metadata"]["name"]): np.inputs
            for np in mocks.resources_by_type("kubernetes:networking.k8s.io/v1:NetworkPolicy")
        }
        cnps_by_key = {
            (r.inputs["metadata"]["namespace"], r.inputs["metadata"]["name"]): r.inputs
            for r in mocks.resources
            if r.type_token == "kubernetes:cilium.io/v2:CiliumNetworkPolicy"
        }

        # 1. Présence de default-deny-all + allow-coredns-egress dans les 5 namespaces système
        for sys_ns in ("traefik", "cert-manager", "keda", "monitoring", "arc-systems"):
            dd = netpols_by_key[(sys_ns, "default-deny-all")]
            assert dd["spec"]["podSelector"] == {}
            assert dd["spec"]["policyTypes"] == ["Ingress", "Egress"]

            dns = netpols_by_key[(sys_ns, "allow-coredns-egress")]
            assert dns["spec"]["podSelector"] == {}
            assert dns["spec"]["policyTypes"] == ["Egress"]
            assert dns["spec"]["egress"] == [
                {
                    "to": [
                        {
                            "namespaceSelector": {
                                "matchLabels": {"kubernetes.io/metadata.name": "kube-system"}
                            },
                            "podSelector": {"matchLabels": {"k8s-app": "kube-dns"}},
                        }
                    ],
                    "ports": [
                        {"protocol": "UDP", "port": 53},
                        {"protocol": "TCP", "port": 53},
                    ],
                }
            ]

        # 2. `traefik`
        np_traefik = netpols_by_key[("traefik", "netpol-traefik")]["spec"]
        assert np_traefik["policyTypes"] == ["Ingress", "Egress"]
        assert np_traefik["ingress"] == [
            {"ports": [{"protocol": "TCP", "port": 8000}, {"protocol": "TCP", "port": 8443}]}
        ]
        assert np_traefik["egress"] == [
            {
                "to": [
                    {
                        "namespaceSelector": {
                            "matchLabels": {"kubernetes.io/metadata.name": "docia-staging"}
                        }
                    }
                ],
                "ports": [{"protocol": "TCP", "port": 8000}, {"protocol": "TCP", "port": 8089}],
            },
            {
                "to": [
                    {
                        "namespaceSelector": {
                            "matchLabels": {"kubernetes.io/metadata.name": "docia-evals"}
                        }
                    }
                ],
                "ports": [{"protocol": "TCP", "port": 8501}, {"protocol": "TCP", "port": 8089}],
            },
            {
                "to": [
                    {
                        "namespaceSelector": {
                            "matchLabels": {"kubernetes.io/metadata.name": "docia-metabase"}
                        }
                    }
                ],
                "ports": [
                    {"protocol": "TCP", "port": 3000},
                    {"protocol": "TCP", "port": 4180},
                    {"protocol": "TCP", "port": 8089},
                ],
            },
        ]
        cnp_traefik = cnps_by_key[("traefik", TRAEFIK_CNP_NAME)]
        assert cnp_traefik["apiVersion"] == CILIUM_API_VERSION
        assert cnp_traefik["spec"] == {
            "endpointSelector": {},
            "egress": [
                {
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
            ],
        }
        assert recorded_depends_on["netpol-traefik-documentia-staging"] == [
            resources["traefik_release"]
        ]
        assert recorded_depends_on["cnp-traefik-apiserver-documentia-staging"] == [
            resources["traefik_release"]
        ]

        # 3. `cert-manager`
        np_cm = netpols_by_key[("cert-manager", "netpol-cert-manager")]["spec"]
        assert np_cm["policyTypes"] == ["Ingress", "Egress"]
        assert np_cm["ingress"] == [
            {
                "from": [{"podSelector": {}}],
                "ports": [{"protocol": "TCP", "port": 10250}],
            }
        ]
        assert np_cm["egress"] == [
            {
                "to": [{"podSelector": {}}],
                "ports": [{"protocol": "TCP", "port": 10250}],
            },
            {
                "to": [
                    {
                        "ipBlock": {
                            "cidr": "0.0.0.0/0",
                            "except": list(PRIVATE_EGRESS_EXCEPT_CIDRS),
                        }
                    }
                ],
                "ports": [{"protocol": "TCP", "port": 443}],
            },
            {
                "to": [{"ipBlock": {"cidr": "203.0.113.42/32"}}],
                "ports": [{"protocol": "TCP", "port": 80}],
            },
        ]
        cnp_cm = cnps_by_key[("cert-manager", CERT_MANAGER_CNP_NAME)]
        assert cnp_cm["apiVersion"] == CILIUM_API_VERSION
        assert cnp_cm["spec"] == {
            "endpointSelector": {},
            "ingress": [
                {
                    "fromEntities": ["kube-apiserver", "host", "remote-node"],
                    "toPorts": [{"ports": [{"port": "10250", "protocol": "TCP"}]}],
                }
            ],
            "egress": [
                {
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
            ],
        }
        assert recorded_depends_on["netpol-cert-manager-documentia-staging"] == [
            resources["cert_manager_release"]
        ]

        # 4. `keda`
        np_keda = netpols_by_key[("keda", "netpol-keda")]["spec"]
        assert np_keda["policyTypes"] == ["Ingress", "Egress"]
        assert np_keda["ingress"] == [{"from": [{"podSelector": {}}]}]
        assert np_keda["egress"] == [
            {"to": [{"podSelector": {}}]},
            {
                "to": [{"ipBlock": {"cidr": "172.16.4.0/22"}}],
                "ports": [{"protocol": "TCP", "port": 6379}],
            },
        ]
        cnp_keda = cnps_by_key[("keda", KEDA_CNP_NAME)]
        assert cnp_keda["apiVersion"] == CILIUM_API_VERSION
        assert cnp_keda["spec"] == {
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
            "egress": [
                {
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
            ],
        }
        assert recorded_depends_on["netpol-keda-documentia-staging"] == [resources["keda_release"]]

        # 5. `monitoring`
        np_mon = netpols_by_key[("monitoring", "netpol-monitoring")]["spec"]
        assert np_mon["policyTypes"] == ["Ingress", "Egress"]
        assert np_mon["ingress"] == [{"from": [{"podSelector": {}}]}]
        assert np_mon["egress"] == [
            {"to": [{"podSelector": {}}]},
            {
                "to": [
                    {
                        "ipBlock": {
                            "cidr": "0.0.0.0/0",
                            "except": list(PRIVATE_EGRESS_EXCEPT_CIDRS),
                        }
                    }
                ],
                "ports": [{"protocol": "TCP", "port": 443}],
            },
        ]
        cnp_mon = cnps_by_key[("monitoring", MONITORING_CNP_NAME)]
        assert cnp_mon["apiVersion"] == CILIUM_API_VERSION
        assert cnp_mon["spec"] == {
            "endpointSelector": {},
            "egress": [
                {
                    "toEntities": ["kube-apiserver"],
                    "toPorts": [
                        {
                            "ports": [
                                {"port": "443", "protocol": "TCP"},
                                {"port": "6443", "protocol": "TCP"},
                            ]
                        }
                    ],
                },
                {
                    "toEntities": ["host", "remote-node"],
                    "toPorts": [{"ports": [{"port": "10250", "protocol": "TCP"}]}],
                },
            ],
        }
        assert recorded_depends_on["netpol-monitoring-documentia-staging"] == [
            resources["monitoring_namespace"]
        ]

        # 6. `arc-systems`
        np_arc_sys = netpols_by_key[("arc-systems", "netpol-arc-systems")]["spec"]
        assert np_arc_sys["policyTypes"] == ["Ingress", "Egress"]
        assert np_arc_sys["ingress"] == []
        assert np_arc_sys["egress"] == [
            {
                "to": [
                    {
                        "ipBlock": {
                            "cidr": "0.0.0.0/0",
                            "except": list(PRIVATE_EGRESS_EXCEPT_CIDRS),
                        }
                    }
                ],
                "ports": [{"protocol": "TCP", "port": 443}],
            }
        ]
        cnp_arc_sys = cnps_by_key[("arc-systems", ARC_SYSTEMS_CNP_NAME)]
        assert cnp_arc_sys["apiVersion"] == CILIUM_API_VERSION
        assert cnp_arc_sys["spec"] == {
            "endpointSelector": {},
            "egress": [
                {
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
            ],
        }
        assert resources["arc"] is not None
        assert recorded_depends_on["netpol-arc-systems-documentia-staging"] == [
            resources["arc"].systems_namespace
        ]

        # 7. Invariants négatifs de sécurité (zéro PG :5432, zéro Redis hors KEDA, zéro fuite)
        for sys_ns in ("traefik", "cert-manager", "keda", "monitoring", "arc-systems"):
            serialized = json.dumps(
                [np for (ns, _), np in netpols_by_key.items() if ns == sys_ns]
                + [cnp for (ns, _), cnp in cnps_by_key.items() if ns == sys_ns]
            )
            assert "5432" not in serialized, f"Port PG :5432 interdit dans {sys_ns}"
            if sys_ns != "keda":
                assert "6379" not in serialized, f"Port Redis :6379 interdit dans {sys_ns}"

        traefik_serialized = json.dumps(np_traefik)
        assert "0.0.0.0/0" not in traefik_serialized
        assert "docia-dbt" not in traefik_serialized
        assert "arc-runners" not in traefik_serialized

    run_with_pulumi_mocks(mocks, _check, project="cluster_addons", stack="staging")


def test_system_network_policies_multi_target_envs_and_conditional_activation() -> None:
    """Vérifie egress Traefik multi-envs + absence de NetPols monitoring/arc lorsque désactivés."""
    mocks = DocumentIAMocks()
    ctx = _addons_context("staging")
    cfg = ClusterAddonsStackConfig(
        cluster_env="staging",
        network_env="staging",
        metrics_enabled=False,
        target_envs=("staging", "sandbox"),
        arc=ArcConfig(enabled=False),
    )

    async def _check() -> None:
        resources = build_cluster_addons_stack(
            ctx,
            cfg,
            pulumi.Output.from_input(_mock_cluster_output("staging")),
            pulumi.Output.secret(_mock_cluster_secrets()),
            pulumi.Output.from_input(_mock_network_output("staging")),
            network_secrets=None,
        )
        await _await_cluster_addons_resources(resources)

        assert resources["network_policies"].monitoring is None
        assert resources["arc"] is None

        # PSA `restricted` appliqué sur tous les namespaces applicatifs multi-envs
        ns_by_name = {
            ns.inputs["metadata"]["name"]: ns.inputs["metadata"]["labels"]
            for ns in mocks.resources_by_type("kubernetes:core/v1:Namespace")
        }
        assert set(ns_by_name.keys()) == {"docia-staging", "docia-sandbox"}
        for ns_name in ("docia-staging", "docia-sandbox"):
            for psa_key, psa_val in PSA_RESTRICTED_LABELS.items():
                assert ns_by_name[ns_name][psa_key] == psa_val

        # Aucune NetPol ni CNP créée dans `monitoring` ou `arc-systems`
        netpol_namespaces = {
            np.inputs["metadata"]["namespace"]
            for np in mocks.resources_by_type("kubernetes:networking.k8s.io/v1:NetworkPolicy")
        }
        assert netpol_namespaces == {"traefik", "cert-manager", "keda"}

        cnp_namespaces = {
            r.inputs["metadata"]["namespace"]
            for r in mocks.resources
            if r.type_token == "kubernetes:cilium.io/v2:CiliumNetworkPolicy"
        }
        assert cnp_namespaces == {"traefik", "cert-manager", "keda"}

        # `netpol-traefik` autorise egress vers staging, sandbox, evals et metabase
        np_traefik = next(
            np.inputs["spec"]
            for np in mocks.resources_by_type("kubernetes:networking.k8s.io/v1:NetworkPolicy")
            if np.inputs["metadata"]["name"] == "netpol-traefik"
        )
        target_ns_list = [
            rule["to"][0]["namespaceSelector"]["matchLabels"]["kubernetes.io/metadata.name"]
            for rule in np_traefik["egress"]
        ]
        assert target_ns_list == [
            "docia-staging",
            "docia-sandbox",
            "docia-evals",
            "docia-metabase",
        ]

    run_with_pulumi_mocks(mocks, _check, project="cluster_addons", stack="staging")


def test_system_network_policies_protect_flag_prod_vs_non_prod() -> None:
    """Vérifie `protect=True` en `prod` et `protect=False` en `staging` sur toutes les NetPols."""
    for env, expected_protect in (("staging", False), ("prod", True)):
        mocks = DocumentIAMocks()
        ctx = _addons_context(env)
        cfg = ClusterAddonsStackConfig(
            cluster_env=env,
            network_env=env,
            lb_type="LB-GP-M" if env == "prod" else "LB-S",
            traefik_replicas=2 if env == "prod" else 1,
            metrics_enabled=True,
        )

        async def _check(
            _ctx: InfraContext = ctx,
            _cfg: ClusterAddonsStackConfig = cfg,
            _env: str = env,
            _expected_protect: bool = expected_protect,
        ) -> None:
            resources = build_cluster_addons_stack(
                _ctx,
                _cfg,
                pulumi.Output.from_input(_mock_cluster_output(_env)),
                pulumi.Output.secret(_mock_cluster_secrets()),
                pulumi.Output.from_input(_mock_network_output(_env)),
                network_secrets=pulumi.Output.secret(_mock_network_secrets(_env)),
            )
            await _await_cluster_addons_resources(resources)
            for policy in resources["network_policies"].all_policies():
                assert policy._protect is _expected_protect  # type: ignore[attr-defined]

        run_with_pulumi_mocks(mocks, _check, project="cluster_addons", stack=env)


def test_arc_extra_egress_fqdns_added_to_https_cnp() -> None:
    """`arc_extra_egress_fqdns` est normalisé, dédupliqué et ajouté à `cnp-arc-https-egress`."""
    mocks = DocumentIAMocks()
    ctx = _addons_context("staging")
    pem = _synthetic_pem("PRIVATE KEY", "SYNTHETIC_PEM_BODY_EXTRA_FQDN_TEST")
    net_out = _mock_network_output("staging", zone="fr-par-1", private_subnet_cidr="172.16.4.0/22")
    net_sec = _mock_network_secrets("staging")

    async def _check() -> None:
        cfg = ClusterAddonsStackConfig(
            cluster_env="staging",
            network_env="staging",
            arc=ArcConfig(
                enabled=True,
                github_app_id="123456",
                github_app_installation_id="98765432",
                github_app_private_key=pulumi.Output.secret(pem),
                arc_extra_egress_fqdns=("CUSTOM.EXAMPLE.GOUV.FR", "github.com"),
            ),
        )
        resources = build_cluster_addons_stack(
            ctx,
            cfg,
            pulumi.Output.from_input(_mock_cluster_output("staging")),
            pulumi.Output.secret(_mock_cluster_secrets()),
            pulumi.Output.from_input(net_out),
            network_secrets=pulumi.Output.secret(net_sec),
        )
        await _await_cluster_addons_resources(resources)

        cnp_https = next(
            r
            for r in mocks.resources
            if r.type_token == "kubernetes:cilium.io/v2:CiliumNetworkPolicy"
            and r.inputs["metadata"]["name"] == ARC_HTTPS_EGRESS_CNP_NAME
        )
        to_fqdns = cnp_https.inputs["spec"]["egress"][1]["toFQDNs"]
        match_names = [entry["matchName"] for entry in to_fqdns if "matchName" in entry]
        assert "custom.example.gouv.fr" in match_names
        assert match_names.count("github.com") == 1

    run_with_pulumi_mocks(mocks, _check, project="cluster_addons", stack="staging")


@pytest.mark.parametrize(
    "bad_extra_fqdns",
    [
        ("*.example.com",),
        ("192.0.2.1",),
        ("localhost",),
        ("",),
    ],
)
def test_validate_arc_config_rejects_invalid_extra_egress_fqdns(
    bad_extra_fqdns: tuple[str, ...],
) -> None:
    """`validate_arc_config` rejette les wildcards, IPs littérales et FQDNs invalides."""
    ctx = _addons_context("staging")
    with pytest.raises(ValueError, match="arc_extra_egress_fqdns"):
        validate_arc_config(
            ctx,
            ArcConfig(enabled=False, arc_extra_egress_fqdns=bad_extra_fqdns),
        )
