from __future__ import annotations

import json
import os
import shlex
import stat
import subprocess
from pathlib import Path
from typing import Any, cast

import pulumi
import pytest
import yaml
from pulumi.runtime.rpc import is_rpc_secret, unwrap_rpc_secret

from cluster import (
    ClusterStackOutput,
    ClusterStackSecrets,
    get_cluster_stack_output,
    get_cluster_stack_secrets,
)
from cluster.__main__ import (
    ClusterStackConfig,
    ClusterStackResources,
    _extract_kubeconfig,
    _parse_lb_reserved_ip_id,
    _validate_rfc1918_cidr,
    build_cluster_stack,
    load_cluster_config,
    validate_cluster_config,
)
from cluster.arc import (
    DEFAULT_ARC_CHART_VERSION,
    DEFAULT_ARC_GITHUB_CONFIG_URL,
    DEFAULT_ARC_RUNNER_IMAGE,
    PRIVATE_EGRESS_EXCEPT_CIDRS,
    ArcConfig,
    _validate_pem_private_key,
    load_arc_config,
    validate_arc_config,
)
from infra_lib import STACK_DATA_KEY, STACK_SECRETS_KEY, InfraContext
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


def _cluster_context(env: str, *, project_id: str = _PROJECT_ID) -> InfraContext:
    return InfraContext(
        env=env,
        stack_name="cluster",
        project_id=project_id,
        region="fr-par",
        zone="fr-par-1",
    )


def _mock_network_output(
    env: str = "staging",
    *,
    zone: str = "fr-par-1",
    private_subnet_cidr: str = "172.16.4.0/22",
    lb_reserved_ip_id: str | None = None,
    lb_public_ip: str = "203.0.113.20",
) -> NetworkStackOutput:
    return {
        "boundary": env,
        "region": "fr-par",
        "zone": zone,
        "vpc_id": "fr-par/vpc-documentia-shared-id",
        "private_network_id": f"fr-par/pn-documentia-{env}-id",
        "private_subnet_cidr": private_subnet_cidr,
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
    """Stub minimal de `pulumi.Config` pour tester `load_cluster_config` hors runtime."""

    def __init__(
        self,
        values: dict[str, Any],
        secrets: dict[str, str] | None = None,
    ) -> None:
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
        return int(val) if val is not None else None

    def get_object(self, key: str) -> Any:
        return self._values.get(key)

    def get_secret(self, key: str) -> pulumi.Output[str] | None:
        val = self._secrets.get(key)
        if val is None:
            return None
        return pulumi.Output.secret(val)


async def _await_cluster_resources(resources: ClusterStackResources) -> None:
    """Attend l'enregistrement complet de toutes les ressources Pulumi de la stack cluster."""
    await resolve_output(resources["kapsule_cluster"].id)
    await resolve_output(resources["api_system_pool"].id)
    await resolve_output(resources["workers_pool"].id)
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
    if resources["k8s_monitoring_release"] is not None:
        await resolve_output(resources["k8s_monitoring_release"].id)
    if resources["arc"] is not None:
        arc = resources["arc"]
        await resolve_output(arc.systems_namespace.id)
        await resolve_output(arc.runners_namespace.id)
        await resolve_output(arc.github_app_secret.id)
        for netpol in arc.network_policies.all_policies():
            await resolve_output(netpol.id)
        await resolve_output(arc.controller_release.id)
        await resolve_output(arc.scale_set_release.id)


# ---------------------------------------------------------------------------
# 1. Chargement & Validation de la configuration
# ---------------------------------------------------------------------------


def test_load_cluster_config_applies_defaults_by_env() -> None:
    """`load_cluster_config` applique les valeurs arbitrées par défaut (non-prod vs prod)."""
    non_prod = load_cluster_config(
        cast(pulumi.Config, _FakeConfig({})),
        env="staging",
        is_prod=False,
    )
    assert non_prod.network_env == "staging"
    assert non_prod.kapsule_version == "1.37.2"
    assert non_prod.pool_zone == "fr-par-1"
    assert non_prod.api_system_node_type == "DEV1-M"
    assert non_prod.api_system_size == 1
    assert non_prod.workers_node_type == "DEV1-M"
    assert non_prod.workers_size == 1
    assert non_prod.workers_min_size == 1
    assert non_prod.workers_max_size == 3
    assert non_prod.lb_type == "LB-S"
    assert non_prod.lb_timeout_server == "120s"
    assert non_prod.traefik_replicas == 1
    assert non_prod.traefik_chart_version == "43.0.0"
    assert non_prod.cert_manager_chart_version == "v1.21.3"
    assert non_prod.cert_manager_enable_staging_issuer is False
    assert non_prod.acme_email == "document.ia.admin@beta.gouv.fr"
    assert non_prod.keda_chart_version == "2.21.1"
    assert non_prod.target_envs is None

    prod = load_cluster_config(
        cast(pulumi.Config, _FakeConfig({})),
        env="prod",
        is_prod=True,
    )
    assert prod.network_env == "prod"
    assert prod.kapsule_version == "1.37.2"
    assert prod.pool_zone == "fr-par-2"
    assert prod.api_system_node_type == "PRO2-XXS"
    assert prod.api_system_size == 2
    assert prod.workers_node_type == "PRO2-XXS"
    assert prod.workers_size == 1
    assert prod.workers_min_size == 1
    assert prod.workers_max_size == 5
    assert prod.lb_type == "LB-GP-M"
    assert prod.traefik_replicas == 2
    assert prod.acme_email == "document.ia.admin@beta.gouv.fr"
    assert prod.cert_manager_enable_staging_issuer is False


def test_load_cluster_config_parses_target_envs_and_rejects_bad_types() -> None:
    """`load_cluster_config` lit `target_envs` et rejette les types invalides."""
    cfg = load_cluster_config(
        cast(pulumi.Config, _FakeConfig({"target_envs": ["staging", "sandbox"]})),
        env="staging",
        is_prod=False,
    )
    assert cfg.target_envs == ("staging", "sandbox")

    with pytest.raises(ValueError, match="liste de noms"):
        load_cluster_config(
            cast(pulumi.Config, _FakeConfig({"target_envs": {"env": "staging"}})),
            env="staging",
        )

    with pytest.raises(ValueError, match="de type str"):
        load_cluster_config(
            cast(pulumi.Config, _FakeConfig({"target_envs": [123]})),
            env="staging",
        )


def test_load_cluster_config_preserves_explicit_empty_network_env() -> None:
    """Un `network_env=""` explicite n'est pas masqué par `env` et échoue en validation."""
    cfg = load_cluster_config(
        cast(pulumi.Config, _FakeConfig({"network_env": ""})),
        env="staging",
        is_prod=False,
    )
    assert cfg.network_env == ""
    with pytest.raises(ValueError, match="network_env invalide"):
        validate_cluster_config(_cluster_context("staging"), cfg)


@pytest.mark.parametrize(
    ("env", "cfg", "expected_envs"),
    [
        ("staging", ClusterStackConfig(network_env="staging"), ("staging",)),
        ("sandbox", ClusterStackConfig(network_env="sandbox"), ("sandbox",)),
        (
            "prod",
            ClusterStackConfig(
                network_env="prod",
                pool_zone="fr-par-2",
                api_system_node_type="PRO2-XXS",
                api_system_size=2,
                workers_node_type="PRO2-XXS",
                workers_size=1,
                workers_min_size=1,
                workers_max_size=5,
                lb_type="LB-GP-M",
                traefik_replicas=2,
            ),
            ("prod",),
        ),
        (
            "staging",
            ClusterStackConfig(
                network_env="staging",
                target_envs=("staging", "sandbox", "staging"),
            ),
            ("staging", "sandbox"),
        ),
    ],
)
def test_validate_cluster_config_accepts_valid_configs(
    env: str,
    cfg: ClusterStackConfig,
    expected_envs: tuple[str, ...],
) -> None:
    """`validate_cluster_config` accepte les configurations valides et déduplique `target_envs`."""
    assert validate_cluster_config(_cluster_context(env), cfg) == expected_envs


@pytest.mark.parametrize(
    ("env", "cfg", "match"),
    [
        ("shared", ClusterStackConfig(), "env='shared'"),
        ("Prod_Bad", ClusterStackConfig(), "Nom d'environnement invalide"),
        ("staging", ClusterStackConfig(network_env="BAD_ENV"), "network_env invalide"),
        ("staging", ClusterStackConfig(network_env="shared"), "network_env invalide"),
        ("staging", ClusterStackConfig(kapsule_version="latest"), "Version Kubernetes"),
        ("staging", ClusterStackConfig(kapsule_version="v1.37.2"), "Version Kubernetes"),
        ("staging", ClusterStackConfig(kapsule_version="1.29.4"), "Version Kubernetes"),
        ("staging", ClusterStackConfig(pool_zone="nl-ams-1"), "Zone de node pool"),
        ("staging", ClusterStackConfig(pool_zone="invalid-zone"), "Zone de node pool"),
        ("staging", ClusterStackConfig(api_system_node_type="bad_node"), "api-system invalide"),
        ("staging", ClusterStackConfig(api_system_node_type="DEV1-"), "api-system invalide"),
        ("staging", ClusterStackConfig(workers_node_type=""), "workers invalide"),
        ("staging", ClusterStackConfig(api_system_size=0), "api_system_size invalide"),
        (
            "prod",
            ClusterStackConfig(
                network_env="prod",
                pool_zone="fr-par-2",
                api_system_node_type="PRO2-XXS",
                api_system_size=1,
                workers_node_type="PRO2-XXS",
                lb_type="LB-GP-M",
                traefik_replicas=2,
            ),
            "api_system_size invalide",
        ),
        ("staging", ClusterStackConfig(workers_min_size=0), "pool workers invalide"),
        (
            "staging",
            ClusterStackConfig(workers_min_size=2, workers_size=1, workers_max_size=3),
            "pool workers invalide",
        ),
        (
            "staging",
            ClusterStackConfig(workers_min_size=1, workers_size=4, workers_max_size=3),
            "pool workers invalide",
        ),
        ("staging", ClusterStackConfig(lb_type="LB-UNKNOWN"), "Load Balancer"),
        (
            "prod",
            ClusterStackConfig(
                network_env="prod",
                pool_zone="fr-par-2",
                api_system_node_type="PRO2-XXS",
                api_system_size=2,
                workers_node_type="PRO2-XXS",
                lb_type="LB-S",
                traefik_replicas=2,
            ),
            "lb_type='LB-S' est interdit en 'prod'",
        ),
        ("staging", ClusterStackConfig(lb_timeout_server="0s"), "lb_timeout_server"),
        ("staging", ClusterStackConfig(lb_timeout_server="120"), "lb_timeout_server"),
        ("staging", ClusterStackConfig(traefik_replicas=0), "traefik_replicas"),
        (
            "prod",
            ClusterStackConfig(
                network_env="prod",
                pool_zone="fr-par-2",
                api_system_node_type="PRO2-XXS",
                api_system_size=2,
                workers_node_type="PRO2-XXS",
                lb_type="LB-GP-M",
                traefik_replicas=1,
            ),
            "traefik_replicas invalide",
        ),
        ("staging", ClusterStackConfig(traefik_chart_version="latest"), "Version Helm"),
        ("staging", ClusterStackConfig(cert_manager_chart_version=""), "Version Helm"),
        ("staging", ClusterStackConfig(keda_chart_version="*"), "Version Helm"),
        ("staging", ClusterStackConfig(acme_email="not-an-email"), "acme_email invalide"),
        ("staging", ClusterStackConfig(acme_email="ops@example.com"), "domaine placeholder"),
        ("staging", ClusterStackConfig(acme_email="ops@sub.example.com"), "domaine placeholder"),
        ("staging", ClusterStackConfig(acme_email="ops@mail.localhost"), "domaine placeholder"),
        ("staging", ClusterStackConfig(target_envs=()), "séquence non vide"),
        ("staging", ClusterStackConfig(target_envs=("shared",)), "environnement cible invalide"),
    ],
)
def test_validate_cluster_config_rejects_invalid_configs(
    env: str,
    cfg: ClusterStackConfig,
    match: str,
) -> None:
    """`validate_cluster_config` rejette fail-closed toute configuration invalide ou risquée."""
    with pytest.raises(ValueError, match=match):
        validate_cluster_config(_cluster_context(env), cfg)


# ---------------------------------------------------------------------------
# 2. Helpers de parsing amont (UUID LB, CIDR RFC 1918, kubeconfig)
# ---------------------------------------------------------------------------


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


def test_extract_kubeconfig_rejects_empty_without_leaking() -> None:
    """`_extract_kubeconfig` rejette les kubeconfigs vides ou absents."""
    assert _extract_kubeconfig([{"configFile": "apiVersion: v1\nkind: Config\n"}]).startswith(
        "apiVersion: v1"
    )
    with pytest.raises(ValueError, match="aucun kubeconfig"):
        _extract_kubeconfig([])
    with pytest.raises(ValueError, match="valeur masquée"):
        _extract_kubeconfig([{"configFile": "   "}])


# ---------------------------------------------------------------------------
# 3. Construction complète de la stack `cluster` (`staging` & `prod`)
# ---------------------------------------------------------------------------


def test_build_cluster_stack_staging_nominal() -> None:
    """Vérifie ressources, annotations CCM, Helm charts, options et exports en `staging`."""
    mocks = DocumentIAMocks()
    ctx = _cluster_context("staging")
    cfg = load_cluster_config(cast(pulumi.Config, _FakeConfig({})), env="staging", is_prod=False)
    net_out = _mock_network_output("staging", zone="fr-par-1", private_subnet_cidr="172.16.4.0/22")

    async def _check() -> None:
        recorded_depends_on: dict[str, list[pulumi.Input[pulumi.Resource]]] = {}
        recorded_ignore_changes: dict[str, list[str]] = {}

        def _capture_options(
            args: pulumi.ResourceTransformationArgs,
        ) -> pulumi.ResourceTransformationResult | None:
            deps = args.opts.depends_on
            if isinstance(deps, list):
                recorded_depends_on[args.name] = list(deps)
            if args.opts.ignore_changes:
                recorded_ignore_changes[args.name] = list(args.opts.ignore_changes)
            return None

        pulumi.runtime.register_stack_transformation(_capture_options)

        net_sec = _mock_network_secrets("staging")
        resources = build_cluster_stack(
            ctx,
            cfg,
            pulumi.Output.from_input(net_out),
            network_secrets=pulumi.Output.from_input(net_sec),
        )

        # Vérification protect=False en staging sur toutes les ressources protégées en prod
        assert resources["kapsule_cluster"]._protect is False
        assert resources["api_system_pool"]._protect is False
        assert resources["workers_pool"]._protect is False
        assert resources["namespaces"]["staging"]._protect is False
        assert resources["traefik_release"]._protect is False
        assert resources["cert_manager_release"]._protect is False
        assert resources["cluster_issuer_prod"]._protect is False
        assert resources["keda_release"]._protect is False

        # Vérification ignore_changes=["size"] sur workers_pool (autoscaling sans drift)
        assert "size" in recorded_ignore_changes.get("pool-workers-documentia-staging", [])

        # Vérification des dépendances explicites depends_on
        assert recorded_depends_on.get("k8s-provider-documentia-staging") == [
            resources["api_system_pool"],
            resources["workers_pool"],
        ]
        assert recorded_depends_on.get("issuer-prod-documentia-staging") == [
            resources["cert_manager_release"],
        ]

        # Résolution des outputs exportés
        exported = get_exported_outputs()
        assert STACK_DATA_KEY in exported
        assert STACK_SECRETS_KEY in exported

        stack_data_out = pulumi.Output.from_input(exported[STACK_DATA_KEY])
        stack_secrets_out = cast(pulumi.Output[dict[str, Any]], exported[STACK_SECRETS_KEY])

        assert await is_output_secret(stack_data_out) is False
        assert await is_output_secret(stack_secrets_out) is True

        stack_data = await resolve_output(stack_data_out)
        stack_secrets = await resolve_output(stack_secrets_out)

        assert set(stack_data.keys()) == set(ClusterStackOutput.__annotations__)
        assert "kubeconfig" not in stack_data
        assert stack_data["boundary"] == "staging"
        assert stack_data["kapsule_cluster_id"] == "fr-par/k8s-documentia-staging-id"
        assert stack_data["kapsule_version"] == "1.37.2"
        assert stack_data["api_system_pool_id"] == "fr-par/pool-api-system-documentia-staging-id"
        assert stack_data["workers_pool_id"] == "fr-par/pool-workers-documentia-staging-id"
        assert stack_data["ingress_class_name"] == "traefik"
        assert stack_data["cert_manager_issuer_name"] == "letsencrypt-prod"
        assert stack_data["load_balancer_ip"] == "203.0.113.20"
        assert stack_data["namespaces"] == {"staging": "docia-staging"}
        assert stack_data["arc_runner_scale_set_name"] is None
        assert resources["arc"] is None

        assert set(stack_secrets.keys()) == set(ClusterStackSecrets.__annotations__)
        assert "apiVersion: v1" in stack_secrets["kubeconfig"]

        # Résolution complète de toutes les ressources Pulumi avant inspection des mocks
        await _await_cluster_resources(resources)
        assert resources["cluster_issuer_staging"] is None

        # 1. Cluster Kapsule
        clusters = mocks.resources_by_type("scaleway:kubernetes/cluster:Cluster")
        assert len(clusters) == 1
        cluster_inputs = clusters[0].inputs
        assert cluster_inputs["name"] == "k8s-documentia-staging"
        assert cluster_inputs["version"] == "1.37.2"
        assert cluster_inputs["cni"] == "cilium"
        assert cluster_inputs["privateNetworkId"] == "fr-par/pn-documentia-staging-id"
        assert cluster_inputs["deleteAdditionalResources"] is False
        assert cluster_inputs["upgradePools"] is False
        assert cluster_inputs["autoUpgrade"]["enable"] is False
        assert cluster_inputs["region"] == "fr-par"
        assert cluster_inputs["projectId"] == _PROJECT_ID
        assert cluster_inputs["tags"] == ctx.default_tags()

        # 2. Node Pools 100 % privés
        pools = mocks.resources_by_type("scaleway:kubernetes/pool:Pool")
        assert len(pools) == 2
        pools_by_name = {p.inputs["name"]: p.inputs for p in pools}

        api_pool = pools_by_name["api-system"]
        assert api_pool["version"] == "1.37.2"
        assert api_pool["nodeType"] == "DEV1-M"
        assert api_pool["size"] == 1
        assert api_pool["zone"] == "fr-par-1"
        assert api_pool["publicIpDisabled"] is True
        assert api_pool["autohealing"] is True
        assert api_pool["autoscaling"] is False
        assert api_pool["waitForPoolReady"] is True
        assert api_pool["labels"] == {"workload": "api-system"}

        workers_pool = pools_by_name["workers"]
        assert workers_pool["version"] == "1.37.2"
        assert workers_pool["nodeType"] == "DEV1-M"
        assert workers_pool["size"] == 1
        assert workers_pool["minSize"] == 1
        assert workers_pool["maxSize"] == 3
        assert workers_pool["zone"] == "fr-par-1"
        assert workers_pool["publicIpDisabled"] is True
        assert workers_pool["autoscaling"] is True
        assert workers_pool["autohealing"] is True
        assert workers_pool["waitForPoolReady"] is True
        assert workers_pool["labels"] == {"workload": "worker"}
        assert workers_pool["taints"] == [
            {"key": "workload", "value": "worker", "effect": "NoSchedule"}
        ]

        # 3. Namespaces applicatif + monitoring
        ns_resources = mocks.resources_by_type("kubernetes:core/v1:Namespace")
        assert len(ns_resources) == 2
        ns_by_name = {ns.inputs["metadata"]["name"]: ns.inputs["metadata"] for ns in ns_resources}
        assert set(ns_by_name) == {"docia-staging", "monitoring"}
        assert ns_by_name["docia-staging"]["labels"] == ctx.k8s_labels("namespace")
        assert ns_by_name["monitoring"]["labels"] == ctx.k8s_labels("monitoring")

        # 4. Helm Releases (Traefik, cert-manager, KEDA, k8s-monitoring)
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

        # 5. ClusterIssuer letsencrypt-prod uniquement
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

    run_with_pulumi_mocks(mocks, _check, project="cluster", stack="staging")


def test_build_cluster_stack_prod_nominal_and_protect_enabled() -> None:
    """Vérifie le dimensionnement `prod` (`PRO2-XXS`, `LB-GP-M`, Traefik HA, `protect=True`)."""
    mocks = DocumentIAMocks()
    ctx = _cluster_context("prod")
    cfg = load_cluster_config(cast(pulumi.Config, _FakeConfig({})), env="prod", is_prod=True)
    net_out = _mock_network_output("prod", zone="fr-par-1", private_subnet_cidr="172.16.12.0/22")

    async def _check() -> None:
        recorded_ignore_changes: dict[str, list[str]] = {}

        def _capture_options(
            args: pulumi.ResourceTransformationArgs,
        ) -> pulumi.ResourceTransformationResult | None:
            if args.opts.ignore_changes:
                recorded_ignore_changes[args.name] = list(args.opts.ignore_changes)
            return None

        pulumi.runtime.register_stack_transformation(_capture_options)

        net_sec = _mock_network_secrets("prod")
        resources = build_cluster_stack(
            ctx,
            cfg,
            pulumi.Output.from_input(net_out),
            network_secrets=pulumi.Output.from_input(net_sec),
        )
        await _await_cluster_resources(resources)

        # Vérification protect=True sur les ressources critiques et opérateurs plateforme en prod
        assert resources["monitoring_namespace"] is not None
        assert resources["monitoring_namespace"]._protect is True
        assert resources["cockpit_metrics_secret"] is not None
        assert resources["cockpit_metrics_secret"]._protect is False
        assert resources["k8s_monitoring_release"] is not None
        assert resources["k8s_monitoring_release"]._protect is True
        assert resources["kapsule_cluster"]._protect is True
        assert resources["api_system_pool"]._protect is True
        assert resources["workers_pool"]._protect is True
        assert resources["namespaces"]["prod"]._protect is True
        assert resources["traefik_release"]._protect is True
        assert resources["cert_manager_release"]._protect is True
        assert resources["cluster_issuer_prod"]._protect is True
        assert resources["keda_release"]._protect is True

        # Vérification ignore_changes=["size"] préservé avec protect=True en prod
        assert "size" in recorded_ignore_changes.get("pool-workers-documentia-prod", [])

        clusters = mocks.resources_by_type("scaleway:kubernetes/cluster:Cluster")
        assert clusters[0].inputs["upgradePools"] is False

        pools_by_name = {
            p.inputs["name"]: p.inputs
            for p in mocks.resources_by_type("scaleway:kubernetes/pool:Pool")
        }
        assert pools_by_name["api-system"]["version"] == "1.37.2"
        assert pools_by_name["api-system"]["nodeType"] == "PRO2-XXS"
        assert pools_by_name["api-system"]["size"] == 2
        assert pools_by_name["api-system"]["zone"] == "fr-par-2"

        assert pools_by_name["workers"]["version"] == "1.37.2"
        assert pools_by_name["workers"]["nodeType"] == "PRO2-XXS"
        assert pools_by_name["workers"]["size"] == 1
        assert pools_by_name["workers"]["minSize"] == 1
        assert pools_by_name["workers"]["maxSize"] == 5
        assert pools_by_name["workers"]["zone"] == "fr-par-2"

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

    run_with_pulumi_mocks(mocks, _check, project="cluster", stack="prod")


def test_build_cluster_stack_optional_staging_issuer_and_multi_namespaces() -> None:
    """Vérifie le support optionnel de `letsencrypt-staging` et des namespaces multiples."""
    mocks = DocumentIAMocks()
    ctx = _cluster_context("staging")
    cfg = ClusterStackConfig(
        network_env="staging",
        cert_manager_enable_staging_issuer=True,
        target_envs=("staging", "sandbox"),
    )
    net_out = _mock_network_output("staging")

    async def _check() -> None:
        resources = build_cluster_stack(
            ctx,
            cfg,
            pulumi.Output.from_input(net_out),
            network_secrets=pulumi.Output.from_input(_mock_network_secrets("staging")),
        )
        assert resources["cluster_issuer_staging"] is not None
        assert resources["cluster_issuer_staging"]._protect is False
        await _await_cluster_resources(resources)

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

    run_with_pulumi_mocks(mocks, _check, project="cluster", stack="staging")


@pytest.mark.parametrize(
    ("overrides", "match"),
    [
        ({"private_subnet_cidr": "203.0.113.0/24"}, "RFC 1918"),
        ({"lb_public_ip": "not-an-ip"}, "Adresse IPv4 invalide"),
        ({"private_network_id": ""}, "private_network_id"),
    ],
)
def test_build_cluster_stack_rejects_invalid_upstream_network_output(
    overrides: dict[str, Any],
    match: str,
) -> None:
    """`build_cluster_stack` échoue proprement si `NetworkStackOutput` amont est invalide."""
    mocks = DocumentIAMocks()
    ctx = _cluster_context("staging")
    cfg = ClusterStackConfig(network_env="staging")
    bad_net_out: dict[str, Any] = dict(_mock_network_output("staging"))
    bad_net_out.update(overrides)

    async def _check() -> None:
        resources = build_cluster_stack(
            ctx,
            cfg,
            pulumi.Output.from_input(cast(NetworkStackOutput, bad_net_out)),
            network_secrets=pulumi.Output.from_input(_mock_network_secrets("staging")),
        )
        await _await_cluster_resources(resources)
        await resolve_output(pulumi.Output.from_input(resources["stack_data"]))

    with pytest.raises(ValueError, match=match):
        run_with_pulumi_mocks(mocks, _check, project="cluster", stack="staging")


# ---------------------------------------------------------------------------
# 4. Validation des fichiers YAML `stacks/cluster/Pulumi.*.yaml`
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("env", ["staging", "sandbox", "prod"])
def test_pulumi_stack_yaml_files_pass_load_and_validation(env: str) -> None:
    """Chaque `Pulumi.<env>.yaml` de `stacks/cluster` est valide et cohérent avec les garde-fous."""
    yaml_path = _REPO_ROOT / "stacks" / "cluster" / f"Pulumi.{env}.yaml"
    assert yaml_path.is_file(), f"Fichier manquant : {yaml_path}"

    raw = yaml.safe_load(yaml_path.read_text(encoding="utf-8"))
    assert isinstance(raw, dict)
    raw_config = raw.get("config")
    assert isinstance(raw_config, dict)

    stripped: dict[str, Any] = {}
    secrets: dict[str, str] = {}
    for key, val in raw_config.items():
        assert key.startswith("cluster:"), f"Clé hors namespace 'cluster:' : {key}"
        short_key = key.removeprefix("cluster:")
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
        "cluster:arc_github_app_private_key ne doit jamais être en clair dans Pulumi.<env>.yaml"
    )

    ctx = _cluster_context(env)

    async def _check() -> None:
        cfg = load_cluster_config(
            cast(pulumi.Config, _FakeConfig(stripped, secrets=secrets)),
            env=env,
            is_prod=ctx.is_prod,
        )
        assert cfg.acme_email == "document.ia.admin@beta.gouv.fr"
        if ctx.is_prod:
            assert cfg.traefik_replicas == 2
        assert cfg.arc.enabled is True
        assert cfg.arc.github_app_id
        assert cfg.arc.github_app_installation_id
        assert "arc_github_app_private_key" in secrets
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
        assert validate_cluster_config(ctx, cfg) == (env,)

    run_with_pulumi_mocks(DocumentIAMocks(), _check, project="cluster", stack=env)


def test_prod_arc_analytics_subnet_cidr_matches_base_shared_yaml() -> None:
    """`cluster:arc_analytics_subnet_cidr` en prod égale `base`, absent en staging/sandbox."""
    base_yaml = _REPO_ROOT / "stacks" / "base" / "Pulumi.shared.yaml"
    prod_yaml = _REPO_ROOT / "stacks" / "cluster" / "Pulumi.prod.yaml"
    staging_yaml = _REPO_ROOT / "stacks" / "cluster" / "Pulumi.staging.yaml"
    sandbox_yaml = _REPO_ROOT / "stacks" / "cluster" / "Pulumi.sandbox.yaml"

    base_raw = yaml.safe_load(base_yaml.read_text(encoding="utf-8"))
    prod_raw = yaml.safe_load(prod_yaml.read_text(encoding="utf-8"))
    staging_raw = yaml.safe_load(staging_yaml.read_text(encoding="utf-8"))
    sandbox_raw = yaml.safe_load(sandbox_yaml.read_text(encoding="utf-8"))
    assert isinstance(base_raw, dict) and isinstance(base_raw.get("config"), dict)
    assert isinstance(prod_raw, dict) and isinstance(prod_raw.get("config"), dict)
    assert isinstance(staging_raw, dict) and isinstance(staging_raw.get("config"), dict)
    assert isinstance(sandbox_raw, dict) and isinstance(sandbox_raw.get("config"), dict)

    base_cidr = base_raw["config"].get("base:analytics_subnet_cidr")
    prod_cidr = prod_raw["config"].get("cluster:arc_analytics_subnet_cidr")
    assert base_cidr == "172.16.0.0/24"
    assert prod_cidr == base_cidr
    assert "cluster:arc_analytics_subnet_cidr" not in staging_raw["config"]
    assert "cluster:arc_analytics_subnet_cidr" not in sandbox_raw["config"]


def test_arc_private_key_uses_distinct_salts_and_ciphertexts_per_stack() -> None:
    """Les 3 stacks cluster utilisent des `encryptionsalt` et ciphertexts `v1:` distincts."""
    salts: list[str] = []
    ciphertexts: list[str] = []

    for env in ("staging", "sandbox", "prod"):
        stack_yaml = _REPO_ROOT / "stacks" / "cluster" / f"Pulumi.{env}.yaml"
        raw = yaml.safe_load(stack_yaml.read_text(encoding="utf-8"))
        assert isinstance(raw, dict)
        salt = raw.get("encryptionsalt")
        assert isinstance(salt, str) and salt.startswith("v1:")
        salts.append(salt)

        config = raw.get("config")
        assert isinstance(config, dict)
        secret_entry = config.get("cluster:arc_github_app_private_key")
        assert isinstance(secret_entry, dict)
        secure_val = secret_entry.get("secure")
        assert isinstance(secure_val, str) and secure_val.startswith("v1:")
        ciphertexts.append(secure_val)

    assert len(set(salts)) == 3
    assert len(set(ciphertexts)) == 3


# ---------------------------------------------------------------------------
# 5. Helpers StackReference (`get_cluster_stack_output`, `get_cluster_stack_secrets`)
# ---------------------------------------------------------------------------


def test_cluster_stack_reference_helpers_resolve_data_and_secret() -> None:
    """`get_cluster_stack_output` et `get_cluster_stack_secrets` résolvent les contrats typés."""
    ref_name = "organization/cluster/staging"
    expected_data: ClusterStackOutput = {
        "boundary": "staging",
        "kapsule_cluster_id": "fr-par/k8s-documentia-staging-id",
        "kapsule_version": "1.37.2",
        "api_system_pool_id": "fr-par/pool-api-system-id",
        "workers_pool_id": "fr-par/pool-workers-id",
        "ingress_class_name": "traefik",
        "cert_manager_issuer_name": "letsencrypt-prod",
        "load_balancer_ip": "203.0.113.20",
        "namespaces": {"staging": "docia-staging"},
        "arc_runner_scale_set_name": "docia-arc-staging",
    }
    expected_secrets: ClusterStackSecrets = {
        "kubeconfig": "apiVersion: v1\nkind: Config\n",
    }
    mocks = DocumentIAMocks(
        stack_outputs={ref_name: expected_data},
        stack_secrets={ref_name: expected_secrets},
    )

    async def _check() -> None:
        out = get_cluster_stack_output("staging")
        sec = get_cluster_stack_secrets("staging")
        assert await resolve_output(out) == expected_data
        assert await is_output_secret(sec) is True
        assert await resolve_output(sec) == expected_secrets

    run_with_pulumi_mocks(mocks, _check, project="apps", stack="staging")


# ---------------------------------------------------------------------------
# 6. Script helper `scripts/kubeconfig.sh`
# ---------------------------------------------------------------------------


def test_kubeconfig_script_security_and_extraction(tmp_path: Path) -> None:
    """`scripts/kubeconfig.sh` refuse `shared`/chemin dans le dépôt et écrit en chmod 600."""
    script_path = _REPO_ROOT / "scripts" / "kubeconfig.sh"
    assert script_path.is_file()
    assert os.access(script_path, os.X_OK)

    # 1. Rejet env='shared'
    res_shared = subprocess.run(
        [str(script_path), "shared"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res_shared.returncode != 0

    # 2. Création d'un faux binaire `pulumi` dans tmp_path/bin
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    fake_kubeconfig = "apiVersion: v1\nkind: Config\nsecret-sentinel-value\n"
    fake_pulumi = fake_bin / "pulumi"
    fake_pulumi.write_text(
        "#!/usr/bin/env bash\n"
        "cat <<'EOF'\n"
        '{"kubeconfig": "apiVersion: v1\\nkind: Config\\nsecret-sentinel-value\\n"}\n'
        "EOF\n",
        encoding="utf-8",
    )
    fake_pulumi.chmod(0o755)
    env = dict(os.environ)
    env["PATH"] = f"{fake_bin}:{env.get('PATH', '')}"

    # 3. Refus d'écrire dans le dépôt Git
    res_in_repo = subprocess.run(
        [str(script_path), "staging", str(_REPO_ROOT / "kubeconfig-leak.yaml")],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert res_in_repo.returncode != 0
    assert not (_REPO_ROOT / "kubeconfig-leak.yaml").exists()

    # 4. Extraction nominale hors dépôt + chmod 600 + aucune fuite stdout/stderr
    output_file = tmp_path / "docia-kubeconfig-staging.yaml"
    res_ok = subprocess.run(
        [str(script_path), "staging", str(output_file)],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert res_ok.returncode == 0, res_ok.stderr
    assert output_file.is_file()
    assert stat.S_IMODE(output_file.stat().st_mode) == 0o600
    assert output_file.read_text(encoding="utf-8") == fake_kubeconfig
    assert "secret-sentinel-value" not in res_ok.stdout
    assert "secret-sentinel-value" not in res_ok.stderr

    # 5. Chemin de destination contenant un espace : échappement shell correct (`printf %q`)
    spaced_dir = tmp_path / "dir with space"
    spaced_dir.mkdir()
    spaced_file = spaced_dir / "docia kubeconfig.yaml"
    res_space = subprocess.run(
        [str(script_path), "staging", str(spaced_file)],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert res_space.returncode == 0, res_space.stderr
    assert spaced_file.is_file()
    assert stat.S_IMODE(spaced_file.stat().st_mode) == 0o600
    export_lines = [
        line.strip()
        for line in res_space.stdout.splitlines()
        if line.strip().startswith("export KUBECONFIG=")
    ]
    assert len(export_lines) == 1
    parsed_export = shlex.split(export_lines[0])
    assert parsed_export == ["export", f"KUBECONFIG={spaced_file.resolve()}"]


def test_kubeconfig_script_rejects_symlinks_dirs_dash_names_and_cleans_up_on_error(
    tmp_path: Path,
) -> None:
    """`scripts/kubeconfig.sh` bloque symlinks, répertoires, noms `-*`, JSON invalide et nettoie."""
    script_path = _REPO_ROOT / "scripts" / "kubeconfig.sh"

    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    fake_pulumi = fake_bin / "pulumi"
    fake_pulumi.write_text(
        "#!/usr/bin/env bash\n"
        "cat <<'EOF'\n"
        '{"kubeconfig": "apiVersion: v1\\nkind: Config\\n"}\n'
        "EOF\n",
        encoding="utf-8",
    )
    fake_pulumi.chmod(0o755)
    env = dict(os.environ)
    env["PATH"] = f"{fake_bin}:{env.get('PATH', '')}"

    # 1. Rejet d'un symlink pointant vers le dépôt Git
    symlink_to_repo = tmp_path / "repo-link"
    symlink_to_repo.symlink_to(_REPO_ROOT)
    res_symlink_repo = subprocess.run(
        [str(script_path), "staging", str(symlink_to_repo)],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert res_symlink_repo.returncode != 0
    assert "lien symbolique" in res_symlink_repo.stderr

    # 2. Rejet d'un symlink vers un fichier hors dépôt
    target_file = tmp_path / "real-target.yaml"
    target_file.write_text("original", encoding="utf-8")
    symlink_file = tmp_path / "file-link.yaml"
    symlink_file.symlink_to(target_file)
    res_symlink_file = subprocess.run(
        [str(script_path), "staging", str(symlink_file)],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert res_symlink_file.returncode != 0
    assert target_file.read_text(encoding="utf-8") == "original"

    # 3. Rejet d'un répertoire existant
    existing_dir = tmp_path / "existing-dir"
    existing_dir.mkdir()
    res_dir = subprocess.run(
        [str(script_path), "staging", str(existing_dir)],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert res_dir.returncode != 0
    assert list(existing_dir.iterdir()) == []

    # 4. Rejet d'un chemin terminé par `/` (ex. répertoire inexistant)
    trailing_slash_path = f"{tmp_path / 'newdir'}/"
    res_trailing_slash = subprocess.run(
        [str(script_path), "staging", trailing_slash_path],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert res_trailing_slash.returncode != 0
    assert not (tmp_path / "newdir").exists()

    # 5. Rejet d'un nom de fichier commençant par "-" ou "."/".."
    for bad_name in ("-evil.yaml", ".", ".."):
        res_bad = subprocess.run(
            [str(script_path), "staging", str(tmp_path / bad_name)],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
        assert res_bad.returncode != 0

    # 6. Nettoyage du fichier temporaire lorsque `pulumi` échoue
    failing_bin = tmp_path / "fail-bin"
    failing_bin.mkdir()
    failing_pulumi = failing_bin / "pulumi"
    failing_pulumi.write_text("#!/usr/bin/env bash\nexit 1\n", encoding="utf-8")
    failing_pulumi.chmod(0o755)
    fail_env = dict(os.environ)
    fail_env["PATH"] = f"{failing_bin}:{fail_env.get('PATH', '')}"

    out_dir = tmp_path / "fail-out"
    out_dir.mkdir()
    res_fail = subprocess.run(
        [str(script_path), "staging", str(out_dir / "kubeconfig.yaml")],
        capture_output=True,
        text=True,
        env=fail_env,
        check=False,
    )
    assert res_fail.returncode != 0
    assert list(out_dir.iterdir()) == []

    # 7. Rejet d'un JSON malformé ou sans clé `kubeconfig` + nettoyage du fichier temporaire
    for idx, bad_payload in enumerate(("not-valid-json", '{"other_key": "value"}')):
        bad_json_bin = tmp_path / f"bad-json-bin-{idx}"
        bad_json_bin.mkdir()
        bad_json_pulumi = bad_json_bin / "pulumi"
        bad_json_pulumi.write_text(
            f"#!/usr/bin/env bash\ncat <<'EOF'\n{bad_payload}\nEOF\n",
            encoding="utf-8",
        )
        bad_json_pulumi.chmod(0o755)
        bad_json_env = dict(os.environ)
        bad_json_env["PATH"] = f"{bad_json_bin}:{bad_json_env.get('PATH', '')}"

        bad_json_out_dir = tmp_path / f"bad-json-out-{idx}"
        bad_json_out_dir.mkdir()
        res_bad_json = subprocess.run(
            [str(script_path), "staging", str(bad_json_out_dir / "kubeconfig.yaml")],
            capture_output=True,
            text=True,
            env=bad_json_env,
            check=False,
        )
        assert res_bad_json.returncode != 0
        assert list(bad_json_out_dir.iterdir()) == []


# ---------------------------------------------------------------------------
# 6. Collecte des métriques Kubernetes (`grafana/k8s-monitoring` -> Cockpit)
# ---------------------------------------------------------------------------


def test_build_cluster_stack_metrics_enabled_invariants_and_zero_secret_in_helm_values() -> None:
    """Vérifie Secret K8s, absence de token en clair dans Helm values et scheduling api-system."""
    mocks = DocumentIAMocks()
    ctx = _cluster_context("staging")
    cfg = load_cluster_config(cast(pulumi.Config, _FakeConfig({})), env="staging", is_prod=False)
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

        resources = build_cluster_stack(
            ctx,
            cfg,
            pulumi.Output.from_input(net_out),
            network_secrets=pulumi.Output.from_input(net_sec),
        )
        await _await_cluster_resources(resources)

        assert resources["monitoring_namespace"] is not None
        assert resources["cockpit_metrics_secret"] is not None
        assert resources["k8s_monitoring_release"] is not None

        # Dépendances explicites Namespace -> Secret -> Helm Release
        assert recorded_depends_on.get("cockpit-metrics-secret-documentia-staging") == [
            resources["monitoring_namespace"],
        ]
        assert recorded_depends_on.get("k8s-monitoring-documentia-staging") == [
            resources["monitoring_namespace"],
            resources["cockpit_metrics_secret"],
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
        assert cm == {
            "enabled": True,
            "collector": "alloy-metrics",
        }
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

    run_with_pulumi_mocks(mocks, _check, project="cluster", stack="staging")


def test_build_cluster_stack_metrics_disabled_skips_monitoring_resources() -> None:
    """Lorsque `metrics_enabled=False`, aucune ressource monitoring n'est provisionnée."""
    mocks = DocumentIAMocks()
    ctx = _cluster_context("staging")
    cfg = ClusterStackConfig(network_env="staging", metrics_enabled=False)
    net_out = _mock_network_output("staging")

    async def _check() -> None:
        resources = build_cluster_stack(
            ctx,
            cfg,
            pulumi.Output.from_input(net_out),
            network_secrets=None,
        )
        await _await_cluster_resources(resources)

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

    run_with_pulumi_mocks(mocks, _check, project="cluster", stack="staging")


def test_build_cluster_stack_metrics_enabled_requires_network_secrets_fail_closed() -> None:
    """`metrics_enabled=True` sans `network_secrets` échoue immédiatement (fail-closed)."""
    mocks = DocumentIAMocks()
    ctx = _cluster_context("staging")
    cfg = ClusterStackConfig(network_env="staging", metrics_enabled=True)
    net_out = _mock_network_output("staging")

    def _check() -> None:
        with pytest.raises(ValueError, match="network_secrets est requis"):
            build_cluster_stack(
                ctx,
                cfg,
                pulumi.Output.from_input(net_out),
                network_secrets=None,
            )

    run_with_pulumi_mocks(mocks, _check, project="cluster", stack="staging")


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
def test_build_cluster_stack_rejects_invalid_cockpit_metrics_url(
    bad_url: str,
    match: str,
) -> None:
    """Rejette toute URL `cockpit_metrics_url` non HTTPS, vide ou hors allowlist anti-SSRF."""
    mocks = DocumentIAMocks()
    ctx = _cluster_context("staging")
    cfg = ClusterStackConfig(network_env="staging", metrics_enabled=True)
    bad_net_out: dict[str, Any] = dict(_mock_network_output("staging"))
    bad_net_out["cockpit_metrics_url"] = bad_url

    async def _check() -> None:
        resources = build_cluster_stack(
            ctx,
            cfg,
            pulumi.Output.from_input(cast(NetworkStackOutput, bad_net_out)),
            network_secrets=pulumi.Output.from_input(_mock_network_secrets("staging")),
        )
        await _await_cluster_resources(resources)

    with pytest.raises(ValueError, match=match):
        run_with_pulumi_mocks(mocks, _check, project="cluster", stack="staging")


def test_build_cluster_stack_rejects_empty_cockpit_metrics_token() -> None:
    """Rejette un `cockpit_metrics_token` vide dans `NetworkStackSecrets` sans écho."""
    mocks = DocumentIAMocks()
    ctx = _cluster_context("staging")
    cfg = ClusterStackConfig(network_env="staging", metrics_enabled=True)
    bad_sec: NetworkStackSecrets = {
        "cockpit_loki_token": "mock-loki-token",
        "cockpit_metrics_token": "   ",
    }

    async def _check() -> None:
        resources = build_cluster_stack(
            ctx,
            cfg,
            pulumi.Output.from_input(_mock_network_output("staging")),
            network_secrets=pulumi.Output.from_input(bad_sec),
        )
        await _await_cluster_resources(resources)

    with pytest.raises(ValueError, match="cockpit_metrics_token.*valeur masquée"):
        run_with_pulumi_mocks(mocks, _check, project="cluster", stack="staging")


@pytest.mark.parametrize(
    ("overrides", "match"),
    [
        ({"k8s_monitoring_chart_version": "latest"}, "Version Helm invalide.*k8s-monitoring"),
        ({"k8s_monitoring_chart_version": ""}, "Version Helm invalide.*k8s-monitoring"),
        ({"metrics_enabled": "yes"}, "metrics_enabled doit être un booléen"),
    ],
)
def test_validate_cluster_config_rejects_invalid_metrics_config(
    overrides: dict[str, Any],
    match: str,
) -> None:
    """`validate_cluster_config` rejette une version Helm `k8s-monitoring` ou un flag invalide."""
    ctx = _cluster_context("staging")
    cfg = ClusterStackConfig(network_env="staging", **overrides)
    with pytest.raises(ValueError, match=match):
        validate_cluster_config(ctx, cfg)


# ---------------------------------------------------------------------------
# 7. Runners GitHub Actions éphémères (ARC scale-to-zero)
# ---------------------------------------------------------------------------


def _synthetic_pem(kind: str = "RSA PRIVATE KEY", body: str = "MIIEpAIBAAKCAQEAtest") -> str:
    """Construit un bloc PEM synthétique de test sans embarquer de clé réelle."""
    dashes = "-" * 5
    return f"{dashes}BEGIN {kind}{dashes}\n{body}\n{dashes}END {kind}{dashes}\n"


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

    run_with_pulumi_mocks(mocks, _check, project="cluster", stack="staging")


def test_build_cluster_stack_arc_staging_nominal() -> None:
    """Vérifie ARC complet sur `staging` (OCI, Secret chiffré, hardening, worker taint, NetPols)."""
    mocks = DocumentIAMocks()
    ctx = _cluster_context("staging")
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

        cfg = ClusterStackConfig(
            network_env="staging",
            arc=ArcConfig(
                enabled=True,
                analytics_subnet_cidr=None,
                github_app_id="123456",
                github_app_installation_id="98765432",
                github_app_private_key=pulumi.Output.secret(pem),
            ),
        )
        resources = build_cluster_stack(
            ctx,
            cfg,
            pulumi.Output.from_input(net_out),
            network_secrets=pulumi.Output.from_input(net_sec),
        )
        await _await_cluster_resources(resources)

        arc = resources["arc"]
        assert arc is not None
        assert arc.runner_scale_set_name == "docia-arc-staging"

        # protect=False en staging
        assert arc.systems_namespace._protect is False
        assert arc.runners_namespace._protect is False
        assert arc.github_app_secret._protect is False
        assert arc.controller_release._protect is False
        assert arc.scale_set_release._protect is False
        for netpol in arc.network_policies.all_policies():
            assert netpol._protect is False

        # Dépendances explicites
        assert recorded_depends_on.get("arc-github-app-secret-documentia-staging") == [
            arc.runners_namespace,
        ]
        assert recorded_depends_on.get("arc-controller-documentia-staging") == [
            arc.systems_namespace,
            arc.runners_namespace,
        ]
        assert recorded_depends_on.get("arc-scale-set-documentia-staging") == [
            arc.runners_namespace,
            arc.github_app_secret,
            arc.controller_release,
            arc.network_policies.default_deny_all,
            arc.network_policies.allow_coredns_egress,
            arc.network_policies.arc_runners,
        ]

        # 1. Namespaces `arc-systems` et `arc-runners`
        ns_by_name = {
            ns.inputs["metadata"]["name"]: ns.inputs["metadata"]
            for ns in mocks.resources_by_type("kubernetes:core/v1:Namespace")
        }
        assert {"arc-systems", "arc-runners"}.issubset(ns_by_name.keys())
        assert ns_by_name["arc-systems"]["labels"] == ctx.k8s_labels("arc-systems")
        assert ns_by_name["arc-runners"]["labels"] == ctx.k8s_labels("arc-runners")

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

        # 4. 3 NetworkPolicies Cilium dans `arc-runners`
        netpols = {
            np.inputs["metadata"]["name"]: np.inputs
            for np in mocks.resources_by_type("kubernetes:networking.k8s.io/v1:NetworkPolicy")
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
        assert len(egress) == 2
        assert egress[0] == {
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
        assert egress[1] == {
            "to": [{"ipBlock": {"cidr": "172.16.4.0/22"}}],
            "ports": [{"protocol": "TCP", "port": 5432}],
        }

        # 5. Exports stack_data & stack_secrets
        exported = get_exported_outputs()
        stack_data_out = pulumi.Output.from_input(exported[STACK_DATA_KEY])
        stack_secrets_out = cast(pulumi.Output[dict[str, Any]], exported[STACK_SECRETS_KEY])
        assert await is_output_secret(stack_data_out) is False
        stack_data = await resolve_output(stack_data_out)
        stack_secrets = await resolve_output(stack_secrets_out)
        assert stack_data["arc_runner_scale_set_name"] == "docia-arc-staging"
        assert pem_sentinel not in json.dumps(stack_data)
        assert set(stack_secrets.keys()) == {"kubeconfig"}

    run_with_pulumi_mocks(mocks, _check, project="cluster", stack="staging")


def test_build_cluster_stack_arc_prod_nominal_and_protect_enabled() -> None:
    """Vérifie ARC en `prod` (avec analytics CIDR, `protect=True` sauf Secret, PKCS#8 PEM)."""
    mocks = DocumentIAMocks()
    ctx = _cluster_context("prod")
    pem = _synthetic_pem("PRIVATE KEY", "SYNTHETIC_PEM_BODY_PROD_TEST")
    net_out = _mock_network_output("prod", zone="fr-par-1", private_subnet_cidr="172.16.12.0/22")
    net_sec = _mock_network_secrets("prod")

    async def _check() -> None:
        cfg = ClusterStackConfig(
            network_env="prod",
            pool_zone="fr-par-2",
            api_system_node_type="PRO2-XXS",
            api_system_size=2,
            workers_node_type="PRO2-XXS",
            workers_size=1,
            workers_min_size=1,
            workers_max_size=5,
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
        resources = build_cluster_stack(
            ctx,
            cfg,
            pulumi.Output.from_input(net_out),
            network_secrets=pulumi.Output.from_input(net_sec),
        )
        await _await_cluster_resources(resources)

        arc = resources["arc"]
        assert arc is not None
        assert arc.runner_scale_set_name == "docia-arc-prod"

        # protect=True en prod sur namespaces, releases Helm et NetPols ; protect=False sur Secret
        assert arc.systems_namespace._protect is True
        assert arc.runners_namespace._protect is True
        assert arc.github_app_secret._protect is False
        assert arc.controller_release._protect is True
        assert arc.scale_set_release._protect is True
        for netpol in arc.network_policies.all_policies():
            assert netpol._protect is True

        # Egress `:5432` vers `private_subnet_cidr` et `analytics_subnet_cidr` en prod
        netpol_runners = next(
            np.inputs
            for np in mocks.resources_by_type("kubernetes:networking.k8s.io/v1:NetworkPolicy")
            if np.inputs["metadata"]["name"] == "netpol-arc-runners"
        )
        egress = netpol_runners["spec"]["egress"]
        assert len(egress) == 3
        assert egress[1] == {
            "to": [{"ipBlock": {"cidr": "172.16.12.0/22"}}],
            "ports": [{"protocol": "TCP", "port": 5432}],
        }
        assert egress[2] == {
            "to": [{"ipBlock": {"cidr": "172.16.0.0/24"}}],
            "ports": [{"protocol": "TCP", "port": 5432}],
        }

        exported = get_exported_outputs()
        stack_data = await resolve_output(pulumi.Output.from_input(exported[STACK_DATA_KEY]))
        assert stack_data["arc_runner_scale_set_name"] == "docia-arc-prod"

    run_with_pulumi_mocks(mocks, _check, project="cluster", stack="prod")


def test_build_cluster_stack_arc_sandbox_nominal() -> None:
    """Vérifie ARC en `sandbox` (`docia-arc-sandbox`, `protect=False`, sans egress analytics)."""
    mocks = DocumentIAMocks()
    ctx = _cluster_context("sandbox")
    pem = _synthetic_pem("PRIVATE KEY", "SYNTHETIC_PEM_BODY_SANDBOX_TEST")
    net_out = _mock_network_output("sandbox", zone="fr-par-1", private_subnet_cidr="172.16.8.0/22")
    net_sec = _mock_network_secrets("sandbox")

    async def _check() -> None:
        cfg = ClusterStackConfig(
            network_env="sandbox",
            arc=ArcConfig(
                enabled=True,
                analytics_subnet_cidr=None,
                github_app_id="654321",
                github_app_installation_id="11223344",
                github_app_private_key=pulumi.Output.secret(pem),
            ),
        )
        resources = build_cluster_stack(
            ctx,
            cfg,
            pulumi.Output.from_input(net_out),
            network_secrets=pulumi.Output.from_input(net_sec),
        )
        await _await_cluster_resources(resources)

        arc = resources["arc"]
        assert arc is not None
        assert arc.runner_scale_set_name == "docia-arc-sandbox"

        # protect=False en sandbox sur toutes les ressources ARC
        assert arc.systems_namespace._protect is False
        assert arc.runners_namespace._protect is False
        assert arc.github_app_secret._protect is False
        assert arc.controller_release._protect is False
        assert arc.scale_set_release._protect is False
        for netpol in arc.network_policies.all_policies():
            assert netpol._protect is False

        # Egress limité à HTTPS public `:443` et `private_subnet_cidr:5432` (pas de 172.16.0.0/24)
        netpol_runners = next(
            np.inputs
            for np in mocks.resources_by_type("kubernetes:networking.k8s.io/v1:NetworkPolicy")
            if np.inputs["metadata"]["name"] == "netpol-arc-runners"
        )
        egress = netpol_runners["spec"]["egress"]
        assert len(egress) == 2
        assert egress[0] == {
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
        assert egress[1] == {
            "to": [{"ipBlock": {"cidr": "172.16.8.0/22"}}],
            "ports": [{"protocol": "TCP", "port": 5432}],
        }
        assert "172.16.0.0/24" not in json.dumps(egress)

        exported = get_exported_outputs()
        stack_data = await resolve_output(pulumi.Output.from_input(exported[STACK_DATA_KEY]))
        assert stack_data["arc_runner_scale_set_name"] == "docia-arc-sandbox"

    run_with_pulumi_mocks(mocks, _check, project="cluster", stack="sandbox")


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
        validate_arc_config(_cluster_context(env), arc_cfg)


def test_validate_arc_config_skips_github_app_credentials_when_disabled() -> None:
    """Lorsque `arc_enabled=False`, les identifiants GitHub App ne sont ni exigés ni validés."""
    cfg = ArcConfig(
        enabled=False,
        github_app_id="not-a-number",
        github_app_installation_id="",
        github_app_private_key=None,
    )
    assert validate_arc_config(_cluster_context("staging"), cfg) is None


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
            validate_arc_config(_cluster_context("staging"), cfg)

    run_with_pulumi_mocks(mocks, _check, project="cluster", stack="staging")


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

    # Validation également déclenchée dans build_cluster_stack via `.apply(...)` sans fuite
    mocks = DocumentIAMocks()
    ctx = _cluster_context("staging")

    async def _check() -> None:
        cfg = ClusterStackConfig(
            network_env="staging",
            arc=ArcConfig(
                enabled=True,
                github_app_id="123456",
                github_app_installation_id="98765432",
                github_app_private_key=pulumi.Output.secret(sentinel),
            ),
        )
        resources = build_cluster_stack(
            ctx,
            cfg,
            pulumi.Output.from_input(_mock_network_output("staging")),
            network_secrets=pulumi.Output.from_input(_mock_network_secrets("staging")),
        )
        await _await_cluster_resources(resources)

    with pytest.raises(ValueError, match="valeur masquée") as exc_info:
        run_with_pulumi_mocks(mocks, _check, project="cluster", stack="staging")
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

    run_with_pulumi_mocks(mocks, _check, project="cluster", stack="staging")


def test_arc_config_strips_whitespace_on_scale_set_name_and_github_app_ids() -> None:
    """`.strip()` est appliqué uniformément sur scale_set_name, app_id et installation_id."""
    mocks = DocumentIAMocks()
    ctx = _cluster_context("staging")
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

        resources = build_cluster_stack(
            ctx,
            ClusterStackConfig(network_env="staging", arc=arc_cfg),
            pulumi.Output.from_input(_mock_network_output("staging")),
            network_secrets=pulumi.Output.from_input(_mock_network_secrets("staging")),
        )
        await _await_cluster_resources(resources)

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

    run_with_pulumi_mocks(mocks, _check, project="cluster", stack="staging")
