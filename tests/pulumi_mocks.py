from __future__ import annotations

import asyncio
import hashlib
import inspect
import json
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any, cast

import pulumi
from pulumi.runtime.settings import SETTINGS

from infra_lib.stack_output import STACK_DATA_KEY, STACK_SECRETS_KEY

ResourceHandler = Callable[[pulumi.runtime.MockResourceArgs], tuple[str, dict[str, Any]]]
CallHandler = Callable[[pulumi.runtime.MockCallArgs], dict[str, Any]]

DEFAULT_MOCK_REGISTRY_DIGEST = (
    "sha256:a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2"
)
DEFAULT_MOCK_BASTION_HOST_KEY = (
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockBastionHostKeyForUnitTestsOnly012345678"
)
DEFAULT_MOCK_REDIS_CA_CERT = (
    "-----BEGIN CERTIFICATE-----\n"
    "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA0mockdocumentiaredis\n"
    "-----END CERTIFICATE-----"
)
DEFAULT_MOCK_PG_CA_CERT = (
    "-----BEGIN CERTIFICATE-----\n"
    "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA0mockdocumentiapgrdb\n"
    "-----END CERTIFICATE-----"
)


@dataclass(frozen=True, slots=True)
class RecordedResource:
    """Ressource enregistrée par `DocumentIAMocks` lors d'une exécution Pulumi hors-ligne."""

    type_token: str
    name: str
    inputs: dict[str, Any]
    resource_id: str
    custom: bool
    provider: str | None


@dataclass(frozen=True, slots=True)
class RecordedCall:
    """Appel `invoke` enregistré par `DocumentIAMocks` lors d'une exécution Pulumi hors-ligne."""

    token: str
    args: dict[str, Any]
    provider: str | None


class DocumentIAMocks(pulumi.runtime.Mocks):
    """Harnais de mocks Pulumi réutilisable pour tester les stacks Document IA hors-ligne.

    Supporte nativement :
    - `pulumi:pulumi:StackReference` (`stack_data` et `stack_secrets` avec `secretOutputNames`)
    - Synthèse d'attributs réalistes pour Scaleway, Kubernetes, PostgreSQL, Grafana, Random
      et ressources dynamiques `pulumi-python:dynamic:Resource`
    - Surcharges ciblées via `resource_handlers` et `call_handlers`
    """

    def __init__(
        self,
        *,
        stack_outputs: Mapping[str, Mapping[str, Any]] | None = None,
        stack_secrets: Mapping[str, Mapping[str, Any]] | None = None,
        resource_handlers: Mapping[str, ResourceHandler] | None = None,
        call_handlers: Mapping[str, CallHandler] | None = None,
    ) -> None:
        self._stack_outputs: dict[str, dict[str, Any]] = {
            key: dict(value) for key, value in (stack_outputs or {}).items()
        }
        self._stack_secrets: dict[str, dict[str, Any]] = {
            key: dict(value) for key, value in (stack_secrets or {}).items()
        }
        self._resource_handlers: dict[str, ResourceHandler] = dict(resource_handlers or {})
        self._call_handlers: dict[str, CallHandler] = dict(call_handlers or {})
        self.resources: list[RecordedResource] = []
        self.calls: list[RecordedCall] = []

    def new_resource(
        self,
        args: pulumi.runtime.MockResourceArgs,
    ) -> tuple[str | None, dict[Any, Any]]:
        if args.typ in self._resource_handlers:
            resource_id, state = self._resource_handlers[args.typ](args)
        elif args.typ == "pulumi:pulumi:StackReference":
            resource_id, state = self._mock_stack_reference(args)
        else:
            resource_id, state = self._synthesize_resource(args)

        self.resources.append(
            RecordedResource(
                type_token=args.typ,
                name=args.name,
                inputs=dict(args.inputs or {}),
                resource_id=resource_id,
                custom=bool(args.custom),
                provider=args.provider,
            )
        )
        return resource_id, state

    def call(
        self,
        args: pulumi.runtime.MockCallArgs,
    ) -> tuple[dict[Any, Any], list[tuple[str, str]] | None]:
        self.calls.append(
            RecordedCall(
                token=args.token,
                args=dict(args.args),
                provider=args.provider,
            )
        )
        if args.token in self._call_handlers:
            return self._call_handlers[args.token](args), []
        if args.token == "scaleway:observability/getGrafana:getGrafana":
            project_id = str(args.args.get("projectId") or "mock-project-id")
            return {
                "id": f"fr-par/{project_id}",
                "projectId": project_id,
                "grafanaUrl": f"https://{project_id}.dashboard.obs.fr-par.scw.cloud",
                "srn": f"scw:cockpit:fr-par:project:{project_id}:grafana",
            }, []
        if args.token == "scaleway:observability/getConfig:getConfig":
            region = str(args.args.get("region") or "fr-par")
            return {
                "id": f"{region}/cockpit-config",
                "region": region,
                "customLogsRetentions": [{"minDays": 1, "maxDays": 365, "defaultDays": 30}],
                "customMetricsRetentions": [{"minDays": 1, "maxDays": 365, "defaultDays": 30}],
                "customTracesRetentions": [{"minDays": 1, "maxDays": 365, "defaultDays": 30}],
                "productLogsRetentions": [{"minDays": 1, "maxDays": 365, "defaultDays": 30}],
                "productMetricsRetentions": [{"minDays": 1, "maxDays": 365, "defaultDays": 30}],
            }, []
        if args.token == "scaleway:observability/getSources:getSources":
            region = str(args.args.get("region") or "fr-par")
            project_id = str(args.args.get("projectId") or "mock-project-id")
            source_type = str(args.args.get("type") or "logs")
            default_name = (
                "metrics-documentia-shared"
                if source_type == "metrics"
                else "logs-documentia-shared"
            )
            name = str(args.args.get("name") or default_name)
            source_url = f"https://{source_type}.cockpit.{region}.scw.cloud"
            push_path = "/api/v1/push" if source_type == "metrics" else "/loki/api/v1/push"
            return {
                "id": f"{region}/sources",
                "region": region,
                "projectId": project_id,
                "name": name,
                "type": source_type,
                "sources": [
                    {
                        "id": f"{region}/src-{name}-id",
                        "name": name,
                        "type": source_type,
                        "origin": "custom",
                        "projectId": project_id,
                        "region": region,
                        "retentionDays": 90 if source_type == "logs" else 30,
                        "synchronizedWithGrafana": True,
                        "url": source_url,
                        "pushUrl": f"{source_url}{push_path}",
                        "srn": f"scw:cockpit:{region}:project:{project_id}:source:{name}",
                        "createdAt": "2026-01-01T00:00:00Z",
                        "updatedAt": "2026-01-01T00:00:00Z",
                    }
                ],
            }, []
        if args.token == "scaleway:observability/getPreconfiguredAlert:getPreconfiguredAlert":
            region = str(args.args.get("region") or "fr-par")
            project_id = str(args.args.get("projectId") or "mock-project-id")
            return {
                "id": f"{region}/preconfigured-alerts",
                "region": region,
                "projectId": project_id,
                "alerts": [
                    {
                        "preconfiguredRuleId": "rule-k8s-node-cpu",
                        "name": "K8sNodeHighCPU",
                        "displayName": "Kubernetes Node High CPU",
                        "displayDescription": "Kubernetes node CPU above 90%",
                        "productName": "Kubernetes",
                        "productFamily": "Containers",
                        "rule": "avg(node_cpu) > 0.9",
                        "duration": "5m",
                        "ruleStatus": "disabled",
                        "state": "inactive",
                        "dataSourceId": f"{region}/metrics-scw",
                        "annotations": {"severity": "warning"},
                    },
                    {
                        "preconfiguredRuleId": "rule-pg-disk-full",
                        "name": "PostgreSQLDiskUsageHigh",
                        "displayName": "PostgreSQL Disk Usage High",
                        "displayDescription": "PostgreSQL disk usage above 85%",
                        "productName": "PostgreSQL",
                        "productFamily": "Managed Databases",
                        "rule": "rdb_disk_usage > 0.85",
                        "duration": "5m",
                        "ruleStatus": "disabled",
                        "state": "inactive",
                        "dataSourceId": f"{region}/metrics-scw",
                        "annotations": {"severity": "critical"},
                    },
                    {
                        "preconfiguredRuleId": "rule-redis-mem-high",
                        "name": "RedisMemoryUsageHigh",
                        "displayName": "Redis Memory Usage High",
                        "displayDescription": "Redis memory usage above 85%",
                        "productName": "Redis",
                        "productFamily": "Managed Databases",
                        "rule": "redis_memory_usage > 0.85",
                        "duration": "5m",
                        "ruleStatus": "disabled",
                        "state": "inactive",
                        "dataSourceId": f"{region}/metrics-scw",
                        "annotations": {"severity": "warning"},
                    },
                    {
                        "preconfiguredRuleId": "rule-lb-5xx",
                        "name": "LoadBalancerHigh5xx",
                        "displayName": "Load Balancer High 5xx",
                        "displayDescription": "Load Balancer 5xx rate elevated",
                        "productName": "Load Balancer",
                        "productFamily": "Network",
                        "rule": "lb_http_5xx_rate > 0.05",
                        "duration": "5m",
                        "ruleStatus": "disabled",
                        "state": "inactive",
                        "dataSourceId": f"{region}/metrics-scw",
                        "annotations": {"severity": "critical"},
                    },
                    {
                        "preconfiguredRuleId": "rule-instance-cpu",
                        "name": "InstanceHighCPU",
                        "displayName": "Instance High CPU",
                        "displayDescription": "Instance CPU usage above 95%",
                        "productName": "Instance",
                        "productFamily": "Compute",
                        "rule": "instance_cpu > 0.95",
                        "duration": "10m",
                        "ruleStatus": "disabled",
                        "state": "inactive",
                        "dataSourceId": f"{region}/metrics-scw",
                        "annotations": {"severity": "warning"},
                    },
                ],
            }, []
        if args.token == "grafana:oss/getDataSource:getDataSource":
            name = str(args.args.get("name") or "logs-documentia-shared")
            uid = str(args.args.get("uid") or f"mock-ds-uid-{name}")
            is_metrics = "metrics" in name.lower()
            ds_type = "prometheus" if is_metrics else "loki"
            ds_url = (
                "https://metrics.cockpit.fr-par.scw.cloud"
                if is_metrics
                else "https://logs.cockpit.fr-par.scw.cloud"
            )
            return {
                "id": f"1:{uid}",
                "name": name,
                "uid": uid,
                "type": ds_type,
                "url": ds_url,
                "accessMode": "proxy",
                "basicAuthEnabled": False,
                "basicAuthUsername": "",
                "databaseName": "",
                "isDefault": False,
                "jsonDataEncoded": "{}",
                "orgId": "1",
                "username": "",
            }, []
        if args.token == "scaleway:registry/getImage:getImage":
            region = str(args.args.get("region") or "fr-par")
            name = str(args.args.get("name") or "metabase")
            namespace_id = str(args.args.get("namespaceId") or f"{region}/mock-ns-id")
            project_id = str(args.args.get("projectId") or "mock-project-id")
            image_id = f"{region}/img-{name}-id"
            return {
                "id": image_id,
                "imageId": image_id,
                "name": name,
                "namespaceId": namespace_id,
                "organizationId": "mock-org-id",
                "projectId": project_id,
                "region": region,
                "size": 104857600,
                "tags": ["v0.54.5"],
                "updatedAt": "2026-01-01T00:00:00Z",
                "visibility": "private",
            }, []
        if args.token == "scaleway:registry/getImageTag:getImageTag":
            region = str(args.args.get("region") or "fr-par")
            image_id = str(args.args.get("imageId") or f"{region}/img-metabase-id")
            tag_name = str(args.args.get("name") or "v0.54.5")
            project_id = str(args.args.get("projectId") or "mock-project-id")
            tag_id = f"{region}/tag-{tag_name}-id"
            return {
                "id": tag_id,
                "tagId": tag_id,
                "imageId": image_id,
                "name": tag_name,
                "digest": DEFAULT_MOCK_REGISTRY_DIGEST,
                "status": "ready",
                "organizationId": "mock-org-id",
                "projectId": project_id,
                "region": region,
                "createdAt": "2026-01-01T00:00:00Z",
                "updatedAt": "2026-01-01T00:00:00Z",
            }, []
        return dict(args.args), []

    def resources_by_type(self, type_token: str) -> list[RecordedResource]:
        """Retourne toutes les ressources enregistrées pour un token Pulumi donné."""
        return [resource for resource in self.resources if resource.type_token == type_token]

    def find_resource(self, name: str) -> RecordedResource | None:
        """Retourne la première ressource enregistrée portant le nom logique donné."""
        for resource in self.resources:
            if resource.name == name:
                return resource
        return None

    def calls_by_token(self, token: str) -> list[RecordedCall]:
        """Retourne tous les appels `invoke` enregistrés pour un token donné."""
        return [call for call in self.calls if call.token == token]

    def _mock_stack_reference(
        self,
        args: pulumi.runtime.MockResourceArgs,
    ) -> tuple[str, dict[str, Any]]:
        inputs = args.inputs or {}
        ref_name = str(inputs.get("name", args.name))
        outputs: dict[str, Any] = {}
        secret_output_names: list[str] = []

        if ref_name in self._stack_outputs:
            outputs[STACK_DATA_KEY] = dict(self._stack_outputs[ref_name])
        if ref_name in self._stack_secrets:
            outputs[STACK_SECRETS_KEY] = dict(self._stack_secrets[ref_name])
            secret_output_names.append(STACK_SECRETS_KEY)

        state: dict[str, Any] = {
            "name": ref_name,
            "outputs": outputs,
            "secretOutputNames": secret_output_names,
        }
        return ref_name, state

    def _synthesize_resource(
        self,
        args: pulumi.runtime.MockResourceArgs,
    ) -> tuple[str, dict[str, Any]]:
        state: dict[str, Any] = dict(args.inputs or {})
        resource_id = f"{args.name}-id"

        if args.typ == "random:index/randomPassword:RandomPassword":
            state.setdefault("result", f"mock-password-{args.name}")
            state.setdefault("bcryptHash", f"$2a$10$mockhash{args.name}")
        elif args.typ == "random:index/randomString:RandomString":
            state.setdefault("result", f"mock-string-{args.name}")
        elif args.typ == "random:index/randomUuid:RandomUuid":
            state.setdefault("result", "00000000-0000-4000-8000-000000000000")
        elif args.typ == "scaleway:object/bucket:Bucket":
            bucket_name = str(state.get("name", args.name))
            region = str(state.get("region", "fr-par"))
            resource_id = f"{region}/{bucket_name}"
            state.setdefault("endpoint", f"https://{bucket_name}.s3.{region}.scw.cloud")
            state.setdefault("apiEndpoint", f"https://s3.{region}.scw.cloud")
        elif args.typ == "scaleway:object/bucketAcl:BucketAcl":
            region = str(state.get("region", "fr-par"))
            bucket = str(state.get("bucket", args.name))
            resource_id = f"{region}/{bucket}"
            state.setdefault("acl", "private")
        elif args.typ in {
            "scaleway:object/bucketPolicy:BucketPolicy",
            (
                "scaleway:object/bucketServerSideEncryptionConfiguration:"
                "BucketServerSideEncryptionConfiguration"
            ),
        }:
            region = str(state.get("region", "fr-par"))
            bucket = str(state.get("bucket", args.name))
            resource_id = f"{region}/{bucket}"
        elif args.typ == "scaleway:observability/source:Source":
            region = str(state.get("region", "fr-par"))
            source_type = str(state.get("type", "logs"))
            resource_id = f"{region}/{args.name}-id"
            push_path = "/api/v1/push" if source_type == "metrics" else "/loki/api/v1/push"
            state.setdefault(
                "pushUrl",
                f"https://{source_type}.cockpit.{region}.scw.cloud{push_path}",
            )
            state.setdefault("url", f"https://{source_type}.cockpit.{region}.scw.cloud")
            state.setdefault("synchronizedWithGrafana", True)
        elif args.typ == "scaleway:observability/token:Token":
            region = str(state.get("region", "fr-par"))
            resource_id = f"{region}/{args.name}-id"
            state.setdefault("secretKey", f"mock-cockpit-token-{args.name}")
        elif args.typ == "scaleway:observability/alertManager:AlertManager":
            region = str(state.get("region", "fr-par"))
            project_id = str(state.get("projectId") or "mock-project-id")
            resource_id = f"{region}/{project_id}"
            state.setdefault(
                "alertManagerUrl",
                f"https://{project_id}.alertmanager.cockpit.{region}.scw.cloud",
            )
            state.setdefault(
                "srn",
                f"scw:cockpit:{region}:project:{project_id}:alert-manager",
            )
        elif args.typ == "scaleway:network/publicGatewayIp:PublicGatewayIp":
            zone = str(state.get("zone", "fr-par-1"))
            resource_id = f"{zone}/{args.name}-id"
            state.setdefault("address", "198.51.100.10")
        elif args.typ == "scaleway:loadbalancers/ip:Ip":
            zone = str(state.get("zone", "fr-par-1"))
            resource_id = f"{zone}/{args.name}-id"
            state.setdefault("ipAddress", "203.0.113.20")
        elif args.typ == "scaleway:registry/namespace:Namespace":
            region = str(state.get("region", "fr-par"))
            namespace_name = str(state.get("name", args.name))
            resource_id = f"{region}/{args.name}-id"
            state.setdefault("endpoint", f"rg.{region}.scw.cloud/{namespace_name}")
        elif args.typ == "scaleway:databases/instance:Instance":
            region = str(state.get("region", "fr-par"))
            resource_id = f"{region}/{args.name}-id"
            raw_pn = state.get("privateNetwork")
            private_net: dict[str, Any] = dict(raw_pn) if isinstance(raw_pn, dict) else {}
            private_net.setdefault("pnId", f"{region}/pn-analytics-id")
            private_net.setdefault("enableIpam", True)
            private_net.setdefault("ip", "172.16.0.10")
            private_net.setdefault("port", 5432)
            private_net.setdefault("hostname", "pg-analytics.internal")
            private_net.setdefault("endpointId", f"{region}/ep-{args.name}")
            private_net.setdefault("name", f"pn-{args.name}")
            private_net.setdefault("zone", f"{region}-1")
            state["privateNetwork"] = private_net
            state.setdefault("certificate", DEFAULT_MOCK_PG_CA_CERT)
        elif args.typ == "scaleway:databases/database:Database":
            region = str(state.get("region", "fr-par"))
            db_name = str(state.get("name", args.name))
            resource_id = f"{region}/{args.name}/{db_name}"
            state.setdefault("name", db_name)
        elif args.typ == "scaleway:databases/user:User":
            region = str(state.get("region", "fr-par"))
            user_name = str(state.get("name", args.name))
            resource_id = f"{region}/{args.name}/{user_name}"
            state.setdefault("name", user_name)
        elif args.typ == "scaleway:databases/privilege:Privilege":
            region = str(state.get("region", "fr-par"))
            resource_id = f"{region}/{args.name}-id"
            state.setdefault("effectivePermission", str(state.get("permission", "all")))
            state.setdefault("permissionStatus", "ready")
        elif args.typ == "scaleway:redis/cluster:Cluster":
            zone = str(state.get("zone", "fr-par-1"))
            resource_id = f"{zone}/{args.name}-id"
            raw_pns = state.get("privateNetworks")
            synthesized_pns: list[dict[str, Any]] = []
            if isinstance(raw_pns, list) and raw_pns:
                for idx, raw_pn in enumerate(raw_pns):
                    pn_entry: dict[str, Any] = dict(raw_pn) if isinstance(raw_pn, dict) else {}
                    pn_entry.setdefault("id", f"fr-par/pn-{args.name}-id")
                    pn_entry.setdefault("endpointId", f"{zone}/ep-{args.name}-{idx}")
                    pn_entry.setdefault("ips", [f"172.16.4.{20 + idx}"])
                    pn_entry.setdefault("port", 6379)
                    pn_entry.setdefault("serviceIps", [f"172.16.4.{20 + idx}/22"])
                    pn_entry.setdefault("zone", zone)
                    synthesized_pns.append(pn_entry)
            else:
                synthesized_pns.append(
                    {
                        "id": f"fr-par/pn-{args.name}-id",
                        "endpointId": f"{zone}/ep-{args.name}-0",
                        "ips": ["172.16.4.20"],
                        "port": 6379,
                        "serviceIps": ["172.16.4.20/22"],
                        "zone": zone,
                    }
                )
            state["privateNetworks"] = synthesized_pns
            first_ip = str(synthesized_pns[0]["ips"][0])
            first_port = int(synthesized_pns[0]["port"])
            state.setdefault(
                "privateIps",
                [{"id": f"{zone}/ip-{args.name}-0", "address": first_ip}],
            )
            state.setdefault("certificate", DEFAULT_MOCK_REDIS_CA_CERT)
            state.setdefault("connectionString", f"rediss://{first_ip}:{first_port}")
        elif args.typ == "scaleway:containers/namespace:Namespace":
            region = str(state.get("region", "fr-par"))
            namespace_name = str(state.get("name", args.name))
            resource_id = f"{region}/{args.name}-id"
            state.setdefault("registryEndpoint", f"rg.{region}.scw.cloud/{namespace_name}")
        elif args.typ == "scaleway:containers/container:Container":
            region = str(state.get("region", "fr-par"))
            container_name = str(state.get("name", args.name))
            resource_id = f"{region}/{args.name}-id"
            domain_name = f"{container_name}.functions.fnc.{region}.scw.cloud"
            state.setdefault("domainName", domain_name)
            state.setdefault("publicEndpoint", f"https://{domain_name}")
        elif args.typ == "scaleway:containers/domain:Domain":
            region = str(state.get("region", "fr-par"))
            hostname = str(state.get("hostname", f"{args.name}.example.local"))
            resource_id = f"{region}/{args.name}-id"
            state.setdefault("url", f"https://{hostname}")
        elif args.typ == "scaleway:iam/apiKey:ApiKey":
            resource_id = f"mock-access-key-{args.name}"
            state.setdefault("accessKey", resource_id)
            state.setdefault("secretKey", f"mock-secret-key-{args.name}")
        elif args.typ == "scaleway:kubernetes/cluster:Cluster":
            region = str(state.get("region", "fr-par"))
            resource_id = f"{region}/{args.name}-id"
            apiserver_url = f"https://{args.name}.api.k8s.{region}.scw.cloud:6443"
            state.setdefault("apiserverUrl", apiserver_url)
            state.setdefault("wildcardDns", f"{args.name}.nodes.k8s.{region}.scw.cloud")
            state.setdefault("status", "ready")
            state.setdefault(
                "kubeconfigs",
                [
                    {
                        "configFile": (
                            f"apiVersion: v1\nkind: Config\n"
                            f"clusters:\n- name: {args.name}\n"
                            f"  cluster:\n    server: {apiserver_url}\n"
                        ),
                        "host": apiserver_url,
                        "clusterCaCertificate": "bW9jay1rOHMtY2E=",
                        "token": f"mock-k8s-token-{args.name}",
                    }
                ],
            )
        elif args.typ == "scaleway:kubernetes/pool:Pool":
            region = str(state.get("region", "fr-par"))
            resource_id = f"{region}/{args.name}-id"
            state.setdefault("status", "ready")
            state.setdefault("currentSize", state.get("size", 1))
        elif args.typ == "scaleway:kubernetes/acl:Acl":
            region = str(state.get("region", "fr-par"))
            cluster_id = str(state.get("clusterId") or f"{region}/{args.name}-id")
            resource_id = cluster_id
        elif args.typ.startswith("scaleway:"):
            location = str(state.get("zone") or state.get("region") or "fr-par")
            resource_id = f"{location}/{args.name}-id"
        elif args.typ == "kubernetes:helm.sh/v3:Release":
            namespace = str(state.get("namespace", "default"))
            release_name = str(state.get("name", args.name))
            resource_id = f"{namespace}/{release_name}"
            state.setdefault(
                "status",
                {
                    "status": "deployed",
                    "name": release_name,
                    "namespace": namespace,
                    "version": str(state.get("version", "0.0.0")),
                },
            )
        elif args.typ.startswith("kubernetes:"):
            raw_metadata = state.get("metadata")
            metadata: dict[str, Any] = dict(raw_metadata) if isinstance(raw_metadata, dict) else {}
            metadata.setdefault("name", args.name)
            metadata.setdefault("uid", f"uid-{args.name}")
            state["metadata"] = metadata
            state.setdefault("status", {})
        elif args.typ.startswith("postgresql:"):
            state.setdefault("name", args.name)
        elif args.typ == "grafana:oss/folder:Folder":
            uid = str(state.get("uid") or f"uid-{args.name}")
            state["uid"] = uid
            state.setdefault("url", f"https://grafana.mock.local/dashboards/f/{uid}")
            resource_id = f"1:{uid}"
        elif args.typ == "grafana:oss/dashboard:Dashboard":
            uid = f"uid-{args.name}"
            raw_json = state.get("configJson")
            if isinstance(raw_json, str):
                try:
                    parsed = json.loads(raw_json)
                    if isinstance(parsed, dict) and isinstance(parsed.get("uid"), str):
                        uid = parsed["uid"]
                except json.JSONDecodeError:
                    pass
            state["uid"] = uid
            state.setdefault("dashboardId", 1)
            state.setdefault("version", 1)
            state.setdefault("url", f"https://grafana.mock.local/d/{uid}")
            resource_id = f"1:{uid}"
        elif args.typ.startswith("grafana:"):
            state.setdefault("uid", f"uid-{args.name}")
            state.setdefault("url", f"https://grafana.mock.local/d/uid-{args.name}")
        elif args.typ == "pulumi-python:dynamic:Resource":
            state.pop("__provider", None)
            state.pop("webhook_url", None)
            region = str(state.get("region") or "fr-par")
            if "alert_manager_url" in state:
                payload = f"{state.get('webhook_type', 'slack')}:{state.get('send_resolved', True)}"
                digest = hashlib.sha256(payload.encode()).hexdigest()
                state["config_sha256"] = digest
                resource_id = f"alertmanager-config:{region}"
            elif "canonical_yaml" in state:
                canonical = str(state.get("canonical_yaml") or "")
                digest = hashlib.sha256(canonical.strip().encode("utf-8")).hexdigest()
                state["content_sha256"] = digest
                namespace = str(state.get("namespace") or "document-ia")
                group_name = str(state.get("group_name") or args.name)
                resource_id = f"loki-rule-group:{region}:{namespace}/{group_name}"
            elif "sse_algorithm" in state:
                bucket_name = str(state.get("bucket_name") or args.name)
                resource_id = f"s3-sse:{region}/{bucket_name}"
            elif "pgw_id" in state and "bastion_port" in state:
                pgw_id = str(state.get("pgw_id") or args.name)
                port = int(state.get("bastion_port") or 61000)
                state["host_key"] = DEFAULT_MOCK_BASTION_HOST_KEY
                resource_id = f"{pgw_id}:{port}"

        return resource_id, state


def configure_pulumi_mocks(
    mocks: DocumentIAMocks,
    *,
    project: str = "test",
    stack: str = "dev",
    preview: bool = False,
) -> None:
    """Enregistre `DocumentIAMocks` auprès du runtime Pulumi (à appeler dans la boucle Pulumi)."""
    pulumi.runtime.set_mocks(mocks, project=project, stack=stack, preview=preview)


def run_with_pulumi_mocks(
    mocks: DocumentIAMocks,
    fn: Callable[[], Any],
    *,
    project: str = "test",
    stack: str = "dev",
    preview: bool = False,
) -> None:
    """Exécute `fn` (sync ou async) dans un runtime Pulumi mocké isolé par boucle asyncio."""
    try:
        loop = asyncio.get_event_loop()
        if loop.is_closed():
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
    except RuntimeError:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)

    try:

        @pulumi.runtime.test
        async def _runner() -> None:
            configure_pulumi_mocks(mocks, project=project, stack=stack, preview=preview)
            result = fn()
            if inspect.isawaitable(result):
                await result

        _runner()
    finally:
        all_tasks = list(asyncio.all_tasks(loop))
        pending = [task for task in all_tasks if not task.done()]
        for task in pending:
            task.cancel()
        if pending:
            loop.run_until_complete(asyncio.gather(*pending, return_exceptions=True))
        for task in all_tasks:
            if task.done() and not task.cancelled():
                task.exception()
        settings_proxy = cast(Any, SETTINGS)
        settings_proxy.rpc_manager.clear()
        settings_proxy.outputs.clear()
        loop.set_exception_handler(lambda _loop, _context: None)
        loop.close()
        # Prépare une boucle vierge pour le test suivant (certains tests instancient
        # `pulumi.Output.secret(...)` avant d'appeler `run_with_pulumi_mocks`).
        asyncio.set_event_loop(asyncio.new_event_loop())


def get_exported_outputs() -> dict[str, Any]:
    """Retourne les outputs exportés sur la ressource racine Stack du runtime Pulumi."""
    root = pulumi.runtime.get_root_resource()
    if root is None:
        return {}
    outputs = getattr(root, "outputs", None)
    if isinstance(outputs, dict):
        return dict(outputs)
    return {}


async def resolve_output[T](output: pulumi.Output[T]) -> T:
    """Résout un `pulumi.Output[T]` dans un test asynchrone `@pulumi.runtime.test`."""
    value = await output.future()
    return cast(T, value)


async def is_output_secret(output: pulumi.Output[Any]) -> bool:
    """Indique si un `pulumi.Output` est marqué comme secret par le runtime Pulumi."""
    return await output.is_secret()
