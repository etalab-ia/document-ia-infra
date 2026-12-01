from __future__ import annotations

import inspect
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any, cast

import pulumi

from infra_lib.stack_output import STACK_DATA_KEY, STACK_SECRETS_KEY

ResourceHandler = Callable[[pulumi.runtime.MockResourceArgs], tuple[str, dict[str, Any]]]
CallHandler = Callable[[pulumi.runtime.MockCallArgs], dict[str, Any]]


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
    - Synthèse d'attributs réalistes pour Scaleway, Kubernetes, PostgreSQL, Grafana et Random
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
        elif args.typ == "scaleway:observability/source:Source":
            region = str(state.get("region", "fr-par"))
            source_type = str(state.get("type", "logs"))
            resource_id = f"{region}/{args.name}-id"
            state.setdefault(
                "pushUrl",
                f"https://{source_type}.cockpit.{region}.scw.cloud/loki/api/v1/push",
            )
            state.setdefault("url", f"https://{source_type}.cockpit.{region}.scw.cloud")
            state.setdefault("synchronizedWithGrafana", True)
        elif args.typ == "scaleway:observability/token:Token":
            region = str(state.get("region", "fr-par"))
            resource_id = f"{region}/{args.name}-id"
            state.setdefault("secretKey", f"mock-cockpit-token-{args.name}")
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
        elif args.typ == "scaleway:iam/apiKey:ApiKey":
            resource_id = f"mock-access-key-{args.name}"
            state.setdefault("accessKey", resource_id)
            state.setdefault("secretKey", f"mock-secret-key-{args.name}")
        elif args.typ.startswith("scaleway:"):
            location = str(state.get("zone") or state.get("region") or "fr-par")
            resource_id = f"{location}/{args.name}-id"
        elif args.typ.startswith("kubernetes:"):
            raw_metadata = state.get("metadata")
            metadata: dict[str, Any] = dict(raw_metadata) if isinstance(raw_metadata, dict) else {}
            metadata.setdefault("name", args.name)
            metadata.setdefault("uid", f"uid-{args.name}")
            state["metadata"] = metadata
            state.setdefault("status", {})
        elif args.typ.startswith("postgresql:"):
            state.setdefault("name", args.name)
        elif args.typ.startswith("grafana:"):
            state.setdefault("uid", f"uid-{args.name}")
            state.setdefault("url", f"https://grafana.mock.local/d/uid-{args.name}")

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
    """Exécute `fn` (sync ou async) dans un runtime Pulumi mocké compatible Python 3.14."""

    @pulumi.runtime.test
    async def _runner() -> None:
        configure_pulumi_mocks(mocks, project=project, stack=stack, preview=preview)
        result = fn()
        if inspect.isawaitable(result):
            await result

    _runner()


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
