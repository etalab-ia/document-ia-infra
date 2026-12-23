from __future__ import annotations

import importlib.util
import re
import sys
from dataclasses import FrozenInstanceError
from pathlib import Path
from typing import Any, cast
from unittest.mock import MagicMock

import pulumi
import pulumi_kubernetes as k8s
import pulumi_postgresql as postgresql
import pulumi_random as random
import pulumiverse_grafana as grafana
import pulumiverse_scaleway as scaleway
import pytest

import infra_lib
from infra_lib import (
    PSA_RESTRICTED_LABELS,
    STACK_DATA_KEY,
    STACK_SECRETS_KEY,
    InfraContext,
    export_stack_data,
    export_stack_secrets,
    get_stack_data,
    get_stack_reference,
    get_stack_secrets,
)
from pulumi_mocks import (
    DocumentIAMocks,
    get_exported_outputs,
    is_output_secret,
    resolve_output,
    run_with_pulumi_mocks,
)


def _sample_context(
    *,
    env: str = "staging",
    stack_name: str = "data",
    project_id: str = "11111111-2222-3333-4444-555555555555",
    region: str = "fr-par",
    zone: str = "fr-par-1",
) -> InfraContext:
    return InfraContext(
        env=env,
        stack_name=stack_name,
        project_id=project_id,
        region=region,
        zone=zone,
    )


def test_public_exports() -> None:
    """Vérifie que l'interface publique de `infra_lib` expose tous les symboles attendus."""
    assert set(infra_lib.__all__) == {
        "CILIUM_API_VERSION",
        "DEFAULT_MIN_PUBLIC_IPV4_PREFIXLEN",
        "DISALLOWED_PUBLIC_IPV4_NETS",
        "KAPSULE_APISERVER_PORT",
        "PSA_RESTRICTED_LABELS",
        "InfraContext",
        "S3BucketServerSideEncryption",
        "S3BucketSseProvider",
        "STACK_DATA_KEY",
        "STACK_SECRETS_KEY",
        "build_cilium_dns_proxy_egress_rule",
        "build_cilium_fqdn_https_egress_rule",
        "export_stack_data",
        "export_stack_secrets",
        "extract_https_hostname",
        "extract_kapsule_apiserver_hostname",
        "get_stack_data",
        "get_stack_reference",
        "get_stack_secrets",
        "load_cidr_list_config",
        "validate_fqdn_match_name",
        "validate_kapsule_apiserver_url",
        "validate_pem_certificate",
        "validate_public_ipv4_cidrs",
    }
    assert STACK_DATA_KEY == "stack_data"
    assert STACK_SECRETS_KEY == "stack_secrets"


def test_psa_restricted_labels() -> None:
    """Vérifie les labels PodSecurityAdmission `restricted` partagés et leur immutabilité."""
    from infra_lib.k8s import PSA_RESTRICTED_LABELS as K8S_PSA_LABELS

    assert PSA_RESTRICTED_LABELS == K8S_PSA_LABELS
    assert PSA_RESTRICTED_LABELS == {
        "pod-security.kubernetes.io/enforce": "restricted",
        "pod-security.kubernetes.io/audit": "restricted",
        "pod-security.kubernetes.io/warn": "restricted",
    }
    with pytest.raises(TypeError):
        cast(Any, PSA_RESTRICTED_LABELS)["pod-security.kubernetes.io/enforce"] = "privileged"


def test_infra_context_from_pulumi_defaults(monkeypatch: pytest.MonkeyPatch) -> None:
    """`from_pulumi` applique les valeurs par défaut sans variables Scaleway."""
    monkeypatch.setattr(pulumi, "get_stack", lambda: "dev")
    monkeypatch.setattr(pulumi, "get_project", lambda: "network")
    monkeypatch.delenv("SCW_DEFAULT_PROJECT_ID", raising=False)
    monkeypatch.delenv("SCW_DEFAULT_REGION", raising=False)
    monkeypatch.delenv("SCW_DEFAULT_ZONE", raising=False)

    ctx = InfraContext.from_pulumi()

    assert ctx == InfraContext(
        env="dev",
        stack_name="network",
        project_id="",
        region="fr-par",
        zone="fr-par-1",
    )


def test_infra_context_from_pulumi_with_env_vars(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """`from_pulumi` lit les variables d'environnement Scaleway définies."""
    monkeypatch.setattr(pulumi, "get_stack", lambda: "prod")
    monkeypatch.setattr(pulumi, "get_project", lambda: "storage")
    monkeypatch.setenv("SCW_DEFAULT_PROJECT_ID", "11111111-2222-3333-4444-555555555555")
    monkeypatch.setenv("SCW_DEFAULT_REGION", "nl-ams")
    monkeypatch.setenv("SCW_DEFAULT_ZONE", "nl-ams-2")

    ctx = InfraContext.from_pulumi()

    assert ctx.env == "prod"
    assert ctx.stack_name == "storage"
    assert ctx.project_id == "11111111-2222-3333-4444-555555555555"
    assert ctx.region == "nl-ams"
    assert ctx.zone == "nl-ams-2"


@pytest.mark.parametrize(
    ("env", "component", "suffix", "expected"),
    [
        ("shared", "vpc", None, "vpc-documentia-shared"),
        ("shared", "registry", None, "registry-documentia-shared"),
        ("staging", "Bucket", "State", "bucket-state-documentia-staging"),
        ("PROD", "DB", "", "db-documentia-prod"),
        ("dev", "vpc", "private-01", "vpc-private-01-documentia-dev"),
    ],
)
def test_infra_context_resource_name(
    env: str,
    component: str,
    suffix: str | None,
    expected: str,
) -> None:
    """`resource_name` génère `<service>-documentia-<env>` normalisé en minuscules."""
    ctx = _sample_context(env=env, stack_name="core", project_id="proj-id")
    assert ctx.resource_name(component, suffix=suffix) == expected


def test_infra_context_resource_name_allows_max_length_63() -> None:
    """`resource_name` accepte exactement 63 caractères (limite DNS-1123 / OCI / S3)."""
    ctx = _sample_context(env="prod", stack_name="core", project_id="proj-id")

    component_47 = "a" * 47
    name_no_suffix = ctx.resource_name(component_47)
    assert len(name_no_suffix) == 63
    assert name_no_suffix == f"{component_47}-documentia-prod"

    component_30 = "a" * 30
    suffix_16 = "b" * 16
    name_with_suffix = ctx.resource_name(component_30, suffix=suffix_16)
    assert len(name_with_suffix) == 63
    assert name_with_suffix == f"{component_30}-{suffix_16}-documentia-prod"


@pytest.mark.parametrize(
    ("env", "component", "suffix", "expected_match"),
    [
        ("staging", "", None, "component"),
        ("staging", "   ", None, "component"),
        ("staging", "pg_main", None, "component"),
        ("staging", "pg.main", None, "component"),
        ("staging", "pg main", None, "component"),
        ("staging", "pg@main", None, "component"),
        ("staging", "pg/main", None, "component"),
        ("staging", "-pg", None, "component"),
        ("staging", "pg-", None, "component"),
        ("staging", "vpc", "   ", "suffix"),
        ("staging", "vpc", "bad_suffix", "suffix"),
        ("staging", "vpc", "bad.suffix", "suffix"),
        ("staging", "vpc", "bad suffix", "suffix"),
        ("staging", "vpc", "-bad", "suffix"),
        ("staging", "vpc", "bad-", "suffix"),
        ("", "vpc", None, "env"),
        ("   ", "vpc", None, "env"),
        ("prod_eu", "vpc", None, "env"),
        ("prod.1", "vpc", None, "env"),
        ("-prod", "vpc", None, "env"),
        ("prod-", "vpc", None, "env"),
        ("prod", "a" * 48, None, "trop long"),
        ("prod", "a" * 30, "b" * 17, "trop long"),
    ],
)
def test_infra_context_resource_name_rejects_invalid_inputs(
    env: str,
    component: str,
    suffix: str | None,
    expected_match: str,
) -> None:
    """`resource_name` rejette les segments invalides ou noms dépassant 63 caractères."""
    ctx = _sample_context(env=env, stack_name="core", project_id="proj-id")
    with pytest.raises(ValueError, match=expected_match):
        ctx.resource_name(component, suffix=suffix)


def test_infra_context_default_tags() -> None:
    """`default_tags` retourne les tags Scaleway standards au format `key=value`."""
    ctx = _sample_context(env="preprod", stack_name="database", project_id="proj-id")
    assert ctx.default_tags() == [
        "project=document-ia",
        "env=preprod",
        "stack=database",
        "managed-by=pulumi",
    ]


@pytest.mark.parametrize(
    ("env", "stack_name"),
    [
        ("shared", "base"),
        ("staging", "data"),
        ("sandbox", "apps"),
        ("prod", "k8s-core"),
    ],
)
def test_infra_context_default_tags_match_scaleway_iam_regex(env: str, stack_name: str) -> None:
    """Chaque tag retourné par `default_tags()` respecte la regex de l'API Scaleway IAM."""
    scaleway_iam_tag_re = re.compile(r"^[a-zA-Z0-9._/\-=+@ ]+$")
    ctx = _sample_context(env=env, stack_name=stack_name)
    tags = ctx.default_tags()
    assert tags
    for tag in tags:
        assert scaleway_iam_tag_re.fullmatch(tag) is not None, (
            f"Tag incompatible avec l'API Scaleway IAM : {tag!r}"
        )


def test_infra_context_tags_as_dict() -> None:
    """`tags_as_dict` convertit les tags standards en dictionnaire clé/valeur."""
    ctx = _sample_context(env="staging", stack_name="data")
    assert ctx.tags_as_dict() == {
        "project": "document-ia",
        "env": "staging",
        "stack": "data",
        "managed-by": "pulumi",
    }


@pytest.mark.parametrize(
    ("env", "component", "expected_name", "expected_env"),
    [
        ("staging", "api", "api", "staging"),
        ("PROD", "  Worker-OCR  ", "worker-ocr", "prod"),
        ("sandbox", "Redis", "redis", "sandbox"),
    ],
)
def test_infra_context_k8s_labels(
    env: str,
    component: str,
    expected_name: str,
    expected_env: str,
) -> None:
    """`k8s_labels` retourne les labels Kubernetes standards normalisés."""
    ctx = _sample_context(env=env)
    assert ctx.k8s_labels(component) == {
        "app.kubernetes.io/name": expected_name,
        "app.kubernetes.io/part-of": "document-ia",
        "app.kubernetes.io/managed-by": "pulumi",
        "docia.beta.gouv.fr/env": expected_env,
    }


@pytest.mark.parametrize("invalid_component", ["", "   ", "\t\n"])
def test_infra_context_k8s_labels_rejects_blank_component(invalid_component: str) -> None:
    """`k8s_labels` rejette un nom de composant vide ou composé uniquement d'espaces."""
    ctx = _sample_context()
    with pytest.raises(ValueError, match="composant Kubernetes"):
        ctx.k8s_labels(invalid_component)


@pytest.mark.parametrize(
    ("env", "component", "expected_match"),
    [
        ("staging", "worker ocr", "composant Kubernetes"),
        ("staging", "api/v1", "composant Kubernetes"),
        ("staging", "a" * 64, "composant Kubernetes"),
        ("staging", "api@prod", "composant Kubernetes"),
        ("staging", "-api", "composant Kubernetes"),
        ("staging", "api-", "composant Kubernetes"),
        ("prod/eu", "api", "environnement Kubernetes"),
        ("staging 1", "api", "environnement Kubernetes"),
        ("e" * 64, "api", "environnement Kubernetes"),
        ("", "api", "environnement Kubernetes"),
        ("-prod", "api", "environnement Kubernetes"),
    ],
)
def test_infra_context_k8s_labels_rejects_invalid_kubernetes_values(
    env: str,
    component: str,
    expected_match: str,
) -> None:
    """`k8s_labels` rejette les valeurs de composant ou d'environnement non conformes K8s."""
    ctx = _sample_context(env=env)
    with pytest.raises(ValueError, match=expected_match):
        ctx.k8s_labels(component)


@pytest.mark.parametrize(
    ("env", "expected"),
    [
        ("prod", True),
        ("PROD", True),
        ("Prod", True),
        ("staging", False),
        ("sandbox", False),
        ("shared", False),
        ("dev", False),
    ],
)
def test_infra_context_is_prod(env: str, expected: bool) -> None:
    """`is_prod` détecte l'environnement de production de manière insensible à la casse."""
    assert _sample_context(env=env).is_prod is expected


def test_infra_context_protect_options_defaults_and_overrides() -> None:
    """`protect_options` protège en `prod` par défaut, gère les surcharges et fusionne `opts`."""
    prod_ctx = _sample_context(env="prod")
    staging_ctx = _sample_context(env="staging")

    assert prod_ctx.protect_options().protect is True
    assert staging_ctx.protect_options().protect is False

    assert prod_ctx.protect_options(protect=False).protect is False
    assert staging_ctx.protect_options(protect=True).protect is True

    base_opts = pulumi.ResourceOptions(ignore_changes=["tags"], retain_on_delete=True)
    merged_prod = prod_ctx.protect_options(opts=base_opts)
    assert merged_prod.protect is True
    assert merged_prod.ignore_changes == ["tags"]
    assert merged_prod.retain_on_delete is True

    merged_override = prod_ctx.protect_options(protect=False, opts=base_opts)
    assert merged_override.protect is False
    assert merged_override.ignore_changes == ["tags"]


def test_infra_context_require_project_id() -> None:
    """`require_project_id` retourne l'identifiant nettoyé ou lève `ValueError` si absent."""
    ctx = _sample_context(project_id="  11111111-2222-3333-4444-555555555555  ")
    assert ctx.require_project_id() == "11111111-2222-3333-4444-555555555555"

    for empty_id in ("", "   ", "\n\t"):
        with pytest.raises(ValueError, match="SCW_DEFAULT_PROJECT_ID"):
            _sample_context(project_id=empty_id).require_project_id()


def test_infra_context_repr_masks_project_id() -> None:
    """`repr(InfraContext)` masque `project_id` afin d'éviter sa fuite dans les logs."""
    ctx = _sample_context(project_id="11111111-2222-3333-4444-555555555555")
    rendered = repr(ctx)
    assert "11111111-2222-3333-4444-555555555555" not in rendered
    assert "project_id" not in rendered
    assert "env='staging'" in rendered


def test_infra_context_is_frozen() -> None:
    """`InfraContext` est immuable (`frozen=True`)."""
    ctx = _sample_context(env="dev", stack_name="test", project_id="")
    with pytest.raises(FrozenInstanceError):
        cast(Any, ctx).env = "prod"


def test_get_stack_reference_uses_organization_prefix(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """`get_stack_reference` construit la référence `organization/<project>/<env>`."""
    fake_ref = MagicMock(name="stack_ref")
    stack_ref_cls = MagicMock(return_value=fake_ref)
    monkeypatch.setattr(pulumi.runtime, "get_root_resource", lambda: None)
    monkeypatch.setattr(pulumi, "StackReference", stack_ref_cls)

    ref = get_stack_reference("network", "prod")

    stack_ref_cls.assert_called_once_with("organization/network/prod")
    assert ref is fake_ref


@pytest.mark.parametrize(
    ("project_name", "env", "expected_match"),
    [
        ("", "prod", "Nom de projet Pulumi invalide"),
        ("   ", "prod", "Nom de projet Pulumi invalide"),
        ("organization/data", "prod", "Nom de projet Pulumi invalide"),
        ("data", "", "Nom d'environnement Pulumi invalide"),
        ("data", "   ", "Nom d'environnement Pulumi invalide"),
        ("data", "prod/eu", "Nom d'environnement Pulumi invalide"),
    ],
)
def test_get_stack_reference_rejects_invalid_identifiers(
    project_name: str,
    env: str,
    expected_match: str,
) -> None:
    """`get_stack_reference` rejette `project_name` ou `env` vide ou contenant `/`."""
    with pytest.raises(ValueError, match=expected_match):
        get_stack_reference(project_name, env)


def test_get_stack_data_requires_standard_output_key(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """`get_stack_data` récupère la clé d'output standard `stack_data` sur la StackReference."""
    fake_output = MagicMock(name="stack_data_output")
    fake_ref = MagicMock(name="stack_ref")
    fake_ref.require_output.return_value = fake_output
    stack_ref_cls = MagicMock(return_value=fake_ref)
    monkeypatch.setattr(pulumi.runtime, "get_root_resource", lambda: None)
    monkeypatch.setattr(pulumi, "StackReference", stack_ref_cls)

    output = get_stack_data("database", "preprod")

    stack_ref_cls.assert_called_once_with("organization/database/preprod")
    fake_ref.require_output.assert_called_once_with(STACK_DATA_KEY)
    assert output is fake_output


def test_get_stack_secrets_wraps_output_as_secret(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """`get_stack_secrets` lit `stack_secrets` et ré-enveloppe dans `pulumi.Output.secret`."""
    raw_output = MagicMock(name="raw_stack_secrets_output")
    wrapped_output = MagicMock(name="wrapped_secret_output")
    fake_ref = MagicMock(name="stack_ref")
    fake_ref.require_output.return_value = raw_output
    stack_ref_cls = MagicMock(return_value=fake_ref)
    secret_fn = MagicMock(return_value=wrapped_output)

    monkeypatch.setattr(pulumi.runtime, "get_root_resource", lambda: None)
    monkeypatch.setattr(pulumi, "StackReference", stack_ref_cls)
    monkeypatch.setattr(pulumi.Output, "secret", secret_fn)

    output = get_stack_secrets("data", "prod")

    stack_ref_cls.assert_called_once_with("organization/data/prod")
    fake_ref.require_output.assert_called_once_with(STACK_SECRETS_KEY)
    secret_fn.assert_called_once_with(raw_output)
    assert output is wrapped_output


def test_get_stack_secrets_forces_secret_even_without_upstream_secret_marker() -> None:
    """`get_stack_secrets` force le secret même sans `secretOutputNames` côté stack amont."""
    mocks = DocumentIAMocks(
        resource_handlers={
            "pulumi:pulumi:StackReference": lambda args: (
                str((args.inputs or {}).get("name", args.name)),
                {
                    "name": str((args.inputs or {}).get("name", args.name)),
                    "outputs": {
                        STACK_SECRETS_KEY: {
                            "db_password": "synthetic-unmarked-password",
                        }
                    },
                    "secretOutputNames": [],
                },
            )
        }
    )

    async def _run() -> None:
        ref_secrets = get_stack_secrets("data", "staging")
        db_password = ref_secrets.apply(lambda secrets: secrets["db_password"])

        assert await is_output_secret(ref_secrets) is True
        assert await is_output_secret(db_password) is True
        assert await resolve_output(db_password) == "synthetic-unmarked-password"

    run_with_pulumi_mocks(mocks, _run, project="apps", stack="staging")


def test_export_and_read_stack_data_vs_secrets_with_pulumi_mocks() -> None:
    """Vérifie en runtime Pulumi mocké secret vs clair et déduplication `StackReference`."""
    mocks = DocumentIAMocks(
        stack_outputs={
            "organization/data/staging": {
                "db_host": "10.0.1.10",
                "db_port": 5432,
            }
        },
        stack_secrets={
            "organization/data/staging": {
                "db_password": "synthetic-test-password",
            }
        },
    )

    async def _run() -> None:
        export_stack_data({"endpoint": "https://api.staging.example.test"})
        export_stack_secrets({"api_token": "synthetic-test-token"})

        exported = get_exported_outputs()
        assert STACK_DATA_KEY in exported
        assert STACK_SECRETS_KEY in exported

        exported_data_out = pulumi.Output.from_input(exported[STACK_DATA_KEY])
        exported_secrets_out = pulumi.Output.from_input(exported[STACK_SECRETS_KEY])

        assert await is_output_secret(exported_data_out) is False
        assert await is_output_secret(exported_secrets_out) is True
        assert await resolve_output(exported_data_out) == {
            "endpoint": "https://api.staging.example.test"
        }
        assert await resolve_output(exported_secrets_out) == {"api_token": "synthetic-test-token"}

        ref_data = get_stack_data("data", "staging")
        ref_secrets = get_stack_secrets("data", "staging")

        assert await is_output_secret(ref_data) is False
        assert await is_output_secret(ref_secrets) is True
        assert await resolve_output(ref_data) == {"db_host": "10.0.1.10", "db_port": 5432}
        assert await resolve_output(ref_secrets) == {"db_password": "synthetic-test-password"}
        assert len(mocks.resources_by_type("pulumi:pulumi:StackReference")) == 1

    run_with_pulumi_mocks(mocks, _run, project="apps", stack="staging")


def test_export_stack_secrets_with_nested_resource_output() -> None:
    """`export_stack_secrets` conserve le marquage secret avec un `pulumi.Output` imbriqué."""
    mocks = DocumentIAMocks()

    async def _run() -> None:
        pwd = random.RandomPassword("db-pwd-documentia-staging", length=32)
        export_stack_secrets({"db_password": pwd.result})

        exported = get_exported_outputs()
        assert STACK_SECRETS_KEY in exported
        exported_secrets_out = pulumi.Output.from_input(exported[STACK_SECRETS_KEY])

        assert await is_output_secret(exported_secrets_out) is True
        assert await resolve_output(exported_secrets_out) == {
            "db_password": "mock-password-db-pwd-documentia-staging"
        }

    run_with_pulumi_mocks(mocks, _run, project="data", stack="staging")


def test_document_ia_mocks_synthesizes_providers_and_calls() -> None:
    """Vérifie la synthèse des 5 providers cibles, `call_handlers` et `resource_handlers`."""
    mocks = DocumentIAMocks(
        call_handlers={
            "scaleway:account/getProject:getProject": lambda args: {
                "id": "proj-mock-id",
                "name": args.args.get("name", "document-ia"),
            }
        },
        resource_handlers={
            "custom:example:Widget": lambda args: (
                f"custom-{args.name}",
                {"value": args.inputs.get("value", "default")},
            )
        },
    )

    class _Widget(pulumi.CustomResource):
        value: pulumi.Output[str]

        def __init__(self, name: str, *, value: str) -> None:
            super().__init__("custom:example:Widget", name, {"value": value})

    async def _run() -> None:
        ctx = _sample_context(env="staging", stack_name="foundation-test")

        pwd = random.RandomPassword(ctx.resource_name("db-pwd"), length=32)
        bucket = scaleway.object.Bucket(
            ctx.resource_name("docs-bucket"),
            name=ctx.resource_name("docs-bucket"),
            region=ctx.region,
            project_id=ctx.require_project_id(),
            tags=ctx.tags_as_dict(),
        )
        ns = k8s.core.v1.Namespace(
            ctx.resource_name("ns"),
            metadata={"name": "document-ia", "labels": ctx.k8s_labels("api")},
        )
        db = postgresql.Database(ctx.resource_name("pg-db"), name="document_ia")
        folder = grafana.oss.Folder(ctx.resource_name("grafana-folder"), title="Document IA")
        widget = _Widget(ctx.resource_name("widget"), value="custom-ok")

        invoke_result = pulumi.runtime.invoke(
            "scaleway:account/getProject:getProject",
            {"name": "document-ia"},
        )

        assert (await resolve_output(pwd.result)) == f"mock-password-{ctx.resource_name('db-pwd')}"
        assert (await resolve_output(bucket.endpoint)) == (
            f"https://{ctx.resource_name('docs-bucket')}.s3.fr-par.scw.cloud"
        )
        assert (await resolve_output(ns.metadata))["name"] == "document-ia"
        assert (await resolve_output(db.name)) == "document_ia"
        assert (await resolve_output(folder.uid)) == f"uid-{ctx.resource_name('grafana-folder')}"
        assert (await resolve_output(widget.id)) == f"custom-{ctx.resource_name('widget')}"
        assert (await resolve_output(widget.value)) == "custom-ok"
        assert invoke_result.value == {"id": "proj-mock-id", "name": "document-ia"}

        assert len(mocks.resources_by_type("random:index/randomPassword:RandomPassword")) == 1
        assert len(mocks.resources_by_type("scaleway:object/bucket:Bucket")) == 1
        assert len(mocks.resources_by_type("custom:example:Widget")) == 1
        assert mocks.find_resource(ctx.resource_name("docs-bucket")) is not None
        assert mocks.find_resource("non-existent-resource") is None
        assert len(mocks.calls_by_token("scaleway:account/getProject:getProject")) == 1

    run_with_pulumi_mocks(mocks, _run, project="foundation-test", stack="staging")


def test_document_ia_mocks_synthesizes_zonal_scaleway_resource_id() -> None:
    """`DocumentIAMocks` synthétise `<zone>/<name>-id` pour une ressource Scaleway zonale."""
    mocks = DocumentIAMocks()

    class _ZonalRdbInstance(pulumi.CustomResource):
        def __init__(self, name: str, *, zone: str) -> None:
            super().__init__("scaleway:rdb/instance:Instance", name, {"zone": zone})

    async def _run() -> None:
        instance = _ZonalRdbInstance("pg-documentia-staging", zone="fr-par-1")
        assert await resolve_output(instance.id) == "fr-par-1/pg-documentia-staging-id"
        recorded = mocks.find_resource("pg-documentia-staging")
        assert recorded is not None
        assert recorded.resource_id == "fr-par-1/pg-documentia-staging-id"

    run_with_pulumi_mocks(mocks, _run, project="data", stack="staging")


def test_stacks_test_build_with_pulumi_mocks(monkeypatch: pytest.MonkeyPatch) -> None:
    """Test de démonstration de bout en bout sur `stacks/test/__main__.py` via `DocumentIAMocks`."""
    stack_dir = Path(__file__).resolve().parents[1] / "stacks" / "test"
    monkeypatch.delitem(sys.modules, "outputs", raising=False)
    monkeypatch.syspath_prepend(str(stack_dir))
    monkeypatch.setenv("SCW_DEFAULT_REGION", "fr-par")
    monkeypatch.setenv("SCW_DEFAULT_ZONE", "fr-par-1")
    monkeypatch.setenv("SCW_DEFAULT_PROJECT_ID", "11111111-2222-3333-4444-555555555555")

    spec = importlib.util.spec_from_file_location("test_stack_main", stack_dir / "__main__.py")
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    mocks = DocumentIAMocks()

    async def _run() -> None:
        result = module.build_test_stack()

        assert result == {
            "env": "staging",
            "stack_name": "test",
            "region": "fr-par",
            "sample_resource_name": "sample-documentia-staging",
            "tags": [
                "project=document-ia",
                "env=staging",
                "stack=test",
                "managed-by=pulumi",
            ],
            "message": "hello-document-ia-staging",
        }

        exported = get_exported_outputs()
        assert STACK_DATA_KEY in exported
        assert STACK_SECRETS_KEY not in exported
        exported_data = pulumi.Output.from_input(exported[STACK_DATA_KEY])
        assert await is_output_secret(exported_data) is False
        assert await resolve_output(exported_data) == result

    run_with_pulumi_mocks(mocks, _run, project="test", stack="staging")


def test_load_env_unsets_pg_sysconf_and_locale_vars() -> None:
    """Vérifie que `scripts/load_env.sh` nettoie `PGSYSCONFDIR` et `PGLOCALEDIR` pour `psql`."""
    script_path = Path(__file__).resolve().parents[1] / "scripts" / "load_env.sh"
    script_content = script_path.read_text(encoding="utf-8")

    match = re.search(r"^\s*unset\s+PGHOST\b.*$", script_content, flags=re.MULTILINE)
    assert match is not None, "Directive `unset PGHOST ...` introuvable dans scripts/load_env.sh"
    unset_vars = set(match.group(0).split()[1:])
    assert {"PGSYSCONFDIR", "PGLOCALEDIR"}.issubset(unset_vars)


def test_load_env_unsets_grafana_runtime_vars() -> None:
    """Vérifie que `scripts/load_env.sh` nettoie les variables Grafana hôtes (SEC-08)."""
    script_path = Path(__file__).resolve().parents[1] / "scripts" / "load_env.sh"
    script_content = script_path.read_text(encoding="utf-8")

    match = re.search(
        r"^\s*unset\s+GRAFANA_HTTP_HEADERS\b.*$",
        script_content,
        flags=re.MULTILINE,
    )
    assert match is not None, (
        "Directive `unset GRAFANA_HTTP_HEADERS ...` introuvable dans scripts/load_env.sh"
    )
    unset_vars = set(match.group(0).split()[1:])
    assert {"GRAFANA_HTTP_HEADERS", "GRAFANA_AUTH", "GRAFANA_URL"}.issubset(unset_vars)


# =============================================================================
# Validation CIDR IPv4 public fail-closed (`lib/infra_lib/cidr.py`)
# =============================================================================


class _FakeCidrConfig:
    def __init__(self, obj: Any) -> None:
        self._obj = obj

    def get_object(self, _key: str) -> Any:
        return self._obj


def test_load_cidr_list_config_valid_and_invalid() -> None:
    assert (
        infra_lib.load_cidr_list_config(
            cast(pulumi.Config, _FakeCidrConfig(None)),
            "k8s_api_allowed_cidrs",
            field_name="cluster:k8s_api_allowed_cidrs",
        )
        is None
    )
    assert infra_lib.load_cidr_list_config(
        cast(pulumi.Config, _FakeCidrConfig(["203.0.113.10/32", "198.51.100.0/24"])),
        "k8s_api_allowed_cidrs",
        field_name="cluster:k8s_api_allowed_cidrs",
    ) == ("203.0.113.10/32", "198.51.100.0/24")

    with pytest.raises(ValueError, match="liste de CIDRs"):
        infra_lib.load_cidr_list_config(
            cast(pulumi.Config, _FakeCidrConfig("203.0.113.10/32")),
            "k8s_api_allowed_cidrs",
            field_name="cluster:k8s_api_allowed_cidrs",
        )

    with pytest.raises(ValueError, match="type str"):
        infra_lib.load_cidr_list_config(
            cast(pulumi.Config, _FakeCidrConfig(["203.0.113.10/32", 42])),
            "k8s_api_allowed_cidrs",
            field_name="cluster:k8s_api_allowed_cidrs",
        )


def test_validate_public_ipv4_cidrs_accepts_and_deduplicates() -> None:
    assert (
        infra_lib.validate_public_ipv4_cidrs(None, field_name="test_cidrs", require_non_empty=False)
        == ()
    )
    assert (
        infra_lib.validate_public_ipv4_cidrs([], field_name="test_cidrs", require_non_empty=False)
        == ()
    )
    assert infra_lib.validate_public_ipv4_cidrs(
        ["203.0.113.10/32", "198.51.100.0/24", "203.0.113.10/32"],
        field_name="test_cidrs",
    ) == ("203.0.113.10/32", "198.51.100.0/24")


@pytest.mark.parametrize(
    "invalid_cidr",
    [
        "0.0.0.0/0",
        "0.0.0.0/8",
        "128.0.0.0/1",
        "203.0.0.0/15",
        "10.0.0.0/8",
        "10.1.2.3/32",
        "172.16.4.0/22",
        "192.168.1.0/24",
        "100.64.0.1/32",
        "127.0.0.1/32",
        "169.254.169.254/32",
        "224.0.0.1/32",
        "240.0.0.1/32",
        "203.0.113.10",
        "203.0.113.10/24",
        " 203.0.113.10/32",
        "2001:db8::/32",
        "not-a-cidr",
    ],
)
def test_validate_public_ipv4_cidrs_rejects_unsafe_or_malformed(invalid_cidr: str) -> None:
    with pytest.raises(ValueError):
        infra_lib.validate_public_ipv4_cidrs([invalid_cidr], field_name="test_cidrs")


def test_validate_public_ipv4_cidrs_require_non_empty_and_raw_str() -> None:
    with pytest.raises(ValueError, match="obligatoire"):
        infra_lib.validate_public_ipv4_cidrs(None, field_name="test_cidrs", require_non_empty=True)
    with pytest.raises(ValueError, match="liste vide"):
        infra_lib.validate_public_ipv4_cidrs([], field_name="test_cidrs", require_non_empty=True)
    with pytest.raises(ValueError, match="chaîne brute"):
        infra_lib.validate_public_ipv4_cidrs("203.0.113.10/32", field_name="test_cidrs")


def test_extract_and_validate_kapsule_apiserver_url_valid() -> None:
    assert (
        infra_lib.extract_kapsule_apiserver_hostname(
            "  https://abc-123.api.k8s.fr-par.scw.cloud:6443/  "
        )
        == "abc-123.api.k8s.fr-par.scw.cloud"
    )
    assert (
        infra_lib.validate_kapsule_apiserver_url("https://abc-123.api.k8s.fr-par.scw.cloud:6443/")
        == "https://abc-123.api.k8s.fr-par.scw.cloud:6443"
    )


@pytest.mark.parametrize(
    "bad_url",
    [
        None,
        123,
        "",
        "   ",
        "http://cluster.api.k8s.fr-par.scw.cloud:6443",
        "https://cluster.api.k8s.fr-par.scw.cloud",
        "https://cluster.api.k8s.fr-par.scw.cloud:443",
        "https://cluster.api.k8s.fr-par.scw.cloud:notaport",
        "https://203.0.113.10:6443",
        "https://[2001:db8::1]:6443",
        "https://localhost:6443",
        "https://*.api.k8s.fr-par.scw.cloud:6443",
        "https://user:pass@cluster.api.k8s.fr-par.scw.cloud:6443",
        "https://cluster.api.k8s.fr-par.scw.cloud:6443/api",
        "https://cluster.api.k8s.fr-par.scw.cloud:6443?foo=bar",
        "https://cluster.api.k8s.fr-par.scw.cloud:6443#frag",
        "https://-bad.api.k8s.fr-par.scw.cloud:6443",
    ],
)
def test_extract_and_validate_kapsule_apiserver_url_rejects_invalid(bad_url: object) -> None:
    with pytest.raises(ValueError, match="apiserver_url"):
        infra_lib.extract_kapsule_apiserver_hostname(bad_url)
    with pytest.raises(ValueError, match="apiserver_url"):
        infra_lib.validate_kapsule_apiserver_url(bad_url)


def test_validate_pem_certificate_accepts_valid_pem_and_strips_whitespace() -> None:
    """`validate_pem_certificate` accepte un bloc PEM complet et supprime les espaces externes."""
    pem = "-----BEGIN CERTIFICATE-----\nMOCKCERTBODY123\n-----END CERTIFICATE-----"
    assert infra_lib.validate_pem_certificate(f"  \n{pem}\n  ") == pem
    assert infra_lib.validate_pem_certificate(pem, "pg_main_ca_cert") == pem


@pytest.mark.parametrize(
    "bad_cert",
    [
        None,
        12345,
        b"-----BEGIN CERTIFICATE-----\nRAWBYTES_LEAK_MARKER\n-----END CERTIFICATE-----",
        "",
        "   ",
        "not-a-pem-INFRA_LIB_LEAK_MARKER",
        "-----BEGIN CERTIFICATE-----\nINFRA_LIB_LEAK_MARKER_TRUNCATED",
        "-----END CERTIFICATE-----\nINFRA_LIB_LEAK_MARKER\n-----BEGIN CERTIFICATE-----",
        "-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----",
        "-----BEGIN CERTIFICATE-----\n   \n\t  \n-----END CERTIFICATE-----",
    ],
)
def test_validate_pem_certificate_rejects_invalid_without_leaking(bad_cert: object) -> None:
    """`validate_pem_certificate` rejette fail-closed sans exposer la valeur brute."""
    with pytest.raises(ValueError, match="Certificat CA PEM invalide pour pg_ca_cert") as exc_info:
        infra_lib.validate_pem_certificate(bad_cert, "pg_ca_cert")
    msg = str(exc_info.value)
    assert "valeur masquée" in msg
    assert "INFRA_LIB_LEAK_MARKER" not in msg
    assert "RAWBYTES_LEAK_MARKER" not in msg


def test_validate_pem_certificate_uses_default_label() -> None:
    """Le label par défaut de `validate_pem_certificate` est `redis_ca_cert`."""
    with pytest.raises(ValueError, match="Certificat CA PEM invalide pour redis_ca_cert"):
        infra_lib.validate_pem_certificate("")


def test_cockpit_rule_group_provider_metrics_crud_diff_and_validation() -> None:
    """Teste `CockpitRuleGroupProvider` avec `ruler_type="metrics"` et la rétrocompatibilité."""
    import io
    import urllib.error
    import urllib.request
    from unittest.mock import patch

    from infra_lib.cockpit_api import CockpitRuleGroup, CockpitRuleGroupProvider

    class _FakeResp:
        def __init__(self, status: int, body: str) -> None:
            self._status = status
            self._body = body.encode("utf-8")

        def getcode(self) -> int:
            return self._status

        def read(self, _limit: int = -1) -> bytes:
            return self._body

        def __enter__(self) -> _FakeResp:
            return self

        def __exit__(self, *_args: object) -> None:
            return None

    provider = CockpitRuleGroupProvider(retry_base_delay=0.0)
    calls: list[tuple[str, str, dict[str, str], str]] = []
    stored: dict[str, str] = {}
    metrics_url = "https://metrics.cockpit.fr-par.scw.cloud"

    class _FakeMetricsOpener:
        def open(self, req: urllib.request.Request, timeout: int = 15) -> _FakeResp:
            method = req.get_method()
            body = req.data.decode("utf-8") if isinstance(req.data, bytes) else ""
            headers = {k.lower(): v for k, v in req.header_items()}
            calls.append((method, req.full_url, headers, body))
            if method == "POST":
                stored["k8s-pods"] = body
                return _FakeResp(202, "")
            if method == "GET":
                if "k8s-pods" not in stored:
                    raise urllib.error.HTTPError(
                        req.full_url, 404, "Not Found", cast(Any, {}), io.BytesIO(b"not found")
                    )
                return _FakeResp(200, stored["k8s-pods"])
            if method == "DELETE":
                if "k8s-pods" not in stored:
                    raise urllib.error.HTTPError(
                        req.full_url, 404, "Not Found", cast(Any, {}), io.BytesIO(b"not found")
                    )
                stored.pop("k8s-pods")
                return _FakeResp(202, "")
            raise AssertionError(f"Méthode inattendue : {method}")

    yaml_v1 = (
        "name: k8s-pods\n"
        "interval: 1m\n"
        "rules:\n"
        "  - alert: PodOOM\n"
        "    expr: 'up == 0'\n"
        "    for: 0m\n"
        "    labels:\n"
        "      severity: critical\n"
        "    annotations:\n"
        "      summary: V1\n"
        "      description: Desc V1\n"
    )
    yaml_v2 = yaml_v1.replace("summary: V1", "summary: V2")
    yaml_no_for = yaml_v1.replace("    for: 0m\n", "")

    # Anti-drift : `for: 0m` produit le même SHA-256 canonique qu'un `for` omis par Mimir
    assert provider._canonical_rule_group_sha256(yaml_v1) == (
        provider._canonical_rule_group_sha256(yaml_no_for)
    )

    props = {
        "ruler_base_url": metrics_url,
        "region": "fr-par",
        "namespace": "document-ia",
        "group_name": "k8s-pods",
        "ruler_type": "metrics",
        "canonical_yaml": yaml_v1,
        "token": "tok-metrics-secret",
    }

    with patch("urllib.request.build_opener", return_value=_FakeMetricsOpener()):
        created = provider.create(props)
        assert created.id == "metrics-rule-group:fr-par:document-ia/k8s-pods"
        assert created.outs is not None
        assert created.outs["ruler_type"] == "metrics"
        assert calls[-1][0] == "POST"
        assert calls[-1][1] == f"{metrics_url}/prometheus/config/v1/rules/document-ia"
        assert calls[-1][2]["x-token"] == "tok-metrics-secret"

        assert provider.diff(created.id, created.outs, props).changes is False

        # Update YAML -> POST sur /prometheus/config/v1/rules/... sans replace
        diff_yaml = provider.diff(created.id, created.outs, {**props, "canonical_yaml": yaml_v2})
        assert diff_yaml.changes is True
        assert diff_yaml.replaces == []

        updated = provider.update(created.id, created.outs, {**props, "canonical_yaml": yaml_v2})
        assert updated.outs is not None
        assert updated.outs["ruler_type"] == "metrics"
        assert calls[-1][1] == f"{metrics_url}/prometheus/config/v1/rules/document-ia"

        # Read 200 -> GET sur /prometheus/config/v1/rules/<ns>/<group>
        read_res = provider.read(created.id, updated.outs)
        assert read_res.id == created.id
        assert read_res.outs is not None
        assert read_res.outs["ruler_type"] == "metrics"
        assert read_res.outs["content_sha256"] == updated.outs["content_sha256"]
        assert calls[-1][0] == "GET"
        assert calls[-1][1] == f"{metrics_url}/prometheus/config/v1/rules/document-ia/k8s-pods"

        # Delete 202 + idempotence 404 + Read 404
        provider.delete(created.id, updated.outs)
        assert calls[-1][0] == "DELETE"
        assert calls[-1][1] == f"{metrics_url}/prometheus/config/v1/rules/document-ia/k8s-pods"
        provider.delete(created.id, updated.outs)
        read_deleted = provider.read(created.id, updated.outs)
        assert read_deleted.id == ""
        assert read_deleted.outs == {}

    # Rétrocompatibilité diff() : ancien state Loki sans clé `ruler_type` -> 0 diff, 0 replace
    legacy_loki_olds = {
        "ruler_base_url": "https://logs.cockpit.fr-par.scw.cloud",
        "region": "fr-par",
        "namespace": "document-ia",
        "group_name": "k8s-pods",
        "content_sha256": provider._canonical_rule_group_sha256(yaml_v1),
        "token": "tok-loki-secret",
    }
    loki_news = {
        **legacy_loki_olds,
        "ruler_type": "loki",
        "canonical_yaml": yaml_v1,
    }
    legacy_diff = provider.diff(
        "loki-rule-group:fr-par:document-ia/k8s-pods", legacy_loki_olds, loki_news
    )
    assert legacy_diff.changes is False
    assert legacy_diff.replaces == []

    # Changement de ruler_type -> replace
    type_change_diff = provider.diff(
        "loki-rule-group:fr-par:document-ia/k8s-pods",
        legacy_loki_olds,
        {**loki_news, "ruler_type": "metrics"},
    )
    assert type_change_diff.changes is True
    assert type_change_diff.replaces == ["ruler_type"]

    # Rejet fail-closed d'un ruler_type invalide
    for bad_type in ("prometheus", "", "LOKI", None, 42):
        with pytest.raises(ValueError, match="ruler_type invalide"):
            provider.create({**props, "ruler_type": bad_type})
    with pytest.raises(ValueError, match="ruler_type invalide"):
        CockpitRuleGroup(
            "bad-rg",
            ruler_base_url=metrics_url,
            region="fr-par",
            namespace="document-ia",
            group_name="k8s-pods",
            canonical_yaml=yaml_v1,
            token="tok-metrics-secret",
            ruler_type="invalid",
        )

    # Message d'erreur spécifique Metrics Ruler API avec masquage du token
    class _FailMetricsOpener:
        def open(self, req: urllib.request.Request, timeout: int = 15) -> _FakeResp:
            raise urllib.error.HTTPError(
                req.full_url,
                403,
                "Forbidden",
                cast(Any, {}),
                io.BytesIO(b"bad token tok-metrics-secret"),
            )

    with (
        patch("urllib.request.build_opener", return_value=_FailMetricsOpener()),
        pytest.raises(RuntimeError, match="Cockpit Metrics Ruler API.*HTTP 403") as exc_info,
    ):
        provider.create(props)
    assert "tok-metrics-secret" not in str(exc_info.value)
    assert "[REDACTED]" in str(exc_info.value)
