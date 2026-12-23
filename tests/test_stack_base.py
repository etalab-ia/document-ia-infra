from __future__ import annotations

import json
import re
from collections.abc import Sequence
from pathlib import Path
from typing import Any, cast

import pulumi
import pytest
import yaml

from base import BaseStackOutput, get_base_stack_output
from base.__main__ import (
    BaseStackConfig,
    _build_state_bucket_policy_json,
    _validate_state_bucket_allowed_principals,
    _validate_state_bucket_name,
    build_base_stack,
    load_base_config,
    validate_ipam_config,
)
from infra_lib import STACK_DATA_KEY, STACK_SECRETS_KEY, InfraContext
from pulumi_mocks import (
    DocumentIAMocks,
    get_exported_outputs,
    is_output_secret,
    resolve_output,
    run_with_pulumi_mocks,
)

_PROJECT_ID = "11111111-2222-3333-4444-555555555555"
_TEST_STATE_BUCKET = "docia-test-pulumi-state-bucket"
_TEST_LOCAL_APP_PRINCIPAL = "application_id:aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
_TEST_CI_APP_PRINCIPAL = "application_id:bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
_TEST_USER_PRINCIPAL = "user_id:cccccccc-cccc-4ccc-8ccc-cccccccccccc"
_TEST_ALLOWED_PRINCIPALS: tuple[str, ...] = (
    _TEST_LOCAL_APP_PRINCIPAL,
    _TEST_CI_APP_PRINCIPAL,
)
_UUID_RE = re.compile(
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
)
_REPO_ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(autouse=True)
def _clear_pulumi_state_bucket_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """Isole les tests unitaires de la variable d'environnement locale PULUMI_STATE_BUCKET."""
    monkeypatch.delenv("PULUMI_STATE_BUCKET", raising=False)


def _shared_context(*, project_id: str = _PROJECT_ID) -> InfraContext:
    return InfraContext(
        env="shared",
        stack_name="base",
        project_id=project_id,
        region="fr-par",
        zone="fr-par-1",
    )


def _topology_a_config(
    *,
    retention_days: int = 90,
    metrics_retention_days: int = 30,
    state_bucket_name: str | pulumi.Output[str] = _TEST_STATE_BUCKET,
    state_bucket_allowed_principals: Sequence[str] | pulumi.Output[Any] = _TEST_ALLOWED_PRINCIPALS,
) -> BaseStackConfig:
    return BaseStackConfig(
        analytics_subnet_cidr="172.16.0.0/24",
        boundary_subnet_cidrs={
            "staging": "172.16.4.0/22",
            "sandbox": "172.16.8.0/22",
            "prod": "172.16.12.0/22",
        },
        state_bucket_name=state_bucket_name,
        state_bucket_allowed_principals=state_bucket_allowed_principals,
        cockpit_logs_retention_days=retention_days,
        cockpit_metrics_retention_days=metrics_retention_days,
    )


# ---------------------------------------------------------------------------
# 1. Validation IPAM & Configuration
# ---------------------------------------------------------------------------


def test_validate_ipam_config_topology_a_nominal() -> None:
    """La configuration nominale Topologie A passe la validation IPAM sans erreur."""
    validate_ipam_config(_topology_a_config())


@pytest.mark.parametrize("valid_logs_retention", [90, 180])
def test_validate_ipam_config_accepts_cnil_compliant_logs_retention(
    valid_logs_retention: int,
) -> None:
    """`validate_ipam_config` accepte une rétention logs >= 90 jours (conformité CNIL)."""
    validate_ipam_config(_topology_a_config(retention_days=valid_logs_retention))


@pytest.mark.parametrize(
    ("analytics_cidr", "boundaries", "retention", "error_fragment"),
    [
        (
            "172.16.0.0/24",
            {"staging": "172.16.0.0/22"},
            90,
            "Chevauchement IPAM",
        ),
        (
            "172.16.0.0/24",
            {"staging": "172.16.4.0/22", "sandbox": "172.16.4.0/23"},
            90,
            "Chevauchement IPAM",
        ),
        (
            "172.16.0.1/24",
            {"staging": "172.16.4.0/22"},
            90,
            "CIDR IPv4 strict invalide",
        ),
        (
            "172.16.0.0/24",
            {"staging": "172.16.4.1/22"},
            90,
            "CIDR IPv4 strict invalide",
        ),
        (
            "8.8.8.0/24",
            {"staging": "172.16.4.0/22"},
            90,
            "RFC 1918",
        ),
        (
            "172.16.0.0/24",
            {"staging": "127.0.0.0/24"},
            90,
            "RFC 1918",
        ),
        (
            "fd00::/64",
            {"staging": "172.16.4.0/22"},
            90,
            "CIDR IPv4 strict invalide",
        ),
        (
            "172.16.0.0/24",
            {},
            90,
            "ne peut pas être vide",
        ),
        (
            "172.16.0.0/24",
            {"   ": "172.16.4.0/22"},
            90,
            "Nom d'environnement invalide",
        ),
        (
            "172.16.0.0/24",
            {"Staging": "172.16.4.0/22"},
            90,
            "Nom d'environnement invalide",
        ),
        (
            "172.16.0.0/24",
            {"prod/eu": "172.16.4.0/22"},
            90,
            "Nom d'environnement invalide",
        ),
        (
            "172.16.0.0/24",
            {"prod\ninjected": "172.16.4.0/22"},
            90,
            "Nom d'environnement invalide",
        ),
        (
            "172.16.0.0/24",
            {"staging": "172.16.4.0/22"},
            0,
            "cockpit_logs_retention_days.*90.*CNIL",
        ),
        (
            "172.16.0.0/24",
            {"staging": "172.16.4.0/22"},
            30,
            "cockpit_logs_retention_days.*90.*CNIL",
        ),
        (
            "172.16.0.0/24",
            {"staging": "172.16.4.0/22"},
            89,
            "cockpit_logs_retention_days.*90.*CNIL",
        ),
        (
            "172.16.0.0/24",
            {"staging": "172.16.4.0/22"},
            -1,
            "cockpit_logs_retention_days.*90.*CNIL",
        ),
        (
            "172.16.0.0/24",
            {"staging": "172.16.4.0/22"},
            True,
            "cockpit_logs_retention_days.*90.*CNIL",
        ),
        (
            "172.16.0.0/24",
            {"staging": "172.16.4.0/22"},
            False,
            "cockpit_logs_retention_days.*90.*CNIL",
        ),
        (
            "172.16.0.0/24",
            {"staging": "172.16.4.0/22"},
            None,
            "cockpit_logs_retention_days.*90.*CNIL",
        ),
        (
            "172.16.0.0/24",
            {"staging": "172.16.4.0/22"},
            "90",
            "cockpit_logs_retention_days.*90.*CNIL",
        ),
    ],
)
def test_validate_ipam_config_rejects_invalid_inputs(
    analytics_cidr: str,
    boundaries: dict[str, str],
    retention: Any,
    error_fragment: str,
) -> None:
    """`validate_ipam_config` rejette tout plan IPAM ou rétention invalide."""
    cfg = BaseStackConfig(
        analytics_subnet_cidr=analytics_cidr,
        boundary_subnet_cidrs=boundaries,
        state_bucket_name=_TEST_STATE_BUCKET,
        state_bucket_allowed_principals=_TEST_ALLOWED_PRINCIPALS,
        cockpit_logs_retention_days=retention,
    )
    with pytest.raises(ValueError, match=error_fragment):
        validate_ipam_config(cfg)


def test_pulumi_shared_yaml_loads_and_validates(monkeypatch: pytest.MonkeyPatch) -> None:
    """`stacks/base/Pulumi.shared.yaml` est conforme Topologie A et sans secret/UUID en clair."""
    yaml_path = _REPO_ROOT / "stacks" / "base" / "Pulumi.shared.yaml"
    raw_text = yaml_path.read_text(encoding="utf-8")
    # Zéro UUID RFC 4122 ni clé d'accès Scaleway en clair dans le fichier versionné
    assert _UUID_RE.search(raw_text) is None
    assert re.search(r"SCW[A-Z0-9]{17}", raw_text) is None

    raw = yaml.safe_load(raw_text)
    assert isinstance(raw, dict)
    config_map: dict[str, Any] = dict(raw["config"])

    # Les deux clés sensibles SEC-01 doivent être présentes et chiffrées (`secure: v1:...`)
    assert "base:state_bucket_name" in config_map
    secret_entry = config_map["base:state_bucket_name"]
    assert isinstance(secret_entry, dict)
    assert set(secret_entry.keys()) == {"secure"}
    assert isinstance(secret_entry["secure"], str)
    assert secret_entry["secure"].startswith("v1:")

    assert "base:state_bucket_allowed_principals" in config_map
    principals_entry = config_map["base:state_bucket_allowed_principals"]
    assert isinstance(principals_entry, dict)
    assert set(principals_entry.keys()) == {"secure"}
    assert isinstance(principals_entry["secure"], str)
    assert principals_entry["secure"].startswith("v1:")

    assert config_map["base:analytics_subnet_cidr"] == "172.16.0.0/24"
    assert "base:analytics_db_private_ip" not in config_map
    assert config_map["base:boundary_subnet_cidrs"] == {
        "staging": "172.16.4.0/22",
        "sandbox": "172.16.8.0/22",
        "prod": "172.16.12.0/22",
    }
    retention_days = int(config_map["base:cockpit_logs_retention_days"])
    assert retention_days == 90
    metrics_retention_days = int(config_map["base:cockpit_metrics_retention_days"])
    assert metrics_retention_days == 30

    # Injection en mémoire de valeurs synthétiques pour tester `load_base_config` hors-ligne
    config_map["base:state_bucket_name"] = _TEST_STATE_BUCKET
    config_map["base:state_bucket_allowed_principals"] = json.dumps(list(_TEST_ALLOWED_PRINCIPALS))
    config_map["base:boundary_subnet_cidrs"] = json.dumps(config_map["base:boundary_subnet_cidrs"])
    monkeypatch.setenv("PULUMI_CONFIG", json.dumps(config_map))

    mocks = DocumentIAMocks()

    async def _check() -> None:
        cfg = load_base_config(pulumi.Config("base"))
        assert cfg.analytics_subnet_cidr == "172.16.0.0/24"
        assert cfg.cockpit_logs_retention_days == 90
        assert cfg.cockpit_metrics_retention_days == 30
        assert isinstance(cfg.state_bucket_name, pulumi.Output)
        assert isinstance(cfg.state_bucket_allowed_principals, pulumi.Output)
        assert await is_output_secret(cfg.state_bucket_name) is True
        assert await is_output_secret(cfg.state_bucket_allowed_principals) is True
        assert await resolve_output(cfg.state_bucket_name) == _TEST_STATE_BUCKET
        assert await resolve_output(cfg.state_bucket_allowed_principals) == list(
            _TEST_ALLOWED_PRINCIPALS
        )
        validate_ipam_config(cfg)

    run_with_pulumi_mocks(mocks, _check, project="base", stack="shared")


def test_load_base_config_reads_pulumi_config_and_default_retention() -> None:
    """`load_base_config` lit la configuration Pulumi (dont secrets) et applique les défauts."""

    class _FakeConfig:
        def __init__(self, values: dict[str, Any]) -> None:
            self._values = values

        def require(self, key: str) -> str:
            return str(self._values[key])

        def require_object(self, key: str) -> Any:
            return self._values[key]

        def require_secret(self, key: str) -> Any:
            return self._values[key]

        def require_secret_object(self, key: str) -> Any:
            return self._values[key]

        def get_int(self, key: str) -> int | None:
            val = self._values.get(key)
            return int(val) if val is not None else None

    fake = _FakeConfig(
        {
            "analytics_subnet_cidr": "172.16.0.0/24",
            "boundary_subnet_cidrs": {"staging": "172.16.4.0/22"},
            "state_bucket_name": _TEST_STATE_BUCKET,
            "state_bucket_allowed_principals": list(_TEST_ALLOWED_PRINCIPALS),
        }
    )
    cfg = load_base_config(cast(pulumi.Config, fake))
    assert cfg.cockpit_logs_retention_days == 90
    assert cfg.cockpit_metrics_retention_days == 30
    assert cfg.boundary_subnet_cidrs == {"staging": "172.16.4.0/22"}
    assert cfg.state_bucket_name == _TEST_STATE_BUCKET
    assert cfg.state_bucket_allowed_principals == list(_TEST_ALLOWED_PRINCIPALS)
    # Les champs sensibles sont exclus de `repr(cfg)` (`field(repr=False)`)
    cfg_repr = repr(cfg)
    assert _TEST_STATE_BUCKET not in cfg_repr
    assert _TEST_LOCAL_APP_PRINCIPAL not in cfg_repr
    assert _TEST_CI_APP_PRINCIPAL not in cfg_repr

    bad_fake = _FakeConfig(
        {
            "analytics_subnet_cidr": "172.16.0.0/24",
            "boundary_subnet_cidrs": ["172.16.4.0/22"],
            "state_bucket_name": _TEST_STATE_BUCKET,
            "state_bucket_allowed_principals": list(_TEST_ALLOWED_PRINCIPALS),
        }
    )
    with pytest.raises(ValueError, match="mapping"):
        load_base_config(cast(pulumi.Config, bad_fake))

    bad_key_fake = _FakeConfig(
        {
            "analytics_subnet_cidr": "172.16.0.0/24",
            "boundary_subnet_cidrs": {123: "172.16.4.0/22"},
            "state_bucket_name": _TEST_STATE_BUCKET,
            "state_bucket_allowed_principals": list(_TEST_ALLOWED_PRINCIPALS),
        }
    )
    with pytest.raises(ValueError, match="de type str"):
        load_base_config(cast(pulumi.Config, bad_key_fake))

    bad_value_fake = _FakeConfig(
        {
            "analytics_subnet_cidr": "172.16.0.0/24",
            "boundary_subnet_cidrs": {"staging": 1721640},
            "state_bucket_name": _TEST_STATE_BUCKET,
            "state_bucket_allowed_principals": list(_TEST_ALLOWED_PRINCIPALS),
        }
    )
    with pytest.raises(ValueError, match="de type str"):
        load_base_config(cast(pulumi.Config, bad_value_fake))


# ---------------------------------------------------------------------------
# 2. Validation SEC-01 (Bucket de state S3, Allowlist & BucketPolicy JSON)
# ---------------------------------------------------------------------------


def test_validate_state_bucket_name_nominal_and_env_match() -> None:
    """`_validate_state_bucket_name` accepte un nom DNS-1123 valide et cohérent avec l'env."""
    assert _validate_state_bucket_name(_TEST_STATE_BUCKET) == _TEST_STATE_BUCKET
    assert (
        _validate_state_bucket_name(
            _TEST_STATE_BUCKET,
            expected_env_bucket=f"  {_TEST_STATE_BUCKET}  ",
        )
        == _TEST_STATE_BUCKET
    )
    assert _validate_state_bucket_name("a0b") == "a0b"
    max_len_name = "a" + ("b" * 61) + "c"
    assert len(max_len_name) == 63
    assert _validate_state_bucket_name(max_len_name) == max_len_name


@pytest.mark.parametrize(
    "bad_bucket",
    [
        "",
        "   ",
        "ab",
        "a" * 64,
        "Docia-Secret-Bucket",
        "docia_secret_bucket",
        " docia-secret-bucket",
        "docia-secret-bucket ",
        "-docia-secret-bucket",
        "docia-secret-bucket-",
        "docia/secret-bucket",
        "docia.secret.bucket",
        None,
        12345,
    ],
)
def test_validate_state_bucket_name_rejects_invalid_and_redacts(bad_bucket: object) -> None:
    """`_validate_state_bucket_name` rejette tout nom invalide sans jamais fuiter la valeur."""
    with pytest.raises(ValueError, match="state_bucket_name invalide") as exc_info:
        _validate_state_bucket_name(bad_bucket)

    message = str(exc_info.value)
    assert "valeur masquée" in message
    if isinstance(bad_bucket, str) and len(bad_bucket.strip()) >= 3:
        assert bad_bucket.strip() not in message


def test_validate_state_bucket_name_rejects_env_mismatch_and_redacts() -> None:
    """`_validate_state_bucket_name` échoue en fail-closed si PULUMI_STATE_BUCKET diffère."""
    configured = "docia-configured-secret-bucket"
    env_bucket = "docia-env-other-secret-bucket"
    with pytest.raises(ValueError, match="PULUMI_STATE_BUCKET") as exc_info:
        _validate_state_bucket_name(configured, expected_env_bucket=env_bucket)

    message = str(exc_info.value)
    assert "valeurs masquées" in message
    assert configured not in message
    assert env_bucket not in message


def test_validate_state_bucket_allowed_principals_normalizes_and_sorts() -> None:
    """`_validate_state_bucket_allowed_principals` normalise en minuscules et trie canoniquement."""
    raw = [
        f"  {_TEST_USER_PRINCIPAL.upper()}  ",
        _TEST_CI_APP_PRINCIPAL.upper(),
        _TEST_LOCAL_APP_PRINCIPAL,
    ]
    result = _validate_state_bucket_allowed_principals(raw)
    assert result == (
        _TEST_LOCAL_APP_PRINCIPAL,
        _TEST_CI_APP_PRINCIPAL,
        _TEST_USER_PRINCIPAL,
    )


@pytest.mark.parametrize(
    ("raw_principals", "error_fragment"),
    [
        (_TEST_LOCAL_APP_PRINCIPAL, "liste non vide"),
        (b"application_id:aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", "liste non vide"),
        ({"principal": _TEST_LOCAL_APP_PRINCIPAL}, "liste non vide"),
        (None, "liste non vide"),
        (42, "liste non vide"),
        ([], "ne peut pas être vide"),
        ((), "ne peut pas être vide"),
        ([12345], "doit être une chaîne"),
        ([None], "doit être une chaîne"),
        (["*"], "invalide"),
        (["application_id:*"], "invalide"),
        (["user_id:*"], "invalide"),
        (["project_id:aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"], "invalide"),
        (["organization_id:aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"], "invalide"),
        (["application_id:not-a-valid-uuid"], "invalide"),
        (["application_id:aaaaaaaa-aaaa-6aaa-8aaa-aaaaaaaaaaaa"], "invalide"),
        (["application_id:aaaaaaaa-aaaa-4aaa-0aaa-aaaaaaaaaaaa"], "invalide"),
        (["application_id:00000000-0000-0000-0000-000000000000"], "UUID nul interdit"),
        (["user_id:00000000-0000-0000-0000-000000000000"], "UUID nul interdit"),
        ([_TEST_LOCAL_APP_PRINCIPAL, _TEST_LOCAL_APP_PRINCIPAL], "Doublon détecté"),
        ([_TEST_LOCAL_APP_PRINCIPAL, f"  {_TEST_LOCAL_APP_PRINCIPAL.upper()}  "], "Doublon"),
    ],
)
def test_validate_state_bucket_allowed_principals_rejects_invalid_and_redacts(
    raw_principals: object,
    error_fragment: str,
) -> None:
    """`_validate_state_bucket_allowed_principals` rejette toute entrée invalide sans fuite."""
    with pytest.raises(ValueError, match=error_fragment) as exc_info:
        _validate_state_bucket_allowed_principals(raw_principals)

    message = str(exc_info.value)
    assert _UUID_RE.search(message) is None
    assert "not-a-valid-uuid" not in message
    assert "project_id:" not in message
    assert "organization_id:" not in message


def test_build_state_bucket_policy_json_exact_contract() -> None:
    """`_build_state_bucket_policy_json` génère la policy allowlist 2023-04-17 + HTTPS strict."""
    raw_json = _build_state_bucket_policy_json(_TEST_STATE_BUCKET, _TEST_ALLOWED_PRINCIPALS)
    policy = json.loads(raw_json)

    assert policy["Version"] == "2023-04-17"
    assert policy["Id"] == "docia-shared-pulumi-state-allowlist"
    statements = policy["Statement"]
    assert len(statements) == 3

    mgmt_stmt, obj_stmt, deny_tls_stmt = statements
    assert mgmt_stmt == {
        "Sid": "AllowPulumiStateBucketManagement",
        "Effect": "Allow",
        "Principal": {"SCW": list(_TEST_ALLOWED_PRINCIPALS)},
        "Action": [
            "s3:ListBucket",
            "s3:GetBucketLocation",
            "s3:ListBucketMultipartUploads",
            "s3:ListBucketVersions",
            "s3:GetBucketVersioning",
            "s3:PutBucketVersioning",
            "s3:GetBucketAcl",
            "s3:PutBucketAcl",
            "s3:GetEncryptionConfiguration",
            "s3:PutEncryptionConfiguration",
        ],
        "Resource": [_TEST_STATE_BUCKET],
    }
    assert obj_stmt == {
        "Sid": "AllowPulumiStateObjectOperations",
        "Effect": "Allow",
        "Principal": {"SCW": list(_TEST_ALLOWED_PRINCIPALS)},
        "Action": [
            "s3:GetObject",
            "s3:GetObjectVersion",
            "s3:PutObject",
            "s3:DeleteObject",
            "s3:AbortMultipartUpload",
            "s3:ListMultipartUploadParts",
        ],
        "Resource": [f"{_TEST_STATE_BUCKET}/*"],
    }
    assert deny_tls_stmt == {
        "Sid": "DenyInsecureTransport",
        "Effect": "Deny",
        "Principal": "*",
        "Action": "s3:*",
        "Resource": [_TEST_STATE_BUCKET, f"{_TEST_STATE_BUCKET}/*"],
        "Condition": {"Bool": {"aws:SecureTransport": "false"}},
    }

    # Uniquement DenyInsecureTransport en Deny ; exclusion stricte des actions Allow destructrices
    allow_stmts = [stmt for stmt in statements if stmt["Effect"] == "Allow"]
    deny_stmts = [stmt for stmt in statements if stmt["Effect"] == "Deny"]
    assert len(allow_stmts) == 2
    assert len(deny_stmts) == 1
    assert deny_stmts[0]["Sid"] == "DenyInsecureTransport"
    all_actions: set[str] = set()
    for stmt in allow_stmts:
        all_actions.update(stmt["Action"])

    for forbidden_action in (
        "s3:DeleteObjectVersion",
        "s3:PutObjectAcl",
        "s3:PutLifecycleConfiguration",
        "s3:GetBucketPolicy",
        "s3:PutBucketPolicy",
        "s3:DeleteBucketPolicy",
        "s3:*",
    ):
        assert forbidden_action not in all_actions


# ---------------------------------------------------------------------------
# 3. Exécution complète `build_base_stack` avec `DocumentIAMocks`
# ---------------------------------------------------------------------------


def test_build_base_stack_provisions_all_layer0_resources_and_invariants() -> None:
    """Vérifie les ressources Layer 0 (dont durcissement S3 SEC-01), protections et zéro fuite."""
    mocks = DocumentIAMocks()
    ctx = _shared_context()
    cfg = _topology_a_config(
        state_bucket_allowed_principals=[
            _TEST_CI_APP_PRINCIPAL.upper(),
            _TEST_LOCAL_APP_PRINCIPAL,
        ]
    )

    async def _scenario() -> None:
        recorded_depends_on: dict[str, list[pulumi.Input[pulumi.Resource]]] = {}

        def _capture_depends_on(
            args: pulumi.ResourceTransformationArgs,
        ) -> pulumi.ResourceTransformationResult | None:
            deps = args.opts.depends_on
            if isinstance(deps, list):
                recorded_depends_on[args.name] = list(deps)
            return None

        pulumi.runtime.register_stack_transformation(_capture_depends_on)

        resources = build_base_stack(ctx, cfg)

        # Résolution des outputs pour garantir la fin des RPCs mockés
        exported = get_exported_outputs()
        assert STACK_DATA_KEY in exported
        assert STACK_SECRETS_KEY not in exported

        stack_data_output = pulumi.Output.from_input(exported[STACK_DATA_KEY])
        assert await is_output_secret(stack_data_output) is False
        resolved_data = await resolve_output(stack_data_output)

        # Résolution explicite des 3 ressources SEC-01
        await resolve_output(resources["state_bucket_acl"].id)
        await resolve_output(resources["state_bucket_sse"].id)
        await resolve_output(resources["state_bucket_policy"].id)

        # 1. VPC (routage natif Scaleway v2, transitivité explicitement désactivée, protect=True)
        vpcs = mocks.resources_by_type("scaleway:network/vpc:Vpc")
        assert len(vpcs) == 1
        vpc_inputs = vpcs[0].inputs
        assert vpcs[0].name == "vpc-documentia-shared"
        assert vpc_inputs["name"] == "vpc-documentia-shared"
        assert "enableRouting" not in vpc_inputs
        assert vpc_inputs["enableTransitivity"] is False
        assert vpc_inputs["projectId"] == _PROJECT_ID
        assert vpc_inputs["region"] == "fr-par"
        assert vpc_inputs["tags"] == ctx.default_tags()
        assert getattr(resources["vpc"], "_protect", None) is True

        # 2. Aucune VPC ACL dans Layer 0 (déplacées vers `stacks/analytics`, ADR-009 / Issue #9)
        acls = mocks.resources_by_type("scaleway:network/acl:Acl")
        assert acls == []

        # 3. Cockpit Grafana + Config + Logs Source (protect=True)
        grafana_calls = mocks.calls_by_token("scaleway:observability/getGrafana:getGrafana")
        assert len(grafana_calls) == 1
        assert grafana_calls[0].args["projectId"] == _PROJECT_ID

        config_calls = mocks.calls_by_token("scaleway:observability/getConfig:getConfig")
        assert len(config_calls) == 1
        assert config_calls[0].args["region"] == "fr-par"

        sources = mocks.resources_by_type("scaleway:observability/source:Source")
        assert len(sources) == 2
        sources_by_name = {src.name: src for src in sources}
        assert set(sources_by_name) == {"logs-documentia-shared", "metrics-documentia-shared"}

        logs_inputs = sources_by_name["logs-documentia-shared"].inputs
        assert logs_inputs["name"] == "logs-documentia-shared"
        assert logs_inputs["type"] == "logs"
        assert logs_inputs["projectId"] == _PROJECT_ID
        assert logs_inputs["region"] == "fr-par"
        assert logs_inputs["retentionDays"] == 90
        assert getattr(resources["logs_source"], "_protect", None) is True

        metrics_inputs = sources_by_name["metrics-documentia-shared"].inputs
        assert metrics_inputs["name"] == "metrics-documentia-shared"
        assert metrics_inputs["type"] == "metrics"
        assert metrics_inputs["projectId"] == _PROJECT_ID
        assert metrics_inputs["region"] == "fr-par"
        assert metrics_inputs["retentionDays"] == 30
        assert getattr(resources["metrics_source"], "_protect", None) is True

        # 4. Container Registry privé (protect=True)
        registries = mocks.resources_by_type("scaleway:registry/namespace:Namespace")
        assert len(registries) == 1
        reg_inputs = registries[0].inputs
        assert registries[0].name == "registry-documentia-shared"
        assert reg_inputs["name"] == "registry-documentia-shared"
        assert reg_inputs["isPublic"] is False
        assert reg_inputs["projectId"] == _PROJECT_ID
        assert reg_inputs["region"] == "fr-par"
        assert getattr(resources["registry"], "_protect", None) is True

        # 5. Durcissement S3 du bucket de state (SEC-01) : 0 bucket créé, 3 ressources protégées
        assert mocks.resources_by_type("scaleway:object/bucket:Bucket") == []

        bucket_acls = mocks.resources_by_type("scaleway:object/bucketAcl:BucketAcl")
        assert len(bucket_acls) == 1
        assert bucket_acls[0].name == "state-bucket-acl-documentia-shared"
        assert bucket_acls[0].inputs["acl"] == "private"
        assert bucket_acls[0].inputs["projectId"] == _PROJECT_ID
        assert bucket_acls[0].inputs["region"] == "fr-par"
        assert getattr(resources["state_bucket_acl"], "_protect", None) is True
        assert await is_output_secret(resources["state_bucket_acl"].bucket) is True
        assert await resolve_output(resources["state_bucket_acl"].bucket) == _TEST_STATE_BUCKET

        sse_resources = mocks.resources_by_type("pulumi-python:dynamic:Resource")
        assert len(sse_resources) == 1
        assert sse_resources[0].name == "state-bucket-sse-documentia-shared"
        assert sse_resources[0].inputs["region"] == "fr-par"
        assert sse_resources[0].inputs["sse_algorithm"] == "AES256"
        assert getattr(resources["state_bucket_sse"], "_protect", None) is True
        assert await is_output_secret(resources["state_bucket_sse"].bucket_name) is True
        assert await resolve_output(resources["state_bucket_sse"].bucket_name) == _TEST_STATE_BUCKET

        bucket_policies = mocks.resources_by_type("scaleway:object/bucketPolicy:BucketPolicy")
        assert len(bucket_policies) == 1
        assert bucket_policies[0].name == "state-bucket-policy-documentia-shared"
        assert bucket_policies[0].inputs["projectId"] == _PROJECT_ID
        assert bucket_policies[0].inputs["region"] == "fr-par"
        assert getattr(resources["state_bucket_policy"], "_protect", None) is True
        assert await is_output_secret(resources["state_bucket_policy"].bucket) is True
        assert await is_output_secret(resources["state_bucket_policy"].policy) is True
        assert await resolve_output(resources["state_bucket_policy"].bucket) == _TEST_STATE_BUCKET

        # Ordonnancement explicite anti-lockout : BucketPolicy appliquée après BucketAcl et SSE
        assert recorded_depends_on.get("state-bucket-policy-documentia-shared") == [
            resources["state_bucket_acl"],
            resources["state_bucket_sse"],
        ]
        resource_names = [r.name for r in mocks.resources]
        assert resource_names.index("state-bucket-acl-documentia-shared") < resource_names.index(
            "state-bucket-policy-documentia-shared"
        )
        assert resource_names.index("state-bucket-sse-documentia-shared") < resource_names.index(
            "state-bucket-policy-documentia-shared"
        )

        expected_policy_json = _build_state_bucket_policy_json(
            _TEST_STATE_BUCKET,
            _TEST_ALLOWED_PRINCIPALS,
        )
        assert await resolve_output(resources["state_bucket_policy"].policy) == expected_policy_json

        # 6. Aucune ressource IAM ni Secret Manager créée dans Layer 0
        # (IAM Applications pré-créées par le gérant d'organisation DINUM)
        iam_resources = [
            res for res in mocks.resources if res.type_token.startswith("scaleway:iam/")
        ]
        assert iam_resources == []
        secret_resources = [
            res for res in mocks.resources if res.type_token.startswith("scaleway:secrets/")
        ]
        assert secret_resources == []

        # 7. Contrat BaseStackOutput exact (9 clés) & zéro fuite de secret
        expected_keys = set(BaseStackOutput.__annotations__)
        assert len(expected_keys) == 9
        assert "analytics_db_private_ip" not in resolved_data
        assert "analytics_db_private_ip" not in resources["stack_data"]
        assert "ci_registry_secret_id" not in resolved_data
        assert "ci_registry_secret_id" not in resources["stack_data"]
        assert set(resolved_data.keys()) == expected_keys
        assert resolved_data["region"] == "fr-par"
        assert resolved_data["vpc_id"] == "fr-par/vpc-documentia-shared-id"
        assert resolved_data["analytics_subnet_cidr"] == "172.16.0.0/24"
        assert resolved_data["boundary_subnet_cidrs"] == {
            "staging": "172.16.4.0/22",
            "sandbox": "172.16.8.0/22",
            "prod": "172.16.12.0/22",
        }
        assert resolved_data["cockpit_grafana_url"] == (
            f"https://{_PROJECT_ID}.dashboard.obs.fr-par.scw.cloud"
        )
        assert resolved_data["cockpit_loki_url"] == (
            "https://logs.cockpit.fr-par.scw.cloud/loki/api/v1/push"
        )
        assert resolved_data["cockpit_metrics_url"] == (
            "https://metrics.cockpit.fr-par.scw.cloud/api/v1/push"
        )
        assert resolved_data["registry_namespace_id"] == "fr-par/registry-documentia-shared-id"
        assert (
            resolved_data["registry_endpoint"] == "rg.fr-par.scw.cloud/registry-documentia-shared"
        )

        serialized_stack_data = json.dumps(resolved_data)
        assert "mock-secret-key" not in serialized_stack_data
        assert "secret_key" not in serialized_stack_data
        assert _TEST_STATE_BUCKET not in serialized_stack_data
        assert "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa" not in serialized_stack_data
        assert "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb" not in serialized_stack_data

    run_with_pulumi_mocks(mocks, _scenario, project="base", stack="shared")


def test_build_base_stack_accepts_matching_pulumi_state_bucket_env(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """`build_base_stack` réussit lorsque `PULUMI_STATE_BUCKET` correspond à `state_bucket_name`."""
    monkeypatch.setenv("PULUMI_STATE_BUCKET", _TEST_STATE_BUCKET)
    mocks = DocumentIAMocks()
    ctx = _shared_context()

    async def _scenario() -> None:
        cfg = _topology_a_config(
            state_bucket_name=pulumi.Output.secret(_TEST_STATE_BUCKET),
            state_bucket_allowed_principals=pulumi.Output.secret(list(_TEST_ALLOWED_PRINCIPALS)),
        )
        resources = build_base_stack(ctx, cfg)
        await resolve_output(resources["state_bucket_policy"].id)
        assert len(mocks.resources_by_type("scaleway:object/bucketPolicy:BucketPolicy")) == 1

    run_with_pulumi_mocks(mocks, _scenario, project="base", stack="shared")


def test_build_base_stack_rejects_mismatched_pulumi_state_bucket_env_sync(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """`build_base_stack` échoue avant toute ressource si `PULUMI_STATE_BUCKET` diverge (sync)."""
    other_bucket = "docia-other-secret-bucket"
    monkeypatch.setenv("PULUMI_STATE_BUCKET", other_bucket)
    mocks = DocumentIAMocks()
    ctx = _shared_context()
    cfg = _topology_a_config()

    def _scenario() -> None:
        with pytest.raises(ValueError, match="PULUMI_STATE_BUCKET") as exc_info:
            build_base_stack(ctx, cfg)
        assert _TEST_STATE_BUCKET not in str(exc_info.value)
        assert other_bucket not in str(exc_info.value)
        assert mocks.resources == []

    run_with_pulumi_mocks(mocks, _scenario, project="base", stack="shared")


def test_build_base_stack_rejects_mismatched_pulumi_state_bucket_env_output(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """`build_base_stack` rejette la divergence `PULUMI_STATE_BUCKET` pour un `Output` secret."""
    other_bucket = "docia-other-secret-bucket"
    monkeypatch.setenv("PULUMI_STATE_BUCKET", other_bucket)
    mocks = DocumentIAMocks()
    ctx = _shared_context()

    def _scenario() -> None:
        cfg = _topology_a_config(
            state_bucket_name=pulumi.Output.secret(_TEST_STATE_BUCKET),
            state_bucket_allowed_principals=pulumi.Output.secret(list(_TEST_ALLOWED_PRINCIPALS)),
        )
        build_base_stack(ctx, cfg)

    with pytest.raises(ValueError, match="PULUMI_STATE_BUCKET") as exc_info:
        run_with_pulumi_mocks(mocks, _scenario, project="base", stack="shared")

    assert _TEST_STATE_BUCKET not in str(exc_info.value)
    assert other_bucket not in str(exc_info.value)
    assert mocks.resources_by_type("scaleway:object/bucketAcl:BucketAcl") == []
    assert mocks.resources_by_type("pulumi-python:dynamic:Resource") == []
    assert mocks.resources_by_type("scaleway:object/bucketPolicy:BucketPolicy") == []


def test_build_base_stack_rejects_invalid_principals_before_bucket_policy() -> None:
    """`build_base_stack` rejette des principals invalides (Output secret) avant BucketPolicy."""
    mocks = DocumentIAMocks()
    ctx = _shared_context()

    def _scenario() -> None:
        cfg = _topology_a_config(
            state_bucket_name=pulumi.Output.secret(_TEST_STATE_BUCKET),
            state_bucket_allowed_principals=pulumi.Output.secret(
                [_TEST_LOCAL_APP_PRINCIPAL, _TEST_LOCAL_APP_PRINCIPAL]
            ),
        )
        build_base_stack(ctx, cfg)

    with pytest.raises(ValueError, match="Doublon détecté") as exc_info:
        run_with_pulumi_mocks(mocks, _scenario, project="base", stack="shared")

    assert _UUID_RE.search(str(exc_info.value)) is None
    assert mocks.resources_by_type("scaleway:object/bucketPolicy:BucketPolicy") == []


def test_build_base_stack_rejects_non_cnil_logs_retention_before_creating_resources() -> None:
    """`build_base_stack` rejette fail-closed une rétention < 90j avant tout appel/ressource."""
    mocks = DocumentIAMocks()
    ctx = _shared_context()
    cfg = _topology_a_config(retention_days=30)

    def _scenario() -> None:
        with pytest.raises(ValueError, match="cockpit_logs_retention_days.*90.*CNIL"):
            build_base_stack(ctx, cfg)
        assert mocks.resources == []
        assert mocks.calls == []

    run_with_pulumi_mocks(mocks, _scenario, project="base", stack="shared")


def test_build_base_stack_rejects_retention_above_dynamic_cockpit_max() -> None:
    """`build_base_stack` rejette une rétention dépassant `maxDays` retourné par `getConfig`."""
    mocks = DocumentIAMocks()
    ctx = _shared_context()
    cfg = _topology_a_config(retention_days=400)

    def _scenario() -> None:
        build_base_stack(ctx, cfg)

    with pytest.raises(ValueError, match="1 et 365"):
        run_with_pulumi_mocks(mocks, _scenario, project="base", stack="shared")

    config_calls = mocks.calls_by_token("scaleway:observability/getConfig:getConfig")
    assert len(config_calls) == 1
    # La source logs échoue avant sa création (la source metrics peut être enregistrée en parallèle)
    logs_sources = [
        s
        for s in mocks.resources_by_type("scaleway:observability/source:Source")
        if s.name == "logs-documentia-shared"
    ]
    assert logs_sources == []


def test_build_base_stack_rejects_metrics_retention_above_dynamic_cockpit_max() -> None:
    """`build_base_stack` rejette une rétention metrics dépassant `maxDays` de `getConfig`."""
    mocks = DocumentIAMocks()
    ctx = _shared_context()
    cfg = _topology_a_config(metrics_retention_days=400)

    def _scenario() -> None:
        build_base_stack(ctx, cfg)

    with pytest.raises(ValueError, match="cockpit_metrics_retention_days.*1 et 365"):
        run_with_pulumi_mocks(mocks, _scenario, project="base", stack="shared")

    metrics_sources = [
        s
        for s in mocks.resources_by_type("scaleway:observability/source:Source")
        if s.name == "metrics-documentia-shared"
    ]
    assert metrics_sources == []


@pytest.mark.parametrize("bad_metrics_retention", [0, -7, True])
def test_validate_ipam_config_rejects_invalid_metrics_retention(
    bad_metrics_retention: Any,
) -> None:
    """`validate_ipam_config` rejette toute rétention metrics non strictement positive."""
    cfg = BaseStackConfig(
        analytics_subnet_cidr="172.16.0.0/24",
        boundary_subnet_cidrs={"staging": "172.16.4.0/22"},
        state_bucket_name=_TEST_STATE_BUCKET,
        state_bucket_allowed_principals=_TEST_ALLOWED_PRINCIPALS,
        cockpit_metrics_retention_days=bad_metrics_retention,
    )
    with pytest.raises(ValueError, match="cockpit_metrics_retention_days"):
        validate_ipam_config(cfg)


def test_build_base_stack_accepts_retention_within_custom_cockpit_bounds() -> None:
    """`build_base_stack` accepte une rétention dans des bornes dynamiques personnalisées."""

    def _custom_config(args: pulumi.runtime.MockCallArgs) -> dict[str, Any]:
        region = str(args.args.get("region") or "fr-par")
        return {
            "id": f"{region}/cockpit-config",
            "region": region,
            "customLogsRetentions": [{"minDays": 7, "maxDays": 90, "defaultDays": 30}],
            "customMetricsRetentions": [{"minDays": 7, "maxDays": 90, "defaultDays": 30}],
            "customTracesRetentions": [{"minDays": 7, "maxDays": 90, "defaultDays": 30}],
            "productLogsRetentions": [{"minDays": 7, "maxDays": 90, "defaultDays": 30}],
            "productMetricsRetentions": [{"minDays": 7, "maxDays": 90, "defaultDays": 30}],
        }

    mocks = DocumentIAMocks(
        call_handlers={"scaleway:observability/getConfig:getConfig": _custom_config}
    )
    ctx = _shared_context()
    cfg = _topology_a_config(retention_days=90, metrics_retention_days=60)

    async def _scenario() -> None:
        resources = build_base_stack(ctx, cfg)
        await resolve_output(resources["logs_source"].id)
        await resolve_output(resources["metrics_source"].id)

        sources = {
            src.name: src for src in mocks.resources_by_type("scaleway:observability/source:Source")
        }
        assert len(sources) == 2
        assert sources["logs-documentia-shared"].inputs["retentionDays"] == 90
        assert sources["metrics-documentia-shared"].inputs["retentionDays"] == 60

    run_with_pulumi_mocks(mocks, _scenario, project="base", stack="shared")


def test_build_base_stack_rejects_retention_below_custom_cockpit_min() -> None:
    """`build_base_stack` rejette une rétention inférieure à `minDays` retourné par `getConfig`."""

    def _custom_config(args: pulumi.runtime.MockCallArgs) -> dict[str, Any]:
        region = str(args.args.get("region") or "fr-par")
        return {
            "id": f"{region}/cockpit-config",
            "region": region,
            "customLogsRetentions": [{"minDays": 120, "maxDays": 365, "defaultDays": 120}],
            "customMetricsRetentions": [{"minDays": 7, "maxDays": 90, "defaultDays": 30}],
            "customTracesRetentions": [{"minDays": 7, "maxDays": 90, "defaultDays": 30}],
            "productLogsRetentions": [{"minDays": 7, "maxDays": 90, "defaultDays": 30}],
            "productMetricsRetentions": [{"minDays": 7, "maxDays": 90, "defaultDays": 30}],
        }

    mocks = DocumentIAMocks(
        call_handlers={"scaleway:observability/getConfig:getConfig": _custom_config}
    )
    ctx = _shared_context()
    cfg = _topology_a_config(retention_days=90)

    def _scenario() -> None:
        build_base_stack(ctx, cfg)

    with pytest.raises(ValueError, match="120 et 365"):
        run_with_pulumi_mocks(mocks, _scenario, project="base", stack="shared")

    logs_sources = [
        s
        for s in mocks.resources_by_type("scaleway:observability/source:Source")
        if s.name == "logs-documentia-shared"
    ]
    assert logs_sources == []


def test_build_base_stack_rejects_empty_cockpit_retention_bounds() -> None:
    """`build_base_stack` lève `ValueError` si `getConfig` ne retourne aucune borne logs."""

    def _empty_config(args: pulumi.runtime.MockCallArgs) -> dict[str, Any]:
        region = str(args.args.get("region") or "fr-par")
        return {
            "id": f"{region}/cockpit-config",
            "region": region,
            "customLogsRetentions": [],
            "customMetricsRetentions": [{"minDays": 1, "maxDays": 365, "defaultDays": 30}],
            "customTracesRetentions": [],
            "productLogsRetentions": [],
            "productMetricsRetentions": [],
        }

    mocks = DocumentIAMocks(
        call_handlers={"scaleway:observability/getConfig:getConfig": _empty_config}
    )
    ctx = _shared_context()
    cfg = _topology_a_config(retention_days=90)

    def _scenario() -> None:
        build_base_stack(ctx, cfg)

    with pytest.raises(ValueError, match="custom_logs_retentions"):
        run_with_pulumi_mocks(mocks, _scenario, project="base", stack="shared")

    logs_sources = [
        s
        for s in mocks.resources_by_type("scaleway:observability/source:Source")
        if s.name == "logs-documentia-shared"
    ]
    assert logs_sources == []


def test_build_base_stack_rejects_empty_cockpit_metrics_retention_bounds() -> None:
    """`build_base_stack` lève `ValueError` si `getConfig` ne retourne aucune borne metrics."""

    def _empty_metrics_config(args: pulumi.runtime.MockCallArgs) -> dict[str, Any]:
        region = str(args.args.get("region") or "fr-par")
        return {
            "id": f"{region}/cockpit-config",
            "region": region,
            "customLogsRetentions": [{"minDays": 1, "maxDays": 365, "defaultDays": 30}],
            "customMetricsRetentions": [],
            "customTracesRetentions": [],
            "productLogsRetentions": [],
            "productMetricsRetentions": [],
        }

    mocks = DocumentIAMocks(
        call_handlers={"scaleway:observability/getConfig:getConfig": _empty_metrics_config}
    )
    ctx = _shared_context()
    cfg = _topology_a_config(metrics_retention_days=30)

    def _scenario() -> None:
        build_base_stack(ctx, cfg)

    with pytest.raises(ValueError, match="custom_metrics_retentions"):
        run_with_pulumi_mocks(mocks, _scenario, project="base", stack="shared")

    metrics_sources = [
        s
        for s in mocks.resources_by_type("scaleway:observability/source:Source")
        if s.name == "metrics-documentia-shared"
    ]
    assert metrics_sources == []


@pytest.mark.parametrize("invalid_env", ["dev", "prod", "staging", "sandbox"])
def test_build_base_stack_rejects_non_shared_env(invalid_env: str) -> None:
    """`build_base_stack` refuse toute exécution hors `env='shared'` sans créer de ressource."""
    mocks = DocumentIAMocks()
    ctx = InfraContext(
        env=invalid_env,
        stack_name="base",
        project_id=_PROJECT_ID,
        region="fr-par",
        zone="fr-par-1",
    )
    cfg = _topology_a_config()

    def _scenario() -> None:
        with pytest.raises(ValueError, match="env='shared'"):
            build_base_stack(ctx, cfg)
        assert mocks.resources == []

    run_with_pulumi_mocks(mocks, _scenario, project="base", stack=invalid_env)


def test_build_base_stack_requires_project_id() -> None:
    """`build_base_stack` échoue immédiatement si `SCW_DEFAULT_PROJECT_ID` est absent."""
    mocks = DocumentIAMocks()
    ctx = _shared_context(project_id="")
    cfg = _topology_a_config()

    def _scenario() -> None:
        with pytest.raises(ValueError, match="SCW_DEFAULT_PROJECT_ID"):
            build_base_stack(ctx, cfg)

    run_with_pulumi_mocks(mocks, _scenario, project="base", stack="shared")


# ---------------------------------------------------------------------------
# 4. Vérification statique de `scripts/bootstrap.sh` (SEC-01)
# ---------------------------------------------------------------------------


def test_bootstrap_script_hardens_state_bucket_idempotently() -> None:
    """`scripts/bootstrap.sh` configure les checksums SDK, ACL private, versioning et SSE AES256."""
    script_path = _REPO_ROOT / "scripts" / "bootstrap.sh"
    content = script_path.read_text(encoding="utf-8")

    assert (
        'AWS_REQUEST_CHECKSUM_CALCULATION="${AWS_REQUEST_CHECKSUM_CALCULATION:-when_required}"'
        in content
    )
    assert (
        'AWS_RESPONSE_CHECKSUM_VALIDATION="${AWS_RESPONSE_CHECKSUM_VALIDATION:-when_required}"'
        in content
    )
    assert "put-bucket-acl" in content
    assert "--acl private" in content
    assert "put-bucket-versioning" in content
    assert "Status=Enabled" in content
    assert "put-bucket-encryption" in content
    assert '"SSEAlgorithm":"AES256"' in content

    create_idx = content.index("create-bucket")
    acl_idx = content.index("put-bucket-acl")
    versioning_idx = content.index("put-bucket-versioning")
    encryption_idx = content.index("put-bucket-encryption")
    assert create_idx < acl_idx < versioning_idx < encryption_idx


# ---------------------------------------------------------------------------
# 5. Contrat consommateur `get_base_stack_output()`
# ---------------------------------------------------------------------------


def test_get_base_stack_output_reads_shared_stack_reference() -> None:
    """`get_base_stack_output()` lit `organization/base/shared` par défaut."""
    expected: BaseStackOutput = {
        "region": "fr-par",
        "vpc_id": "fr-par/vpc-123",
        "analytics_subnet_cidr": "172.16.0.0/24",
        "boundary_subnet_cidrs": {
            "staging": "172.16.4.0/22",
            "sandbox": "172.16.8.0/22",
            "prod": "172.16.12.0/22",
        },
        "cockpit_grafana_url": "https://proj.dashboard.obs.fr-par.scw.cloud",
        "cockpit_loki_url": "https://logs.cockpit.fr-par.scw.cloud/loki/api/v1/push",
        "cockpit_metrics_url": "https://metrics.cockpit.fr-par.scw.cloud/api/v1/push",
        "registry_namespace_id": "fr-par/reg-123",
        "registry_endpoint": "rg.fr-par.scw.cloud/registry-documentia-shared",
    }
    mocks = DocumentIAMocks(
        stack_outputs={
            "organization/base/shared": expected,
        }
    )

    async def _scenario() -> None:
        output = get_base_stack_output()
        resolved = await resolve_output(output)
        assert resolved == expected

        refs = mocks.resources_by_type("pulumi:pulumi:StackReference")
        assert len(refs) == 1
        assert refs[0].name == "organization/base/shared"

    run_with_pulumi_mocks(mocks, _scenario, project="network", stack="staging")
