from __future__ import annotations

import base64
import json
from dataclasses import fields
from pathlib import Path
from typing import Any, cast

import pulumi
import pytest
import yaml

from apps.secrets import (
    SECRET_FORBIDDEN_KEYS as APPS_SECRET_FORBIDDEN_KEYS,
)
from apps.secrets import (
    SENSITIVE_ENV_KEY_NAMES as APPS_SENSITIVE_ENV_KEY_NAMES,
)
from base import BaseStackOutput
from cluster import ClusterStackSecrets
from dbt import DbtStackOutput, get_dbt_stack_output
from dbt.__main__ import (
    CRON_ACTIVE_DEADLINE_SECONDS,
    CRON_STARTING_DEADLINE_SECONDS,
    CRON_TERMINATION_GRACE_PERIOD_SECONDS,
    CRON_TIME_ZONE,
    DBT_COMPONENT_NAME,
    DBT_CRONJOB_NAME,
    DBT_SCHEMA_PROD,
    DBT_TARGET_PROD,
    DBT_TRANSFORM_SCHEDULE,
    HARDENED_GID,
    HARDENED_UID,
    SECRET_CHECKSUM_ANNOTATION,
    DbtStackResources,
    build_dbt_stack,
    build_non_secret_env_vars,
)
from dbt.config import (
    ALLOWED_DBT_SSL_MODES,
    DbtStackConfig,
    load_dbt_config,
    resolve_dbt_image,
    validate_dbt_config,
    validate_https_url,
    validate_rfc1918_host,
    validate_tcp_port,
)
from dbt.network_policies import CRON_DBT_EGRESS_CNP_NAME
from dbt.secrets import (
    CRON_DBT_SECRET_NAME,
    DBT_SECRET_ALLOWED_KEYS,
    DBT_SECRET_FORBIDDEN_KEYS,
    REGISTRY_PULL_SECRET_NAME,
    SENSITIVE_ENV_KEY_NAMES,
    build_dockerconfigjson,
    compute_secret_checksum,
    validate_dbt_secret_payload,
)
from infra_lib import (
    CILIUM_API_VERSION,
    PSA_RESTRICTED_LABELS,
    STACK_DATA_KEY,
    STACK_SECRETS_KEY,
    InfraContext,
)
from network import NetworkStackSecrets
from postgres_analytics import PostgresAnalyticsStackOutput, PostgresAnalyticsStackSecrets
from pulumi_mocks import (
    DEFAULT_MOCK_PG_CA_CERT,
    DEFAULT_MOCK_REGISTRY_DIGEST,
    DocumentIAMocks,
    get_exported_outputs,
    is_output_secret,
    resolve_output,
    run_with_pulumi_mocks,
)

_REPO_ROOT = Path(__file__).resolve().parent.parent
_PROJECT_ID = "11111111-2222-4333-8444-555555555555"
_PINNED_DBT_DIGEST = "sha256:6d3ce68345ce8f45f47fe78afbb43ec4beb4cae160904a510a89891f716799ee"
_PINNED_DBT_IMAGE = (
    f"rg.fr-par.scw.cloud/registry-documentia-shared/docia-dbt:v1.0.1@{_PINNED_DBT_DIGEST}"
)
_DBT_YAML_SECRET_KEYS: frozenset[str] = frozenset({"registry_pull_password"})
_DBT_YAML_ALLOWED_NON_SECRET_KEYS: frozenset[str] = frozenset(
    {
        "cluster_env",
        "network_env",
        "base_env",
        "postgres_analytics_env",
        "namespace_name",
        "image_version",
        "image_digest",
        "image",
        "registry_pull_username",
        "dbt_ssl_mode",
        "dbt_threads",
        "freshness_check_enabled",
        "freshness_max_age_hours",
    }
)


def _extract_validated_dbt_yaml_config(
    config_block: dict[str, Any],
    source_name: str = "Pulumi.shared.yaml",
) -> dict[str, Any]:
    """Valide strictement le bloc `config:` d'un YAML `stacks/dbt` et retourne les clés en clair."""
    stripped: dict[str, Any] = {}
    for key, val in config_block.items():
        if not isinstance(key, str) or not key.startswith("dbt:"):
            raise ValueError(f"Clé hors namespace 'dbt:' dans {source_name} : {key!r}")
        short_key = key.removeprefix("dbt:")
        if short_key in _DBT_YAML_SECRET_KEYS:
            if not isinstance(val, dict) or set(val.keys()) != {"secure"}:
                raise ValueError(
                    f"Secret en clair ou mal formé détecté dans {source_name} pour {key}"
                )
            secure_val = val["secure"]
            if not isinstance(secure_val, str) or not secure_val.startswith("v1:"):
                raise ValueError(
                    f"Secret non chiffré Pulumi ('v1:...') détecté dans {source_name} pour {key}"
                )
        else:
            if short_key not in _DBT_YAML_ALLOWED_NON_SECRET_KEYS:
                raise ValueError(
                    f"Clé inconnue ou potentiellement sensible dans {source_name} : {key}"
                )
            if isinstance(val, dict):
                raise ValueError(f"Valeur structurée inattendue pour la clé non secrète {key}")
            stripped[short_key] = val
    return stripped


def _dbt_context(env: str = "shared") -> InfraContext:
    return InfraContext(
        env=env,
        stack_name="dbt",
        project_id=_PROJECT_ID,
        region="fr-par",
        zone="fr-par-1",
    )


def _valid_dbt_config(**overrides: Any) -> DbtStackConfig:
    defaults: dict[str, Any] = {
        "registry_pull_password": "mock-registry-pull-" + "shared",
        "cluster_env": "prod",
        "network_env": "prod",
        "base_env": "shared",
        "postgres_analytics_env": "shared",
        "namespace_name": "docia-dbt",
        "image_version": "v1.0.1",
        "image_digest": None,
        "image": None,
        "registry_pull_username": "nologin",
        "dbt_ssl_mode": "require",
        "dbt_threads": 4,
        "freshness_check_enabled": True,
        "freshness_max_age_hours": 24,
    }
    defaults.update(overrides)
    return DbtStackConfig(**defaults)


def _mock_base_output(**overrides: Any) -> BaseStackOutput:
    base: dict[str, Any] = {
        "region": "fr-par",
        "vpc_id": "fr-par/vpc-documentia-shared-id",
        "analytics_subnet_cidr": "172.16.0.0/22",
        "boundary_subnet_cidrs": {
            "staging": "172.16.4.0/22",
            "sandbox": "172.16.8.0/22",
            "prod": "172.16.12.0/22",
        },
        "cockpit_grafana_url": "https://mock.dashboard.obs.fr-par.scw.cloud",
        "cockpit_loki_url": "https://logs.cockpit.fr-par.scw.cloud/loki/api/v1/push",
        "registry_namespace_id": "fr-par/ns-registry-id",
        "registry_endpoint": "rg.fr-par.scw.cloud/registry-documentia-shared",
    }
    base.update(overrides)
    return cast(BaseStackOutput, base)


def _mock_network_secrets(**overrides: Any) -> NetworkStackSecrets:
    base: dict[str, Any] = {"cockpit_loki_token": "mock-cockpit-loki-token"}
    base.update(overrides)
    return cast(NetworkStackSecrets, base)


def _mock_pg_analytics_output(**overrides: Any) -> PostgresAnalyticsStackOutput:
    base: dict[str, Any] = {
        "analytics_db_private_host": "172.16.0.10",
        "analytics_db_port": 5432,
        "analytics_db_name": "docia_analytics",
        "metabase_db_user": "metabase",
        "dbt_db_user": "dbt",
        "dbt_schemas": {"dev": "dbt_dev", "prod": "dbt_prod"},
        "env_schemas": {
            "staging": {"schema_name": "data_staging", "db_user": "docia_staging_analytics"},
            "sandbox": {"schema_name": "data_sandbox", "db_user": "docia_sandbox_analytics"},
            "prod": {"schema_name": "data_prod", "db_user": "docia_prod_analytics"},
        },
    }
    base.update(overrides)
    return cast(PostgresAnalyticsStackOutput, base)


def _mock_pg_analytics_secrets(**overrides: Any) -> PostgresAnalyticsStackSecrets:
    base: dict[str, Any] = {
        "metabase_db_password": "mock-metabase-password",
        "dbt_db_password": "mock-dbt-password",
        "env_db_passwords": {
            "staging": "mock-analytics-password-staging",
            "sandbox": "mock-analytics-password-sandbox",
            "prod": "mock-analytics-password-prod",
        },
        "pg_ca_certificate": DEFAULT_MOCK_PG_CA_CERT,
    }
    base.update(overrides)
    return cast(PostgresAnalyticsStackSecrets, base)


def _mock_cluster_secrets(**overrides: Any) -> ClusterStackSecrets:
    base: dict[str, Any] = {"kubeconfig": "apiVersion: v1\nkind: Config\nclusters: []\n"}
    base.update(overrides)
    return cast(ClusterStackSecrets, base)


class _FakeConfig:
    """Stub minimal de `pulumi.Config` pour tester `load_dbt_config` hors runtime."""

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
        return int(val) if val is not None else None

    def require_secret(self, key: str) -> str:
        if key not in self._secrets:
            raise KeyError(f"Missing required secret key: {key}")
        return self._secrets[key]


def _unwrap_pulumi_secret_map(raw: Any) -> dict[str, str]:
    """Vérifie que `stringData` est chiffré par Pulumi (secret sentinel) puis extrait le dict."""
    assert isinstance(raw, dict)
    assert "4dabf18193072939515e22adb298388d" in raw, (
        "stringData du Secret Kubernetes doit être enveloppé dans pulumi.Output.secret(...)"
    )
    value = raw["value"]
    assert isinstance(value, dict)
    return cast(dict[str, str], value)


def _build_stack_in_mocks(
    *,
    env: str = "shared",
    cfg: DbtStackConfig | None = None,
    base_output: BaseStackOutput | None = None,
    network_secrets: NetworkStackSecrets | None = None,
    pg_analytics_output: PostgresAnalyticsStackOutput | None = None,
    pg_analytics_secrets: PostgresAnalyticsStackSecrets | None = None,
    cluster_secrets: ClusterStackSecrets | None = None,
) -> tuple[DocumentIAMocks, DbtStackResources]:
    mocks = DocumentIAMocks()
    captured: dict[str, Any] = {}

    async def _run() -> None:
        resources = build_dbt_stack(
            _dbt_context(env),
            cfg or _valid_dbt_config(),
            base_output=pulumi.Output.from_input(base_output or _mock_base_output()),
            network_secrets=pulumi.Output.secret(
                pulumi.Output.from_input(network_secrets or _mock_network_secrets())
            ),
            pg_analytics_output=pulumi.Output.from_input(
                pg_analytics_output or _mock_pg_analytics_output()
            ),
            pg_analytics_secrets=pulumi.Output.secret(
                pulumi.Output.from_input(pg_analytics_secrets or _mock_pg_analytics_secrets())
            ),
            cluster_secrets=pulumi.Output.secret(
                pulumi.Output.from_input(cluster_secrets or _mock_cluster_secrets())
            ),
        )
        # Force la résolution des Outputs clés pour exécuter toutes les validations .apply()
        await resolve_output(resources["cronjob"].metadata)
        await resolve_output(resources["secrets"].cron_dbt_secret.string_data)
        await resolve_output(resources["secrets"].registry_pull_secret.string_data)
        await resolve_output(resources["network_policies"].cron_dbt.spec)
        await resolve_output(resources["stack_data"]["image"])
        await resolve_output(resources["stack_data"]["dbt_schema"])
        captured["resources"] = resources

    run_with_pulumi_mocks(mocks, _run, project="dbt", stack=env)
    return mocks, cast(DbtStackResources, captured["resources"])


# ---------------------------------------------------------------------------
# 1. Validation de la configuration (`stacks/dbt/config.py`) & YAML
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("bad_env", ["prod", "staging", "sandbox", "dev", ""])
def test_validate_dbt_config_rejects_non_shared_env(bad_env: str) -> None:
    with pytest.raises(ValueError, match="env='shared'"):
        validate_dbt_config(_dbt_context(bad_env), _valid_dbt_config())


def test_validate_dbt_config_accepts_nominal() -> None:
    validate_dbt_config(_dbt_context("shared"), _valid_dbt_config())


def test_config_repr_hides_registry_pull_password() -> None:
    secret_marker = "super-hidden-registry-token-value"
    cfg = _valid_dbt_config(registry_pull_password=secret_marker)
    assert secret_marker not in repr(cfg)


@pytest.mark.parametrize("field_name", ["cluster_env", "network_env"])
@pytest.mark.parametrize("bad_val", ["shared", "", "PROD", "-prod", "prod_1"])
def test_validate_dbt_config_rejects_invalid_boundary_envs(
    field_name: str,
    bad_val: str,
) -> None:
    cfg = _valid_dbt_config(**{field_name: bad_val})
    with pytest.raises(ValueError, match=field_name):
        validate_dbt_config(_dbt_context("shared"), cfg)


@pytest.mark.parametrize("field_name", ["base_env", "postgres_analytics_env"])
@pytest.mark.parametrize("bad_val", ["", "SHARED", "-shared", "shared_1"])
def test_validate_dbt_config_rejects_invalid_shared_upstream_envs(
    field_name: str,
    bad_val: str,
) -> None:
    cfg = _valid_dbt_config(**{field_name: bad_val})
    with pytest.raises(ValueError, match=field_name):
        validate_dbt_config(_dbt_context("shared"), cfg)


@pytest.mark.parametrize("bad_ns", ["", "Docia-DBT", "-docia-dbt", "docia_dbt", "a" * 64])
def test_validate_dbt_config_rejects_invalid_namespace_name(bad_ns: str) -> None:
    cfg = _valid_dbt_config(namespace_name=bad_ns)
    with pytest.raises(ValueError, match="namespace_name"):
        validate_dbt_config(_dbt_context("shared"), cfg)


@pytest.mark.parametrize("bad_version", ["", "   ", "latest", "LATEST", "v1.0.1/bad", "v1 0"])
def test_validate_dbt_config_rejects_invalid_image_version(bad_version: str) -> None:
    cfg = _valid_dbt_config(image_version=bad_version)
    with pytest.raises(ValueError, match="image_version"):
        validate_dbt_config(_dbt_context("shared"), cfg)


@pytest.mark.parametrize("valid_digest", [DEFAULT_MOCK_REGISTRY_DIGEST, _PINNED_DBT_DIGEST])
def test_validate_dbt_config_accepts_valid_image_digest(valid_digest: str) -> None:
    cfg = _valid_dbt_config(image_digest=valid_digest)
    validate_dbt_config(_dbt_context("shared"), cfg)


@pytest.mark.parametrize(
    "bad_digest",
    [
        "",
        "   ",
        "sha256:nothex",
        "sha256:" + "A" * 64,
        "md5:" + "a" * 64,
        "sha256:" + "0" * 64,
        "sha256:" + "a" * 63,
        "sha256:" + "a" * 65,
        123,
        {"secure": "v1:abc"},
    ],
)
def test_validate_dbt_config_rejects_invalid_image_digest(bad_digest: Any) -> None:
    cfg = _valid_dbt_config(image_digest=bad_digest)
    with pytest.raises(ValueError, match="image_digest"):
        validate_dbt_config(_dbt_context("shared"), cfg)


def test_resolve_dbt_image_with_digest_and_override_precedence() -> None:
    registry = "rg.fr-par.scw.cloud/registry-documentia-shared"
    assert resolve_dbt_image(registry, "v1.0.1", None) == f"{registry}/docia-dbt:v1.0.1"
    assert (
        resolve_dbt_image(registry, "v1.0.1", None, image_digest=_PINNED_DBT_DIGEST)
        == _PINNED_DBT_IMAGE
    )

    override = f"{registry}/docia-dbt:v1.0.2@{DEFAULT_MOCK_REGISTRY_DIGEST}"
    assert (
        resolve_dbt_image(registry, "v1.0.1", override, image_digest=_PINNED_DBT_DIGEST) == override
    )

    with pytest.raises(ValueError, match="image_digest"):
        resolve_dbt_image(registry, "v1.0.1", None, image_digest="sha256:" + "0" * 64)


@pytest.mark.parametrize(
    "bad_registry",
    [
        "",
        "   ",
        "https://rg.fr-par.scw.cloud/ns",
        "rg.fr-par.scw.cloud//ns",
        f"rg.fr-par.scw.cloud/ns@{DEFAULT_MOCK_REGISTRY_DIGEST}",
        "rg.fr-par.scw.cloud/ns/../evil",
        "rg.fr-par.scw.cloud/ns:evil",
    ],
)
def test_resolve_dbt_image_rejects_malformed_registry_endpoint(bad_registry: str) -> None:
    with pytest.raises(ValueError, match="registry_endpoint"):
        resolve_dbt_image(bad_registry, "v1.0.1", None, image_digest=_PINNED_DBT_DIGEST)


@pytest.mark.parametrize(
    "valid_image",
    [
        "rg.fr-par.scw.cloud/registry-documentia-shared/docia-dbt:v1.0.2",
        f"rg.fr-par.scw.cloud/registry-documentia-shared/docia-dbt@{DEFAULT_MOCK_REGISTRY_DIGEST}",
        (
            "rg.fr-par.scw.cloud/registry-documentia-shared/docia-dbt:v1.0.2"
            f"@{DEFAULT_MOCK_REGISTRY_DIGEST}"
        ),
    ],
)
def test_validate_dbt_config_accepts_pinned_image_override(valid_image: str) -> None:
    cfg = _valid_dbt_config(image=valid_image)
    validate_dbt_config(_dbt_context("shared"), cfg)
    assert resolve_dbt_image("rg.fr-par.scw.cloud/ns", "v1.0.1", valid_image) == valid_image


@pytest.mark.parametrize(
    "bad_image",
    [
        "",
        "rg.fr-par.scw.cloud/ns/docia-dbt",
        "rg.fr-par.scw.cloud/ns/docia-dbt:latest",
        "rg.fr-par.scw.cloud/ns/docia-dbt:LATEST",
        "rg.fr-par.scw.cloud/ns/docia-dbt@sha256:nothex",
        "rg.fr-par.scw.cloud/ns/docia-dbt:v1.0.1 bad",
        "rg.fr-par.scw.cloud/ns/docia-dbt:v1.0.1@sha256:" + "0" * 64,
        "rg.fr-par.scw.cloud/ns/docia-dbt@sha256:" + "0" * 64,
        "rg.fr-par.scw.cloud//docia-dbt:v1.0.1",
        "rg.fr-par.scw.cloud/ns/../evil:v1.0.1",
        "rg.fr-par.scw.cloud/ns/:v1.0.1",
        "rg.fr-par.scw.cloud/ns/docia-dbt:123:v1.0.1",
    ],
)
def test_validate_dbt_config_rejects_invalid_image_override(bad_image: str) -> None:
    cfg = _valid_dbt_config(image=bad_image)
    with pytest.raises(ValueError, match="image"):
        validate_dbt_config(_dbt_context("shared"), cfg)


@pytest.mark.parametrize("bad_user", ["", "   ", "user:pass", "user name"])
def test_validate_dbt_config_rejects_invalid_registry_username(bad_user: str) -> None:
    cfg = _valid_dbt_config(registry_pull_username=bad_user)
    with pytest.raises(ValueError, match="registry_pull_username"):
        validate_dbt_config(_dbt_context("shared"), cfg)


def test_validate_dbt_config_rejects_empty_registry_password_without_echo() -> None:
    cfg = _valid_dbt_config(registry_pull_password="   ")
    with pytest.raises(ValueError, match="registry_pull_password"):
        validate_dbt_config(_dbt_context("shared"), cfg)


@pytest.mark.parametrize("ssl_mode", sorted(ALLOWED_DBT_SSL_MODES))
def test_validate_dbt_config_accepts_allowed_ssl_modes(ssl_mode: str) -> None:
    assert set(ALLOWED_DBT_SSL_MODES) == {"require"}
    validate_dbt_config(_dbt_context("shared"), _valid_dbt_config(dbt_ssl_mode=ssl_mode))


@pytest.mark.parametrize("bad_ssl", ["disable", "allow", "prefer", "", "REQUIRE", "invalid"])
def test_validate_dbt_config_rejects_disallowed_ssl_mode(bad_ssl: str) -> None:
    cfg = _valid_dbt_config(dbt_ssl_mode=bad_ssl)
    with pytest.raises(ValueError, match="dbt_ssl_mode"):
        validate_dbt_config(_dbt_context("shared"), cfg)


@pytest.mark.parametrize("unsupported_ssl", ["verify-ca", "verify-full"])
def test_validate_dbt_config_rejects_unsupported_ca_ssl_modes(unsupported_ssl: str) -> None:
    cfg = _valid_dbt_config(dbt_ssl_mode=unsupported_ssl)
    with pytest.raises(ValueError, match="PGSSLROOTCERT"):
        validate_dbt_config(_dbt_context("shared"), cfg)


@pytest.mark.parametrize("bad_threads", [0, -1, 17, True, False, "4"])
def test_validate_dbt_config_rejects_invalid_dbt_threads(bad_threads: Any) -> None:
    cfg = _valid_dbt_config(dbt_threads=bad_threads)
    with pytest.raises(ValueError, match="dbt_threads"):
        validate_dbt_config(_dbt_context("shared"), cfg)


@pytest.mark.parametrize("bad_flag", ["true", 1, 0, None])
def test_validate_dbt_config_rejects_non_bool_freshness_check(bad_flag: Any) -> None:
    cfg = _valid_dbt_config(freshness_check_enabled=bad_flag)
    with pytest.raises(ValueError, match="freshness_check_enabled"):
        validate_dbt_config(_dbt_context("shared"), cfg)


@pytest.mark.parametrize("bad_hours", [0, -5, 169, True, False, "24"])
def test_validate_dbt_config_rejects_invalid_freshness_max_age_hours(bad_hours: Any) -> None:
    cfg = _valid_dbt_config(freshness_max_age_hours=bad_hours)
    with pytest.raises(ValueError, match="freshness_max_age_hours"):
        validate_dbt_config(_dbt_context("shared"), cfg)


def test_validate_tcp_port_accepts_integral_float_from_stack_reference() -> None:
    assert validate_tcp_port(5432.0, "port") == 5432
    assert validate_tcp_port(5432, "port") == 5432
    with pytest.raises(ValueError):
        validate_tcp_port(5432.5, "port")
    with pytest.raises(ValueError):
        validate_tcp_port(True, "port")
    with pytest.raises(ValueError):
        validate_tcp_port(0, "port")


def test_validate_rfc1918_host_and_https_url() -> None:
    assert validate_rfc1918_host("172.16.0.10", "host") == "172.16.0.10"
    with pytest.raises(ValueError):
        validate_rfc1918_host("8.8.8.8", "host")
    assert (
        validate_https_url("https://logs.cockpit.fr-par.scw.cloud/loki/api/v1/push", "loki")
        == "https://logs.cockpit.fr-par.scw.cloud/loki/api/v1/push"
    )
    with pytest.raises(ValueError):
        validate_https_url("http://logs.cockpit.fr-par.scw.cloud/loki/api/v1/push", "loki")


def test_load_dbt_config_defaults_network_env_to_cluster_env() -> None:
    fake = _FakeConfig(
        {"cluster_env": "staging"},
        secrets={"registry_pull_password": "mock-registry-secret"},
    )
    cfg = load_dbt_config(cast(pulumi.Config, fake))
    assert cfg.cluster_env == "staging"
    assert cfg.network_env == "staging"
    assert cfg.base_env == "shared"
    assert cfg.postgres_analytics_env == "shared"
    assert cfg.namespace_name == "docia-dbt"
    assert cfg.image_version == "v1.0.1"
    assert cfg.image_digest is None
    assert cfg.dbt_ssl_mode == "require"
    assert cfg.dbt_threads == 4
    assert cfg.freshness_check_enabled is True
    assert cfg.freshness_max_age_hours == 24
    validate_dbt_config(_dbt_context("shared"), cfg)


def test_load_dbt_config_loads_and_strips_image_digest() -> None:
    fake_with_digest = _FakeConfig(
        {"image_digest": f"  {_PINNED_DBT_DIGEST}  "},
        secrets={"registry_pull_password": "mock-registry-secret"},
    )
    cfg_with_digest = load_dbt_config(cast(pulumi.Config, fake_with_digest))
    assert cfg_with_digest.image_digest == _PINNED_DBT_DIGEST
    validate_dbt_config(_dbt_context("shared"), cfg_with_digest)

    for blank_val in ("", "   "):
        fake_blank = _FakeConfig(
            {"image_digest": blank_val},
            secrets={"registry_pull_password": "mock-registry-secret"},
        )
        cfg_blank = load_dbt_config(cast(pulumi.Config, fake_blank))
        assert cfg_blank.image_digest is None


def test_dbt_yaml_validator_accepts_encrypted_secret_and_rejects_plaintext_or_unknown() -> None:
    assert {
        f.name for f in fields(DbtStackConfig)
    } == _DBT_YAML_SECRET_KEYS | _DBT_YAML_ALLOWED_NON_SECRET_KEYS

    extracted = _extract_validated_dbt_yaml_config(
        {
            "dbt:image_version": "v1.0.1",
            "dbt:image_digest": _PINNED_DBT_DIGEST,
            "dbt:registry_pull_password": {"secure": "v1:abc"},
        }
    )
    assert extracted == {
        "image_version": "v1.0.1",
        "image_digest": _PINNED_DBT_DIGEST,
    }

    with pytest.raises(ValueError, match="Secret en clair ou mal formé"):
        _extract_validated_dbt_yaml_config({"dbt:registry_pull_password": "plaintext-secret"})

    with pytest.raises(ValueError, match="Secret en clair ou mal formé"):
        _extract_validated_dbt_yaml_config(
            {"dbt:registry_pull_password": {"secure": "v1:abc", "extra": "leak"}}
        )

    with pytest.raises(ValueError, match="Secret non chiffré Pulumi"):
        _extract_validated_dbt_yaml_config(
            {"dbt:registry_pull_password": {"secure": "not-encrypted"}}
        )

    with pytest.raises(ValueError, match="Secret non chiffré Pulumi"):
        _extract_validated_dbt_yaml_config({"dbt:registry_pull_password": {"secure": ""}})

    with pytest.raises(ValueError, match="Clé inconnue ou potentiellement sensible"):
        _extract_validated_dbt_yaml_config({"dbt:dbt_password": "plaintext-db-password"})

    with pytest.raises(ValueError, match="Valeur structurée inattendue"):
        _extract_validated_dbt_yaml_config({"dbt:image_version": {"secure": "v1:abc"}})


def test_pulumi_shared_yaml_is_consistent_and_has_no_plaintext_secret() -> None:
    yaml_path = _REPO_ROOT / "stacks" / "dbt" / "Pulumi.shared.yaml"
    assert yaml_path.exists()
    raw = yaml.safe_load(yaml_path.read_text(encoding="utf-8"))
    assert isinstance(raw, dict)
    config_block = raw.get("config", {})
    assert isinstance(config_block, dict)

    # Aucun secret en clair ni clé inconnue ne doit être commité dans Pulumi.shared.yaml
    stripped = _extract_validated_dbt_yaml_config(config_block, source_name=yaml_path.name)

    fake = _FakeConfig(stripped, secrets={"registry_pull_password": "mock-registry-secret"})
    cfg = load_dbt_config(cast(pulumi.Config, fake))
    validate_dbt_config(_dbt_context("shared"), cfg)
    assert cfg.cluster_env == "prod"
    assert cfg.network_env == "prod"
    assert cfg.base_env == "shared"
    assert cfg.postgres_analytics_env == "shared"
    assert cfg.image_version == "v1.0.1"
    assert cfg.image_digest == _PINNED_DBT_DIGEST
    assert cfg.registry_pull_username == "nologin"
    assert cfg.dbt_ssl_mode == "require"
    assert cfg.dbt_threads == 4
    assert cfg.freshness_check_enabled is True
    assert cfg.freshness_max_age_hours == 24


# ---------------------------------------------------------------------------
# 2. Matrice Secrets & Garde-fous Anti-Fuite (`stacks/dbt/secrets.py` & `apps`)
# ---------------------------------------------------------------------------


def test_validate_dbt_secret_payload_accepts_exact_allowed_keys() -> None:
    payload = {
        "DBT_PASSWORD": "mock-dbt-password",
        "LOKI_BEARER_TOKEN": "mock-loki-token",
    }
    validated = validate_dbt_secret_payload(payload)
    assert frozenset(validated.keys()) == DBT_SECRET_ALLOWED_KEYS
    checksum = compute_secret_checksum(validated)
    assert len(checksum) == 64
    assert checksum == compute_secret_checksum(dict(reversed(list(validated.items()))))


@pytest.mark.parametrize("forbidden_key", sorted(DBT_SECRET_FORBIDDEN_KEYS))
def test_validate_dbt_secret_payload_rejects_every_forbidden_key(forbidden_key: str) -> None:
    payload = {
        "DBT_PASSWORD": "mock-dbt-password",
        "LOKI_BEARER_TOKEN": "mock-loki-token",
        forbidden_key: "forbidden-value",
    }
    with pytest.raises(ValueError, match="clés interdites"):
        validate_dbt_secret_payload(payload)


def test_validate_dbt_secret_payload_rejects_unknown_missing_and_empty() -> None:
    with pytest.raises(ValueError, match="clés non autorisées"):
        validate_dbt_secret_payload(
            {
                "DBT_PASSWORD": "mock-dbt-password",
                "LOKI_BEARER_TOKEN": "mock-loki-token",
                "EXTRA_KEY": "extra",
            }
        )
    with pytest.raises(ValueError, match="clés manquantes"):
        validate_dbt_secret_payload({"DBT_PASSWORD": "mock-dbt-password"})
    with pytest.raises(ValueError, match="masquée"):
        validate_dbt_secret_payload({"DBT_PASSWORD": "   ", "LOKI_BEARER_TOKEN": "mock-loki-token"})


@pytest.mark.parametrize("sensitive_key", sorted(SENSITIVE_ENV_KEY_NAMES))
def test_build_non_secret_env_vars_blocks_sensitive_keys(sensitive_key: str) -> None:
    with pytest.raises(ValueError, match="container.env"):
        build_non_secret_env_vars({"APP_ENV": "shared", sensitive_key: "should-never-pass"})


def test_apps_secrets_alignment_forbids_dbt_password_everywhere() -> None:
    assert "DBT_PASSWORD" in APPS_SENSITIVE_ENV_KEY_NAMES
    assert "DBT_PG_PASSWORD" in APPS_SENSITIVE_ENV_KEY_NAMES
    for role, forbidden in APPS_SECRET_FORBIDDEN_KEYS.items():
        assert "DBT_PASSWORD" in forbidden, f"DBT_PASSWORD manquant dans forbidden[{role}]"
        assert "DBT_PG_PASSWORD" in forbidden, f"DBT_PG_PASSWORD manquant dans forbidden[{role}]"


def test_build_dockerconfigjson_valid_and_invalid() -> None:
    encoded = build_dockerconfigjson(
        registry_endpoint="rg.fr-par.scw.cloud/registry-documentia-shared",
        username="nologin",
        password="mock-password",
    )
    parsed = json.loads(encoded)
    auth_entry = parsed["auths"]["rg.fr-par.scw.cloud"]
    assert auth_entry["username"] == "nologin"
    assert auth_entry["password"] == "mock-password"
    assert base64.b64decode(auth_entry["auth"]).decode("utf-8") == "nologin:mock-password"

    with pytest.raises(ValueError):
        build_dockerconfigjson(
            registry_endpoint="https://rg.fr-par.scw.cloud/ns",
            username="nologin",
            password="mock-password",
        )


# ---------------------------------------------------------------------------
# 3. Provisioning complet `build_dbt_stack` (Namespace, Secrets, NetPol, CronJob, Outputs)
# ---------------------------------------------------------------------------


def test_build_dbt_stack_nominal_resources_and_security() -> None:
    mocks, _ = _build_stack_in_mocks()

    # 1. Namespace dédié `docia-dbt`
    namespaces = mocks.resources_by_type("kubernetes:core/v1:Namespace")
    assert len(namespaces) == 1
    ns_inputs = namespaces[0].inputs
    assert ns_inputs["metadata"]["name"] == "docia-dbt"
    assert ns_inputs["metadata"]["labels"]["app.kubernetes.io/name"] == "namespace-dbt"
    assert ns_inputs["metadata"]["labels"]["docia.beta.gouv.fr/env"] == "shared"
    for psa_key, psa_val in PSA_RESTRICTED_LABELS.items():
        assert ns_inputs["metadata"]["labels"][psa_key] == psa_val

    # 2. Secrets K8s (`docia-cron-dbt-secret` + `docia-registry-pull-secret`)
    secrets = mocks.resources_by_type("kubernetes:core/v1:Secret")
    secrets_by_name = {s.inputs["metadata"]["name"]: s for s in secrets}
    assert set(secrets_by_name.keys()) == {CRON_DBT_SECRET_NAME, REGISTRY_PULL_SECRET_NAME}

    cron_dbt_sec = secrets_by_name[CRON_DBT_SECRET_NAME]
    assert cron_dbt_sec.inputs["metadata"]["namespace"] == "docia-dbt"
    assert cron_dbt_sec.inputs["type"] == "Opaque"
    cron_dbt_data = _unwrap_pulumi_secret_map(cron_dbt_sec.inputs["stringData"])
    assert frozenset(cron_dbt_data.keys()) == DBT_SECRET_ALLOWED_KEYS
    assert cron_dbt_data["DBT_PASSWORD"] == "mock-dbt-password"
    assert cron_dbt_data["LOKI_BEARER_TOKEN"] == "mock-cockpit-loki-token"

    reg_sec = secrets_by_name[REGISTRY_PULL_SECRET_NAME]
    assert reg_sec.inputs["metadata"]["namespace"] == "docia-dbt"
    assert reg_sec.inputs["type"] == "kubernetes.io/dockerconfigjson"
    reg_data = _unwrap_pulumi_secret_map(reg_sec.inputs["stringData"])
    assert ".dockerconfigjson" in reg_data

    # 3. NetworkPolicies (`default-deny-all`, `allow-coredns-egress`, `netpol-cron-dbt-transform`)
    netpols = mocks.resources_by_type("kubernetes:networking.k8s.io/v1:NetworkPolicy")
    netpols_by_name = {np.inputs["metadata"]["name"]: np for np in netpols}
    assert set(netpols_by_name.keys()) == {
        "default-deny-all",
        "allow-coredns-egress",
        "netpol-cron-dbt-transform",
    }
    for np in netpols:
        assert np.inputs["metadata"]["namespace"] == "docia-dbt"

    deny = netpols_by_name["default-deny-all"].inputs["spec"]
    assert deny["policyTypes"] == ["Ingress", "Egress"]
    assert deny["podSelector"] == {}

    coredns = netpols_by_name["allow-coredns-egress"].inputs["spec"]
    assert coredns["policyTypes"] == ["Egress"]
    coredns_ports = {(p["protocol"], p["port"]) for p in coredns["egress"][0]["ports"]}
    assert coredns_ports == {("UDP", 53), ("TCP", 53)}
    coredns_to = coredns["egress"][0]["to"][0]
    assert coredns_to["namespaceSelector"]["matchLabels"] == {
        "kubernetes.io/metadata.name": "kube-system"
    }
    assert coredns_to["podSelector"]["matchLabels"] == {"k8s-app": "kube-dns"}

    dbt_np = netpols_by_name["netpol-cron-dbt-transform"].inputs["spec"]
    assert dbt_np["podSelector"]["matchLabels"] == {"app.kubernetes.io/name": DBT_COMPONENT_NAME}
    assert dbt_np["policyTypes"] == ["Ingress", "Egress"]
    assert dbt_np["ingress"] == []
    assert len(dbt_np["egress"]) == 1

    pg_egress = dbt_np["egress"][0]
    assert pg_egress["to"][0]["ipBlock"]["cidr"] == "172.16.0.10/32"
    assert pg_egress["ports"] == [{"protocol": "TCP", "port": 5432}]

    # 3bis. CiliumNetworkPolicy FQDN HTTPS `:443` vers Loki uniquement
    cnps = mocks.resources_by_type("kubernetes:cilium.io/v2:CiliumNetworkPolicy")
    assert len(cnps) == 1
    cnp = cnps[0].inputs
    assert cnp["apiVersion"] == CILIUM_API_VERSION
    assert cnp["metadata"]["name"] == CRON_DBT_EGRESS_CNP_NAME
    assert cnp["metadata"]["namespace"] == "docia-dbt"
    assert cnp["spec"]["endpointSelector"] == {
        "matchLabels": {"app.kubernetes.io/name": DBT_COMPONENT_NAME}
    }
    assert len(cnp["spec"]["egress"]) == 2
    assert cnp["spec"]["egress"][0]["toPorts"][0]["rules"]["dns"] == [{"matchPattern": "*"}]
    assert cnp["spec"]["egress"][1] == {
        "toFQDNs": [{"matchName": "logs.cockpit.fr-par.scw.cloud"}],
        "toPorts": [{"ports": [{"port": "443", "protocol": "TCP"}]}],
    }

    # 4. CronJob `dbt-transform`
    cronjobs = mocks.resources_by_type("kubernetes:batch/v1:CronJob")
    assert len(cronjobs) == 1
    cj_inputs = cronjobs[0].inputs
    assert cj_inputs["metadata"]["name"] == DBT_CRONJOB_NAME
    assert cj_inputs["metadata"]["namespace"] == "docia-dbt"

    cj_spec = cj_inputs["spec"]
    assert cj_spec["schedule"] == DBT_TRANSFORM_SCHEDULE
    assert cj_spec["timeZone"] == CRON_TIME_ZONE
    assert cj_spec["startingDeadlineSeconds"] == CRON_STARTING_DEADLINE_SECONDS
    assert cj_spec["concurrencyPolicy"] == "Forbid"
    assert cj_spec["successfulJobsHistoryLimit"] == 3
    assert cj_spec["failedJobsHistoryLimit"] == 3

    job_spec = cj_spec["jobTemplate"]["spec"]
    assert job_spec["activeDeadlineSeconds"] == CRON_ACTIVE_DEADLINE_SECONDS
    assert job_spec["backoffLimit"] == 1

    pod_meta = job_spec["template"]["metadata"]
    assert pod_meta["labels"]["app.kubernetes.io/name"] == DBT_COMPONENT_NAME
    expected_checksum = compute_secret_checksum(
        {
            "DBT_PASSWORD": "mock-dbt-password",
            "LOKI_BEARER_TOKEN": "mock-cockpit-loki-token",
        }
    )
    assert pod_meta["annotations"][SECRET_CHECKSUM_ANNOTATION] == expected_checksum

    pod_spec = job_spec["template"]["spec"]
    assert pod_spec["restartPolicy"] == "Never"
    assert pod_spec["terminationGracePeriodSeconds"] == CRON_TERMINATION_GRACE_PERIOD_SECONDS
    assert pod_spec["automountServiceAccountToken"] is False
    assert pod_spec["imagePullSecrets"] == [{"name": REGISTRY_PULL_SECRET_NAME}]
    assert pod_spec["nodeSelector"] == {"workload": "api-system"}

    pod_sec = pod_spec["securityContext"]
    assert pod_sec["runAsNonRoot"] is True
    assert pod_sec["runAsUser"] == HARDENED_UID
    assert pod_sec["runAsGroup"] == HARDENED_GID
    assert pod_sec["fsGroup"] == HARDENED_GID
    assert pod_sec["seccompProfile"] == {"type": "RuntimeDefault"}

    assert pod_spec["volumes"] == [{"name": "tmp", "emptyDir": {"sizeLimit": "512Mi"}}]

    containers = pod_spec["containers"]
    assert len(containers) == 1
    container = containers[0]
    assert container["name"] == DBT_CRONJOB_NAME
    assert container["image"] == "rg.fr-par.scw.cloud/registry-documentia-shared/docia-dbt:v1.0.1"
    assert container["imagePullPolicy"] == "IfNotPresent"
    # Aucune commande shell inline (garde fraîcheur portée par l'entrypoint de docia-dbt)
    assert "command" not in container or container["command"] is None
    assert "args" not in container or container["args"] is None

    c_sec = container["securityContext"]
    assert c_sec["allowPrivilegeEscalation"] is False
    assert c_sec["readOnlyRootFilesystem"] is True
    assert c_sec["capabilities"] == {"drop": ["ALL"]}

    assert container["resources"] == {
        "requests": {"cpu": "250m", "memory": "512Mi"},
        "limits": {"cpu": "1000m", "memory": "1Gi"},
    }
    assert container["volumeMounts"] == [{"name": "tmp", "mountPath": "/tmp"}]
    assert container["envFrom"] == [{"secretRef": {"name": CRON_DBT_SECRET_NAME}}]

    env_map = {item["name"]: item["value"] for item in container["env"]}
    assert frozenset(env_map.keys()).isdisjoint(SENSITIVE_ENV_KEY_NAMES)
    assert env_map == {
        "APP_ENV": "shared",
        "DBT_TARGET": DBT_TARGET_PROD,
        "DBT_SCHEMA": DBT_SCHEMA_PROD,
        "DBT_HOST": "172.16.0.10",
        "DBT_PORT": "5432",
        "DBT_DBNAME": "docia_analytics",
        "DBT_USER": "dbt",
        "DBT_SSLMODE": "require",
        "DBT_THREADS": "4",
        "DBT_TARGET_PATH": "/tmp/dbt-target",
        "DBT_LOG_PATH": "/tmp/dbt-logs",
        "HOME": "/tmp",
        "DBT_SEND_ANONYMOUS_USAGE_STATS": "false",
        "DBT_FRESHNESS_CHECK_ENABLED": "true",
        "DBT_FRESHNESS_MAX_AGE_HOURS": "24",
        "LOKI_URL": "https://logs.cockpit.fr-par.scw.cloud/loki/api/v1/push",
        "LOKI_LOGGING_ENABLED": "true",
        "LOKI_SERVICE_NAME": DBT_CRONJOB_NAME,
    }


def test_build_dbt_stack_pins_image_with_version_and_digest() -> None:
    mocks = DocumentIAMocks()

    async def _run() -> None:
        resources = build_dbt_stack(
            _dbt_context("shared"),
            _valid_dbt_config(image_version="v1.0.1", image_digest=_PINNED_DBT_DIGEST),
            base_output=pulumi.Output.from_input(_mock_base_output()),
            network_secrets=pulumi.Output.secret(pulumi.Output.from_input(_mock_network_secrets())),
            pg_analytics_output=pulumi.Output.from_input(_mock_pg_analytics_output()),
            pg_analytics_secrets=pulumi.Output.secret(
                pulumi.Output.from_input(_mock_pg_analytics_secrets())
            ),
            cluster_secrets=pulumi.Output.secret(pulumi.Output.from_input(_mock_cluster_secrets())),
        )
        await resolve_output(resources["cronjob"].metadata)
        resolved_image = await resolve_output(resources["stack_data"]["image"])
        assert resolved_image == _PINNED_DBT_IMAGE

        exported = get_exported_outputs()
        resolved_data = await resolve_output(pulumi.Output.from_input(exported[STACK_DATA_KEY]))
        assert resolved_data["image"] == _PINNED_DBT_IMAGE

    run_with_pulumi_mocks(mocks, _run, project="dbt", stack="shared")

    cronjobs = mocks.resources_by_type("kubernetes:batch/v1:CronJob")
    assert len(cronjobs) == 1
    container = cronjobs[0].inputs["spec"]["jobTemplate"]["spec"]["template"]["spec"]["containers"][
        0
    ]
    assert container["image"] == _PINNED_DBT_IMAGE


def test_build_dbt_stack_image_override_takes_precedence_over_digest() -> None:
    override_image = (
        f"rg.fr-par.scw.cloud/registry-documentia-shared/docia-dbt:v1.0.2"
        f"@{DEFAULT_MOCK_REGISTRY_DIGEST}"
    )
    mocks = DocumentIAMocks()

    async def _run() -> None:
        resources = build_dbt_stack(
            _dbt_context("shared"),
            _valid_dbt_config(
                image_version="v1.0.1",
                image_digest=_PINNED_DBT_DIGEST,
                image=override_image,
            ),
            base_output=pulumi.Output.from_input(_mock_base_output()),
            network_secrets=pulumi.Output.secret(pulumi.Output.from_input(_mock_network_secrets())),
            pg_analytics_output=pulumi.Output.from_input(_mock_pg_analytics_output()),
            pg_analytics_secrets=pulumi.Output.secret(
                pulumi.Output.from_input(_mock_pg_analytics_secrets())
            ),
            cluster_secrets=pulumi.Output.secret(pulumi.Output.from_input(_mock_cluster_secrets())),
        )
        await resolve_output(resources["cronjob"].metadata)
        resolved_image = await resolve_output(resources["stack_data"]["image"])
        assert resolved_image == override_image

        exported = get_exported_outputs()
        resolved_data = await resolve_output(pulumi.Output.from_input(exported[STACK_DATA_KEY]))
        assert resolved_data["image"] == override_image

    run_with_pulumi_mocks(mocks, _run, project="dbt", stack="shared")

    cronjobs = mocks.resources_by_type("kubernetes:batch/v1:CronJob")
    assert len(cronjobs) == 1
    container = cronjobs[0].inputs["spec"]["jobTemplate"]["spec"]["template"]["spec"]["containers"][
        0
    ]
    assert container["image"] == override_image


def test_build_dbt_stack_secret_marking_dag_and_exports() -> None:
    mocks = DocumentIAMocks()

    async def _run() -> None:
        recorded_depends_on: dict[str, list[pulumi.Input[pulumi.Resource]]] = {}

        def _capture_options(
            args: pulumi.ResourceTransformationArgs,
        ) -> pulumi.ResourceTransformationResult | None:
            if isinstance(args.opts.depends_on, list):
                recorded_depends_on[args.name] = list(args.opts.depends_on)
            return None

        pulumi.runtime.register_stack_transformation(_capture_options)

        resources = build_dbt_stack(
            _dbt_context("shared"),
            _valid_dbt_config(),
            base_output=pulumi.Output.from_input(_mock_base_output()),
            network_secrets=pulumi.Output.secret(pulumi.Output.from_input(_mock_network_secrets())),
            pg_analytics_output=pulumi.Output.from_input(_mock_pg_analytics_output()),
            pg_analytics_secrets=pulumi.Output.secret(
                pulumi.Output.from_input(_mock_pg_analytics_secrets())
            ),
            cluster_secrets=pulumi.Output.secret(pulumi.Output.from_input(_mock_cluster_secrets())),
        )
        await resolve_output(resources["cronjob"].metadata)

        # Les string_data des 2 Secrets sont marqués secret ; le checksum SHA-256 est non secret
        assert await is_output_secret(resources["secrets"].cron_dbt_secret.string_data)
        assert await is_output_secret(resources["secrets"].registry_pull_secret.string_data)
        assert not await is_output_secret(resources["secrets"].cron_dbt_checksum)

        # Vérification du DAG depends_on strict sur les Secrets, NetworkPolicies et le CronJob
        ns_res = resources["namespace"]
        for res_name in (
            "secret-cron-dbt-documentia-shared",
            "secret-registry-pull-documentia-shared",
            "netpol-default-deny-documentia-shared",
            "netpol-coredns-documentia-shared",
            "netpol-cron-dbt-documentia-shared",
        ):
            assert ns_res in recorded_depends_on.get(res_name, [])

        cron_deps = recorded_depends_on.get("cron-dbt-transform-documentia-shared", [])
        for dep in (
            ns_res,
            resources["secrets"].cron_dbt_secret,
            resources["secrets"].registry_pull_secret,
            resources["network_policies"].default_deny_all,
            resources["network_policies"].allow_coredns_egress,
            resources["network_policies"].cron_dbt,
        ):
            assert dep in cron_deps

        # Exports : uniquement `stack_data` non secret, ZERO `stack_secrets`
        exported = get_exported_outputs()
        assert STACK_DATA_KEY in exported
        assert STACK_SECRETS_KEY not in exported

        stack_data_out = pulumi.Output.from_input(exported[STACK_DATA_KEY])
        assert not await is_output_secret(stack_data_out)
        resolved_data = await resolve_output(stack_data_out)
        assert resolved_data == {
            "env": "shared",
            "cluster_boundary": "prod",
            "namespace": "docia-dbt",
            "cronjob_name": "dbt-transform",
            "dbt_target": "prod",
            "dbt_schema": "dbt_prod",
            "image": "rg.fr-par.scw.cloud/registry-documentia-shared/docia-dbt:v1.0.1",
        }
        assert frozenset(resolved_data.keys()) == frozenset(DbtStackOutput.__annotations__)

    run_with_pulumi_mocks(mocks, _run, project="dbt", stack="shared")


def test_build_dbt_stack_accepts_float_port_from_stack_reference() -> None:
    mocks, _ = _build_stack_in_mocks(
        pg_analytics_output=_mock_pg_analytics_output(analytics_db_port=5432.0)
    )
    cronjobs = mocks.resources_by_type("kubernetes:batch/v1:CronJob")
    env_map = {
        item["name"]: item["value"]
        for item in cronjobs[0].inputs["spec"]["jobTemplate"]["spec"]["template"]["spec"][
            "containers"
        ][0]["env"]
    }
    assert env_map["DBT_PORT"] == "5432"

    netpols = {
        np.inputs["metadata"]["name"]: np
        for np in mocks.resources_by_type("kubernetes:networking.k8s.io/v1:NetworkPolicy")
    }
    pg_egress = netpols["netpol-cron-dbt-transform"].inputs["spec"]["egress"][0]
    assert pg_egress["ports"] == [{"protocol": "TCP", "port": 5432}]


def test_build_dbt_stack_rejects_dbt_dev_or_wrong_prod_schema() -> None:
    with pytest.raises(ValueError, match="dbt_prod"):
        _build_stack_in_mocks(
            pg_analytics_output=_mock_pg_analytics_output(
                dbt_schemas={"dev": "dbt_dev", "prod": "dbt_dev"}
            )
        )


def test_build_dbt_stack_rejects_missing_dbt_schemas() -> None:
    with pytest.raises(ValueError, match="dbt_schemas"):
        _build_stack_in_mocks(pg_analytics_output=_mock_pg_analytics_output(dbt_schemas={}))


def test_build_dbt_stack_rejects_non_rfc1918_analytics_host() -> None:
    with pytest.raises(ValueError, match="RFC 1918"):
        _build_stack_in_mocks(
            pg_analytics_output=_mock_pg_analytics_output(analytics_db_private_host="203.0.113.10")
        )


def test_build_dbt_stack_rejects_http_loki_url() -> None:
    with pytest.raises(ValueError, match="https://"):
        _build_stack_in_mocks(
            base_output=_mock_base_output(
                cockpit_loki_url="http://logs.cockpit.fr-par.scw.cloud/loki/api/v1/push"
            )
        )


def test_get_dbt_stack_output_reads_stack_reference() -> None:
    expected: DbtStackOutput = {
        "env": "shared",
        "cluster_boundary": "prod",
        "namespace": "docia-dbt",
        "cronjob_name": "dbt-transform",
        "dbt_target": "prod",
        "dbt_schema": "dbt_prod",
        "image": _PINNED_DBT_IMAGE,
    }
    mocks = DocumentIAMocks(stack_outputs={"organization/dbt/shared": expected})

    async def _run() -> None:
        resolved = await resolve_output(get_dbt_stack_output("shared"))
        assert resolved == expected

    run_with_pulumi_mocks(mocks, _run, project="consumer", stack="shared")
