from __future__ import annotations

import base64
import json
from dataclasses import fields
from pathlib import Path
from typing import Any, cast

import pulumi
import pytest
import yaml

from base import BaseStackOutput
from cluster import ClusterStackSecrets
from cluster_addons import ClusterAddonsStackOutput
from data import DataStackOutput, DataStackSecrets
from evals import EvalsStackOutput, get_evals_stack_output
from evals.__main__ import build_evals_stack
from evals.config import (
    ALLOWED_PG_SSL_MODES,
    DEFAULT_CONSOLE_HOSTNAME,
    DEFAULT_DOCUMENT_IA_BASE_URL,
    DEFAULT_IMAGE_VERSION,
    DEFAULT_NAMESPACE_NAME,
    DEFAULT_PROCONNECT_METADATA_URL,
    DEFAULT_PROCONNECT_SCOPES,
    EvalsStackConfig,
    load_evals_config,
    resolve_evals_image,
    validate_evals_config,
    validate_fqdn,
    validate_https_url,
    validate_proconnect_cookie_secret,
    validate_rfc1918_host,
    validate_tcp_port,
)
from evals.ingress import (
    ANSSI_TLS_CIPHER_SUITES,
    EVALS_INGRESS_NAME,
    SECURITY_HEADERS_MIDDLEWARE_NAME,
    TLS_OPTION_NAME,
)
from evals.network_policies import PRIVATE_EGRESS_EXCEPT_CIDRS
from evals.secrets import (
    EVALS_SECRET_ALLOWED_KEYS,
    EVALS_SECRET_FORBIDDEN_KEYS,
    EVALS_SECRET_NAME,
    REGISTRY_PULL_SECRET_NAME,
    SENSITIVE_ENV_KEY_NAMES,
    build_dockerconfigjson,
    build_postgresql_url,
    compute_secret_checksum,
    validate_evals_secret_payload,
)
from evals.workloads import (
    EVALS_APP_NAME,
    EVALS_EMPTY_DIRS,
    EVALS_HEALTH_PATH,
    EVALS_PORT,
    EVALS_TERMINATION_GRACE_PERIOD_SECONDS,
    HARDENED_GID,
    HARDENED_UID,
    SECRET_CHECKSUM_ANNOTATION,
    build_non_secret_env_vars,
)
from infra_lib import (
    PSA_RESTRICTED_LABELS,
    STACK_DATA_KEY,
    STACK_SECRETS_KEY,
    InfraContext,
)
from network import NetworkStackSecrets
from pulumi_mocks import (
    DEFAULT_MOCK_PG_CA_CERT,
    DEFAULT_MOCK_REDIS_CA_CERT,
    DocumentIAMocks,
    get_exported_outputs,
    is_output_secret,
    resolve_output,
    run_with_pulumi_mocks,
)

_REPO_ROOT = Path(__file__).resolve().parent.parent
_PROJECT_ID = "11111111-2222-4333-8444-555555555555"
_SAMPLE_DIGEST = "sha256:" + "a1b2c3d4" * 8
_EVALS_YAML_SECRET_KEYS: frozenset[str] = frozenset(
    {
        "proconnect_client_id",
        "proconnect_client_secret",
        "proconnect_cookie_secret",
        "document_ia_api_key",
        "registry_pull_password",
    }
)
_EVALS_YAML_ALLOWED_NON_SECRET_KEYS: frozenset[str] = frozenset(
    {
        "cluster_env",
        "network_env",
        "data_env",
        "base_env",
        "namespace_name",
        "console_hostname",
        "document_ia_base_url",
        "enable_evals",
        "ingress_enabled",
        "image_version",
        "image_digest",
        "image",
        "pg_ssl_mode",
        "proconnect_metadata_url",
        "proconnect_scopes",
        "registry_pull_username",
    }
)


def _synthetic_secret(prefix: str, repeat: int = 4) -> str:
    return "-".join([prefix] * repeat)


def _synthetic_uri_reserved_token(label: str) -> str:
    """Assemble une valeur synthétique incluant les caractères réservés URI (`@:/#?`)."""
    return "".join((label, chr(64), "tok", chr(58), "val", chr(47), chr(35), chr(63), "1"))


def _evals_context(env: str = "shared") -> InfraContext:
    return InfraContext(
        env=env,
        stack_name="evals",
        project_id=_PROJECT_ID,
        region="fr-par",
        zone="fr-par-1",
    )


def _valid_evals_config(**overrides: Any) -> EvalsStackConfig:
    defaults: dict[str, Any] = {
        "proconnect_client_id": _synthetic_secret("mock-pc-cid", 2),
        "proconnect_client_secret": _synthetic_secret("mock-pc-csec", 3),
        "proconnect_cookie_secret": _synthetic_secret("mock-pc-cookie", 3),
        "document_ia_api_key": _synthetic_secret("mock-docia-key", 3),
        "registry_pull_password": _synthetic_secret("mock-reg-pull", 3),
        "cluster_env": "staging",
        "network_env": "staging",
        "data_env": "staging",
        "base_env": "shared",
        "namespace_name": DEFAULT_NAMESPACE_NAME,
        "image_version": DEFAULT_IMAGE_VERSION,
        "image_digest": None,
        "image": None,
        "registry_pull_username": "nologin",
        "enable_evals": False,
        "console_hostname": DEFAULT_CONSOLE_HOSTNAME,
        "ingress_enabled": True,
        "document_ia_base_url": DEFAULT_DOCUMENT_IA_BASE_URL,
        "pg_ssl_mode": "require",
        "proconnect_metadata_url": DEFAULT_PROCONNECT_METADATA_URL,
        "proconnect_scopes": DEFAULT_PROCONNECT_SCOPES,
    }
    defaults.update(overrides)
    return EvalsStackConfig(**defaults)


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
    base: dict[str, Any] = {"cockpit_loki_token": _synthetic_secret("mock-loki-tok", 2)}
    base.update(overrides)
    return cast(NetworkStackSecrets, base)


def _mock_data_output(env: str = "staging", **overrides: Any) -> DataStackOutput:
    base: dict[str, Any] = {
        "env": env,
        "network_boundary": env,
        "s3_bucket_name": f"documents-documentia-{env}",
        "s3_endpoint_url": "https://s3.fr-par.scw.cloud",
        "s3_region": "fr-par",
        "pg_main_instance_id": f"fr-par/pg-main-documentia-{env}-id",
        "pg_main_private_host": "172.16.4.10",
        "pg_main_port": 5432,
        "pg_main_db_name": "document_ia",
        "pg_main_api_user": f"docia_{env}_api",
        "pg_main_worker_user": f"docia_{env}_worker",
        "pg_main_evals_db_name": "document_ia_evals",
        "pg_main_evals_user": f"docia_{env}_evals",
        "redis_cluster_id": f"fr-par-1/redis-documentia-{env}-id",
        "redis_private_host": "172.16.4.20",
        "redis_port": 6379,
        "redis_tls_enabled": True,
        "analytics_db_private_host": "172.16.0.10",
        "analytics_db_port": 5432,
        "analytics_db_name": "docia_analytics",
        "analytics_db_schema": f"data_{env}",
        "analytics_db_user": f"docia_{env}_analytics",
    }
    base.update(overrides)
    return cast(DataStackOutput, base)


def _mock_data_secrets(env: str = "staging", **overrides: Any) -> DataStackSecrets:
    base: dict[str, Any] = {
        "s3_iam_application_id": "22222222-3333-4444-8555-666666666666",
        "s3_access_key": "SCW" + "0" * 17,
        "s3_secret_key": "33333333-4444-4555-8666-777777777777",
        "pg_main_api_password": _synthetic_secret("mock-pg-api", 2),
        "pg_main_worker_password": _synthetic_secret("mock-pg-worker", 2),
        "pg_main_evals_password": _synthetic_uri_reserved_token(f"evals-{env}"),
        "pg_ca_certificate": DEFAULT_MOCK_PG_CA_CERT,
        "redis_username": f"docia_{env}_redis",
        "redis_password": _synthetic_secret("mock-redis", 2),
        "redis_ca_cert": DEFAULT_MOCK_REDIS_CA_CERT,
    }
    base.update(overrides)
    return cast(DataStackSecrets, base)


def _mock_cluster_output(env: str = "staging", **overrides: Any) -> ClusterAddonsStackOutput:
    base: dict[str, Any] = {
        "env": env,
        "network_boundary": env,
        "cluster_id": f"fr-par/k8s-documentia-{env}-id",
        "cluster_name": f"k8s-documentia-{env}",
        "cluster_version": "1.37.2",
        "api_server_url": f"https://k8s-{env}.fr-par.scw.cloud:6443",
        "ingress_class_name": "traefik",
        "cert_manager_issuer_name": "letsencrypt-prod",
        "lb_public_ip": "198.51.100.42",
        "namespaces": [f"docia-{env}"],
    }
    base.update(overrides)
    return cast(ClusterAddonsStackOutput, base)


def _mock_cluster_secrets(**overrides: Any) -> ClusterStackSecrets:
    base: dict[str, Any] = {"kubeconfig": "apiVersion: v1\nkind: Config\nclusters: []\n"}
    base.update(overrides)
    return cast(ClusterStackSecrets, base)


# ===========================================================================
# 1. Validation des fichiers YAML (`Pulumi.yaml` & `Pulumi.shared.yaml`)
# ===========================================================================


def test_pulumi_yaml_matches_project_standards() -> None:
    raw = yaml.safe_load((_REPO_ROOT / "stacks/evals/Pulumi.yaml").read_text(encoding="utf-8"))
    assert raw["name"] == "evals"
    assert raw["runtime"]["name"] == "python"
    assert raw["runtime"]["options"]["toolchain"] == "uv"
    assert raw["runtime"]["options"]["virtualenv"] == "../../.venv"
    assert raw["runtime"]["options"]["typechecker"] == "pyright"


def test_pulumi_shared_yaml_has_expected_defaults_and_zero_plaintext_secrets() -> None:
    raw = yaml.safe_load(
        (_REPO_ROOT / "stacks/evals/Pulumi.shared.yaml").read_text(encoding="utf-8")
    )
    config_block = raw["config"]
    assert isinstance(config_block, dict)

    stripped: dict[str, Any] = {}
    for key, val in config_block.items():
        assert isinstance(key, str) and key.startswith("evals:"), f"Clé hors evals: {key!r}"
        short_key = key.removeprefix("evals:")
        if short_key in _EVALS_YAML_SECRET_KEYS:
            assert isinstance(val, dict) and set(val.keys()) == {"secure"}, (
                f"Secret en clair détecté dans Pulumi.shared.yaml pour {key}"
            )
            assert isinstance(val["secure"], str) and val["secure"].startswith("v1:")
        else:
            assert short_key in _EVALS_YAML_ALLOWED_NON_SECRET_KEYS, (
                f"Clé inconnue dans Pulumi.shared.yaml : {key}"
            )
            assert not isinstance(val, dict)
            stripped[short_key] = val

    assert stripped["cluster_env"] == "staging"
    assert stripped["network_env"] == "staging"
    assert stripped["data_env"] == "staging"
    assert stripped["base_env"] == "shared"
    assert stripped["console_hostname"] == "scw.console.document-ia.beta.gouv.fr"
    assert stripped["document_ia_base_url"] == "https://scw.staging.api.document-ia.beta.gouv.fr/"
    assert stripped["enable_evals"] == "false"
    assert stripped["ingress_enabled"] == "true"
    assert stripped["image_version"] == "staging-372ed6e"
    assert (
        stripped["image_digest"]
        == "sha256:6a3578aa6a4a87dd37097026ad96858df653b2b2ff75d5a0e360ab4aa9feec5a"
    )
    assert stripped["pg_ssl_mode"] == "require"
    assert (
        stripped["proconnect_metadata_url"]
        == "https://auth.agentconnect.gouv.fr/api/v2/.well-known/openid-configuration"
    )
    assert stripped["proconnect_scopes"] == "openid email profile"
    assert stripped["registry_pull_username"] == "nologin"


class _FakeConfig:
    """Stub minimal de `pulumi.Config` pour tester `load_evals_config` hors runtime."""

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


def test_load_evals_config_reads_defaults_and_required_secrets() -> None:
    fake_secrets = {
        "proconnect_client_id": _synthetic_secret("cfg-cid", 2),
        "proconnect_client_secret": _synthetic_secret("cfg-csec", 2),
        "proconnect_cookie_secret": _synthetic_secret("cfg-cookie", 4),
        "document_ia_api_key": _synthetic_secret("cfg-apikey", 2),
        "registry_pull_password": _synthetic_secret("cfg-regpwd", 2),
    }
    cfg = load_evals_config(cast(pulumi.Config, _FakeConfig({}, fake_secrets)))
    assert cfg.cluster_env == "staging"
    assert cfg.network_env == "staging"
    assert cfg.data_env == "staging"
    assert cfg.base_env == "shared"
    assert cfg.namespace_name == "docia-evals"
    assert cfg.image_version == "v1.1.1"
    assert cfg.image_digest is None
    assert cfg.image is None
    assert cfg.enable_evals is False
    assert cfg.ingress_enabled is True
    assert cfg.console_hostname == DEFAULT_CONSOLE_HOSTNAME
    assert cfg.document_ia_base_url == DEFAULT_DOCUMENT_IA_BASE_URL
    assert cfg.pg_ssl_mode == "require"
    assert cfg.proconnect_metadata_url == DEFAULT_PROCONNECT_METADATA_URL
    assert cfg.proconnect_scopes == DEFAULT_PROCONNECT_SCOPES
    assert cfg.registry_pull_username == "nologin"
    for secret_field, expected_val in fake_secrets.items():
        assert getattr(cfg, secret_field) == expected_val


def test_evals_stack_config_repr_hides_all_secrets() -> None:
    cfg = _valid_evals_config()
    rendered = repr(cfg)
    for field_info in fields(EvalsStackConfig):
        if field_info.name in _EVALS_YAML_SECRET_KEYS:
            assert field_info.repr is False
            assert str(getattr(cfg, field_info.name)) not in rendered


# ===========================================================================
# 2. Garde-fous plan-time fail-closed (`validate_evals_config` & helpers)
# ===========================================================================


@pytest.mark.parametrize("bad_env", ["staging", "sandbox", "prod", "dev"])
def test_validate_evals_config_rejects_non_shared_env(bad_env: str) -> None:
    with pytest.raises(ValueError, match="env='shared'"):
        validate_evals_config(_evals_context(env=bad_env), _valid_evals_config())


def test_validate_evals_config_rejects_mismatched_data_env_and_cluster_env() -> None:
    cfg = _valid_evals_config(cluster_env="staging", network_env="staging", data_env="prod")
    with pytest.raises(ValueError, match="data_env doit être égal à cluster_env"):
        validate_evals_config(_evals_context(), cfg)


@pytest.mark.parametrize(
    ("field_name", "bad_val"),
    [
        ("cluster_env", "shared"),
        ("network_env", "shared"),
        ("data_env", "shared"),
        ("base_env", "BAD_ENV"),
        ("cluster_env", ""),
        ("namespace_name", "Docia_Evals"),
        ("namespace_name", ""),
    ],
)
def test_validate_evals_config_rejects_invalid_slugs(field_name: str, bad_val: str) -> None:
    overrides: dict[str, Any] = {field_name: bad_val}
    if field_name == "cluster_env":
        overrides["data_env"] = bad_val
    with pytest.raises(ValueError):
        validate_evals_config(_evals_context(), _valid_evals_config(**overrides))


@pytest.mark.parametrize("bad_version", ["", "latest", "LATEST", "v1.0/bad", "v1 0"])
def test_validate_evals_config_rejects_bad_image_version(bad_version: str) -> None:
    with pytest.raises(ValueError, match="image_version"):
        validate_evals_config(_evals_context(), _valid_evals_config(image_version=bad_version))


@pytest.mark.parametrize(
    "bad_digest",
    [
        "",
        "sha256:" + "0" * 64,
        "sha256:short",
        "md5:" + "a" * 32,
        "SHA256:" + "a" * 64,
    ],
)
def test_validate_evals_config_rejects_bad_image_digest(bad_digest: str) -> None:
    with pytest.raises(ValueError, match="image_digest"):
        validate_evals_config(_evals_context(), _valid_evals_config(image_digest=bad_digest))


@pytest.mark.parametrize(
    "bad_image",
    [
        "",
        "rg.fr-par.scw.cloud/ns/document-ia-evals:latest",
        "rg.fr-par.scw.cloud/ns/document-ia-evals",
        "rg.fr-par.scw.cloud/ns/document-ia-evals@sha256:" + "0" * 64,
        "rg.fr-par.scw.cloud/ns/document-ia-evals:v1.0.0 with space",
    ],
)
def test_validate_evals_config_rejects_bad_image_override(bad_image: str) -> None:
    with pytest.raises(ValueError, match="image"):
        validate_evals_config(_evals_context(), _valid_evals_config(image=bad_image))


def test_resolve_evals_image_supports_tag_digest_and_override() -> None:
    reg = "rg.fr-par.scw.cloud/registry-documentia-shared"
    assert (
        resolve_evals_image(reg, "v1.1.1", None)
        == "rg.fr-par.scw.cloud/registry-documentia-shared/document-ia-evals:v1.1.1"
    )
    expected_pinned = (
        f"rg.fr-par.scw.cloud/registry-documentia-shared/document-ia-evals:v1.1.1@{_SAMPLE_DIGEST}"
    )
    assert resolve_evals_image(reg, "v1.1.1", None, image_digest=_SAMPLE_DIGEST) == expected_pinned
    override = f"rg.fr-par.scw.cloud/custom/document-ia-evals:v2.0.0@{_SAMPLE_DIGEST}"
    assert resolve_evals_image(reg, "v1.1.1", override) == override


@pytest.mark.parametrize("bad_ssl", ["disable", "allow", "prefer", "verify-ca", "verify-full", ""])
def test_validate_evals_config_enforces_pg_ssl_mode_require(bad_ssl: str) -> None:
    assert set(ALLOWED_PG_SSL_MODES) == {"require"}
    with pytest.raises(ValueError, match="pg_ssl_mode"):
        validate_evals_config(_evals_context(), _valid_evals_config(pg_ssl_mode=bad_ssl))


@pytest.mark.parametrize(
    "bad_host",
    [
        "",
        "localhost",
        "console.example.com",
        "console.local",
        "singlelabel",
        "bad_host.beta.gouv.fr",
        "https://console.document-ia.beta.gouv.fr",
    ],
)
def test_validate_evals_config_rejects_invalid_console_hostname(bad_host: str) -> None:
    with pytest.raises(ValueError, match="console_hostname"):
        validate_evals_config(_evals_context(), _valid_evals_config(console_hostname=bad_host))


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "http://scw.staging.api.document-ia.beta.gouv.fr/",
        "https://user:pass@scw.staging.api.document-ia.beta.gouv.fr/",
        "https://10.0.0.1/api",
        "https://172.16.4.10/api",
        "https://example.com/api",
        "https://localhost/api",
    ],
)
def test_validate_https_url_rejects_unsafe_urls(bad_url: str) -> None:
    with pytest.raises(ValueError):
        validate_https_url(bad_url, "document_ia_base_url")


@pytest.mark.parametrize("bad_scopes", ["", "   ", "email profile"])
def test_validate_evals_config_rejects_invalid_proconnect_scopes(bad_scopes: str) -> None:
    with pytest.raises(ValueError, match="proconnect_scopes"):
        validate_evals_config(_evals_context(), _valid_evals_config(proconnect_scopes=bad_scopes))


def test_validate_proconnect_cookie_secret_enforces_min_length_without_leaking() -> None:
    short_secret = "too-short-secret-value-123"
    with pytest.raises(ValueError, match="longueur minimale de 32") as exc_info:
        validate_proconnect_cookie_secret(short_secret)
    assert short_secret not in str(exc_info.value)


def test_validate_rfc1918_host_and_tcp_port() -> None:
    assert validate_rfc1918_host("172.16.4.10", "pg") == "172.16.4.10"
    with pytest.raises(ValueError, match="RFC 1918"):
        validate_rfc1918_host("198.51.100.10", "pg")
    assert validate_tcp_port(5432, "pg") == 5432
    assert validate_tcp_port(5432.0, "pg") == 5432
    with pytest.raises(ValueError, match="Port TCP"):
        validate_tcp_port(True, "pg")
    with pytest.raises(ValueError, match="Port TCP"):
        validate_tcp_port(70000, "pg")


def test_validate_fqdn_normalizes_case_and_trailing_dot() -> None:
    assert validate_fqdn("SCW.Console.Document-IA.Beta.Gouv.FR.", "host") == (
        "scw.console.document-ia.beta.gouv.fr"
    )


# ===========================================================================
# 3. Matrice de secrets & utilitaires (`stacks/evals/secrets.py`)
# ===========================================================================


def test_secret_matrices_are_strictly_disjoint() -> None:
    assert EVALS_SECRET_ALLOWED_KEYS.isdisjoint(EVALS_SECRET_FORBIDDEN_KEYS)
    assert set(EVALS_SECRET_ALLOWED_KEYS) == {
        "POSTGRESQL_URL",
        "PROCONNECT_CLIENT_ID",
        "PROCONNECT_CLIENT_SECRET",
        "PROCONNECT_COOKIE_SECRET",
        "DOCUMENT_IA_API_KEY",
        "LOKI_BEARER_TOKEN",
    }
    assert SENSITIVE_ENV_KEY_NAMES == (EVALS_SECRET_ALLOWED_KEYS | EVALS_SECRET_FORBIDDEN_KEYS)


def test_validate_evals_secret_payload_rejects_forbidden_unexpected_missing_and_empty() -> None:
    valid_payload = {k: f"mock-val-{k.lower()}" for k in EVALS_SECRET_ALLOWED_KEYS}
    assert validate_evals_secret_payload(valid_payload) == valid_payload

    for forbidden in sorted(EVALS_SECRET_FORBIDDEN_KEYS):
        bad = dict(valid_payload)
        bad[forbidden] = "should-fail"
        with pytest.raises(ValueError, match="clés interdites"):
            validate_evals_secret_payload(bad)

    with pytest.raises(ValueError, match="clés non autorisées"):
        validate_evals_secret_payload({**valid_payload, "UNKNOWN_EXTRA_KEY": "x"})

    missing = dict(valid_payload)
    missing.pop("DOCUMENT_IA_API_KEY")
    with pytest.raises(ValueError, match="clés manquantes"):
        validate_evals_secret_payload(missing)

    empty = dict(valid_payload)
    empty["LOKI_BEARER_TOKEN"] = "   "
    with pytest.raises(ValueError, match="valeur masquée"):
        validate_evals_secret_payload(empty)


def test_build_postgresql_url_percent_encodes_and_appends_sslmode() -> None:
    sample_token = _synthetic_uri_reserved_token("unit")
    url = build_postgresql_url(
        user="docia_staging_evals",
        password=sample_token,
        host="172.16.4.10",
        port=5432,
        database="document_ia_evals",
        ssl_mode="require",
    )
    expected = (
        "postgresql://docia_staging_evals:unit%40tok%3Aval%2F%23%3F1"
        "@172.16.4.10:5432/document_ia_evals?sslmode=require"
    )
    assert url == expected


def test_compute_secret_checksum_is_deterministic_and_sensitive_to_changes() -> None:
    payload = {k: f"val-{k}" for k in EVALS_SECRET_ALLOWED_KEYS}
    c1 = compute_secret_checksum(payload)
    c2 = compute_secret_checksum(dict(reversed(list(payload.items()))))
    assert c1 == c2
    assert len(c1) == 64

    mutated = dict(payload)
    mutated["LOKI_BEARER_TOKEN"] = "val-rotated"
    assert compute_secret_checksum(mutated) != c1


def test_build_dockerconfigjson_structure_and_validation() -> None:
    raw = build_dockerconfigjson(
        registry_endpoint="rg.fr-par.scw.cloud/registry-documentia-shared",
        username="nologin",
        password="mock-pull-password",
    )
    doc = json.loads(raw)
    entry = doc["auths"]["rg.fr-par.scw.cloud"]
    assert entry["username"] == "nologin"
    assert entry["password"] == "mock-pull-password"
    assert base64.b64decode(entry["auth"]).decode("utf-8") == "nologin:mock-pull-password"

    with pytest.raises(ValueError, match="registry_endpoint"):
        build_dockerconfigjson(
            registry_endpoint="https://rg.fr-par.scw.cloud/ns",
            username="nologin",
            password="pwd",
        )


def test_build_non_secret_env_vars_blocks_any_sensitive_key() -> None:
    for sensitive in sorted(SENSITIVE_ENV_KEY_NAMES):
        with pytest.raises(ValueError, match="clés sensibles"):
            build_non_secret_env_vars({"APP_ENV": "shared", sensitive: "leak"})


# ===========================================================================
# 4. Déploiement nominal (`build_evals_stack` — ingress_enabled=True)
# ===========================================================================


def test_build_evals_stack_nominal_resources_hardening_netpols_and_ingress() -> None:
    mocks = DocumentIAMocks()
    cfg = _valid_evals_config(image_digest=_SAMPLE_DIGEST)

    async def _run() -> None:
        resources = build_evals_stack(
            _evals_context(),
            cfg,
            base_output=pulumi.Output.from_input(_mock_base_output()),
            network_secrets=pulumi.Output.from_input(_mock_network_secrets()),
            data_output=pulumi.Output.from_input(_mock_data_output()),
            data_secrets=pulumi.Output.from_input(_mock_data_secrets()),
            cluster_output=pulumi.Output.from_input(_mock_cluster_output()),
            cluster_secrets=pulumi.Output.from_input(_mock_cluster_secrets()),
        )

        # Résolution des outputs clés
        data_out = await resolve_output(pulumi.Output.from_input(resources["stack_data"]))
        await resolve_output(resources["workloads"].deployment.id)
        await resolve_output(resources["workloads"].service.id)
        assert resources["ingress"] is not None
        await resolve_output(resources["ingress"].ingress.id)
        checksum = await resolve_output(resources["secrets"].evals_secret_checksum)
        assert await is_output_secret(resources["secrets"].evals_secret_checksum) is False
        assert len(checksum) == 64

        # 1. Namespace dédié `docia-evals`
        ns_list = mocks.resources_by_type("kubernetes:core/v1:Namespace")
        assert len(ns_list) == 1
        assert ns_list[0].inputs["metadata"]["name"] == "docia-evals"
        ns_labels = ns_list[0].inputs["metadata"]["labels"]
        for psa_key, psa_val in PSA_RESTRICTED_LABELS.items():
            assert ns_labels[psa_key] == psa_val

        # 2. Secrets K8s (`docia-evals-secret` + `docia-registry-pull-secret`)
        k8s_secrets = {
            r.inputs["metadata"]["name"]: r
            for r in mocks.resources_by_type("kubernetes:core/v1:Secret")
        }
        assert set(k8s_secrets) == {EVALS_SECRET_NAME, REGISTRY_PULL_SECRET_NAME}

        evals_sec = k8s_secrets[EVALS_SECRET_NAME]
        assert evals_sec.inputs["metadata"]["namespace"] == "docia-evals"
        assert evals_sec.inputs["type"] == "Opaque"
        evals_sec_data = _unwrap_pulumi_secret_map(evals_sec.inputs["stringData"])
        assert set(evals_sec_data.keys()) == set(EVALS_SECRET_ALLOWED_KEYS)
        assert set(evals_sec_data.keys()).isdisjoint(EVALS_SECRET_FORBIDDEN_KEYS)
        assert evals_sec_data["POSTGRESQL_URL"] == (
            "postgresql://docia_staging_evals:evals-staging%40tok%3Aval%2F%23%3F1"
            "@172.16.4.10:5432/document_ia_evals?sslmode=require"
        )

        pull_sec = k8s_secrets[REGISTRY_PULL_SECRET_NAME]
        assert pull_sec.inputs["type"] == "kubernetes.io/dockerconfigjson"
        pull_sec_data = _unwrap_pulumi_secret_map(pull_sec.inputs["stringData"])
        assert ".dockerconfigjson" in pull_sec_data

        # 3. 4 NetworkPolicies Cilium / K8s
        netpols = {
            r.inputs["metadata"]["name"]: r
            for r in mocks.resources_by_type("kubernetes:networking.k8s.io/v1:NetworkPolicy")
        }
        assert set(netpols) == {
            "default-deny-all",
            "allow-coredns-egress",
            "allow-cert-manager-http01-solver",
            "netpol-document-ia-evals",
        }
        assert netpols["default-deny-all"].inputs["spec"]["policyTypes"] == ["Ingress", "Egress"]

        evals_np_spec = netpols["netpol-document-ia-evals"].inputs["spec"]
        assert evals_np_spec["podSelector"]["matchLabels"] == {
            "app.kubernetes.io/name": EVALS_APP_NAME
        }
        # Ingress : Traefik -> :8501 uniquement
        assert len(evals_np_spec["ingress"]) == 1
        assert evals_np_spec["ingress"][0]["ports"] == [{"protocol": "TCP", "port": 8501}]
        ingress_peer = evals_np_spec["ingress"][0]["from"][0]
        assert ingress_peer["namespaceSelector"]["matchLabels"] == {
            "kubernetes.io/metadata.name": "traefik"
        }
        assert ingress_peer["podSelector"]["matchLabels"] == {"app.kubernetes.io/name": "traefik"}

        # Egress : PG Main /32:5432 + Public :443 (zéro Redis :6379, zéro PG Analytics)
        assert len(evals_np_spec["egress"]) == 2
        pg_egress, https_egress = evals_np_spec["egress"]
        assert pg_egress["to"] == [{"ipBlock": {"cidr": "172.16.4.10/32"}}]
        assert pg_egress["ports"] == [{"protocol": "TCP", "port": 5432}]
        assert https_egress["to"] == [
            {
                "ipBlock": {
                    "cidr": "0.0.0.0/0",
                    "except": list(PRIVATE_EGRESS_EXCEPT_CIDRS),
                }
            }
        ]
        assert https_egress["ports"] == [{"protocol": "TCP", "port": 443}]

        # 4. Deployment `document-ia-evals` durci
        deployments = mocks.resources_by_type("kubernetes:apps/v1:Deployment")
        assert len(deployments) == 1
        dep_spec = deployments[0].inputs["spec"]
        assert deployments[0].inputs["metadata"]["name"] == EVALS_APP_NAME
        assert deployments[0].inputs["metadata"]["namespace"] == "docia-evals"
        assert dep_spec["replicas"] == 1
        assert dep_spec["strategy"] == {"type": "Recreate"}

        pod_meta = dep_spec["template"]["metadata"]
        assert pod_meta["annotations"][SECRET_CHECKSUM_ANNOTATION] == checksum

        pod_spec = dep_spec["template"]["spec"]
        assert pod_spec["automountServiceAccountToken"] is False
        assert pod_spec["terminationGracePeriodSeconds"] == EVALS_TERMINATION_GRACE_PERIOD_SECONDS
        assert pod_spec["nodeSelector"] == {"workload": "api-system"}
        assert pod_spec["imagePullSecrets"] == [{"name": REGISTRY_PULL_SECRET_NAME}]
        assert pod_spec["securityContext"] == {
            "runAsNonRoot": True,
            "runAsUser": HARDENED_UID,
            "runAsGroup": HARDENED_GID,
            "fsGroup": HARDENED_GID,
            "seccompProfile": {"type": "RuntimeDefault"},
        }

        container = pod_spec["containers"][0]
        assert container["name"] == EVALS_APP_NAME
        assert container["image"] == (
            f"rg.fr-par.scw.cloud/registry-documentia-shared/document-ia-evals:v1.1.1@{_SAMPLE_DIGEST}"
        )
        assert container["securityContext"] == {
            "allowPrivilegeEscalation": False,
            "readOnlyRootFilesystem": True,
            "capabilities": {"drop": ["ALL"]},
        }
        assert container["envFrom"] == [{"secretRef": {"name": EVALS_SECRET_NAME}}]

        env_dict = {item["name"]: item["value"] for item in container["env"]}
        assert set(env_dict.keys()).isdisjoint(SENSITIVE_ENV_KEY_NAMES)
        assert env_dict == {
            "APP_ENV": "shared",
            "PORT": "8501",
            "ENABLE_EVALS": "false",
            "CONTAINER": "true",
            "AUTH_BYPASS_LOCAL": "false",
            "POSTGRES_SSL_MODE": "require",
            "DOCUMENT_IA_BASE_URL": DEFAULT_DOCUMENT_IA_BASE_URL,
            "PROCONNECT_METADATA_URL": DEFAULT_PROCONNECT_METADATA_URL,
            "PROCONNECT_REDIRECT_URI": f"https://{DEFAULT_CONSOLE_HOSTNAME}/oauth2callback",
            "PROCONNECT_POST_LOGOUT_REDIRECT_URI": f"https://{DEFAULT_CONSOLE_HOSTNAME}/",
            "PROCONNECT_SCOPES": DEFAULT_PROCONNECT_SCOPES,
            "STREAMLIT_SERVER_ENABLE_STATIC_SERVING": "true",
            "STREAMLIT_BROWSER_GATHER_USAGE_STATS": "false",
            "LOKI_URL": "https://logs.cockpit.fr-par.scw.cloud/loki/api/v1/push",
            "LOKI_LOGGING_ENABLED": "true",
            "LOKI_SERVICE_NAME": EVALS_APP_NAME,
        }

        assert container["resources"] == {
            "requests": {"cpu": "100m", "memory": "256Mi"},
            "limits": {"cpu": "1000m", "memory": "1Gi"},
        }

        # Probes HTTP /_stcore/health :8501
        for probe_key in ("startupProbe", "readinessProbe", "livenessProbe"):
            assert container[probe_key]["httpGet"] == {
                "path": EVALS_HEALTH_PATH,
                "port": EVALS_PORT,
            }

        # 5 emptyDir bornés (`streamlit-config` monté en tmpfs RAM via `medium="Memory"`)
        vols = {v["name"]: v["emptyDir"]["sizeLimit"] for v in pod_spec["volumes"]}
        vol_mediums = {v["name"]: v["emptyDir"].get("medium") for v in pod_spec["volumes"]}
        mounts = {m["name"]: m["mountPath"] for m in container["volumeMounts"]}
        assert vols == {name: size for name, _, size, _ in EVALS_EMPTY_DIRS}
        assert vol_mediums == {name: medium for name, _, _, medium in EVALS_EMPTY_DIRS}
        assert vol_mediums["streamlit-config"] == "Memory"
        assert all(vol_mediums[name] is None for name in vol_mediums if name != "streamlit-config")
        assert mounts == {name: path for name, path, _, _ in EVALS_EMPTY_DIRS}

        # 5. Service ClusterIP :8501
        services = mocks.resources_by_type("kubernetes:core/v1:Service")
        assert len(services) == 1
        assert services[0].inputs["metadata"]["name"] == EVALS_APP_NAME
        assert services[0].inputs["spec"]["type"] == "ClusterIP"
        assert services[0].inputs["spec"]["ports"] == [
            {"name": "http", "protocol": "TCP", "port": 8501, "targetPort": 8501}
        ]

        # 6. Traefik TLSOption ANSSI + Middleware SAMEORIGIN + Ingress HTTPS
        tls_opts = mocks.resources_by_type("kubernetes:traefik.io/v1alpha1:TLSOption")
        assert len(tls_opts) == 1
        assert tls_opts[0].inputs["metadata"]["name"] == TLS_OPTION_NAME
        assert tls_opts[0].inputs["spec"]["minVersion"] == "VersionTLS12"
        assert tls_opts[0].inputs["spec"]["sniStrict"] is True
        assert tls_opts[0].inputs["spec"]["cipherSuites"] == list(ANSSI_TLS_CIPHER_SUITES)

        mws = mocks.resources_by_type("kubernetes:traefik.io/v1alpha1:Middleware")
        assert len(mws) == 1
        assert mws[0].inputs["metadata"]["name"] == SECURITY_HEADERS_MIDDLEWARE_NAME
        headers = mws[0].inputs["spec"]["headers"]
        assert headers["stsSeconds"] == 31536000
        assert headers["stsIncludeSubdomains"] is True
        assert headers["forceSTSHeader"] is True
        assert headers["contentTypeNosniff"] is True
        assert headers["customFrameOptionsValue"] == "SAMEORIGIN"
        assert "frameDeny" not in headers
        assert headers["contentSecurityPolicy"] == "frame-ancestors 'self'"
        assert headers["permissionsPolicy"] == "camera=(), microphone=(), geolocation=()"
        assert headers["referrerPolicy"] == "strict-origin-when-cross-origin"

        ingresses = mocks.resources_by_type("kubernetes:networking.k8s.io/v1:Ingress")
        assert len(ingresses) == 1
        ing = ingresses[0].inputs
        assert ing["metadata"]["name"] == EVALS_INGRESS_NAME
        assert ing["metadata"]["annotations"] == {
            "cert-manager.io/cluster-issuer": "letsencrypt-prod",
            "traefik.ingress.kubernetes.io/router.entrypoints": "websecure",
            "traefik.ingress.kubernetes.io/router.tls": "true",
            "traefik.ingress.kubernetes.io/router.tls.options": (
                f"docia-evals-{TLS_OPTION_NAME}@kubernetescrd"
            ),
            "traefik.ingress.kubernetes.io/router.middlewares": (
                f"docia-evals-{SECURITY_HEADERS_MIDDLEWARE_NAME}@kubernetescrd"
            ),
        }
        assert ing["spec"]["ingressClassName"] == "traefik"
        assert ing["spec"]["tls"] == [
            {"hosts": [DEFAULT_CONSOLE_HOSTNAME], "secretName": "docia-shared-evals-tls"}
        ]
        assert ing["spec"]["rules"][0]["host"] == DEFAULT_CONSOLE_HOSTNAME
        backend_svc = ing["spec"]["rules"][0]["http"]["paths"][0]["backend"]["service"]
        assert backend_svc == {"name": EVALS_APP_NAME, "port": {"number": EVALS_PORT}}

        # 7. Contrat `EvalsStackOutput` (zéro `stack_secrets` exporté)
        assert set(data_out.keys()) == set(EvalsStackOutput.__annotations__)
        assert data_out == {
            "env": "shared",
            "cluster_boundary": "staging",
            "data_env": "staging",
            "namespace": "docia-evals",
            "console_url": f"https://{DEFAULT_CONSOLE_HOSTNAME}",
            "image": (
                f"rg.fr-par.scw.cloud/registry-documentia-shared/document-ia-evals:v1.1.1@{_SAMPLE_DIGEST}"
            ),
            "db_name": "document_ia_evals",
            "db_user": "docia_staging_evals",
            "enable_evals": False,
        }

        exported = get_exported_outputs()
        assert STACK_DATA_KEY in exported
        assert STACK_SECRETS_KEY not in exported
        assert await is_output_secret(pulumi.Output.from_input(exported[STACK_DATA_KEY])) is False

    run_with_pulumi_mocks(mocks, _run, project="evals", stack="shared")


def test_build_evals_stack_ingress_disabled_and_enable_evals_true() -> None:
    mocks = DocumentIAMocks()
    cfg = _valid_evals_config(ingress_enabled=False, enable_evals=True)

    async def _run() -> None:
        resources = build_evals_stack(
            _evals_context(),
            cfg,
            base_output=pulumi.Output.from_input(_mock_base_output()),
            network_secrets=pulumi.Output.from_input(_mock_network_secrets()),
            data_output=pulumi.Output.from_input(_mock_data_output()),
            data_secrets=pulumi.Output.from_input(_mock_data_secrets()),
            cluster_output=pulumi.Output.from_input(_mock_cluster_output()),
            cluster_secrets=pulumi.Output.from_input(_mock_cluster_secrets()),
        )
        data_out = await resolve_output(pulumi.Output.from_input(resources["stack_data"]))
        await resolve_output(resources["workloads"].deployment.id)

        assert resources["ingress"] is None
        assert resources["network_policies"].cert_manager_http01 is None
        assert mocks.resources_by_type("kubernetes:networking.k8s.io/v1:Ingress") == []
        assert mocks.resources_by_type("kubernetes:traefik.io/v1alpha1:TLSOption") == []
        assert mocks.resources_by_type("kubernetes:traefik.io/v1alpha1:Middleware") == []

        netpol_names = {
            r.inputs["metadata"]["name"]
            for r in mocks.resources_by_type("kubernetes:networking.k8s.io/v1:NetworkPolicy")
        }
        assert "allow-cert-manager-http01-solver" not in netpol_names

        dep = mocks.resources_by_type("kubernetes:apps/v1:Deployment")[0]
        env_dict = {
            item["name"]: item["value"]
            for item in dep.inputs["spec"]["template"]["spec"]["containers"][0]["env"]
        }
        assert env_dict["ENABLE_EVALS"] == "true"

        assert data_out["console_url"] is None
        assert data_out["enable_evals"] is True

    run_with_pulumi_mocks(mocks, _run, project="evals", stack="shared")


def test_get_evals_stack_output_helper() -> None:
    mock_out: EvalsStackOutput = {
        "env": "shared",
        "cluster_boundary": "staging",
        "data_env": "staging",
        "namespace": "docia-evals",
        "console_url": f"https://{DEFAULT_CONSOLE_HOSTNAME}",
        "image": "rg.fr-par.scw.cloud/registry-documentia-shared/document-ia-evals:v1.1.1",
        "db_name": "document_ia_evals",
        "db_user": "docia_staging_evals",
        "enable_evals": False,
    }
    mocks = DocumentIAMocks(stack_outputs={"organization/evals/shared": mock_out})

    async def _run() -> None:
        out = await resolve_output(get_evals_stack_output())
        assert out == mock_out

    run_with_pulumi_mocks(mocks, _run, project="apps", stack="staging")
