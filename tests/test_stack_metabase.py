from __future__ import annotations

import base64
import html
import json
import os
import re
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any, cast
from urllib.parse import parse_qs, urlparse

import pulumi
import pytest
import yaml

from base import BaseStackOutput
from cluster import ClusterStackSecrets
from cluster_addons import ClusterAddonsStackOutput
from infra_lib import CILIUM_API_VERSION, STACK_DATA_KEY, STACK_SECRETS_KEY, InfraContext
from metabase import MetabaseStackOutput, get_metabase_stack_output
from metabase.__main__ import build_metabase_stack
from metabase.config import (
    DEFAULT_CLUSTER_ENV,
    DEFAULT_METABASE_HOSTNAME,
    DEFAULT_METABASE_VERSION,
    DEFAULT_NAMESPACE_NAME,
    DEFAULT_NETWORK_ENV,
    DEFAULT_OAUTH2_PROXY_VERSION,
    DEFAULT_PROCONNECT_ISSUER_URL,
    DEFAULT_PROCONNECT_SCOPES,
    PLACEHOLDER_IMAGE_DIGEST,
    MetabaseStackConfig,
    load_metabase_config,
    resolve_metabase_image,
    resolve_oauth2_proxy_image,
    validate_fqdn,
    validate_https_url,
    validate_metabase_config,
    validate_oauth2_proxy_cookie_secret,
    validate_proconnect_email_domains,
    validate_rfc1918_host,
    validate_tcp_port,
)
from metabase.ingress import (
    ANSSI_TLS_CIPHER_SUITES,
    METABASE_INGRESS_NAME,
    METABASE_OAUTH2_INGRESS_NAME,
    METABASE_PUBLIC_INGRESS_NAME,
    METABASE_PUBLIC_PATHS,
    OAUTH2_FORWARDAUTH_MIDDLEWARE_NAME,
    SECURITY_HEADERS_MIDDLEWARE_NAME,
    STRIP_AUTH_HEADERS_MIDDLEWARE_NAME,
    TLS_OPTION_NAME,
)
from metabase.network_policies import OAUTH2_PROXY_EGRESS_CNP_NAME
from metabase.secrets import (
    METABASE_SECRET_ALLOWED_KEYS,
    METABASE_SECRET_FORBIDDEN_KEYS,
    METABASE_SECRET_NAME,
    OAUTH2_PROXY_SECRET_ALLOWED_KEYS,
    OAUTH2_PROXY_SECRET_FORBIDDEN_KEYS,
    OAUTH2_PROXY_SECRET_NAME,
    REGISTRY_PULL_SECRET_NAME,
    build_dockerconfigjson,
    build_oauth2_proxy_footer,
    compute_secret_checksum,
    validate_metabase_secret_payload,
    validate_oauth2_proxy_secret_payload,
)
from metabase.workloads import (
    HARDENED_GID,
    HARDENED_UID,
    METABASE_APP_NAME,
    METABASE_HEALTH_PATH,
    METABASE_PORT,
    OAUTH2_PROXY_APP_NAME,
    OAUTH2_PROXY_HEALTH_PATH,
    OAUTH2_PROXY_PORT,
    SECRET_CHECKSUM_ANNOTATION,
    build_non_secret_env_vars,
)
from postgres_analytics import PostgresAnalyticsStackOutput, PostgresAnalyticsStackSecrets
from pulumi_mocks import (
    DEFAULT_MOCK_PG_CA_CERT,
    DocumentIAMocks,
    get_exported_outputs,
    resolve_output,
    run_with_pulumi_mocks,
)

_REPO_ROOT = Path(__file__).resolve().parent.parent
_PROJECT_ID = "11111111-2222-4333-8444-555555555555"
_MB_DIGEST = "sha256:a01f885103e59a752633b2f043b60db9f82add8735d607e9c4eb6c2372f3e2f0"
_O2P_DIGEST = "sha256:2222222222222222222222222222222222222222222222222222222222222222"
_RAW_32B_COOKIE_SECRET = "a" * 32
_B64URL_32B_COOKIE_SECRET = base64.urlsafe_b64encode(b"A" * 32).decode("ascii")


def _metabase_ctx(env: str = "shared") -> InfraContext:
    return InfraContext(
        env=env,
        stack_name="metabase",
        project_id=_PROJECT_ID,
        region="fr-par",
        zone="fr-par-1",
    )


def _valid_cfg(**overrides: Any) -> MetabaseStackConfig:
    kwargs: dict[str, Any] = {
        "proconnect_client_id": "mock-proconnect-client-id",
        "proconnect_client_secret": "mock-proconnect-client-secret",
        "oauth2_proxy_cookie_secret": _B64URL_32B_COOKIE_SECRET,
        "registry_pull_password": "mock-registry-pull-password",
        "metabase_image_digest": _MB_DIGEST,
        "oauth2_proxy_image_digest": _O2P_DIGEST,
    }
    kwargs.update(overrides)
    return MetabaseStackConfig(**kwargs)


def _mock_base_output(**overrides: Any) -> BaseStackOutput:
    base: dict[str, Any] = {
        "vpc_id": "fr-par/vpc-documentia-shared-id",
        "vpc_name": "vpc-documentia-shared",
        "cockpit_loki_url": "https://logs.cockpit.fr-par.scw.cloud/loki/api/v1/push",
        "cockpit_metrics_url": "https://metrics.cockpit.fr-par.scw.cloud/api/v1/push",
        "registry_namespace_id": "fr-par/registry-documentia-shared-id",
        "registry_endpoint": "rg.fr-par.scw.cloud/registry-documentia-shared",
        "boundary_subnet_cidrs": {
            "staging": "172.16.4.0/22",
            "sandbox": "172.16.8.0/22",
            "prod": "172.16.12.0/22",
        },
        "region": "fr-par",
    }
    base.update(overrides)
    return cast(BaseStackOutput, base)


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
        "metabase_db_password": "mock-metabase-db-password",
        "dbt_db_password": "mock-dbt-password",
        "env_db_passwords": {
            "staging": "mock-analytics-staging",
            "sandbox": "mock-analytics-sandbox",
            "prod": "mock-analytics-prod",
        },
        "pg_ca_certificate": DEFAULT_MOCK_PG_CA_CERT,
    }
    base.update(overrides)
    return cast(PostgresAnalyticsStackSecrets, base)


def _mock_cluster_output(**overrides: Any) -> ClusterAddonsStackOutput:
    base: dict[str, Any] = {
        "env": "prod",
        "cluster_id": "fr-par/k8s-documentia-prod-id",
        "cluster_name": "k8s-documentia-prod",
        "kubernetes_version": "1.37",
        "namespaces": ["docia-prod"],
        "api_system_pool_id": "fr-par/pool-api-system-prod-id",
        "workers_pool_id": "fr-par/pool-workers-prod-id",
        "ingress_class_name": "traefik",
        "cert_manager_issuer_name": "letsencrypt-prod",
        "keda_namespace": "keda",
        "arc_runner_scale_set_name": "docia-arc-prod",
        "lb_public_ip": "203.0.113.20",
    }
    base.update(overrides)
    return cast(ClusterAddonsStackOutput, base)


def _mock_cluster_secrets(**overrides: Any) -> ClusterStackSecrets:
    base: dict[str, Any] = {"kubeconfig": "apiVersion: v1\nkind: Config\nclusters: []\n"}
    base.update(overrides)
    return cast(ClusterStackSecrets, base)


def _write_executable(path: Path, content: str) -> None:
    path.write_text(content, encoding="utf-8")
    path.chmod(0o755)


# ===========================================================================
# 1. Fichiers Pulumi.yaml & Pulumi.shared.yaml
# ===========================================================================


def test_metabase_pulumi_yaml_and_shared_config(monkeypatch: pytest.MonkeyPatch) -> None:
    pulumi_yaml = yaml.safe_load(
        (_REPO_ROOT / "stacks" / "metabase" / "Pulumi.yaml").read_text(encoding="utf-8")
    )
    assert pulumi_yaml["name"] == "metabase"
    assert pulumi_yaml["runtime"]["name"] == "python"
    assert pulumi_yaml["runtime"]["options"]["toolchain"] == "uv"
    assert pulumi_yaml["runtime"]["options"]["typechecker"] == "pyright"

    shared_yaml = yaml.safe_load(
        (_REPO_ROOT / "stacks" / "metabase" / "Pulumi.shared.yaml").read_text(encoding="utf-8")
    )
    cfg_map = shared_yaml["config"]
    assert cfg_map["metabase:cluster_env"] == "prod"
    assert cfg_map["metabase:network_env"] == "prod"
    assert cfg_map["metabase:base_env"] == "shared"
    assert cfg_map["metabase:postgres_analytics_env"] == "shared"
    assert cfg_map["metabase:metabase_hostname"] == "metabase.document-ia.beta.gouv.fr"
    assert cfg_map["metabase:metabase_version"] == "v0.65.7"
    assert cfg_map["metabase:metabase_image_digest"] == _MB_DIGEST
    assert cfg_map["metabase:oauth2_proxy_version"] == "v7.15.5"
    o2p_digest = cfg_map["metabase:oauth2_proxy_image_digest"]
    assert o2p_digest != PLACEHOLDER_IMAGE_DIGEST
    assert re.fullmatch(r"^sha256:[0-9a-f]{64}$", o2p_digest) is not None
    assert o2p_digest == "sha256:0d989b27d90d5e527fb2b045d864c4001c3104bdd763b3211b7e9ba2110380ea"
    assert cfg_map["metabase:proconnect_issuer_url"] == "https://auth.agentconnect.gouv.fr/api/v2"
    assert cfg_map["metabase:proconnect_scopes"] == "openid email profile"
    assert cfg_map["metabase:proconnect_email_domains"] == [
        "beta.gouv.fr",
        "ext.beta.gouv.fr",
        "numerique.gouv.fr",
    ]
    assert cfg_map["metabase:public_dashboards_enabled"] == "true"

    # Les 4 secrets doivent être présents et strictement chiffrés (zéro secret en clair)
    secret_keys = (
        "metabase:proconnect_client_id",
        "metabase:proconnect_client_secret",
        "metabase:oauth2_proxy_cookie_secret",
        "metabase:registry_pull_password",
    )
    for secret_key in secret_keys:
        assert secret_key in cfg_map, f"Secret manquant dans Pulumi.shared.yaml : {secret_key}"
        val = cfg_map[secret_key]
        assert isinstance(val, dict) and set(val.keys()) == {"secure"}, (
            f"Secret en clair détecté dans Pulumi.shared.yaml pour {secret_key}"
        )
        assert isinstance(val["secure"], str) and val["secure"].startswith("v1:")

    # Charger avec des secrets injectés via PULUMI_CONFIG -> doit passer la validation complète
    injected = {k: (v if isinstance(v, str) else json.dumps(v)) for k, v in cfg_map.items()}
    injected["metabase:proconnect_client_id"] = "cid"
    injected["metabase:proconnect_client_secret"] = "csec"
    injected["metabase:oauth2_proxy_cookie_secret"] = _B64URL_32B_COOKIE_SECRET
    injected["metabase:registry_pull_password"] = "rpass"
    monkeypatch.setenv("PULUMI_CONFIG", json.dumps(injected))

    expected_domains = ("beta.gouv.fr", "ext.beta.gouv.fr", "numerique.gouv.fr")

    def _check() -> None:
        loaded = load_metabase_config(pulumi.Config("metabase"))
        assert loaded.cluster_env == DEFAULT_CLUSTER_ENV
        assert loaded.network_env == DEFAULT_NETWORK_ENV
        assert loaded.namespace_name == DEFAULT_NAMESPACE_NAME
        assert loaded.metabase_hostname == DEFAULT_METABASE_HOSTNAME
        assert loaded.metabase_version == DEFAULT_METABASE_VERSION
        assert loaded.oauth2_proxy_version == DEFAULT_OAUTH2_PROXY_VERSION
        assert loaded.oauth2_proxy_image_digest == o2p_digest
        assert loaded.proconnect_issuer_url == DEFAULT_PROCONNECT_ISSUER_URL
        assert loaded.proconnect_scopes == DEFAULT_PROCONNECT_SCOPES
        assert loaded.proconnect_email_domains == expected_domains
        assert validate_metabase_config(_metabase_ctx(), loaded) == expected_domains

    run_with_pulumi_mocks(DocumentIAMocks(), _check, project="metabase", stack="shared")


# ===========================================================================
# 2. Validation fail-closed (`config.py`)
# ===========================================================================


def test_validate_metabase_config_nominal_and_repr_hides_secrets() -> None:
    cfg = _valid_cfg()
    domains = validate_metabase_config(_metabase_ctx(), cfg)
    assert domains == ("beta.gouv.fr", "numerique.gouv.fr")
    rendered = repr(cfg)
    assert "mock-proconnect-client-id" not in rendered
    assert "mock-proconnect-client-secret" not in rendered
    assert _B64URL_32B_COOKIE_SECRET not in rendered
    assert "mock-registry-pull-password" not in rendered


@pytest.mark.parametrize("bad_env", ["staging", "sandbox", "prod"])
def test_validate_metabase_config_rejects_non_shared(bad_env: str) -> None:
    with pytest.raises(ValueError, match="env='shared'"):
        validate_metabase_config(_metabase_ctx(env=bad_env), _valid_cfg())


@pytest.mark.parametrize(
    ("overrides", "error_fragment"),
    [
        ({"cluster_env": "shared"}, "cluster_env invalide"),
        ({"network_env": "shared"}, "network_env invalide"),
        ({"cluster_env": "prod", "network_env": "staging"}, "network_env doit être égal"),
        ({"base_env": "INVALID"}, "base_env invalide"),
        ({"postgres_analytics_env": "INVALID"}, "postgres_analytics_env invalide"),
        ({"namespace_name": "Bad_NS"}, "namespace_name invalide"),
        ({"metabase_version": "latest"}, "metabase_version invalide"),
        ({"metabase_version": "v0.65.7:latest"}, "metabase_version invalide"),
        ({"metabase_image_digest": "sha256:abcd"}, "metabase_image_digest invalide"),
        (
            {"metabase_image_digest": PLACEHOLDER_IMAGE_DIGEST},
            "make mirror-metabase version=v0.65.7",
        ),
        ({"oauth2_proxy_version": "latest"}, "oauth2_proxy_version invalide"),
        ({"oauth2_proxy_image_digest": "md5:" + "0" * 64}, "oauth2_proxy_image_digest invalide"),
        (
            {"oauth2_proxy_image_digest": PLACEHOLDER_IMAGE_DIGEST},
            "make mirror-oauth2-proxy version=v7.15.5",
        ),
        ({"registry_pull_username": "user:pass"}, "registry_pull_username invalide"),
        ({"ingress_enabled": "true"}, "ingress_enabled doit être un booléen strict"),
        (
            {"public_dashboards_enabled": "true"},
            "public_dashboards_enabled doit être un booléen strict",
        ),
        ({"metabase_hostname": "localhost"}, "metabase_hostname invalide"),
        ({"metabase_hostname": "metabase.example.com"}, "metabase_hostname invalide"),
        (
            {"proconnect_issuer_url": "http://auth.agentconnect.gouv.fr/api/v2"},
            "proconnect_issuer_url invalide",
        ),
        (
            {"proconnect_issuer_url": "https://user:pass@auth.agentconnect.gouv.fr/api/v2"},
            "identifiants embarqués",
        ),
        ({"proconnect_scopes": "email profile"}, "openid"),
        ({"proconnect_scopes": "openid profile"}, "email"),
        ({"proconnect_scopes": "openid email\nprofile"}, "caractères de contrôle"),
        ({"proconnect_scopes": "openid\remail"}, "caractères de contrôle"),
        ({"proconnect_email_domains": ()}, "liste non vide"),
        ({"proconnect_email_domains": ("*",)}, "wildcard '\\*' est strictement interdit"),
        ({"proconnect_email_domains": ("*.gouv.fr",)}, "wildcard '\\*' est strictement interdit"),
        ({"proconnect_email_domains": ("beta.gouv.fr", "beta.gouv.fr")}, "Doublon détecté"),
        ({"proconnect_email_domains": ("example.com",)}, "domaine placeholder"),
        ({"proconnect_client_id": "   "}, "proconnect_client_id invalide"),
        ({"proconnect_client_secret": ""}, "proconnect_client_secret invalide"),
        ({"oauth2_proxy_cookie_secret": "too-short"}, "oauth2_proxy_cookie_secret invalide"),
        ({"registry_pull_password": ""}, "registry_pull_password invalide"),
    ],
)
def test_validate_metabase_config_rejects_invalid_values(
    overrides: dict[str, Any],
    error_fragment: str,
) -> None:
    cfg = _valid_cfg(**overrides)
    with pytest.raises(ValueError, match=error_fragment):
        validate_metabase_config(_metabase_ctx(), cfg)


def test_validate_oauth2_proxy_cookie_secret_formats_and_redaction() -> None:
    assert validate_oauth2_proxy_cookie_secret(_RAW_32B_COOKIE_SECRET) == _RAW_32B_COOKIE_SECRET
    assert (
        validate_oauth2_proxy_cookie_secret(_B64URL_32B_COOKIE_SECRET) == _B64URL_32B_COOKIE_SECRET
    )
    unpadded = _B64URL_32B_COOKIE_SECRET.rstrip("=")
    assert validate_oauth2_proxy_cookie_secret(unpadded) == unpadded

    b64_std = base64.b64encode(b"B" * 32).decode("ascii")
    assert validate_oauth2_proxy_cookie_secret(b64_std) == b64_std

    bad_secret = "super-secret-short-sentinel"
    with pytest.raises(ValueError) as exc_info:
        validate_oauth2_proxy_cookie_secret(bad_secret)
    assert bad_secret not in str(exc_info.value)

    # Rejet strict des caractères non-base64 (espaces, symboles !@#) et longueur % 4 == 1
    for corrupted in (
        f"{_B64URL_32B_COOKIE_SECRET[:20]} !@#{_B64URL_32B_COOKIE_SECRET[20:]}",
        f"{_B64URL_32B_COOKIE_SECRET}A",
    ):
        with pytest.raises(ValueError, match="oauth2_proxy_cookie_secret invalide") as exc_corrupt:
            validate_oauth2_proxy_cookie_secret(corrupted)
        assert corrupted not in str(exc_corrupt.value)


def test_resolve_images_pinned_and_override() -> None:
    ep = "rg.fr-par.scw.cloud/registry-documentia-shared"
    assert (
        resolve_metabase_image(ep, "v0.65.7", _MB_DIGEST) == f"{ep}/metabase:v0.65.7@{_MB_DIGEST}"
    )
    assert (
        resolve_oauth2_proxy_image(ep, "v7.15.5", _O2P_DIGEST)
        == f"{ep}/oauth2-proxy:v7.15.5@{_O2P_DIGEST}"
    )

    override = f"{ep}/metabase:v0.65.7@{_MB_DIGEST}"
    assert resolve_metabase_image(ep, "v0.65.7", PLACEHOLDER_IMAGE_DIGEST, override) == override

    with pytest.raises(ValueError, match="digest immuable '@sha256:"):
        resolve_metabase_image(ep, "v0.65.7", _MB_DIGEST, override=f"{ep}/metabase:v0.65.7")

    with pytest.raises(ValueError, match="placeholder"):
        resolve_oauth2_proxy_image(
            ep,
            "v7.15.5",
            _O2P_DIGEST,
            override=f"{ep}/oauth2-proxy@{PLACEHOLDER_IMAGE_DIGEST}",
        )


def test_misc_validators() -> None:
    assert validate_rfc1918_host("172.16.0.10", "db") == "172.16.0.10"
    with pytest.raises(ValueError, match="non privée"):
        validate_rfc1918_host("8.8.8.8", "db")
    assert validate_tcp_port(5432.0, "port") == 5432
    with pytest.raises(ValueError, match="Port TCP invalide"):
        validate_tcp_port(True, "port")
    assert validate_fqdn("Metabase.Document-IA.Beta.Gouv.Fr.", "h") == (
        "metabase.document-ia.beta.gouv.fr"
    )
    assert (
        validate_https_url("https://auth.agentconnect.gouv.fr/api/v2", "url")
        == "https://auth.agentconnect.gouv.fr/api/v2"
    )
    assert validate_proconnect_email_domains(["BETA.GOUV.FR", "numerique.gouv.fr"]) == (
        "beta.gouv.fr",
        "numerique.gouv.fr",
    )


@pytest.mark.parametrize(
    "bad_url",
    [
        "https://auth.agentconnect.gouv.fr/api/v2 with-space",
        "https://auth.agentconnect.gouv.fr/api/v2\nX-Injected: 1",
        "https://auth.agentconnect.gouv.fr/api/v2\r\n",
        "https://auth.agentconnect.gouv.fr/api/v2\tfoo",
        "https://auth.agentconnect.gouv.fr/api/v2\x00",
    ],
)
def test_validate_https_url_rejects_whitespace_and_control_chars(bad_url: str) -> None:
    with pytest.raises(ValueError, match="espaces et caractères de contrôle interdits") as exc_info:
        validate_https_url(bad_url, "proconnect_issuer_url")
    assert bad_url not in str(exc_info.value)


# ===========================================================================
# 3. Isolation des Secrets & Least-Privilege (`secrets.py`)
# ===========================================================================


def test_secret_payload_validators_and_env_guard() -> None:
    mb_valid = {
        "MB_DB_PASS": "p",
        "MB_ENCRYPTION_SECRET_KEY": "k",
        "MB_SESSION_SECRET_KEY": "s",
    }
    assert validate_metabase_secret_payload(mb_valid) == mb_valid
    assert len(compute_secret_checksum(mb_valid)) == 64

    o2p_valid = {
        "OAUTH2_PROXY_CLIENT_ID": "cid",
        "OAUTH2_PROXY_CLIENT_SECRET": "csec",
        "OAUTH2_PROXY_COOKIE_SECRET": _B64URL_32B_COOKIE_SECRET,
        "OAUTH2_PROXY_FOOTER": build_oauth2_proxy_footer(
            issuer_url=DEFAULT_PROCONNECT_ISSUER_URL,
            client_id="cid",
            metabase_hostname=DEFAULT_METABASE_HOSTNAME,
        ),
    }
    assert validate_oauth2_proxy_secret_payload(o2p_valid) == o2p_valid

    # Violation moindre privilège : clé oauth2 dans secret metabase et inversement
    with pytest.raises(ValueError, match="Violation moindre privilège"):
        validate_metabase_secret_payload({**mb_valid, "OAUTH2_PROXY_CLIENT_SECRET": "leak"})
    with pytest.raises(ValueError, match="Violation moindre privilège"):
        validate_metabase_secret_payload({**mb_valid, "OAUTH2_PROXY_FOOTER": "leak"})
    with pytest.raises(ValueError, match="Violation moindre privilège"):
        validate_oauth2_proxy_secret_payload({**o2p_valid, "MB_DB_PASS": "leak"})
    with pytest.raises(ValueError, match="Violation moindre privilège"):
        validate_oauth2_proxy_secret_payload({**o2p_valid, "MB_SESSION_SECRET_KEY": "leak"})

    # Clé manquante / inattendue
    with pytest.raises(ValueError, match="clés manquantes"):
        validate_metabase_secret_payload({"MB_DB_PASS": "p"})
    with pytest.raises(ValueError, match="clés non autorisées"):
        validate_metabase_secret_payload({**mb_valid, "EXTRA_KEY": "x"})

    # Garde-fou plaintext env
    with pytest.raises(ValueError, match="Violation sécurité"):
        build_non_secret_env_vars({"MB_DB_PASS": "leak"})
    with pytest.raises(ValueError, match="Violation sécurité"):
        build_non_secret_env_vars({"MB_SESSION_SECRET_KEY": "leak"})
    with pytest.raises(ValueError, match="Violation sécurité"):
        build_non_secret_env_vars({"OAUTH2_PROXY_COOKIE_SECRET": "leak"})
    with pytest.raises(ValueError, match="Violation sécurité"):
        build_non_secret_env_vars({"OAUTH2_PROXY_FOOTER": "leak"})

    assert "MB_SESSION_SECRET_KEY" in METABASE_SECRET_ALLOWED_KEYS
    assert "MB_SESSION_SECRET_KEY" in OAUTH2_PROXY_SECRET_FORBIDDEN_KEYS
    assert "OAUTH2_PROXY_FOOTER" in OAUTH2_PROXY_SECRET_ALLOWED_KEYS
    assert "OAUTH2_PROXY_FOOTER" in METABASE_SECRET_FORBIDDEN_KEYS
    assert METABASE_SECRET_ALLOWED_KEYS.isdisjoint(METABASE_SECRET_FORBIDDEN_KEYS)
    assert OAUTH2_PROXY_SECRET_ALLOWED_KEYS.isdisjoint(OAUTH2_PROXY_SECRET_FORBIDDEN_KEYS)

    # .dockerconfigjson
    raw_docker = build_dockerconfigjson(
        registry_endpoint="rg.fr-par.scw.cloud/registry-documentia-shared",
        username="nologin",
        password="secret-token",
    )
    parsed = json.loads(raw_docker)
    assert "rg.fr-par.scw.cloud" in parsed["auths"]


def test_build_oauth2_proxy_footer() -> None:
    footer = build_oauth2_proxy_footer(
        issuer_url="https://auth.agentconnect.gouv.fr/api/v2",
        client_id="client-id-123",
        metabase_hostname="metabase.document-ia.beta.gouv.fr",
    )
    assert footer.startswith('<a href="/oauth2/sign_out?rd=')
    assert footer.endswith('">Se déconnecter</a>')
    assert "session%2Fend" in footer

    href = footer.split('href="', 1)[1].split('"', 1)[0]
    parsed_href = urlparse(href)
    assert parsed_href.path == "/oauth2/sign_out"
    rd_values = parse_qs(parsed_href.query)["rd"]
    assert len(rd_values) == 1

    end_session = urlparse(rd_values[0])
    assert end_session.scheme == "https"
    assert end_session.netloc == "auth.agentconnect.gouv.fr"
    assert end_session.path == "/api/v2/session/end"
    end_session_params = parse_qs(end_session.query)
    assert end_session_params == {
        "client_id": ["client-id-123"],
        "post_logout_redirect_uri": ["https://metabase.document-ia.beta.gouv.fr/oauth2/sign_out"],
    }

    # Gestion du slash final sur issuer_url (pas de double slash `//session/end`)
    footer_trailing_slash = build_oauth2_proxy_footer(
        issuer_url="https://auth.agentconnect.gouv.fr/api/v2/",
        client_id="client-id-123",
        metabase_hostname="metabase.document-ia.beta.gouv.fr",
    )
    assert footer_trailing_slash == footer


def test_build_oauth2_proxy_footer_escapes_html_characters(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    malicious_client_id = 'cid"><script>alert("xss")</script>&foo=bar'
    footer = build_oauth2_proxy_footer(
        issuer_url="https://auth.agentconnect.gouv.fr/api/v2",
        client_id=malicious_client_id,
        metabase_hostname="metabase.document-ia.beta.gouv.fr",
    )
    assert footer.count('"') == 2
    assert "<script>" not in footer
    href_raw = footer.split('href="', 1)[1].split('"', 1)[0]
    parsed_href = urlparse(html.unescape(href_raw))
    rd_url = parse_qs(parsed_href.query)["rd"][0]
    assert parse_qs(urlparse(rd_url).query)["client_id"] == [malicious_client_id]

    # Vérification directe de `html.escape(..., quote=True)` si un caractère HTML brut atteint href
    monkeypatch.setattr(
        "metabase.secrets.urlencode",
        lambda _params: "rd=https://issuer.test/end?a=1&b=\"><'",
    )
    escaped_footer = build_oauth2_proxy_footer(
        issuer_url="https://auth.agentconnect.gouv.fr/api/v2",
        client_id="cid",
        metabase_hostname="metabase.document-ia.beta.gouv.fr",
    )
    assert (
        escaped_footer
        == '<a href="/oauth2/sign_out?rd=https://issuer.test/end?a=1&amp;b=&quot;&gt;&lt;&#x27;">'
        "Se déconnecter</a>"
    )


# ===========================================================================
# 4. Déploiement complet `build_metabase_stack` (Option 1B ForwardAuth)
# ===========================================================================


def test_build_metabase_stack_full_nominal() -> None:
    mocks = DocumentIAMocks()

    async def _run() -> None:
        resources = build_metabase_stack(
            _metabase_ctx(),
            _valid_cfg(),
            base_output=pulumi.Output.from_input(_mock_base_output()),
            postgres_analytics_output=pulumi.Output.from_input(_mock_pg_analytics_output()),
            postgres_analytics_secrets=pulumi.Output.secret(_mock_pg_analytics_secrets()),
            cluster_output=pulumi.Output.from_input(_mock_cluster_output()),
            cluster_secrets=pulumi.Output.secret(_mock_cluster_secrets()),
        )

        data_out = await resolve_output(pulumi.Output.from_input(resources["stack_data"]))
        await resolve_output(resources["namespace"].id)
        await resolve_output(resources["secrets"].metabase_secret.id)
        await resolve_output(resources["secrets"].oauth2_proxy_secret.id)
        await resolve_output(resources["secrets"].registry_pull_secret.id)
        await resolve_output(resources["secrets"].metabase_encryption_key.id)
        await resolve_output(resources["secrets"].metabase_session_key.id)
        await resolve_output(resources["workloads"].metabase_deployment.id)
        await resolve_output(resources["workloads"].metabase_service.id)
        await resolve_output(resources["workloads"].oauth2_proxy_deployment.id)
        await resolve_output(resources["workloads"].oauth2_proxy_service.id)
        for pol in resources["network_policies"].all_policies():
            await resolve_output(pol.id)
        ingress_bundle = resources["ingress"]
        assert ingress_bundle is not None
        await resolve_output(ingress_bundle.tls_option.id)
        await resolve_output(ingress_bundle.security_headers_middleware.id)
        await resolve_output(ingress_bundle.strip_auth_headers_middleware.id)
        await resolve_output(ingress_bundle.oauth2_forwardauth_middleware.id)
        await resolve_output(ingress_bundle.protected_ingress.id)
        await resolve_output(ingress_bundle.oauth2_ingress.id)
        assert ingress_bundle.public_ingress is not None
        await resolve_output(ingress_bundle.public_ingress.id)

        # 1. Namespace `docia-metabase`
        ns = mocks.find_resource("ns-metabase-documentia-shared")
        assert ns is not None
        assert ns.inputs["metadata"]["name"] == "docia-metabase"

        # 2. Secrets isolés + `MB_ENCRYPTION_SECRET_KEY` et `MB_SESSION_SECRET_KEY` protégées
        assert getattr(resources["secrets"].metabase_encryption_key, "_protect", None) is True
        assert getattr(resources["secrets"].metabase_session_key, "_protect", None) is True
        session_key_res = mocks.find_resource("metabase-session-key-documentia-shared")
        assert session_key_res is not None
        assert session_key_res.inputs["length"] == 32
        assert session_key_res.inputs["special"] is False
        secrets_by_name = {
            r.inputs["metadata"]["name"]: r
            for r in mocks.resources_by_type("kubernetes:core/v1:Secret")
        }
        assert set(secrets_by_name.keys()) == {
            REGISTRY_PULL_SECRET_NAME,
            METABASE_SECRET_NAME,
            OAUTH2_PROXY_SECRET_NAME,
        }
        assert secrets_by_name[REGISTRY_PULL_SECRET_NAME].inputs["type"] == (
            "kubernetes.io/dockerconfigjson"
        )
        mb_sec_data = secrets_by_name[METABASE_SECRET_NAME].inputs["stringData"]
        if isinstance(mb_sec_data, dict) and "value" in mb_sec_data:
            mb_sec_data = mb_sec_data["value"]
        assert set(mb_sec_data.keys()) == {
            "MB_DB_PASS",
            "MB_ENCRYPTION_SECRET_KEY",
            "MB_SESSION_SECRET_KEY",
        }

        o2p_sec_data = secrets_by_name[OAUTH2_PROXY_SECRET_NAME].inputs["stringData"]
        if isinstance(o2p_sec_data, dict) and "value" in o2p_sec_data:
            o2p_sec_data = o2p_sec_data["value"]
        assert set(o2p_sec_data.keys()) == {
            "OAUTH2_PROXY_CLIENT_ID",
            "OAUTH2_PROXY_CLIENT_SECRET",
            "OAUTH2_PROXY_COOKIE_SECRET",
            "OAUTH2_PROXY_FOOTER",
        }
        assert "/oauth2/sign_out?rd=" in o2p_sec_data["OAUTH2_PROXY_FOOTER"]
        assert "session%2Fend" in o2p_sec_data["OAUTH2_PROXY_FOOTER"]

        # 3. Workloads `metabase` & `oauth2-proxy`
        deploys = {
            r.inputs["metadata"]["name"]: r
            for r in mocks.resources_by_type("kubernetes:apps/v1:Deployment")
        }
        assert set(deploys.keys()) == {METABASE_APP_NAME, OAUTH2_PROXY_APP_NAME}

        # 3a. Metabase Deployment
        mb_spec = deploys[METABASE_APP_NAME].inputs["spec"]
        assert mb_spec["replicas"] == 1
        assert mb_spec["strategy"]["type"] == "Recreate"
        mb_pod_meta = mb_spec["template"]["metadata"]
        assert len(mb_pod_meta["annotations"][SECRET_CHECKSUM_ANNOTATION]) == 64
        mb_pod_spec = mb_spec["template"]["spec"]
        assert mb_pod_spec["automountServiceAccountToken"] is False
        assert mb_pod_spec["nodeSelector"] == {"workload": "api-system"}
        assert mb_pod_spec["securityContext"]["runAsNonRoot"] is True
        assert mb_pod_spec["securityContext"]["runAsUser"] == HARDENED_UID
        assert mb_pod_spec["securityContext"]["runAsGroup"] == HARDENED_GID
        assert mb_pod_spec["securityContext"]["seccompProfile"]["type"] == "RuntimeDefault"
        assert mb_pod_spec["imagePullSecrets"] == [{"name": REGISTRY_PULL_SECRET_NAME}]

        mb_ctr = mb_pod_spec["containers"][0]
        assert mb_ctr["image"] == (
            f"rg.fr-par.scw.cloud/registry-documentia-shared/metabase:v0.65.7@{_MB_DIGEST}"
        )
        assert mb_ctr["securityContext"]["allowPrivilegeEscalation"] is False
        assert mb_ctr["securityContext"]["readOnlyRootFilesystem"] is True
        assert mb_ctr["securityContext"]["capabilities"]["drop"] == ["ALL"]
        assert mb_ctr["ports"][0]["containerPort"] == METABASE_PORT
        assert mb_ctr["resources"]["requests"] == {"cpu": "250m", "memory": "1Gi"}
        assert mb_ctr["resources"]["limits"] == {"cpu": "2000m", "memory": "2Gi"}
        assert mb_ctr["startupProbe"]["httpGet"]["path"] == METABASE_HEALTH_PATH
        assert mb_ctr["startupProbe"]["failureThreshold"] == 30
        assert mb_ctr["startupProbe"]["periodSeconds"] == 10
        assert mb_ctr["readinessProbe"]["httpGet"]["path"] == METABASE_HEALTH_PATH
        assert mb_ctr["livenessProbe"]["httpGet"]["path"] == METABASE_HEALTH_PATH
        assert mb_ctr["envFrom"] == [{"secretRef": {"name": METABASE_SECRET_NAME}}]

        mb_env = {e["name"]: e["value"] for e in mb_ctr["env"]}
        assert (
            mb_env["MB_DB_CONNECTION_URI"]
            == "jdbc:postgresql://172.16.0.10:5432/docia_analytics?sslmode=require"
        )
        assert mb_env["MB_DB_USER"] == "metabase"
        assert mb_env["MB_ANON_TRACKING_ENABLED"] == "false"
        assert mb_env["MB_PASSWORD_COMPLEXITY"] == "strong"
        assert mb_env["MB_PASSWORD_LENGTH"] == "12"
        assert mb_env["MB_SITE_URL"] == "https://metabase.document-ia.beta.gouv.fr"
        assert mb_env["HOME"] == "/tmp"
        assert (
            mb_env["JAVA_OPTS"]
            == "-Djava.io.tmpdir=/tmp -Duser.home=/tmp -XX:MaxRAMPercentage=65.0"
        )
        assert "MB_DB_PASS" not in mb_env
        assert "MB_ENCRYPTION_SECRET_KEY" not in mb_env
        assert "MB_SESSION_SECRET_KEY" not in mb_env

        # 3b. oauth2-proxy Deployment
        o2p_spec = deploys[OAUTH2_PROXY_APP_NAME].inputs["spec"]
        assert o2p_spec["replicas"] == 1
        o2p_pod_meta = o2p_spec["template"]["metadata"]
        assert len(o2p_pod_meta["annotations"][SECRET_CHECKSUM_ANNOTATION]) == 64
        o2p_pod_spec = o2p_spec["template"]["spec"]
        assert o2p_pod_spec["automountServiceAccountToken"] is False
        assert o2p_pod_spec["nodeSelector"] == {"workload": "api-system"}
        assert o2p_pod_spec["securityContext"]["runAsNonRoot"] is True
        assert o2p_pod_spec["securityContext"]["seccompProfile"]["type"] == "RuntimeDefault"

        o2p_ctr = o2p_pod_spec["containers"][0]
        assert o2p_ctr["image"] == (
            f"rg.fr-par.scw.cloud/registry-documentia-shared/oauth2-proxy:v7.15.5@{_O2P_DIGEST}"
        )
        assert o2p_ctr["securityContext"]["allowPrivilegeEscalation"] is False
        assert o2p_ctr["securityContext"]["readOnlyRootFilesystem"] is True
        assert o2p_ctr["securityContext"]["capabilities"]["drop"] == ["ALL"]
        assert o2p_ctr["ports"][0]["containerPort"] == OAUTH2_PROXY_PORT
        assert o2p_ctr["resources"]["requests"] == {"cpu": "50m", "memory": "64Mi"}
        assert o2p_ctr["resources"]["limits"] == {"cpu": "200m", "memory": "128Mi"}
        assert o2p_ctr["readinessProbe"]["httpGet"]["path"] == OAUTH2_PROXY_HEALTH_PATH
        assert o2p_ctr["livenessProbe"]["httpGet"]["path"] == OAUTH2_PROXY_HEALTH_PATH
        assert o2p_ctr["envFrom"] == [{"secretRef": {"name": OAUTH2_PROXY_SECRET_NAME}}]

        o2p_env = {e["name"]: e["value"] for e in o2p_ctr["env"]}
        assert o2p_env["OAUTH2_PROXY_PROVIDER"] == "oidc"
        assert o2p_env["OAUTH2_PROXY_OIDC_ISSUER_URL"] == "https://auth.agentconnect.gouv.fr/api/v2"
        assert o2p_env["OAUTH2_PROXY_SCOPE"] == "openid email profile"
        assert o2p_env["OAUTH2_PROXY_CODE_CHALLENGE_METHOD"] == "S256"
        assert o2p_env["OAUTH2_PROXY_PROMPT"] == "login"
        assert o2p_env["OAUTH2_PROXY_EMAIL_DOMAINS"] == "beta.gouv.fr,numerique.gouv.fr"
        assert (
            o2p_env["OAUTH2_PROXY_REDIRECT_URL"]
            == "https://metabase.document-ia.beta.gouv.fr/oauth2/callback"
        )
        assert o2p_env["OAUTH2_PROXY_HTTP_ADDRESS"] == "0.0.0.0:4180"
        assert o2p_env["OAUTH2_PROXY_UPSTREAMS"] == "static://202"
        assert o2p_env["OAUTH2_PROXY_REVERSE_PROXY"] == "true"
        assert o2p_env["OAUTH2_PROXY_SET_XAUTHREQUEST"] == "true"
        assert o2p_env["OAUTH2_PROXY_COOKIE_DOMAINS"] == "metabase.document-ia.beta.gouv.fr"
        assert o2p_env["OAUTH2_PROXY_COOKIE_SECURE"] == "true"
        assert o2p_env["OAUTH2_PROXY_COOKIE_HTTPONLY"] == "true"
        assert o2p_env["OAUTH2_PROXY_COOKIE_SAMESITE"] == "lax"
        assert o2p_env["OAUTH2_PROXY_COOKIE_EXPIRE"] == "8h"
        assert o2p_env["OAUTH2_PROXY_COOKIE_REFRESH"] == "0"
        assert (
            o2p_env["OAUTH2_PROXY_WHITELIST_DOMAINS"]
            == "metabase.document-ia.beta.gouv.fr,auth.agentconnect.gouv.fr"
        )
        assert o2p_env["OAUTH2_PROXY_SKIP_PROVIDER_BUTTON"] == "true"
        assert "OAUTH2_PROXY_FOOTER" not in o2p_env
        assert "OAUTH2_PROXY_CLIENT_SECRET" not in o2p_env
        assert "OAUTH2_PROXY_COOKIE_SECRET" not in o2p_env

        # 4. Services ClusterIP
        services = {
            r.inputs["metadata"]["name"]: r
            for r in mocks.resources_by_type("kubernetes:core/v1:Service")
        }
        assert set(services.keys()) == {METABASE_APP_NAME, OAUTH2_PROXY_APP_NAME}
        assert services[METABASE_APP_NAME].inputs["spec"]["type"] == "ClusterIP"
        assert services[METABASE_APP_NAME].inputs["spec"]["ports"][0]["port"] == METABASE_PORT
        assert services[OAUTH2_PROXY_APP_NAME].inputs["spec"]["type"] == "ClusterIP"
        assert (
            services[OAUTH2_PROXY_APP_NAME].inputs["spec"]["ports"][0]["port"] == OAUTH2_PROXY_PORT
        )

        # 5. NetworkPolicies Cilium
        netpols = {
            r.inputs["metadata"]["name"]: r
            for r in mocks.resources_by_type("kubernetes:networking.k8s.io/v1:NetworkPolicy")
        }
        assert set(netpols.keys()) == {
            "default-deny-all",
            "allow-coredns-egress",
            "allow-cert-manager-http01-solver",
            "netpol-metabase",
            "netpol-oauth2-proxy",
        }
        mb_np = netpols["netpol-metabase"].inputs["spec"]
        assert mb_np["ingress"][0]["ports"] == [{"protocol": "TCP", "port": 3000}]
        assert (
            mb_np["ingress"][0]["from"][0]["namespaceSelector"]["matchLabels"][
                "kubernetes.io/metadata.name"
            ]
            == "traefik"
        )
        # Metabase : ZERO egress Internet, uniquement PG Analytics /32:5432
        assert len(mb_np["egress"]) == 1
        assert mb_np["egress"][0]["to"] == [{"ipBlock": {"cidr": "172.16.0.10/32"}}]
        assert mb_np["egress"][0]["ports"] == [{"protocol": "TCP", "port": 5432}]

        o2p_np = netpols["netpol-oauth2-proxy"].inputs["spec"]
        assert o2p_np["ingress"][0]["ports"] == [{"protocol": "TCP", "port": 4180}]
        assert o2p_np["egress"] == []

        # 5bis. CiliumNetworkPolicy FQDN HTTPS `:443` pour oauth2-proxy vers ProConnect
        cnps = mocks.resources_by_type("kubernetes:cilium.io/v2:CiliumNetworkPolicy")
        assert len(cnps) == 1
        cnp = cnps[0].inputs
        assert cnp["apiVersion"] == CILIUM_API_VERSION
        assert cnp["metadata"]["name"] == OAUTH2_PROXY_EGRESS_CNP_NAME
        assert cnp["metadata"]["namespace"] == "docia-metabase"
        assert cnp["spec"]["endpointSelector"] == {
            "matchLabels": {"app.kubernetes.io/name": "oauth2-proxy"}
        }
        assert len(cnp["spec"]["egress"]) == 2
        assert cnp["spec"]["egress"][0]["toPorts"][0]["rules"]["dns"] == [{"matchPattern": "*"}]
        assert cnp["spec"]["egress"][1] == {
            "toFQDNs": [{"matchName": "auth.agentconnect.gouv.fr"}],
            "toPorts": [{"ports": [{"port": "443", "protocol": "TCP"}]}],
        }

        # 6. Traefik v3 Option 1B : TLSOption + 3 Middlewares + 3 Ingresses
        crds = {
            r.inputs["metadata"]["name"]: r
            for r in mocks.resources_by_type("kubernetes:traefik.io/v1alpha1:TLSOption")
            + mocks.resources_by_type("kubernetes:traefik.io/v1alpha1:Middleware")
        }
        assert set(crds.keys()) == {
            TLS_OPTION_NAME,
            SECURITY_HEADERS_MIDDLEWARE_NAME,
            STRIP_AUTH_HEADERS_MIDDLEWARE_NAME,
            OAUTH2_FORWARDAUTH_MIDDLEWARE_NAME,
        }
        assert crds[TLS_OPTION_NAME].inputs["spec"]["minVersion"] == "VersionTLS12"
        assert crds[TLS_OPTION_NAME].inputs["spec"]["sniStrict"] is True
        assert crds[TLS_OPTION_NAME].inputs["spec"]["cipherSuites"] == list(ANSSI_TLS_CIPHER_SUITES)

        fa_spec = crds[OAUTH2_FORWARDAUTH_MIDDLEWARE_NAME].inputs["spec"]["forwardAuth"]
        assert fa_spec["address"] == "http://oauth2-proxy.docia-metabase.svc.cluster.local:4180/"
        assert fa_spec["trustForwardHeader"] is True
        assert set(fa_spec["authResponseHeaders"]) == {
            "X-Auth-Request-User",
            "X-Auth-Request-Email",
            "Set-Cookie",
        }

        ingresses = {
            r.inputs["metadata"]["name"]: r
            for r in mocks.resources_by_type("kubernetes:networking.k8s.io/v1:Ingress")
        }
        assert set(ingresses.keys()) == {
            METABASE_INGRESS_NAME,
            METABASE_OAUTH2_INGRESS_NAME,
            METABASE_PUBLIC_INGRESS_NAME,
        }

        # 6a. Ingress protégé (/)
        prot_ann = ingresses[METABASE_INGRESS_NAME].inputs["metadata"]["annotations"]
        assert prot_ann["cert-manager.io/cluster-issuer"] == "letsencrypt-prod"
        assert prot_ann["traefik.ingress.kubernetes.io/router.middlewares"] == (
            "docia-metabase-docia-security-headers@kubernetescrd,"
            "docia-metabase-docia-oauth2-forwardauth@kubernetescrd"
        )
        assert ingresses[METABASE_INGRESS_NAME].inputs["spec"]["tls"] == [
            {
                "hosts": ["metabase.document-ia.beta.gouv.fr"],
                "secretName": "docia-shared-metabase-tls",
            }
        ]

        # 6b. Ingress OAuth2 (/oauth2) sans ForwardAuth ni cert-manager dupliqué
        o2p_ann = ingresses[METABASE_OAUTH2_INGRESS_NAME].inputs["metadata"]["annotations"]
        assert "cert-manager.io/cluster-issuer" not in o2p_ann
        assert (
            o2p_ann["traefik.ingress.kubernetes.io/router.middlewares"]
            == "docia-metabase-docia-security-headers@kubernetescrd"
        )
        o2p_paths = ingresses[METABASE_OAUTH2_INGRESS_NAME].inputs["spec"]["rules"][0]["http"][
            "paths"
        ]
        assert [p["path"] for p in o2p_paths] == ["/oauth2"]
        assert o2p_paths[0]["backend"]["service"]["name"] == OAUTH2_PROXY_APP_NAME

        # 6c. Ingress public sans ForwardAuth, sans regex `.*` (immunisé CVE-2025-54576)
        pub_ann = ingresses[METABASE_PUBLIC_INGRESS_NAME].inputs["metadata"]["annotations"]
        assert "cert-manager.io/cluster-issuer" not in pub_ann
        assert pub_ann["traefik.ingress.kubernetes.io/router.middlewares"] == (
            "docia-metabase-docia-security-headers@kubernetescrd,"
            "docia-metabase-docia-strip-auth-headers@kubernetescrd"
        )
        pub_paths = ingresses[METABASE_PUBLIC_INGRESS_NAME].inputs["spec"]["rules"][0]["http"][
            "paths"
        ]
        assert tuple(p["path"] for p in pub_paths) == METABASE_PUBLIC_PATHS
        expected_path_types = {
            path: ("Exact" if path == "/favicon.ico" else "Prefix")
            for path in METABASE_PUBLIC_PATHS
        }
        assert {p["path"]: p["pathType"] for p in pub_paths} == expected_path_types
        assert all("*" not in p["path"] for p in pub_paths)
        assert all(p["backend"]["service"]["name"] == METABASE_APP_NAME for p in pub_paths)

        # 7. Contrat exporté `stack_data` (ZERO `stack_secrets`)
        assert set(data_out.keys()) == set(MetabaseStackOutput.__annotations__)
        assert data_out["env"] == "shared"
        assert data_out["cluster_boundary"] == "prod"
        assert data_out["namespace"] == "docia-metabase"
        assert data_out["metabase_url"] == "https://metabase.document-ia.beta.gouv.fr"
        assert data_out["public_dashboards_enabled"] is True
        assert data_out["proconnect_email_domains"] == ["beta.gouv.fr", "numerique.gouv.fr"]

        exported = get_exported_outputs()
        assert STACK_DATA_KEY in exported
        assert STACK_SECRETS_KEY not in exported

    run_with_pulumi_mocks(mocks, _run, project="metabase", stack="shared")


def test_build_metabase_stack_public_dashboards_disabled() -> None:
    mocks = DocumentIAMocks()

    async def _run() -> None:
        resources = build_metabase_stack(
            _metabase_ctx(),
            _valid_cfg(public_dashboards_enabled=False),
            base_output=pulumi.Output.from_input(_mock_base_output()),
            postgres_analytics_output=pulumi.Output.from_input(_mock_pg_analytics_output()),
            postgres_analytics_secrets=pulumi.Output.secret(_mock_pg_analytics_secrets()),
            cluster_output=pulumi.Output.from_input(_mock_cluster_output()),
            cluster_secrets=pulumi.Output.secret(_mock_cluster_secrets()),
        )
        data_out = await resolve_output(pulumi.Output.from_input(resources["stack_data"]))
        assert resources["ingress"] is not None
        assert resources["ingress"].public_ingress is None
        await resolve_output(resources["ingress"].protected_ingress.id)
        await resolve_output(resources["ingress"].oauth2_ingress.id)
        assert data_out["public_dashboards_enabled"] is False
        ingresses = mocks.resources_by_type("kubernetes:networking.k8s.io/v1:Ingress")
        assert {i.inputs["metadata"]["name"] for i in ingresses} == {
            METABASE_INGRESS_NAME,
            METABASE_OAUTH2_INGRESS_NAME,
        }

    run_with_pulumi_mocks(mocks, _run, project="metabase", stack="shared")


def test_build_metabase_stack_ingress_disabled() -> None:
    mocks = DocumentIAMocks()

    async def _run() -> None:
        resources = build_metabase_stack(
            _metabase_ctx(),
            _valid_cfg(ingress_enabled=False),
            base_output=pulumi.Output.from_input(_mock_base_output()),
            postgres_analytics_output=pulumi.Output.from_input(_mock_pg_analytics_output()),
            postgres_analytics_secrets=pulumi.Output.secret(_mock_pg_analytics_secrets()),
            cluster_output=pulumi.Output.from_input(_mock_cluster_output()),
            cluster_secrets=pulumi.Output.secret(_mock_cluster_secrets()),
        )
        data_out = await resolve_output(pulumi.Output.from_input(resources["stack_data"]))
        assert resources["ingress"] is None
        assert resources["network_policies"].cert_manager_http01 is None
        assert data_out["metabase_url"] is None
        assert mocks.resources_by_type("kubernetes:networking.k8s.io/v1:Ingress") == []

    run_with_pulumi_mocks(mocks, _run, project="metabase", stack="shared")


def test_build_metabase_stack_normalizes_proconnect_scopes() -> None:
    mocks = DocumentIAMocks()

    async def _run() -> None:
        resources = build_metabase_stack(
            _metabase_ctx(),
            _valid_cfg(proconnect_scopes="  openid   email   profile  "),
            base_output=pulumi.Output.from_input(_mock_base_output()),
            postgres_analytics_output=pulumi.Output.from_input(_mock_pg_analytics_output()),
            postgres_analytics_secrets=pulumi.Output.secret(_mock_pg_analytics_secrets()),
            cluster_output=pulumi.Output.from_input(_mock_cluster_output()),
            cluster_secrets=pulumi.Output.secret(_mock_cluster_secrets()),
        )
        await resolve_output(resources["workloads"].oauth2_proxy_deployment.id)
        deploys = {
            r.inputs["metadata"]["name"]: r
            for r in mocks.resources_by_type("kubernetes:apps/v1:Deployment")
        }
        o2p_ctr = deploys[OAUTH2_PROXY_APP_NAME].inputs["spec"]["template"]["spec"]["containers"][0]
        o2p_env = {e["name"]: e["value"] for e in o2p_ctr["env"]}
        assert o2p_env["OAUTH2_PROXY_SCOPE"] == "openid email profile"

    run_with_pulumi_mocks(mocks, _run, project="metabase", stack="shared")


def test_strip_auth_headers_middleware_and_public_ingress_attachment() -> None:
    mocks = DocumentIAMocks()

    async def _run() -> None:
        resources = build_metabase_stack(
            _metabase_ctx(),
            _valid_cfg(public_dashboards_enabled=True),
            base_output=pulumi.Output.from_input(_mock_base_output()),
            postgres_analytics_output=pulumi.Output.from_input(_mock_pg_analytics_output()),
            postgres_analytics_secrets=pulumi.Output.secret(_mock_pg_analytics_secrets()),
            cluster_output=pulumi.Output.from_input(_mock_cluster_output()),
            cluster_secrets=pulumi.Output.secret(_mock_cluster_secrets()),
        )
        ingress_bundle = resources["ingress"]
        assert ingress_bundle is not None
        assert ingress_bundle.public_ingress is not None
        await resolve_output(ingress_bundle.strip_auth_headers_middleware.id)
        await resolve_output(ingress_bundle.protected_ingress.id)
        await resolve_output(ingress_bundle.oauth2_ingress.id)
        await resolve_output(ingress_bundle.public_ingress.id)

        middlewares = {
            r.inputs["metadata"]["name"]: r
            for r in mocks.resources_by_type("kubernetes:traefik.io/v1alpha1:Middleware")
        }
        assert STRIP_AUTH_HEADERS_MIDDLEWARE_NAME in middlewares
        strip_mw = middlewares[STRIP_AUTH_HEADERS_MIDDLEWARE_NAME]
        assert strip_mw.inputs["metadata"]["namespace"] == "docia-metabase"
        assert strip_mw.inputs["spec"] == {
            "headers": {
                "customRequestHeaders": {
                    "X-Auth-Request-User": "",
                    "X-Auth-Request-Email": "",
                    "X-Forwarded-User": "",
                    "X-Forwarded-Email": "",
                }
            }
        }

        ingresses = {
            r.inputs["metadata"]["name"]: r
            for r in mocks.resources_by_type("kubernetes:networking.k8s.io/v1:Ingress")
        }
        pub_mw = ingresses[METABASE_PUBLIC_INGRESS_NAME].inputs["metadata"]["annotations"][
            "traefik.ingress.kubernetes.io/router.middlewares"
        ]
        assert pub_mw == (
            "docia-metabase-docia-security-headers@kubernetescrd,"
            "docia-metabase-docia-strip-auth-headers@kubernetescrd"
        )
        assert (
            STRIP_AUTH_HEADERS_MIDDLEWARE_NAME
            not in ingresses[METABASE_INGRESS_NAME].inputs["metadata"]["annotations"][
                "traefik.ingress.kubernetes.io/router.middlewares"
            ]
        )
        assert (
            STRIP_AUTH_HEADERS_MIDDLEWARE_NAME
            not in ingresses[METABASE_OAUTH2_INGRESS_NAME].inputs["metadata"]["annotations"][
                "traefik.ingress.kubernetes.io/router.middlewares"
            ]
        )

    run_with_pulumi_mocks(mocks, _run, project="metabase", stack="shared")


def test_oauth2_proxy_single_replica_without_pdb() -> None:
    mocks = DocumentIAMocks()

    async def _run() -> None:
        resources = build_metabase_stack(
            _metabase_ctx(),
            _valid_cfg(),
            base_output=pulumi.Output.from_input(_mock_base_output()),
            postgres_analytics_output=pulumi.Output.from_input(_mock_pg_analytics_output()),
            postgres_analytics_secrets=pulumi.Output.secret(_mock_pg_analytics_secrets()),
            cluster_output=pulumi.Output.from_input(_mock_cluster_output()),
            cluster_secrets=pulumi.Output.secret(_mock_cluster_secrets()),
        )
        await resolve_output(resources["workloads"].oauth2_proxy_deployment.id)

        deploys = {
            r.inputs["metadata"]["name"]: r
            for r in mocks.resources_by_type("kubernetes:apps/v1:Deployment")
        }
        assert deploys[OAUTH2_PROXY_APP_NAME].inputs["spec"]["replicas"] == 1
        assert mocks.resources_by_type("kubernetes:policy/v1:PodDisruptionBudget") == []

    run_with_pulumi_mocks(mocks, _run, project="metabase", stack="shared")


def test_metabase_namespace_pod_security_admission_restricted_labels() -> None:
    mocks = DocumentIAMocks()

    async def _run() -> None:
        resources = build_metabase_stack(
            _metabase_ctx(),
            _valid_cfg(),
            base_output=pulumi.Output.from_input(_mock_base_output()),
            postgres_analytics_output=pulumi.Output.from_input(_mock_pg_analytics_output()),
            postgres_analytics_secrets=pulumi.Output.secret(_mock_pg_analytics_secrets()),
            cluster_output=pulumi.Output.from_input(_mock_cluster_output()),
            cluster_secrets=pulumi.Output.secret(_mock_cluster_secrets()),
        )
        await resolve_output(resources["namespace"].id)

        ns = mocks.find_resource("ns-metabase-documentia-shared")
        assert ns is not None
        labels = ns.inputs["metadata"]["labels"]
        assert labels["pod-security.kubernetes.io/enforce"] == "restricted"
        assert labels["pod-security.kubernetes.io/audit"] == "restricted"
        assert labels["pod-security.kubernetes.io/warn"] == "restricted"

    run_with_pulumi_mocks(mocks, _run, project="metabase", stack="shared")


def test_metabase_output_helper() -> None:
    sample: MetabaseStackOutput = {
        "env": "shared",
        "cluster_boundary": "prod",
        "namespace": "docia-metabase",
        "metabase_url": "https://metabase.document-ia.beta.gouv.fr",
        "metabase_image": (
            f"rg.fr-par.scw.cloud/registry-documentia-shared/metabase:v0.65.7@{_MB_DIGEST}"
        ),
        "oauth2_proxy_image": (
            f"rg.fr-par.scw.cloud/registry-documentia-shared/oauth2-proxy:v7.15.5@{_O2P_DIGEST}"
        ),
        "public_dashboards_enabled": True,
        "proconnect_email_domains": ["beta.gouv.fr", "numerique.gouv.fr"],
    }
    mocks = DocumentIAMocks(stack_outputs={"organization/metabase/shared": sample})

    async def _run() -> None:
        out = await resolve_output(get_metabase_stack_output())
        assert out["namespace"] == "docia-metabase"
        assert out["metabase_url"] == "https://metabase.document-ia.beta.gouv.fr"

    run_with_pulumi_mocks(mocks, _run, project="consumer", stack="shared")


# ===========================================================================
# 5. Script Bash `scripts/mirror_oauth2_proxy.sh`
# ===========================================================================


def test_mirror_oauth2_proxy_script_syntax_and_executable() -> None:
    script_path = _REPO_ROOT / "scripts" / "mirror_oauth2_proxy.sh"
    assert script_path.is_file()
    assert bool(script_path.stat().st_mode & stat.S_IXUSR)
    res = subprocess.run(["bash", "-n", str(script_path)], capture_output=True, text=True)
    assert res.returncode == 0, res.stderr


def test_mirror_oauth2_proxy_rejects_latest_tag() -> None:
    res = subprocess.run(
        ["bash", str(_REPO_ROOT / "scripts" / "mirror_oauth2_proxy.sh"), "latest"],
        capture_output=True,
        text=True,
    )
    assert res.returncode != 0
    assert "Format de version oauth2-proxy invalide" in res.stderr


def test_mirror_oauth2_proxy_uses_secure_authfile_and_updates_config(tmp_path: Path) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    skopeo_log = tmp_path / "skopeo.log"
    pulumi_log = tmp_path / "pulumi.log"
    auth_mode_file = tmp_path / "auth_mode.txt"
    auth_dir_file = tmp_path / "auth_dir.txt"
    policy_path_file = tmp_path / "policy_path.txt"
    policy_mode_file = tmp_path / "policy_mode.txt"
    policy_copy_file = tmp_path / "policy_copy.json"
    fake_secret = "unit-test-secret-never-in-argv"

    _write_executable(
        bin_dir / "pulumi",
        f"""#!/usr/bin/env bash
if [[ "$*" == *"stack output"* ]]; then
  echo '{{"stack_data": {{"registry_endpoint": "rg.fr-par.scw.cloud/registry-documentia-shared"}}}}'
else
  echo "$*" >> "{pulumi_log}"
fi
""",
    )
    _write_executable(
        bin_dir / "skopeo",
        f"""#!/usr/bin/env bash
echo "$*" >> "{skopeo_log}"
args=("$@")
for ((i=0; i<${{#args[@]}}; i++)); do
  if [ "${{args[$i]}}" = "--policy" ]; then
    policy_path="${{args[$((i+1))]}}"
    printf '%s' "$policy_path" > "{policy_path_file}"
    cp "$policy_path" "{policy_copy_file}"
    "{sys.executable}" -c \
      'import os, sys; print(oct(os.stat(sys.argv[1]).st_mode & 0o777)[2:])' \
      "$policy_path" > "{policy_mode_file}"
  elif [ "${{args[$i]}}" = "--dest-authfile" ]; then
    auth_path="${{args[$((i+1))]}}"
    dirname "$auth_path" > "{auth_dir_file}"
    "{sys.executable}" -c \
      'import os, sys; print(oct(os.stat(sys.argv[1]).st_mode & 0o777)[2:])' \
      "$auth_path" > "{auth_mode_file}"
  elif [ "${{args[$i]}}" = "--digestfile" ]; then
    echo "{_O2P_DIGEST}" > "${{args[$((i+1))]}}"
  fi
done
""",
    )

    env = dict(os.environ)
    env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
    env["SCW_SECRET_KEY"] = fake_secret
    env["PROJECT_ROOT"] = str(_REPO_ROOT)

    res = subprocess.run(
        ["bash", str(_REPO_ROOT / "scripts" / "mirror_oauth2_proxy.sh"), "v7.15.5"],
        capture_output=True,
        text=True,
        env=env,
    )
    assert res.returncode == 0, res.stderr

    skopeo_args = skopeo_log.read_text(encoding="utf-8")
    policy_path = Path(policy_path_file.read_text(encoding="utf-8").strip())
    auth_dir = Path(auth_dir_file.read_text(encoding="utf-8").strip())
    assert policy_path == auth_dir / "policy.json"
    assert skopeo_args.startswith(f"--policy {policy_path} copy ")
    assert "--insecure-policy" not in skopeo_args
    assert "--override-os linux --override-arch amd64" in skopeo_args
    assert "docker://quay.io/oauth2-proxy/oauth2-proxy:v7.15.5" in skopeo_args
    assert (
        "docker://rg.fr-par.scw.cloud/registry-documentia-shared/oauth2-proxy:v7.15.5"
        in skopeo_args
    )
    assert "--dest-authfile" in skopeo_args
    assert "--dest-creds" not in skopeo_args
    assert fake_secret not in skopeo_args
    assert fake_secret not in res.stdout
    assert fake_secret not in res.stderr
    assert auth_mode_file.read_text(encoding="utf-8").strip() == "600"
    assert policy_mode_file.read_text(encoding="utf-8").strip() == "600"

    policy_data = json.loads(policy_copy_file.read_text(encoding="utf-8"))
    assert policy_data == {
        "default": [{"type": "reject"}],
        "transports": {
            "docker": {
                "quay.io/oauth2-proxy/oauth2-proxy": [{"type": "insecureAcceptAnything"}],
            }
        },
    }

    assert not policy_path.exists()
    assert not auth_dir.exists()

    pulumi_lines = pulumi_log.read_text(encoding="utf-8").splitlines()
    assert len(pulumi_lines) == 3
    assert "stacks/metabase stack select shared --create" in pulumi_lines[0]
    assert "metabase:oauth2_proxy_version v7.15.5" in pulumi_lines[1]
    assert f"metabase:oauth2_proxy_image_digest {_O2P_DIGEST}" in pulumi_lines[2]


@pytest.mark.parametrize(
    "bad_endpoint",
    [
        "-evil.scw.cloud/ns",
        "rg..fr-par.scw.cloud/ns",
        "quay.io/oauth2-proxy",
        "evil.example.com/ns",
    ],
)
def test_mirror_oauth2_proxy_rejects_malformed_registry_endpoint(
    tmp_path: Path,
    bad_endpoint: str,
) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    payload = json.dumps({"stack_data": {"registry_endpoint": bad_endpoint}})
    _write_executable(bin_dir / "pulumi", f"#!/usr/bin/env bash\necho '{payload}'\n")
    _write_executable(bin_dir / "skopeo", "#!/usr/bin/env bash\nexit 99\n")

    env = dict(os.environ)
    env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
    env["SCW_SECRET_KEY"] = "unit-test-secret"
    env["PROJECT_ROOT"] = str(_REPO_ROOT)

    res = subprocess.run(
        ["bash", str(_REPO_ROOT / "scripts" / "mirror_oauth2_proxy.sh"), "v7.15.5"],
        capture_output=True,
        text=True,
        env=env,
    )
    assert res.returncode != 0
    assert "Format de registry_endpoint invalide" in res.stderr
