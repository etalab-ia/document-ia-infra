from __future__ import annotations

import pytest

from infra_lib import (
    CILIUM_API_VERSION,
    build_cilium_dns_proxy_egress_rule,
    build_cilium_fqdn_https_egress_rule,
    extract_https_hostname,
    validate_fqdn_match_name,
)


class TestValidateFqdnMatchName:
    """Validation stricte des FQDNs `matchName` Cilium (RFC 1123)."""

    @pytest.mark.parametrize(
        ("raw_host", "expected"),
        [
            ("github.com", "github.com"),
            ("API.GITHUB.COM", "api.github.com"),
            ("  logs.cockpit.fr-par.scw.cloud  ", "logs.cockpit.fr-par.scw.cloud"),
            ("a1.b2-c3.example.gouv.fr", "a1.b2-c3.example.gouv.fr"),
        ],
    )
    def test_valid_fqdns(self, raw_host: str, expected: str) -> None:
        assert validate_fqdn_match_name(raw_host, "test_host") == expected

    @pytest.mark.parametrize(
        "invalid_host",
        [
            "",
            "   ",
            "localhost",
            ".example.com",
            "example.com.",
            "*.example.com",
            "sub.*.example.com",
            "example .com",
            "example\n.com",
            "1.2.3.4",
            "10.0.0.1",
            "127.1",
            "169.254.169",
            "0177.0.0.1",
            "example.123",
            "::1",
            "2001:db8::1",
            "-bad.example.com",
            "bad-.example.com",
            "bad_label.example.com",
            f"{'a' * 64}.example.com",
            f"{'.'.join(['a' * 50] * 6)}.com",
        ],
    )
    def test_invalid_fqdns_rejected(self, invalid_host: str) -> None:
        with pytest.raises(ValueError, match="test_host"):
            validate_fqdn_match_name(invalid_host, "test_host")

    def test_non_string_rejected(self) -> None:
        with pytest.raises(ValueError, match="test_host"):
            validate_fqdn_match_name(123, "test_host")  # type: ignore[arg-type]


class TestExtractHttpsHostname:
    """Extraction et validation du FQDN d'une URL HTTPS `:443`."""

    @pytest.mark.parametrize(
        ("url", "expected"),
        [
            (
                "https://logs.cockpit.fr-par.scw.cloud/loki/api/v1/push",
                "logs.cockpit.fr-par.scw.cloud",
            ),
            (
                "https://FCA.INTEG01.DEV-AGENTCONNECT.FR:443/api/v2",
                "fca.integ01.dev-agentconnect.fr",
            ),
            ("  https://example.gouv.fr  ", "example.gouv.fr"),
        ],
    )
    def test_valid_https_urls(self, url: str, expected: str) -> None:
        assert extract_https_hostname(url, "test_url") == expected

    @pytest.mark.parametrize(
        "invalid_url",
        [
            "",
            "   ",
            "http://logs.cockpit.fr-par.scw.cloud",
            "ftp://logs.cockpit.fr-par.scw.cloud",
            "https://" + "u" + ":" + "p" + "@logs.cockpit.fr-par.scw.cloud",
            "https://" + "u" + "@logs.cockpit.fr-par.scw.cloud",
            "https://logs.cockpit.fr-par.scw.cloud:8443/api",
            "https://logs.cockpit.fr-par.scw.cloud:80/api",
            "https://logs.cockpit.fr-par.scw.cloud:notaport/api",
            "https://192.0.2.1/api",
            "https://[2001:db8::1]/api",
            "https://*.cockpit.fr-par.scw.cloud/api",
            "https://logs.cockpit.fr-par.scw.cloud\n/api",
            "https:///no-host",
        ],
    )
    def test_invalid_https_urls_rejected(self, invalid_url: str) -> None:
        with pytest.raises(ValueError, match="test_url"):
            extract_https_hostname(invalid_url, "test_url")

    @pytest.mark.parametrize(
        ("scheme", "suffix"),
        [
            ("https", "/api"),
            ("http", "/api"),
            ("https", ":badport/api"),
            ("https", "\n/api"),
        ],
    )
    def test_credentials_are_redacted_from_error_message(self, scheme: str, suffix: str) -> None:
        fake_user = "redacted_user_token"
        fake_pwd = "redacted_pwd_token"
        url_with_creds = f"{scheme}://{fake_user}:{fake_pwd}@logs.cockpit.fr-par.scw.cloud{suffix}"
        with pytest.raises(ValueError, match="valeur masquée") as exc_info:
            extract_https_hostname(url_with_creds, "test_url")
        msg = str(exc_info.value)
        assert fake_user not in msg
        assert fake_pwd not in msg


class TestCiliumRulesBuilders:
    """Construction des règles egress Cilium DNS proxy et FQDN `:443`."""

    def test_cilium_api_version(self) -> None:
        assert CILIUM_API_VERSION == "cilium.io/v2"

    def test_dns_proxy_egress_rule_structure(self) -> None:
        rule = build_cilium_dns_proxy_egress_rule()
        assert rule == {
            "toEndpoints": [
                {
                    "matchLabels": {
                        "k8s:io.kubernetes.pod.namespace": "kube-system",
                        "k8s-app": "kube-dns",
                    }
                }
            ],
            "toPorts": [
                {
                    "ports": [
                        {"port": "53", "protocol": "UDP"},
                        {"port": "53", "protocol": "TCP"},
                    ],
                    "rules": {
                        "dns": [{"matchPattern": "*"}],
                    },
                }
            ],
        }

    def test_fqdn_https_rule_names_and_patterns_deduplicated(self) -> None:
        rule = build_cilium_fqdn_https_egress_rule(
            match_names=("GitHub.com", "api.github.com", "github.com"),
            match_patterns=("*.S3.FR-PAR.SCW.CLOUD", "*.s3.fr-par.scw.cloud"),
        )
        assert rule == {
            "toFQDNs": [
                {"matchName": "github.com"},
                {"matchName": "api.github.com"},
                {"matchPattern": "*.s3.fr-par.scw.cloud"},
            ],
            "toPorts": [
                {
                    "ports": [{"port": "443", "protocol": "TCP"}],
                }
            ],
        }

    def test_fqdn_https_rule_requires_at_least_one_entry(self) -> None:
        with pytest.raises(ValueError, match="au moins un matchName ou matchPattern"):
            build_cilium_fqdn_https_egress_rule()

    @pytest.mark.parametrize(
        "invalid_pattern",
        [
            "",
            "example.com",
            "*.*.example.com",
            "*.1.2.3.4",
            "*.localhost",
        ],
    )
    def test_fqdn_https_rule_rejects_invalid_patterns(self, invalid_pattern: str) -> None:
        with pytest.raises(ValueError, match="match_patterns"):
            build_cilium_fqdn_https_egress_rule(match_patterns=(invalid_pattern,))
