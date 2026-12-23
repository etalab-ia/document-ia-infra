from __future__ import annotations

from typing import Any

import pulumi
import pulumi.dynamic


class CockpitAlertmanagerConfigProvider(pulumi.dynamic.ResourceProvider):
    """Provider dynamique autonome Pulumi gérant la configuration Webhook Mimir Alertmanager.

    Toutes les méthodes importent leurs dépendances localement pour rester 100 % compatibles
    avec la sérialisation `dill` / `cloudpickle` sur Python 3.14.
    """

    def __init__(self, *, retry_base_delay: float = 1.0) -> None:
        super().__init__()
        self._retry_base_delay = float(retry_base_delay)

    @staticmethod
    def _validate_cockpit_url(
        url: str,
        region: str,
        field_name: str = "alert_manager_url",
        allowed_suffixes: tuple[str, ...] | None = None,
    ) -> str:
        import re
        from urllib.parse import unquote, urlsplit

        clean_region = str(region).strip().lower()
        if not re.fullmatch(r"^[a-z]{2}-[a-z]{2,10}$", clean_region):
            raise ValueError(f"Région Scaleway invalide pour {field_name} : {region!r}")

        if (
            not isinstance(url, str)
            or not url
            or url != url.strip()
            or any(ord(ch) < 32 or ord(ch) == 127 for ch in url)
        ):
            raise ValueError(f"URL Cockpit invalide pour {field_name}.")

        parsed = urlsplit(url)
        if parsed.scheme != "https":
            raise ValueError(f"{field_name} doit utiliser le schéma HTTPS strict.")
        if parsed.username is not None or parsed.password is not None:
            raise ValueError(f"{field_name} ne doit pas contenir d'identifiants intégrés.")
        if parsed.query or parsed.fragment:
            raise ValueError(f"{field_name} ne doit pas contenir de query string ni de fragment.")
        try:
            port = parsed.port
        except ValueError:
            raise ValueError(f"Port invalide dans {field_name}.") from None
        if port not in (None, 443):
            raise ValueError(f"{field_name} ne peut utiliser que le port HTTPS standard (443).")

        hostname = (parsed.hostname or "").lower()
        effective_suffixes = (
            (
                f".cockpit.{clean_region}.scw.cloud",
                f".obs.{clean_region}.scw.cloud",
            )
            if allowed_suffixes is None
            else allowed_suffixes
        )
        matched_suffix = next(
            (s for s in effective_suffixes if hostname.endswith(s) and len(hostname) > len(s)),
            None,
        )
        if not hostname or hostname.endswith(".") or matched_suffix is None:
            raise ValueError(
                f"Protection anti-SSRF : le domaine de {field_name} doit se terminer par "
                f"l'un de {effective_suffixes!r}."
            )
        prefix = hostname[: -len(matched_suffix)]
        if not re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?", prefix) or ".." in prefix:
            raise ValueError(f"Protection anti-SSRF : sous-domaine invalide pour {field_name}.")

        decoded_path = unquote(parsed.path)
        double_decoded_path = unquote(decoded_path)
        for candidate_path in (parsed.path, decoded_path, double_decoded_path):
            if ".." in candidate_path or "\\" in candidate_path:
                raise ValueError(f"Chemin invalide dans {field_name}.")

        return url.rstrip("/")

    @staticmethod
    def _validate_webhook_url(url: str) -> str:
        import ipaddress
        import re
        from urllib.parse import urlsplit

        if (
            not isinstance(url, str)
            or not url
            or url != url.strip()
            or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in url)
        ):
            raise ValueError(
                "URL webhook invalide : chaîne vide, espaces ou caractères de contrôle."
            )

        parsed = urlsplit(url)
        if parsed.scheme != "https":
            raise ValueError("URL webhook invalide : le schéma HTTPS est obligatoire.")
        if parsed.username is not None or parsed.password is not None:
            raise ValueError("URL webhook invalide : identifiants intégrés dans l'URL interdits.")
        try:
            port = parsed.port
        except ValueError:
            raise ValueError("URL webhook invalide : port invalide.") from None
        if port is not None and not (1 <= port <= 65535):
            raise ValueError("URL webhook invalide : port hors plage [1..65535].")

        raw_host = parsed.hostname
        if not raw_host:
            raise ValueError("URL webhook invalide : hostname absent.")
        host = raw_host.lower().rstrip(".")
        blocked_suffixes = (".localhost", ".local", ".internal", ".localdomain", ".home.arpa")
        if not host or host == "localhost" or host.endswith(blocked_suffixes):
            raise ValueError(
                "Protection anti-SSRF : les hôtes locaux (localhost, .local, .internal) sont "
                "interdits pour webhook_url."
            )

        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            if "." not in host or len(host) > 253:
                raise ValueError(
                    "Protection anti-SSRF : FQDN public RFC 1123 requis pour webhook_url."
                ) from None
            labels = host.split(".")
            label_re = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
            tld_re = re.compile(r"^(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$")
            if not all(label_re.fullmatch(label) for label in labels) or not tld_re.fullmatch(
                labels[-1]
            ):
                raise ValueError(
                    "Protection anti-SSRF : hostname webhook invalide (FQDN public avec TLD "
                    "alphabétique ou punycode requis)."
                ) from None
        else:
            cgnat = ipaddress.IPv4Network("100.64.0.0/10")
            target_ip: ipaddress.IPv4Address | ipaddress.IPv6Address = (
                ip.ipv4_mapped
                if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None
                else ip
            )
            if (
                target_ip.is_private
                or target_ip.is_loopback
                or target_ip.is_link_local
                or target_ip.is_multicast
                or target_ip.is_reserved
                or target_ip.is_unspecified
                or (isinstance(target_ip, ipaddress.IPv4Address) and target_ip in cgnat)
            ):
                raise ValueError(
                    "Protection anti-SSRF : IP privée, loopback, link-local, CGNAT ou multicast "
                    "interdite pour webhook_url."
                )

        return url

    @staticmethod
    def _canonical_alertmanager_sha256(raw_yaml: str) -> str:
        import hashlib
        import json

        import yaml

        fallback = hashlib.sha256(raw_yaml.strip().encode("utf-8")).hexdigest()
        try:
            outer = yaml.safe_load(raw_yaml)
        except Exception:
            return fallback
        if not isinstance(outer, dict):
            return fallback

        inner_raw = outer.get("alertmanager_config")
        if isinstance(inner_raw, str):
            try:
                inner = yaml.safe_load(inner_raw)
            except Exception:
                return fallback
        elif isinstance(inner_raw, dict):
            inner = inner_raw
        else:
            return fallback

        if not isinstance(inner, dict):
            return fallback

        normalized_outer: dict[str, Any] = {"alertmanager_config": inner}
        template_files = outer.get("template_files")
        if isinstance(template_files, dict) and template_files:
            normalized_outer["template_files"] = template_files

        try:
            canonical_json = json.dumps(
                normalized_outer,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
            )
        except TypeError, ValueError:
            return fallback
        return hashlib.sha256(canonical_json.encode("utf-8")).hexdigest()

    @classmethod
    def _render_yaml(cls, props: dict[str, Any]) -> tuple[str, str]:
        import json

        webhook_url = cls._validate_webhook_url(str(props.get("webhook_url", "")))
        webhook_type = str(props.get("webhook_type", "slack"))
        if webhook_type not in ("slack", "generic"):
            raise ValueError(
                f"webhook_type invalide : {webhook_type!r} (attendu parmi ['generic', 'slack'])."
            )
        raw_send_resolved = props.get("send_resolved", True)
        if not isinstance(raw_send_resolved, bool):
            raise ValueError("send_resolved doit être un booléen.")
        send_resolved = raw_send_resolved

        quoted_url = json.dumps(webhook_url)

        def _build_receiver_block(resolved: bool) -> str:
            resolved_str = "true" if resolved else "false"
            if webhook_type == "slack":
                return (
                    "      slack_configs:\n"
                    f"        - api_url: {quoted_url}\n"
                    f"          send_resolved: {resolved_str}\n"
                    "          title: '[{{ .Status | toUpper }}] "
                    "{{ if .CommonLabels.alertname }}{{ .CommonLabels.alertname }}"
                    "{{ else }}Scaleway Cockpit Alert{{ end }}'\n"
                    "          text: '{{ range .Alerts }}"
                    "{{ if .Labels.severity }}*{{ .Labels.severity | toUpper }}*: {{ end }}"
                    "{{ if .Annotations.summary }}{{ .Annotations.summary }}"
                    "{{ else }}{{ .Labels.SortedPairs }}{{ end }}"
                    "{{ if .Annotations.description }} - {{ .Annotations.description }}{{ end }}"
                    '{{ "\\n" }}{{ end }}\'\n'
                )
            return (
                "      webhook_configs:\n"
                f"        - url: {quoted_url}\n"
                f"          send_resolved: {resolved_str}\n"
            )

        default_receiver_block = _build_receiver_block(send_resolved)
        no_resolved_receiver_block = _build_receiver_block(False)

        body = (
            "alertmanager_config: |\n"
            "  global:\n"
            "    resolve_timeout: 5m\n"
            "  route:\n"
            "    receiver: document-ia-webhook\n"
            "    group_by:\n"
            "      - alertname\n"
            "      - severity\n"
            "    group_wait: 30s\n"
            "    group_interval: 5m\n"
            "    repeat_interval: 4h\n"
            "    routes:\n"
            "      - matchers:\n"
            "          - 'component=\"cronjobs\"'\n"
            "        receiver: document-ia-webhook-no-resolved\n"
            "        group_by:\n"
            "          - alertname\n"
            "          - env\n"
            "          - task_name\n"
            "          - service\n"
            "        group_wait: 10s\n"
            "        group_interval: 1m\n"
            "        repeat_interval: 4h\n"
            "      - matchers:\n"
            "          - 'send_resolved=\"false\"'\n"
            "        receiver: document-ia-webhook-no-resolved\n"
            "        group_by:\n"
            "          - alertname\n"
            "          - env\n"
            "          - severity\n"
            "        group_wait: 30s\n"
            "        group_interval: 5m\n"
            "        repeat_interval: 4h\n"
            "  receivers:\n"
            "    - name: document-ia-webhook\n"
            f"{default_receiver_block}"
            "    - name: document-ia-webhook-no-resolved\n"
            f"{no_resolved_receiver_block}"
        )
        digest = cls._canonical_alertmanager_sha256(body)
        return body, digest

    def _http_request(
        self,
        *,
        method: str,
        url: str,
        token: str,
        body: str | None = None,
        secrets_to_redact: tuple[str, ...] = (),
        allow_404: bool = False,
    ) -> tuple[int, str]:
        import http.client
        import re
        import ssl
        import time
        import urllib.error
        import urllib.request
        from contextlib import suppress

        if not token or not token.strip():
            raise ValueError("Token Cockpit manquant pour l'appel Alertmanager API.")

        class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
            def redirect_request(
                self,
                req: Any,
                fp: Any,
                code: int,
                msg: str,
                headers: Any,
                newurl: str,
            ) -> None:
                raise urllib.error.HTTPError(
                    req.full_url,
                    code,
                    "Redirects are disabled for Cockpit API requests",
                    headers,
                    fp,
                )

        def _redact(text: str) -> str:
            sanitized = text
            for secret in (token, *secrets_to_redact):
                if secret:
                    sanitized = sanitized.replace(secret, "[REDACTED]")
            sanitized = re.sub(
                r"https?://[^\s\"'<>]+",
                lambda m: m.group(0) if m.group(0).startswith(url) else "[REDACTED_URL]",
                sanitized,
            )
            sanitized = re.sub(r"[\x00-\x1f\x7f]+", " ", sanitized)
            return sanitized[:512]

        headers: dict[str, str] = {"X-Token": token}
        data: bytes | None = None
        if body is not None:
            headers["Content-Type"] = "application/yaml"
            data = body.encode("utf-8")

        opener = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=ssl.create_default_context()),
            _NoRedirectHandler(),
        )

        max_attempts = 3
        last_error: Exception | None = None
        for attempt in range(1, max_attempts + 1):
            req = urllib.request.Request(url, data=data, headers=headers, method=method)
            try:
                with opener.open(req, timeout=15) as response:
                    status = int(response.getcode() or 200)
                    raw_body = response.read(1024 * 1024).decode("utf-8", errors="replace")
                    return status, raw_body
            except urllib.error.HTTPError as exc:
                try:
                    if allow_404 and exc.code == 404:
                        return 404, ""
                    err_body = ""
                    try:
                        err_body = exc.read(4096).decode("utf-8", errors="replace")
                    except Exception:
                        err_body = ""
                finally:
                    with suppress(Exception):
                        exc.close()
                safe_err = _redact(err_body or str(exc.reason))
                if exc.code in (429, 500, 502, 503, 504) and attempt < max_attempts:
                    last_error = RuntimeError(
                        f"Cockpit Alertmanager API ({method} {url}) HTTP {exc.code}: {safe_err}"
                    )
                    if self._retry_base_delay > 0:
                        time.sleep(self._retry_base_delay * attempt)
                    continue
                raise RuntimeError(
                    f"Cockpit Alertmanager API ({method} {url}) HTTP {exc.code}: {safe_err}"
                ) from None
            except (urllib.error.URLError, TimeoutError, http.client.HTTPException, OSError) as exc:
                safe_reason = _redact(str(exc))
                last_error = RuntimeError(
                    f"Cockpit Alertmanager API ({method} {url}) erreur réseau: {safe_reason}"
                )
                if attempt < max_attempts:
                    if self._retry_base_delay > 0:
                        time.sleep(self._retry_base_delay * attempt)
                    continue
                raise last_error from None

        assert last_error is not None
        raise last_error

    def create(self, props: dict[str, Any]) -> pulumi.dynamic.CreateResult:
        region = str(props["region"])
        base_url = self._validate_cockpit_url(str(props["alert_manager_url"]), region)
        token = str(props["token"])
        webhook_url = self._validate_webhook_url(str(props["webhook_url"]))
        yaml_body, config_sha256 = self._render_yaml(props)

        self._http_request(
            method="POST",
            url=f"{base_url}/api/v1/alerts",
            token=token,
            body=yaml_body,
            secrets_to_redact=(webhook_url,),
        )

        outs: dict[str, Any] = {
            "alert_manager_url": base_url,
            "region": region,
            "webhook_type": str(props["webhook_type"]),
            "send_resolved": bool(props["send_resolved"]),
            "config_sha256": config_sha256,
            "token": token,
        }
        return pulumi.dynamic.CreateResult(
            id_=f"alertmanager-config:{region}",
            outs=outs,
        )

    def diff(
        self,
        _id: str,
        _olds: dict[str, Any],
        _news: dict[str, Any],
    ) -> pulumi.dynamic.DiffResult:
        unknown = "04da6b54-80e4-46f7-96ec-b56ff0331ba9"

        raw_region = _news.get("region")
        raw_url = _news.get("alert_manager_url")
        raw_webhook_url = _news.get("webhook_url")
        raw_webhook_type = _news.get("webhook_type")
        raw_send_resolved = _news.get("send_resolved")
        raw_token = _news.get("token")

        replaces: list[str] = []
        if raw_region == unknown or _olds.get("region") != str(raw_region):
            replaces.append("region")

        if raw_url == unknown or raw_region == unknown:
            if raw_url == unknown:
                replaces.append("alert_manager_url")
        else:
            new_base_url = self._validate_cockpit_url(str(raw_url), str(raw_region))
            if _olds.get("alert_manager_url") != new_base_url:
                replaces.append("alert_manager_url")

        has_unknown_config = unknown in (raw_webhook_url, raw_webhook_type, raw_send_resolved)
        if has_unknown_config:
            changed = True
        else:
            _, new_sha256 = self._render_yaml(_news)
            changed = (
                bool(replaces)
                or _olds.get("webhook_type") != str(raw_webhook_type)
                or bool(_olds.get("send_resolved")) != bool(raw_send_resolved)
                or _olds.get("config_sha256") != new_sha256
                or raw_token == unknown
                or _olds.get("token") != str(raw_token)
            )
        return pulumi.dynamic.DiffResult(changes=changed, replaces=replaces)

    def update(
        self,
        _id: str,
        _olds: dict[str, Any],
        _news: dict[str, Any],
    ) -> pulumi.dynamic.UpdateResult:
        region = str(_news["region"])
        base_url = self._validate_cockpit_url(str(_news["alert_manager_url"]), region)
        token = str(_news["token"])
        webhook_url = self._validate_webhook_url(str(_news["webhook_url"]))
        yaml_body, config_sha256 = self._render_yaml(_news)

        self._http_request(
            method="POST",
            url=f"{base_url}/api/v1/alerts",
            token=token,
            body=yaml_body,
            secrets_to_redact=(webhook_url,),
        )

        outs: dict[str, Any] = {
            "alert_manager_url": base_url,
            "region": region,
            "webhook_type": str(_news["webhook_type"]),
            "send_resolved": bool(_news["send_resolved"]),
            "config_sha256": config_sha256,
            "token": token,
        }
        return pulumi.dynamic.UpdateResult(outs=outs)

    def read(self, id_: str, props: dict[str, Any]) -> pulumi.dynamic.ReadResult:
        region = str(props["region"])
        base_url = self._validate_cockpit_url(str(props["alert_manager_url"]), region)
        token = str(props["token"])

        status, body = self._http_request(
            method="GET",
            url=f"{base_url}/api/v1/alerts",
            token=token,
            allow_404=True,
        )
        if status == 404:
            return pulumi.dynamic.ReadResult(id_="", outs={})

        remote_sha256 = self._canonical_alertmanager_sha256(body)
        outs: dict[str, Any] = {
            "alert_manager_url": base_url,
            "region": region,
            "webhook_type": str(props.get("webhook_type", "slack")),
            "send_resolved": bool(props.get("send_resolved", True)),
            "config_sha256": remote_sha256,
            "token": token,
        }
        return pulumi.dynamic.ReadResult(id_=id_, outs=outs)

    def delete(self, _id: str, _props: dict[str, Any]) -> None:
        region = str(_props["region"])
        base_url = self._validate_cockpit_url(str(_props["alert_manager_url"]), region)
        token = str(_props["token"])

        self._http_request(
            method="DELETE",
            url=f"{base_url}/api/v1/alerts",
            token=token,
            allow_404=True,
        )


class CockpitAlertmanagerConfig(pulumi.dynamic.Resource):
    """Ressource dynamique Pulumi gérant le receiver Webhook sur Scaleway Cockpit AlertManager."""

    alert_manager_url: pulumi.Output[str]
    region: pulumi.Output[str]
    webhook_type: pulumi.Output[str]
    send_resolved: pulumi.Output[bool]
    config_sha256: pulumi.Output[str]

    def __init__(
        self,
        name: str,
        *,
        alert_manager_url: pulumi.Input[str],
        region: pulumi.Input[str],
        token: pulumi.Input[str],
        webhook_url: pulumi.Input[str],
        webhook_type: pulumi.Input[str] = "slack",
        send_resolved: pulumi.Input[bool] = True,
        opts: pulumi.ResourceOptions | None = None,
    ) -> None:
        merged_opts = pulumi.ResourceOptions.merge(
            opts,
            pulumi.ResourceOptions(
                additional_secret_outputs=["token", "webhook_url"],
                delete_before_replace=True,
            ),
        )
        props: dict[str, Any] = {
            "alert_manager_url": alert_manager_url,
            "region": region,
            "token": pulumi.Output.secret(token),
            "webhook_url": pulumi.Output.secret(webhook_url),
            "webhook_type": webhook_type,
            "send_resolved": send_resolved,
            "config_sha256": None,
        }
        super().__init__(CockpitAlertmanagerConfigProvider(), name, props, merged_opts)


class CockpitRuleGroupProvider(pulumi.dynamic.ResourceProvider):
    """Provider dynamique autonome Pulumi gérant un groupe de règles Loki/Metrics Ruler Cockpit."""

    def __init__(self, *, retry_base_delay: float = 1.0) -> None:
        super().__init__()
        self._retry_base_delay = float(retry_base_delay)

    @staticmethod
    def _validate_ruler_url(
        url: str,
        region: str,
        field_name: str = "ruler_base_url",
    ) -> str:
        import re
        from urllib.parse import unquote, urlsplit

        clean_region = str(region).strip().lower()
        if not re.fullmatch(r"^[a-z]{2}-[a-z]{2,10}$", clean_region):
            raise ValueError(f"Région Scaleway invalide pour {field_name} : {region!r}")

        if (
            not isinstance(url, str)
            or not url
            or url != url.strip()
            or any(ord(ch) < 32 or ord(ch) == 127 for ch in url)
        ):
            raise ValueError(f"URL Cockpit invalide pour {field_name}.")

        parsed = urlsplit(url)
        if parsed.scheme != "https":
            raise ValueError(f"{field_name} doit utiliser le schéma HTTPS strict.")
        if parsed.username is not None or parsed.password is not None:
            raise ValueError(f"{field_name} ne doit pas contenir d'identifiants intégrés.")
        if parsed.query or parsed.fragment:
            raise ValueError(f"{field_name} ne doit pas contenir de query string ni de fragment.")
        try:
            port = parsed.port
        except ValueError:
            raise ValueError(f"Port invalide dans {field_name}.") from None
        if port not in (None, 443):
            raise ValueError(f"{field_name} ne peut utiliser que le port HTTPS standard (443).")

        hostname = (parsed.hostname or "").lower()
        allowed_suffixes = (
            f".cockpit.{clean_region}.scw.cloud",
            f".obs.{clean_region}.scw.cloud",
        )
        matched_suffix = next(
            (s for s in allowed_suffixes if hostname.endswith(s) and len(hostname) > len(s)),
            None,
        )
        if not hostname or hostname.endswith(".") or matched_suffix is None:
            raise ValueError(
                f"Protection anti-SSRF : le domaine de {field_name} doit se terminer par "
                f"l'un de {allowed_suffixes!r}."
            )
        prefix = hostname[: -len(matched_suffix)]
        if not re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?", prefix) or ".." in prefix:
            raise ValueError(f"Protection anti-SSRF : sous-domaine invalide pour {field_name}.")

        decoded_path = unquote(parsed.path)
        double_decoded_path = unquote(decoded_path)
        for candidate_path in (parsed.path, decoded_path, double_decoded_path):
            if ".." in candidate_path or "\\" in candidate_path:
                raise ValueError(f"Chemin invalide dans {field_name}.")

        return url.rstrip("/")

    @staticmethod
    def _validate_ruler_type(value: object) -> str:
        if not isinstance(value, str) or value not in ("loki", "metrics"):
            raise ValueError(
                f"ruler_type invalide : {value!r} (attendu parmi ['loki', 'metrics'])."
            )
        return value

    @staticmethod
    def _rules_url(
        base_url: str,
        namespace: str,
        group_name: str | None = None,
        *,
        ruler_type: str = "loki",
    ) -> str:
        from urllib.parse import quote

        prefix = "prometheus/config/v1/rules" if ruler_type == "metrics" else "loki/api/v1/rules"
        encoded_ns = quote(namespace, safe="")
        if group_name is None:
            return f"{base_url}/{prefix}/{encoded_ns}"
        return f"{base_url}/{prefix}/{encoded_ns}/{quote(group_name, safe='')}"

    @staticmethod
    def _validate_segment(value: str, field_name: str) -> str:
        import re

        clean = str(value).strip()
        if not re.fullmatch(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$", clean) or ".." in clean:
            raise ValueError(f"Segment {field_name} invalide pour Cockpit Ruler : {value!r}")
        return clean

    @staticmethod
    def _canonical_rule_group_sha256(raw_yaml: str) -> str:
        import hashlib
        import json

        import yaml

        fallback = hashlib.sha256(raw_yaml.strip().encode("utf-8")).hexdigest()
        try:
            parsed = yaml.safe_load(raw_yaml)
        except Exception:
            return fallback
        if not isinstance(parsed, dict):
            return fallback

        normalized = dict(parsed)
        raw_rules = normalized.get("rules")
        if isinstance(raw_rules, list):
            normalized_rules: list[Any] = []
            for rule in raw_rules:
                if isinstance(rule, dict):
                    norm_rule = dict(rule)
                    if norm_rule.get("for") in (None, "", "0s", "0m"):
                        norm_rule.pop("for", None)
                    normalized_rules.append(norm_rule)
                else:
                    normalized_rules.append(rule)
            normalized["rules"] = normalized_rules

        try:
            canonical_json = json.dumps(
                normalized,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
            )
        except TypeError, ValueError:
            return fallback
        return hashlib.sha256(canonical_json.encode("utf-8")).hexdigest()

    def _http_request(
        self,
        *,
        method: str,
        url: str,
        token: str,
        body: str | None = None,
        allow_404: bool = False,
        ruler_type: str = "loki",
    ) -> tuple[int, str]:
        import http.client
        import re
        import ssl
        import time
        import urllib.error
        import urllib.request
        from contextlib import suppress

        api_label = (
            "Cockpit Metrics Ruler API" if ruler_type == "metrics" else "Cockpit Loki Ruler API"
        )
        if not token or not token.strip():
            raise ValueError(f"Token Cockpit manquant pour l'appel {api_label}.")

        class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
            def redirect_request(
                self,
                req: Any,
                fp: Any,
                code: int,
                msg: str,
                headers: Any,
                newurl: str,
            ) -> None:
                raise urllib.error.HTTPError(
                    req.full_url,
                    code,
                    "Redirects are disabled for Cockpit API requests",
                    headers,
                    fp,
                )

        def _redact(text: str) -> str:
            sanitized = text.replace(token, "[REDACTED]") if token else text
            sanitized = re.sub(
                r"https?://[^\s\"'<>]+",
                lambda m: m.group(0) if m.group(0).startswith(url) else "[REDACTED_URL]",
                sanitized,
            )
            sanitized = re.sub(r"[\x00-\x1f\x7f]+", " ", sanitized)
            return sanitized[:512]

        headers: dict[str, str] = {"X-Token": token}
        data: bytes | None = None
        if body is not None:
            headers["Content-Type"] = "application/yaml"
            data = body.encode("utf-8")

        opener = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=ssl.create_default_context()),
            _NoRedirectHandler(),
        )

        max_attempts = 3
        last_error: Exception | None = None
        for attempt in range(1, max_attempts + 1):
            req = urllib.request.Request(url, data=data, headers=headers, method=method)
            try:
                with opener.open(req, timeout=15) as response:
                    status = int(response.getcode() or 200)
                    raw_body = response.read(1024 * 1024).decode("utf-8", errors="replace")
                    return status, raw_body
            except urllib.error.HTTPError as exc:
                try:
                    if allow_404 and exc.code == 404:
                        return 404, ""
                    err_body = ""
                    try:
                        err_body = exc.read(4096).decode("utf-8", errors="replace")
                    except Exception:
                        err_body = ""
                finally:
                    with suppress(Exception):
                        exc.close()
                safe_err = _redact(err_body or str(exc.reason))
                if exc.code in (429, 500, 502, 503, 504) and attempt < max_attempts:
                    last_error = RuntimeError(
                        f"{api_label} ({method} {url}) HTTP {exc.code}: {safe_err}"
                    )
                    if self._retry_base_delay > 0:
                        time.sleep(self._retry_base_delay * attempt)
                    continue
                raise RuntimeError(
                    f"{api_label} ({method} {url}) HTTP {exc.code}: {safe_err}"
                ) from None
            except (urllib.error.URLError, TimeoutError, http.client.HTTPException, OSError) as exc:
                safe_reason = _redact(str(exc))
                last_error = RuntimeError(
                    f"{api_label} ({method} {url}) erreur réseau: {safe_reason}"
                )
                if attempt < max_attempts:
                    if self._retry_base_delay > 0:
                        time.sleep(self._retry_base_delay * attempt)
                    continue
                raise last_error from None

        assert last_error is not None
        raise last_error

    def create(self, props: dict[str, Any]) -> pulumi.dynamic.CreateResult:
        import yaml

        region = str(props["region"])
        ruler_type = self._validate_ruler_type(props.get("ruler_type", "loki"))
        base_url = self._validate_ruler_url(str(props["ruler_base_url"]), region)
        namespace = self._validate_segment(str(props["namespace"]), "namespace")
        group_name = self._validate_segment(str(props["group_name"]), "group_name")
        canonical_yaml = str(props["canonical_yaml"])
        if not canonical_yaml.strip():
            raise ValueError("canonical_yaml ne peut pas être vide.")
        try:
            parsed_doc = yaml.safe_load(canonical_yaml)
        except Exception as exc:
            raise ValueError(f"canonical_yaml invalide : {exc}") from exc
        if not isinstance(parsed_doc, dict) or parsed_doc.get("name") != group_name:
            yaml_name = parsed_doc.get("name") if isinstance(parsed_doc, dict) else None
            raise ValueError(
                f"Incohérence entre group_name ({group_name!r}) et le champ YAML 'name' "
                f"({yaml_name!r})."
            )
        token = str(props["token"])
        content_sha256 = self._canonical_rule_group_sha256(canonical_yaml)

        self._http_request(
            method="POST",
            url=self._rules_url(base_url, namespace, ruler_type=ruler_type),
            token=token,
            body=canonical_yaml,
            ruler_type=ruler_type,
        )

        outs: dict[str, Any] = {
            "ruler_base_url": base_url,
            "region": region,
            "namespace": namespace,
            "group_name": group_name,
            "ruler_type": ruler_type,
            "content_sha256": content_sha256,
            "token": token,
        }
        return pulumi.dynamic.CreateResult(
            id_=f"{ruler_type}-rule-group:{region}:{namespace}/{group_name}",
            outs=outs,
        )

    def diff(
        self,
        _id: str,
        _olds: dict[str, Any],
        _news: dict[str, Any],
    ) -> pulumi.dynamic.DiffResult:
        unknown = "04da6b54-80e4-46f7-96ec-b56ff0331ba9"

        raw_region = _news.get("region")
        raw_url = _news.get("ruler_base_url")
        raw_namespace = _news.get("namespace")
        raw_group_name = _news.get("group_name")
        raw_ruler_type = _news.get("ruler_type", "loki")
        raw_yaml = _news.get("canonical_yaml")
        raw_token = _news.get("token")

        replaces: list[str] = []
        if raw_region == unknown or _olds.get("region") != str(raw_region):
            replaces.append("region")

        if raw_ruler_type == unknown:
            replaces.append("ruler_type")
        else:
            new_ruler_type = self._validate_ruler_type(raw_ruler_type)
            old_ruler_type = str(_olds.get("ruler_type", "loki"))
            if old_ruler_type != new_ruler_type:
                replaces.append("ruler_type")

        if raw_url == unknown or raw_region == unknown:
            if raw_url == unknown:
                replaces.append("ruler_base_url")
        else:
            new_base_url = self._validate_ruler_url(str(raw_url), str(raw_region))
            if _olds.get("ruler_base_url") != new_base_url:
                replaces.append("ruler_base_url")

        if raw_namespace == unknown:
            replaces.append("namespace")
        else:
            new_namespace = self._validate_segment(str(raw_namespace), "namespace")
            if _olds.get("namespace") != new_namespace:
                replaces.append("namespace")

        if raw_group_name == unknown:
            replaces.append("group_name")
        else:
            new_group_name = self._validate_segment(str(raw_group_name), "group_name")
            if _olds.get("group_name") != new_group_name:
                replaces.append("group_name")

        if raw_yaml == unknown:
            changed = True
        else:
            new_sha256 = self._canonical_rule_group_sha256(str(raw_yaml))
            changed = (
                bool(replaces)
                or _olds.get("content_sha256") != new_sha256
                or raw_token == unknown
                or _olds.get("token") != str(raw_token)
            )
        return pulumi.dynamic.DiffResult(changes=changed, replaces=replaces)

    def update(
        self,
        _id: str,
        _olds: dict[str, Any],
        _news: dict[str, Any],
    ) -> pulumi.dynamic.UpdateResult:
        import yaml

        region = str(_news["region"])
        ruler_type = self._validate_ruler_type(_news.get("ruler_type", "loki"))
        base_url = self._validate_ruler_url(str(_news["ruler_base_url"]), region)
        namespace = self._validate_segment(str(_news["namespace"]), "namespace")
        group_name = self._validate_segment(str(_news["group_name"]), "group_name")
        canonical_yaml = str(_news["canonical_yaml"])
        if not canonical_yaml.strip():
            raise ValueError("canonical_yaml ne peut pas être vide.")
        try:
            parsed_doc = yaml.safe_load(canonical_yaml)
        except Exception as exc:
            raise ValueError(f"canonical_yaml invalide : {exc}") from exc
        if not isinstance(parsed_doc, dict) or parsed_doc.get("name") != group_name:
            yaml_name = parsed_doc.get("name") if isinstance(parsed_doc, dict) else None
            raise ValueError(
                f"Incohérence entre group_name ({group_name!r}) et le champ YAML 'name' "
                f"({yaml_name!r})."
            )
        token = str(_news["token"])
        content_sha256 = self._canonical_rule_group_sha256(canonical_yaml)

        self._http_request(
            method="POST",
            url=self._rules_url(base_url, namespace, ruler_type=ruler_type),
            token=token,
            body=canonical_yaml,
            ruler_type=ruler_type,
        )

        outs: dict[str, Any] = {
            "ruler_base_url": base_url,
            "region": region,
            "namespace": namespace,
            "group_name": group_name,
            "ruler_type": ruler_type,
            "content_sha256": content_sha256,
            "token": token,
        }
        return pulumi.dynamic.UpdateResult(outs=outs)

    def read(self, id_: str, props: dict[str, Any]) -> pulumi.dynamic.ReadResult:
        region = str(props["region"])
        ruler_type = self._validate_ruler_type(props.get("ruler_type", "loki"))
        base_url = self._validate_ruler_url(str(props["ruler_base_url"]), region)
        namespace = self._validate_segment(str(props["namespace"]), "namespace")
        group_name = self._validate_segment(str(props["group_name"]), "group_name")
        token = str(props["token"])

        status, body = self._http_request(
            method="GET",
            url=self._rules_url(base_url, namespace, group_name, ruler_type=ruler_type),
            token=token,
            allow_404=True,
            ruler_type=ruler_type,
        )
        if status == 404:
            return pulumi.dynamic.ReadResult(id_="", outs={})

        remote_sha256 = self._canonical_rule_group_sha256(body)
        outs: dict[str, Any] = {
            "ruler_base_url": base_url,
            "region": region,
            "namespace": namespace,
            "group_name": group_name,
            "ruler_type": ruler_type,
            "content_sha256": remote_sha256,
            "token": token,
        }
        return pulumi.dynamic.ReadResult(id_=id_, outs=outs)

    def delete(self, _id: str, _props: dict[str, Any]) -> None:
        region = str(_props["region"])
        ruler_type = self._validate_ruler_type(_props.get("ruler_type", "loki"))
        base_url = self._validate_ruler_url(str(_props["ruler_base_url"]), region)
        namespace = self._validate_segment(str(_props["namespace"]), "namespace")
        group_name = self._validate_segment(str(_props["group_name"]), "group_name")
        token = str(_props["token"])

        self._http_request(
            method="DELETE",
            url=self._rules_url(base_url, namespace, group_name, ruler_type=ruler_type),
            token=token,
            allow_404=True,
            ruler_type=ruler_type,
        )


class CockpitRuleGroup(pulumi.dynamic.Resource):
    """Ressource dynamique Pulumi déclarant un groupe de règles Loki/Metrics Ruler sur Cockpit."""

    ruler_base_url: pulumi.Output[str]
    region: pulumi.Output[str]
    namespace: pulumi.Output[str]
    group_name: pulumi.Output[str]
    ruler_type: pulumi.Output[str]
    content_sha256: pulumi.Output[str]

    def __init__(
        self,
        name: str,
        *,
        ruler_base_url: pulumi.Input[str],
        region: pulumi.Input[str],
        namespace: pulumi.Input[str],
        group_name: pulumi.Input[str],
        canonical_yaml: pulumi.Input[str],
        token: pulumi.Input[str],
        ruler_type: pulumi.Input[str] = "loki",
        opts: pulumi.ResourceOptions | None = None,
    ) -> None:
        if isinstance(ruler_type, str):
            CockpitRuleGroupProvider._validate_ruler_type(ruler_type)
        merged_opts = pulumi.ResourceOptions.merge(
            opts,
            pulumi.ResourceOptions(additional_secret_outputs=["token"]),
        )
        props: dict[str, Any] = {
            "ruler_base_url": ruler_base_url,
            "region": region,
            "namespace": namespace,
            "group_name": group_name,
            "ruler_type": ruler_type,
            "canonical_yaml": canonical_yaml,
            "token": pulumi.Output.secret(token),
            "content_sha256": None,
        }
        super().__init__(CockpitRuleGroupProvider(), name, props, merged_opts)


def validate_cockpit_endpoint_url(
    url: str,
    region: str,
    *,
    field_name: str = "endpoint_url",
) -> str:
    """Valide strictement une URL API Cockpit (`.cockpit.` ou `.obs.<region>.scw.cloud`)."""
    return CockpitAlertmanagerConfigProvider._validate_cockpit_url(
        url,
        region,
        field_name=field_name,
    )


def validate_cockpit_grafana_url(
    url: str,
    region: str,
    *,
    field_name: str = "cockpit_grafana_url",
) -> str:
    """Valide strictement une URL Grafana Scaleway Cockpit (global `.scaleway.com` ou régional)."""
    clean_region = str(region).strip().lower()
    return CockpitAlertmanagerConfigProvider._validate_cockpit_url(
        url,
        clean_region,
        field_name=field_name,
        allowed_suffixes=(
            ".dashboard.cockpit.scaleway.com",
            f".dashboard.obs.{clean_region}.scw.cloud",
            f".dashboard.cockpit.{clean_region}.scw.cloud",
        ),
    )


def validate_webhook_url(url: str) -> str:
    """Valide une URL webhook (HTTPS, sans IP privée/loopback/CGNAT ni hôte local)."""
    return CockpitAlertmanagerConfigProvider._validate_webhook_url(url)


def render_alertmanager_webhook_yaml(
    *,
    webhook_url: str,
    webhook_type: str,
    send_resolved: bool,
) -> str:
    """Génère la configuration YAML Mimir Alertmanager (100 % webhook, zéro email)."""
    body, _ = CockpitAlertmanagerConfigProvider._render_yaml(
        {
            "webhook_url": webhook_url,
            "webhook_type": webhook_type,
            "send_resolved": send_resolved,
        }
    )
    return body
