from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from typing import Any
from urllib.parse import urlsplit

import pulumi
import pulumi.dynamic

_ALLOWED_WEBHOOK_TYPES: frozenset[str] = frozenset({"slack", "generic"})
_REGION_RE = re.compile(r"^[a-z]{2}-[a-z]{2,10}$")
_SAFE_PATH_SEGMENT_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$")
_CGNAT_IPV4_NET = ipaddress.IPv4Network("100.64.0.0/10")
_BLOCKED_WEBHOOK_SUFFIXES: tuple[str, ...] = (
    ".localhost",
    ".local",
    ".internal",
    ".localdomain",
    ".home.arpa",
)


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in value)


def validate_cockpit_endpoint_url(
    url: str,
    region: str,
    *,
    field_name: str = "endpoint_url",
) -> str:
    """Valide strictement une URL API Cockpit (HTTPS + `.cockpit.<region>.scw.cloud`)."""
    clean_region = region.strip().lower()
    if not _REGION_RE.fullmatch(clean_region):
        raise ValueError(f"Région Scaleway invalide pour {field_name} : {region!r}")

    if not isinstance(url, str) or not url or url != url.strip() or _has_control_chars(url):
        raise ValueError(f"URL Cockpit invalide pour {field_name}.")

    parsed = urlsplit(url)
    if parsed.scheme != "https":
        raise ValueError(f"{field_name} doit utiliser le schéma HTTPS strict.")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError(f"{field_name} ne doit pas contenir d'identifiants intégrés.")
    if parsed.query or parsed.fragment:
        raise ValueError(f"{field_name} ne doit pas contenir de query string ni de fragment.")
    if parsed.port not in (None, 443):
        raise ValueError(f"{field_name} ne peut utiliser que le port HTTPS standard (443).")

    hostname = (parsed.hostname or "").lower()
    expected_suffix = f".cockpit.{clean_region}.scw.cloud"
    if (
        not hostname
        or hostname.endswith(".")
        or not hostname.endswith(expected_suffix)
        or len(hostname) <= len(expected_suffix)
    ):
        raise ValueError(
            f"Protection anti-SSRF : le domaine de {field_name} doit se terminer par "
            f"{expected_suffix!r}."
        )

    prefix = hostname[: -len(expected_suffix)]
    if not re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?", prefix) or ".." in prefix:
        raise ValueError(f"Protection anti-SSRF : sous-domaine invalide pour {field_name}.")

    if ".." in parsed.path:
        raise ValueError(f"Chemin invalide dans {field_name}.")

    return url.rstrip("/")


def _is_disallowed_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return _is_disallowed_ip(ip.ipv4_mapped)
    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    ):
        return True
    return isinstance(ip, ipaddress.IPv4Address) and ip in _CGNAT_IPV4_NET


def validate_webhook_url(url: str) -> str:
    """Valide une URL webhook (HTTPS, sans IP privée/loopback/CGNAT ni hôte local).

    Ne révèle jamais la valeur de `url` dans les messages d'erreur.
    """
    if not isinstance(url, str) or not url or url != url.strip() or _has_control_chars(url):
        raise ValueError("URL webhook invalide : chaîne vide, espaces ou caractères de contrôle.")

    parsed = urlsplit(url)
    if parsed.scheme != "https":
        raise ValueError("URL webhook invalide : le schéma HTTPS est obligatoire.")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("URL webhook invalide : identifiants intégrés dans l'URL interdits.")

    raw_host = parsed.hostname
    if not raw_host:
        raise ValueError("URL webhook invalide : hostname absent.")

    host = raw_host.lower().rstrip(".")
    if not host or host == "localhost" or host.endswith(_BLOCKED_WEBHOOK_SUFFIXES):
        raise ValueError(
            "Protection anti-SSRF : les hôtes locaux (localhost, .local, .internal) sont interdits "
            "pour webhook_url."
        )

    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        if "." not in host:
            raise ValueError(
                "Protection anti-SSRF : hostname webhook non qualifié (FQDN public requis)."
            ) from None
    else:
        if _is_disallowed_ip(ip):
            raise ValueError(
                "Protection anti-SSRF : les adresses IP privées, loopback, link-local, CGNAT ou "
                "multicast sont interdites pour webhook_url."
            )

    return url


def render_alertmanager_webhook_yaml(
    *,
    webhook_url: str,
    webhook_type: str,
    send_resolved: bool,
) -> str:
    """Génère la configuration YAML Mimir Alertmanager (100 % webhook, zéro email)."""
    validate_webhook_url(webhook_url)
    if webhook_type not in _ALLOWED_WEBHOOK_TYPES:
        raise ValueError(
            f"webhook_type invalide : {webhook_type!r} "
            f"(attendu parmi {sorted(_ALLOWED_WEBHOOK_TYPES)})."
        )
    if not isinstance(send_resolved, bool):
        raise ValueError("send_resolved doit être un booléen.")

    quoted_url = json.dumps(webhook_url)
    resolved_str = "true" if send_resolved else "false"

    if webhook_type == "slack":
        receiver_block = (
            "      slack_configs:\n"
            f"        - api_url: {quoted_url}\n"
            f"          send_resolved: {resolved_str}\n"
            "          title: '[{{ .Status | toUpper }}] {{ .CommonLabels.alertname }}'\n"
            "          text: '{{ range .Alerts }}*{{ .Labels.severity | toUpper }}*: "
            "{{ .Annotations.summary }}\\n{{ .Annotations.description }}\\n{{ end }}'\n"
        )
    else:
        receiver_block = (
            "      webhook_configs:\n"
            f"        - url: {quoted_url}\n"
            f"          send_resolved: {resolved_str}\n"
        )

    return (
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
        "  receivers:\n"
        "    - name: document-ia-webhook\n"
        f"{receiver_block}"
    )


def compute_config_sha256(content: str) -> str:
    """Calcule le digest SHA-256 canonique d'un document YAML/texte (sans espaces de fin)."""
    return hashlib.sha256(content.strip().encode("utf-8")).hexdigest()


class CockpitAlertmanagerConfigProvider(pulumi.dynamic.ResourceProvider):
    """Provider dynamique autonome Pulumi gérant la configuration Webhook Mimir Alertmanager.

    Toutes les méthodes n'utilisent que la bibliothèque standard Python (compatibilité
    `dill` / `cloudpickle` sur Python 3.14).
    """

    def __init__(self, *, retry_base_delay: float = 1.0) -> None:
        super().__init__()
        self._retry_base_delay = float(retry_base_delay)

    @staticmethod
    def _validate_cockpit_url(url: str, region: str) -> str:
        import re
        from urllib.parse import urlsplit

        clean_region = str(region).strip().lower()
        if not re.fullmatch(r"^[a-z]{2}-[a-z]{2,10}$", clean_region):
            raise ValueError(f"Région Scaleway invalide : {region!r}")

        if (
            not isinstance(url, str)
            or not url
            or url != url.strip()
            or any(ord(ch) < 32 or ord(ch) == 127 for ch in url)
        ):
            raise ValueError("alert_manager_url invalide.")

        parsed = urlsplit(url)
        if parsed.scheme != "https":
            raise ValueError("alert_manager_url doit utiliser HTTPS.")
        if parsed.username is not None or parsed.password is not None:
            raise ValueError("alert_manager_url ne doit pas contenir d'identifiants.")
        if parsed.query or parsed.fragment:
            raise ValueError("alert_manager_url ne doit pas contenir de query ou fragment.")
        if parsed.port not in (None, 443):
            raise ValueError("alert_manager_url doit utiliser le port HTTPS standard (443).")

        hostname = (parsed.hostname or "").lower()
        suffix = f".cockpit.{clean_region}.scw.cloud"
        if (
            not hostname
            or hostname.endswith(".")
            or not hostname.endswith(suffix)
            or len(hostname) <= len(suffix)
        ):
            raise ValueError(f"Protection anti-SSRF : alert_manager_url doit finir par {suffix!r}.")
        prefix = hostname[: -len(suffix)]
        if not re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?", prefix) or ".." in prefix:
            raise ValueError("Protection anti-SSRF : sous-domaine alert_manager_url invalide.")
        if ".." in parsed.path:
            raise ValueError("Chemin alert_manager_url invalide.")
        return url.rstrip("/")

    @staticmethod
    def _validate_webhook_url(url: str) -> str:
        import ipaddress
        from urllib.parse import urlsplit

        if (
            not isinstance(url, str)
            or not url
            or url != url.strip()
            or any(ord(ch) < 32 or ord(ch) == 127 for ch in url)
        ):
            raise ValueError("URL webhook invalide.")

        parsed = urlsplit(url)
        if parsed.scheme != "https":
            raise ValueError("URL webhook invalide : HTTPS obligatoire.")
        if parsed.username is not None or parsed.password is not None:
            raise ValueError("URL webhook invalide : identifiants intégrés interdits.")

        raw_host = parsed.hostname
        if not raw_host:
            raise ValueError("URL webhook invalide : hostname manquant.")
        host = raw_host.lower().rstrip(".")
        blocked_suffixes = (".localhost", ".local", ".internal", ".localdomain", ".home.arpa")
        if not host or host == "localhost" or host.endswith(blocked_suffixes):
            raise ValueError("Protection anti-SSRF : hôte local interdit pour webhook_url.")

        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            if "." not in host:
                raise ValueError(
                    "Protection anti-SSRF : FQDN public requis pour webhook_url."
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

    @classmethod
    def _render_yaml(cls, props: dict[str, Any]) -> tuple[str, str]:
        import hashlib
        import json

        webhook_url = cls._validate_webhook_url(str(props.get("webhook_url", "")))
        webhook_type = str(props.get("webhook_type", "slack"))
        if webhook_type not in ("slack", "generic"):
            raise ValueError(f"webhook_type invalide : {webhook_type!r}")
        send_resolved = bool(props.get("send_resolved", True))

        quoted_url = json.dumps(webhook_url)
        resolved_str = "true" if send_resolved else "false"
        if webhook_type == "slack":
            receiver_block = (
                "      slack_configs:\n"
                f"        - api_url: {quoted_url}\n"
                f"          send_resolved: {resolved_str}\n"
                "          title: '[{{ .Status | toUpper }}] {{ .CommonLabels.alertname }}'\n"
                "          text: '{{ range .Alerts }}*{{ .Labels.severity | toUpper }}*: "
                "{{ .Annotations.summary }}\\n{{ .Annotations.description }}\\n{{ end }}'\n"
            )
        else:
            receiver_block = (
                "      webhook_configs:\n"
                f"        - url: {quoted_url}\n"
                f"          send_resolved: {resolved_str}\n"
            )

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
            "  receivers:\n"
            "    - name: document-ia-webhook\n"
            f"{receiver_block}"
        )
        digest = hashlib.sha256(body.strip().encode("utf-8")).hexdigest()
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
        import ssl
        import time
        import urllib.error
        import urllib.request

        if not token or not token.strip():
            raise ValueError("Token Cockpit manquant pour l'appel Alertmanager API.")

        class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
            def redirect_request(
                self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str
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
                    raw_body = response.read().decode("utf-8", errors="replace")
                    return status, raw_body
            except urllib.error.HTTPError as exc:
                if allow_404 and exc.code == 404:
                    return 404, ""
                err_body = ""
                try:
                    err_body = exc.read().decode("utf-8", errors="replace")
                except Exception:
                    err_body = ""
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
            except (urllib.error.URLError, TimeoutError) as exc:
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
            id_=f"alertmanager-config:{region}:{config_sha256[:12]}",
            outs=outs,
        )

    def diff(
        self,
        _id: str,
        _olds: dict[str, Any],
        _news: dict[str, Any],
    ) -> pulumi.dynamic.DiffResult:
        region = str(_news["region"])
        new_base_url = self._validate_cockpit_url(str(_news["alert_manager_url"]), region)
        _, new_sha256 = self._render_yaml(_news)

        replaces: list[str] = []
        if _olds.get("alert_manager_url") != new_base_url:
            replaces.append("alert_manager_url")
        if _olds.get("region") != region:
            replaces.append("region")

        changed = (
            bool(replaces)
            or _olds.get("webhook_type") != str(_news["webhook_type"])
            or bool(_olds.get("send_resolved")) != bool(_news["send_resolved"])
            or _olds.get("config_sha256") != new_sha256
            or _olds.get("token") != str(_news["token"])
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
        import hashlib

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

        remote_sha256 = hashlib.sha256(body.strip().encode("utf-8")).hexdigest()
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
            pulumi.ResourceOptions(additional_secret_outputs=["token", "webhook_url"]),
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
    """Provider dynamique autonome Pulumi gérant un groupe de règles Loki Ruler sur Cockpit."""

    def __init__(self, *, retry_base_delay: float = 1.0) -> None:
        super().__init__()
        self._retry_base_delay = float(retry_base_delay)

    @staticmethod
    def _validate_ruler_url(url: str, region: str) -> str:
        import re
        from urllib.parse import urlsplit

        clean_region = str(region).strip().lower()
        if not re.fullmatch(r"^[a-z]{2}-[a-z]{2,10}$", clean_region):
            raise ValueError(f"Région Scaleway invalide : {region!r}")

        if (
            not isinstance(url, str)
            or not url
            or url != url.strip()
            or any(ord(ch) < 32 or ord(ch) == 127 for ch in url)
        ):
            raise ValueError("ruler_base_url invalide.")

        parsed = urlsplit(url)
        if parsed.scheme != "https":
            raise ValueError("ruler_base_url doit utiliser HTTPS.")
        if parsed.username is not None or parsed.password is not None:
            raise ValueError("ruler_base_url ne doit pas contenir d'identifiants.")
        if parsed.query or parsed.fragment:
            raise ValueError("ruler_base_url ne doit pas contenir de query ou fragment.")
        if parsed.port not in (None, 443):
            raise ValueError("ruler_base_url doit utiliser le port HTTPS standard (443).")

        hostname = (parsed.hostname or "").lower()
        suffix = f".cockpit.{clean_region}.scw.cloud"
        if (
            not hostname
            or hostname.endswith(".")
            or not hostname.endswith(suffix)
            or len(hostname) <= len(suffix)
        ):
            raise ValueError(f"Protection anti-SSRF : ruler_base_url doit finir par {suffix!r}.")
        prefix = hostname[: -len(suffix)]
        if not re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?", prefix) or ".." in prefix:
            raise ValueError("Protection anti-SSRF : sous-domaine ruler_base_url invalide.")
        if ".." in parsed.path:
            raise ValueError("Chemin ruler_base_url invalide.")
        return url.rstrip("/")

    @staticmethod
    def _validate_segment(value: str, field_name: str) -> str:
        import re

        clean = str(value).strip()
        if not re.fullmatch(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$", clean) or ".." in clean:
            raise ValueError(f"Segment {field_name} invalide pour Loki Ruler : {value!r}")
        return clean

    def _http_request(
        self,
        *,
        method: str,
        url: str,
        token: str,
        body: str | None = None,
        allow_404: bool = False,
    ) -> tuple[int, str]:
        import ssl
        import time
        import urllib.error
        import urllib.request

        if not token or not token.strip():
            raise ValueError("Token Cockpit manquant pour l'appel Loki Ruler API.")

        class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
            def redirect_request(
                self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str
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
                    raw_body = response.read().decode("utf-8", errors="replace")
                    return status, raw_body
            except urllib.error.HTTPError as exc:
                if allow_404 and exc.code == 404:
                    return 404, ""
                err_body = ""
                try:
                    err_body = exc.read().decode("utf-8", errors="replace")
                except Exception:
                    err_body = ""
                safe_err = _redact(err_body or str(exc.reason))
                if exc.code in (429, 500, 502, 503, 504) and attempt < max_attempts:
                    last_error = RuntimeError(
                        f"Cockpit Loki Ruler API ({method} {url}) HTTP {exc.code}: {safe_err}"
                    )
                    if self._retry_base_delay > 0:
                        time.sleep(self._retry_base_delay * attempt)
                    continue
                raise RuntimeError(
                    f"Cockpit Loki Ruler API ({method} {url}) HTTP {exc.code}: {safe_err}"
                ) from None
            except (urllib.error.URLError, TimeoutError) as exc:
                safe_reason = _redact(str(exc))
                last_error = RuntimeError(
                    f"Cockpit Loki Ruler API ({method} {url}) erreur réseau: {safe_reason}"
                )
                if attempt < max_attempts:
                    if self._retry_base_delay > 0:
                        time.sleep(self._retry_base_delay * attempt)
                    continue
                raise last_error from None

        assert last_error is not None
        raise last_error

    def create(self, props: dict[str, Any]) -> pulumi.dynamic.CreateResult:
        import hashlib
        from urllib.parse import quote

        region = str(props["region"])
        base_url = self._validate_ruler_url(str(props["ruler_base_url"]), region)
        namespace = self._validate_segment(str(props["namespace"]), "namespace")
        group_name = self._validate_segment(str(props["group_name"]), "group_name")
        canonical_yaml = str(props["canonical_yaml"])
        if not canonical_yaml.strip():
            raise ValueError("canonical_yaml ne peut pas être vide.")
        token = str(props["token"])
        content_sha256 = hashlib.sha256(canonical_yaml.strip().encode("utf-8")).hexdigest()

        self._http_request(
            method="POST",
            url=f"{base_url}/loki/api/v1/rules/{quote(namespace, safe='')}",
            token=token,
            body=canonical_yaml,
        )

        outs: dict[str, Any] = {
            "ruler_base_url": base_url,
            "region": region,
            "namespace": namespace,
            "group_name": group_name,
            "content_sha256": content_sha256,
            "token": token,
        }
        return pulumi.dynamic.CreateResult(
            id_=f"loki-rule-group:{region}:{namespace}/{group_name}",
            outs=outs,
        )

    def diff(
        self,
        _id: str,
        _olds: dict[str, Any],
        _news: dict[str, Any],
    ) -> pulumi.dynamic.DiffResult:
        import hashlib

        region = str(_news["region"])
        new_base_url = self._validate_ruler_url(str(_news["ruler_base_url"]), region)
        new_namespace = self._validate_segment(str(_news["namespace"]), "namespace")
        new_group_name = self._validate_segment(str(_news["group_name"]), "group_name")
        new_sha256 = hashlib.sha256(
            str(_news["canonical_yaml"]).strip().encode("utf-8")
        ).hexdigest()

        replaces: list[str] = []
        if _olds.get("ruler_base_url") != new_base_url:
            replaces.append("ruler_base_url")
        if _olds.get("region") != region:
            replaces.append("region")
        if _olds.get("namespace") != new_namespace:
            replaces.append("namespace")
        if _olds.get("group_name") != new_group_name:
            replaces.append("group_name")

        changed = (
            bool(replaces)
            or _olds.get("content_sha256") != new_sha256
            or _olds.get("token") != str(_news["token"])
        )
        return pulumi.dynamic.DiffResult(changes=changed, replaces=replaces)

    def update(
        self,
        _id: str,
        _olds: dict[str, Any],
        _news: dict[str, Any],
    ) -> pulumi.dynamic.UpdateResult:
        import hashlib
        from urllib.parse import quote

        region = str(_news["region"])
        base_url = self._validate_ruler_url(str(_news["ruler_base_url"]), region)
        namespace = self._validate_segment(str(_news["namespace"]), "namespace")
        group_name = self._validate_segment(str(_news["group_name"]), "group_name")
        canonical_yaml = str(_news["canonical_yaml"])
        if not canonical_yaml.strip():
            raise ValueError("canonical_yaml ne peut pas être vide.")
        token = str(_news["token"])
        content_sha256 = hashlib.sha256(canonical_yaml.strip().encode("utf-8")).hexdigest()

        self._http_request(
            method="POST",
            url=f"{base_url}/loki/api/v1/rules/{quote(namespace, safe='')}",
            token=token,
            body=canonical_yaml,
        )

        outs: dict[str, Any] = {
            "ruler_base_url": base_url,
            "region": region,
            "namespace": namespace,
            "group_name": group_name,
            "content_sha256": content_sha256,
            "token": token,
        }
        return pulumi.dynamic.UpdateResult(outs=outs)

    def read(self, id_: str, props: dict[str, Any]) -> pulumi.dynamic.ReadResult:
        import hashlib
        from urllib.parse import quote

        region = str(props["region"])
        base_url = self._validate_ruler_url(str(props["ruler_base_url"]), region)
        namespace = self._validate_segment(str(props["namespace"]), "namespace")
        group_name = self._validate_segment(str(props["group_name"]), "group_name")
        token = str(props["token"])

        status, body = self._http_request(
            method="GET",
            url=(
                f"{base_url}/loki/api/v1/rules/"
                f"{quote(namespace, safe='')}/{quote(group_name, safe='')}"
            ),
            token=token,
            allow_404=True,
        )
        if status == 404:
            return pulumi.dynamic.ReadResult(id_="", outs={})

        remote_sha256 = hashlib.sha256(body.strip().encode("utf-8")).hexdigest()
        outs: dict[str, Any] = {
            "ruler_base_url": base_url,
            "region": region,
            "namespace": namespace,
            "group_name": group_name,
            "content_sha256": remote_sha256,
            "token": token,
        }
        return pulumi.dynamic.ReadResult(id_=id_, outs=outs)

    def delete(self, _id: str, _props: dict[str, Any]) -> None:
        from urllib.parse import quote

        region = str(_props["region"])
        base_url = self._validate_ruler_url(str(_props["ruler_base_url"]), region)
        namespace = self._validate_segment(str(_props["namespace"]), "namespace")
        group_name = self._validate_segment(str(_props["group_name"]), "group_name")
        token = str(_props["token"])

        self._http_request(
            method="DELETE",
            url=(
                f"{base_url}/loki/api/v1/rules/"
                f"{quote(namespace, safe='')}/{quote(group_name, safe='')}"
            ),
            token=token,
            allow_404=True,
        )


class CockpitRuleGroup(pulumi.dynamic.Resource):
    """Ressource dynamique Pulumi déclarant un groupe de règles Loki Ruler sur Scaleway Cockpit."""

    ruler_base_url: pulumi.Output[str]
    region: pulumi.Output[str]
    namespace: pulumi.Output[str]
    group_name: pulumi.Output[str]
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
        opts: pulumi.ResourceOptions | None = None,
    ) -> None:
        merged_opts = pulumi.ResourceOptions.merge(
            opts,
            pulumi.ResourceOptions(additional_secret_outputs=["token"]),
        )
        props: dict[str, Any] = {
            "ruler_base_url": ruler_base_url,
            "region": region,
            "namespace": namespace,
            "group_name": group_name,
            "canonical_yaml": canonical_yaml,
            "token": pulumi.Output.secret(token),
            "content_sha256": None,
        }
        super().__init__(CockpitRuleGroupProvider(), name, props, merged_opts)
