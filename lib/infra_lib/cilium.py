from __future__ import annotations

import ipaddress
import re
from collections.abc import Sequence
from typing import Any
from urllib.parse import urlsplit

CILIUM_API_VERSION = "cilium.io/v2"

_DNS_FQDN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def validate_fqdn_match_name(host: str, field_name: str) -> str:
    """Valide un FQDN RFC 1123 strict (sans wildcard ni IP littérale) et le normalise en minuscules.

    Invariants fail-closed :
    - Chaîne non vide, <= 253 caractères, multi-labels (au moins un `.`), sans point final.
    - Zéro wildcard (`*`), zéro caractère de contrôle / espace.
    - Zéro adresse IPv4 ou IPv6 littérale.
    - Chaque label respecte RFC 1123 (`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`).
    """
    if not isinstance(host, str) or not host.strip():
        raise ValueError(f"{field_name} invalide : FQDN non vide requis (reçu : {host!r}).")
    cleaned = host.strip().lower()
    if any(ch in cleaned for ch in (" ", "\t", "\r", "\n")) or "*" in cleaned:
        raise ValueError(
            f"{field_name} invalide : wildcard ou espace interdit dans un FQDN (reçu : {host!r})."
        )
    if len(cleaned) > 253 or "." not in cleaned or cleaned.startswith(".") or cleaned.endswith("."):
        raise ValueError(
            f"{field_name} invalide : FQDN RFC 1123 multi-labels attendu (reçu : {host!r})."
        )
    try:
        ipaddress.ip_address(cleaned)
    except ValueError:
        pass
    else:
        raise ValueError(
            f"{field_name} invalide : adresse IP littérale interdite, FQDN requis "
            f"(reçu : {host!r})."
        )
    labels = cleaned.split(".")
    if labels[-1].isdigit():
        raise ValueError(
            f"{field_name} invalide : TLD numérique interdit (forme IP abrégée/octale bloquée, "
            f"reçu : {host!r})."
        )
    if any(not _DNS_FQDN_LABEL_RE.fullmatch(label) for label in labels):
        raise ValueError(f"{field_name} invalide : label DNS RFC 1123 invalide dans {host!r}.")
    return cleaned


def _validate_fqdn_match_pattern(pattern: str, field_name: str) -> str:
    """Valide un motif FQDN Cilium `*.<fqdn>` (un seul wildcard en préfixe strict)."""
    if not isinstance(pattern, str) or not pattern.strip():
        raise ValueError(
            f"{field_name} invalide : motif FQDN non vide requis (reçu : {pattern!r})."
        )
    cleaned = pattern.strip().lower()
    if not cleaned.startswith("*."):
        raise ValueError(
            f"{field_name} invalide : motif FQDN doit commencer par '*.' (reçu : {pattern!r})."
        )
    suffix = cleaned[2:]
    validated_suffix = validate_fqdn_match_name(suffix, field_name)
    return f"*.{validated_suffix}"


def _format_url_for_error(raw_url: str) -> str:
    """Formate une URL pour un message d'erreur en masquant toute URL contenant `@`."""
    if "@" in raw_url:
        return "(valeur masquée)"
    return f"(reçu : {raw_url!r})"


def extract_https_hostname(url: str, field_name: str) -> str:
    """Extrait et valide le FQDN strict d'une URL HTTPS sur le port par défaut ou `:443`.

    Invariants fail-closed :
    - Schéma `https` strict uniquement, zéro identifiant (`user:pass@`).
    - Port omis (`None`) ou explicitement `443` uniquement.
    - Zéro caractère de contrôle dans l'URL.
    - Hostname validé comme FQDN RFC 1123 strict (sans IP littérale ni wildcard), normalisé en
      minuscules.
    """
    if not isinstance(url, str) or not url.strip():
        raise ValueError(f"{field_name} absent ou vide (reçu : {url!r}).")
    cleaned = url.strip()
    url_ref = _format_url_for_error(url)
    if any(ch in cleaned for ch in ("\r", "\n", "\t")):
        raise ValueError(f"{field_name} invalide : caractère de contrôle interdit {url_ref}.")
    parsed = urlsplit(cleaned)
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ValueError(f"{field_name} invalide : identifiants interdits (valeur masquée).")
    if parsed.scheme != "https":
        raise ValueError(f"{field_name} invalide : schéma HTTPS strict requis {url_ref}.")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"{field_name} invalide : port malformé {url_ref}.") from exc
    if port not in (None, 443):
        raise ValueError(
            f"{field_name} invalide : seul le port HTTPS 443 (ou omis) est autorisé {url_ref}."
        )
    if not parsed.hostname:
        raise ValueError(f"{field_name} invalide : hostname absent {url_ref}.")
    return validate_fqdn_match_name(parsed.hostname, field_name)


def build_cilium_dns_proxy_egress_rule() -> dict[str, Any]:
    """Construit la règle egress Cilium vers `kube-system/kube-dns` (:53 UDP/TCP) avec proxy DNS.

    Indispensable pour que Cilium intercepte les résolutions DNS (y compris CNAME) et peuple
    son cache FQDN pour les règles `toFQDNs`.
    """
    return {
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


def build_cilium_fqdn_https_egress_rule(
    *,
    match_names: Sequence[str] = (),
    match_patterns: Sequence[str] = (),
) -> dict[str, Any]:
    """Construit une règle egress Cilium TCP `:443` restreinte par `toFQDNs`."""
    normalized_names = list(
        dict.fromkeys(validate_fqdn_match_name(name, "match_names") for name in match_names)
    )
    normalized_patterns = list(
        dict.fromkeys(
            _validate_fqdn_match_pattern(pattern, "match_patterns") for pattern in match_patterns
        )
    )
    if not normalized_names and not normalized_patterns:
        raise ValueError(
            "build_cilium_fqdn_https_egress_rule requiert au moins un matchName ou matchPattern."
        )

    to_fqdns: list[dict[str, str]] = [{"matchName": name} for name in normalized_names]
    to_fqdns.extend({"matchPattern": pattern} for pattern in normalized_patterns)

    return {
        "toFQDNs": to_fqdns,
        "toPorts": [
            {
                "ports": [{"port": "443", "protocol": "TCP"}],
            }
        ],
    }
