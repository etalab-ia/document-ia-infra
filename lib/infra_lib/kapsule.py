from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit

KAPSULE_APISERVER_PORT = 6443

_DNS_FQDN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def extract_kapsule_apiserver_hostname(raw_url: object) -> str:
    """Extrait et valide le FQDN strict d'une `apiserver_url` Kapsule (HTTPS, port 6443).

    Invariants fail-closed :
    - Schéma `https` strict uniquement, zéro identifiant (`user:pass@`).
    - Port explicite `6443` uniquement, zéro chemin (hors `/`), query ou fragment.
    - FQDN RFC 1123 multi-labels sans wildcard ni adresse IP littérale.
    """
    if not isinstance(raw_url, str) or not raw_url.strip():
        raise ValueError(f"apiserver_url absent ou vide (reçu : {raw_url!r}).")
    cleaned = raw_url.strip()
    parsed = urlsplit(cleaned)
    if parsed.scheme != "https":
        raise ValueError(
            f"apiserver_url invalide : schéma HTTPS strict requis (reçu : {raw_url!r})."
        )
    if parsed.username is not None or parsed.password is not None:
        raise ValueError(f"apiserver_url invalide : identifiants interdits (reçu : {raw_url!r}).")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"apiserver_url invalide : port malformé (reçu : {raw_url!r}).") from exc
    if port != KAPSULE_APISERVER_PORT:
        raise ValueError(
            f"apiserver_url invalide : port {KAPSULE_APISERVER_PORT} requis (reçu : {raw_url!r})."
        )
    if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        raise ValueError(
            f"apiserver_url invalide : chemin/query/fragment interdit (reçu : {raw_url!r})."
        )
    hostname = parsed.hostname
    if not hostname or len(hostname) > 253 or "." not in hostname or "*" in hostname:
        raise ValueError(f"apiserver_url invalide : FQDN RFC 1123 attendu (reçu : {raw_url!r}).")
    try:
        ipaddress.ip_address(hostname)
    except ValueError:
        pass
    else:
        raise ValueError(
            f"apiserver_url invalide : adresse IP littérale interdite, FQDN requis "
            f"(reçu : {raw_url!r})."
        )
    labels = hostname.split(".")
    if any(not _DNS_FQDN_LABEL_RE.fullmatch(label) for label in labels):
        raise ValueError(f"apiserver_url invalide : label DNS RFC 1123 invalide dans {hostname!r}.")
    return hostname


def validate_kapsule_apiserver_url(raw_url: object) -> str:
    """Valide et normalise l'URL de l'API Server Kapsule (`https://<fqdn>:6443`)."""
    hostname = extract_kapsule_apiserver_hostname(raw_url)
    return f"https://{hostname}:{KAPSULE_APISERVER_PORT}"
