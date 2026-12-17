from __future__ import annotations

import ipaddress
from collections.abc import Sequence

import pulumi

DEFAULT_MIN_PUBLIC_IPV4_PREFIXLEN = 16

DISALLOWED_PUBLIC_IPV4_NETS: tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.IPv4Network("0.0.0.0/8"),  # This network / unspecified
    ipaddress.IPv4Network("10.0.0.0/8"),  # RFC 1918
    ipaddress.IPv4Network("100.64.0.0/10"),  # CGNAT (RFC 6598)
    ipaddress.IPv4Network("127.0.0.0/8"),  # Loopback
    ipaddress.IPv4Network("169.254.0.0/16"),  # Link-local
    ipaddress.IPv4Network("172.16.0.0/12"),  # RFC 1918
    ipaddress.IPv4Network("192.168.0.0/16"),  # RFC 1918
    ipaddress.IPv4Network("224.0.0.0/4"),  # Multicast
    ipaddress.IPv4Network("240.0.0.0/4"),  # Reserved / broadcast
)


def load_cidr_list_config(
    config: pulumi.Config,
    key: str,
    *,
    field_name: str,
) -> tuple[str, ...] | None:
    """Charge une liste typée de CIDRs depuis `pulumi.Config.get_object(key)`."""
    raw_value = config.get_object(key)
    if raw_value is None:
        return None
    if not isinstance(raw_value, list):
        raise ValueError(f"{field_name} doit être une liste de CIDRs (list[str]).")
    parsed_entries: list[str] = []
    for entry in raw_value:
        if not isinstance(entry, str):
            raise ValueError(f"{field_name} doit contenir uniquement des CIDRs de type str.")
        parsed_entries.append(entry)
    return tuple(parsed_entries)


def _parse_strict_ipv4_cidr(cidr: object, *, field_name: str) -> ipaddress.IPv4Network:
    """Valide qu'un CIDR IPv4 est strictement formé (préfixe explicite, sans bits hôte)."""
    if not isinstance(cidr, str) or not cidr or cidr != cidr.strip() or "/" not in cidr:
        raise ValueError(f"CIDR IPv4 strict invalide dans {field_name} : {cidr!r}")
    try:
        return ipaddress.IPv4Network(cidr, strict=True)
    except (ipaddress.AddressValueError, ipaddress.NetmaskValueError, ValueError) as exc:
        raise ValueError(f"CIDR IPv4 strict invalide dans {field_name} : {cidr!r}") from exc


def validate_public_ipv4_cidrs(
    raw_cidrs: Sequence[str] | None,
    *,
    field_name: str,
    min_prefixlen: int = DEFAULT_MIN_PUBLIC_IPV4_PREFIXLEN,
    require_non_empty: bool = False,
) -> tuple[str, ...]:
    """Valide une allowlist de CIDRs IPv4 publics stricts (fail-closed, dédupliquée).

    Invariants :
    - Rejet de `str` brute, types non-`str`, IPv6, CIDR sans `/`, espaces ou bits hôte.
    - Préfixe strictement `>= /min_prefixlen` (défaut `/16`, rejette `0.0.0.0/0`, `/8`, `/15`).
    - Rejet des plages IPv4 non routables ou privées (RFC 1918, CGNAT, loopback, link-local, etc.).
    - Déduplication canonique préservant l'ordre d'apparition.
    """
    if (
        isinstance(min_prefixlen, bool)
        or not isinstance(min_prefixlen, int)
        or not (1 <= min_prefixlen <= 32)
    ):
        raise ValueError(
            f"min_prefixlen invalide pour {field_name} : {min_prefixlen!r} (attendu 1..32)."
        )

    if raw_cidrs is None:
        if require_non_empty:
            raise ValueError(
                f"Garde-fou sécurité CIDR (fail-closed) : {field_name} est obligatoire et non vide."
            )
        return ()

    if isinstance(raw_cidrs, (str, bytes)) or not isinstance(raw_cidrs, Sequence):
        raise ValueError(f"{field_name} doit être une séquence de CIDRs, pas une chaîne brute.")

    if require_non_empty and len(raw_cidrs) == 0:
        raise ValueError(
            f"Garde-fou sécurité CIDR (fail-closed) : {field_name} ne peut pas être une liste vide."
        )

    parsed_networks: list[ipaddress.IPv4Network] = []
    for cidr in raw_cidrs:
        net = _parse_strict_ipv4_cidr(cidr, field_name=field_name)
        if net.prefixlen < min_prefixlen:
            raise ValueError(
                "Garde-fou sécurité CIDR (fail-closed) : préfixe CIDR trop large dans "
                f"{field_name} (minimum /{min_prefixlen}, reçu : {net})."
            )
        if any(net.overlaps(blocked) for blocked in DISALLOWED_PUBLIC_IPV4_NETS):
            raise ValueError(
                "Garde-fou sécurité CIDR (fail-closed) : plage IPv4 non routable/privée "
                f"interdite dans {field_name} (reçu : {net})."
            )
        parsed_networks.append(net)

    return tuple(dict.fromkeys(str(net) for net in parsed_networks))
