"""Validation fail-closed des certificats CA PEM partagée entre stacks."""

from __future__ import annotations

_PEM_BEGIN_MARKER = "-----BEGIN CERTIFICATE-----"
_PEM_END_MARKER = "-----END CERTIFICATE-----"


def validate_pem_certificate(raw_cert: object, label: str = "redis_ca_cert") -> str:
    """Valide qu'un certificat CA est un bloc PEM complet non vide (valeur masquée en erreur)."""
    if not isinstance(raw_cert, str):
        raise ValueError(
            f"Certificat CA PEM invalide pour {label} "
            f"(attendu un bloc PEM complet {_PEM_BEGIN_MARKER!r} ... {_PEM_END_MARKER!r}, "
            "valeur masquée)."
        )
    stripped = raw_cert.strip()
    begin_idx = stripped.find(_PEM_BEGIN_MARKER)
    end_idx = stripped.find(_PEM_END_MARKER)
    if begin_idx == -1 or end_idx == -1 or begin_idx >= end_idx:
        raise ValueError(
            f"Certificat CA PEM invalide pour {label} : "
            "délimiteurs BEGIN/END CERTIFICATE requis (valeur masquée)."
        )
    body = stripped[begin_idx + len(_PEM_BEGIN_MARKER) : end_idx]
    if not body.strip():
        raise ValueError(
            f"Certificat CA PEM invalide pour {label} : "
            "corps PEM vide entre BEGIN/END CERTIFICATE (valeur masquée)."
        )
    return stripped
