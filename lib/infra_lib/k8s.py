from __future__ import annotations

from collections.abc import Mapping
from types import MappingProxyType

# Labels Pod Security Admission (PSA) au profil `restricted` (enforce, audit et warn).
# Source unique de vérité immuable appliquée sur tous les namespaces applicatifs et runners.
PSA_RESTRICTED_LABELS: Mapping[str, str] = MappingProxyType(
    {
        "pod-security.kubernetes.io/enforce": "restricted",
        "pod-security.kubernetes.io/audit": "restricted",
        "pod-security.kubernetes.io/warn": "restricted",
    }
)
