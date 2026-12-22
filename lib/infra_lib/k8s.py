from __future__ import annotations

# Labels Pod Security Admission (PSA) au profil `restricted` (enforce, audit et warn).
# Source unique de vérité appliquée sur tous les namespaces applicatifs et runners.
PSA_RESTRICTED_LABELS: dict[str, str] = {
    "pod-security.kubernetes.io/enforce": "restricted",
    "pod-security.kubernetes.io/audit": "restricted",
    "pod-security.kubernetes.io/warn": "restricted",
}
