from __future__ import annotations

import os
import re
from dataclasses import dataclass, field

import pulumi

_K8S_LABEL_VALUE_RE = re.compile(r"^[a-z0-9]([-a-z0-9_.]*[a-z0-9])?$")
_K8S_LABEL_MAX_LEN = 63
_DNS_1123_LABEL_RE = re.compile(r"^[a-z0-9]([-a-z0-9]*[a-z0-9])?$")
_DNS_1123_MAX_LEN = 63


def _validate_k8s_label_value(value: str, field_name: str) -> str:
    """Valide et normalise une valeur de label Kubernetes (RFC / API K8s, 1..63 caractères)."""
    normalized = value.strip().lower()
    if (
        not normalized
        or len(normalized) > _K8S_LABEL_MAX_LEN
        or not _K8S_LABEL_VALUE_RE.fullmatch(normalized)
    ):
        raise ValueError(
            f"Valeur de label Kubernetes invalide pour {field_name} : {value!r} "
            "(1 à 63 caractères alphanumériques, '-', '_' ou '.')."
        )
    return normalized


def _validate_dns_1123_segment(value: str, field_name: str) -> str:
    """Valide et normalise un segment DNS-1123 / OCI / S3 (minuscules, chiffres, tirets)."""
    normalized = value.strip().lower()
    if not normalized or not _DNS_1123_LABEL_RE.fullmatch(normalized):
        raise ValueError(
            f"Segment de nom de ressource invalide pour {field_name} : {value!r} "
            "(minuscules alphanumériques et '-' uniquement, sans '-' en début/fin)."
        )
    return normalized


@dataclass(frozen=True, slots=True)
class InfraContext:
    """Contexte commun partagé par toutes les stacks Pulumi Document IA."""

    env: str
    stack_name: str
    project_id: str = field(repr=False)
    region: str
    zone: str

    @classmethod
    def from_pulumi(cls) -> InfraContext:
        return cls(
            env=pulumi.get_stack(),
            stack_name=pulumi.get_project(),
            project_id=os.environ.get("SCW_DEFAULT_PROJECT_ID", ""),
            region=os.environ.get("SCW_DEFAULT_REGION", "fr-par"),
            zone=os.environ.get("SCW_DEFAULT_ZONE", "fr-par-1"),
        )

    def resource_name(self, component: str, suffix: str | None = None) -> str:
        """Génère un nom normalisé suivant la convention `<service>-documentia-<env>`.

        Format strictement en minuscules avec tirets (`-`), compatible avec les
        contraintes Scaleway Container Registry (OCI), Object Storage (S3),
        Serverless Containers et Kubernetes (DNS-1123, 63 caractères max).

        - Sans `suffix` : `<component>-documentia-<env>` (ex. `vpc-documentia-shared`).
        - Avec `suffix` : `<component>-<suffix>-documentia-<env>`
          (ex. `bucket-state-documentia-staging`).
        """
        normalized_component = _validate_dns_1123_segment(component, "component")
        normalized_env = _validate_dns_1123_segment(self.env, "env")
        if suffix is not None and suffix != "":
            normalized_suffix = _validate_dns_1123_segment(suffix, "suffix")
            name = f"{normalized_component}-{normalized_suffix}-documentia-{normalized_env}"
        else:
            name = f"{normalized_component}-documentia-{normalized_env}"

        if len(name) > _DNS_1123_MAX_LEN:
            raise ValueError(
                f"Nom de ressource trop long ({len(name)} caractères, max {_DNS_1123_MAX_LEN}) : "
                f"{name!r}."
            )
        return name

    def default_tags(self) -> list[str]:
        """Tags Scaleway standards au format `key=value` (compatible API Scaleway IAM)."""
        return [
            "project=document-ia",
            f"env={self.env}",
            f"stack={self.stack_name}",
            "managed-by=pulumi",
        ]

    def tags_as_dict(self) -> dict[str, str]:
        """Convertit `default_tags()` en dictionnaire clé/valeur (buckets S3, K8s)."""
        return dict(tag.split("=", 1) for tag in self.default_tags())

    def k8s_labels(self, component: str) -> dict[str, str]:
        """Retourne les labels Kubernetes standards Document IA pour un composant donné."""
        normalized_component = _validate_k8s_label_value(component, "le composant Kubernetes")
        normalized_env = _validate_k8s_label_value(self.env, "l'environnement Kubernetes")
        return {
            "app.kubernetes.io/name": normalized_component,
            "app.kubernetes.io/part-of": "document-ia",
            "app.kubernetes.io/managed-by": "pulumi",
            "docia.beta.gouv.fr/env": normalized_env,
        }

    @property
    def is_prod(self) -> bool:
        """Indique si la stack cible l'environnement de production."""
        return self.env.lower() == "prod"

    def protect_options(
        self,
        protect: bool | None = None,
        *,
        opts: pulumi.ResourceOptions | None = None,
    ) -> pulumi.ResourceOptions:
        """Retourne les `ResourceOptions` avec protection active par défaut en production."""
        effective_protect = self.is_prod if protect is None else protect
        protect_opts = pulumi.ResourceOptions(protect=effective_protect)
        if opts is not None:
            return pulumi.ResourceOptions.merge(opts, protect_opts)
        return protect_opts

    def require_project_id(self) -> str:
        """Retourne `project_id` non vide ou lève `ValueError` explicite."""
        project_id = self.project_id.strip()
        if not project_id:
            raise ValueError(
                "SCW_DEFAULT_PROJECT_ID est requis mais absent ou vide. "
                "Renseignez-le dans .env.local puis exécutez 'infra-reload'."
            )
        return project_id
