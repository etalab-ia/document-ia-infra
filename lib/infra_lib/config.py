from __future__ import annotations

import os
from dataclasses import dataclass, field

import pulumi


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
        """Génère un nom normalisé et isolé par environnement dans le projet unique DocumentIA."""
        parts = ["docia", self.env, component]
        if suffix:
            parts.append(suffix)
        return "-".join(parts).lower()

    def default_tags(self) -> list[str]:
        """Tags Scaleway standards appliqués aux ressources gérées par Pulumi."""
        return [
            "project:document-ia",
            f"env:{self.env}",
            f"stack:{self.stack_name}",
            "managed-by:pulumi",
        ]

    def tags_as_dict(self) -> dict[str, str]:
        """Convertit `default_tags()` en dictionnaire clé/valeur (buckets S3, K8s)."""
        return dict(tag.split(":", 1) for tag in self.default_tags())

    def k8s_labels(self, component: str) -> dict[str, str]:
        """Retourne les labels Kubernetes standards Document IA pour un composant donné."""
        normalized = component.strip().lower()
        if not normalized:
            raise ValueError("Le nom du composant Kubernetes ne peut pas être vide.")
        return {
            "app.kubernetes.io/name": normalized,
            "app.kubernetes.io/part-of": "document-ia",
            "app.kubernetes.io/managed-by": "pulumi",
            "docia.beta.gouv.fr/env": self.env.lower(),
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
