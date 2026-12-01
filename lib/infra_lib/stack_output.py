from __future__ import annotations

from collections.abc import Mapping
from typing import Any
from weakref import WeakKeyDictionary

import pulumi

STACK_DATA_KEY = "stack_data"
STACK_SECRETS_KEY = "stack_secrets"

_STACK_REFERENCE_CACHE: WeakKeyDictionary[pulumi.Resource, dict[str, pulumi.StackReference]] = (
    WeakKeyDictionary()
)


def get_stack_reference(project_name: str, env: str) -> pulumi.StackReference:
    """Retourne une StackReference dédupliquée pour le backend S3 (préfixe 'organization').

    La référence est mise en cache par ressource racine Pulumi (`get_root_resource()`) afin
    d'éviter toute collision `Duplicate resource URN` lorsqu'une même stack amont est lue via
    `get_stack_data` et `get_stack_secrets`.
    """
    clean_project = project_name.strip()
    clean_env = env.strip()
    if not clean_project or "/" in clean_project:
        raise ValueError(f"Nom de projet Pulumi invalide : {project_name!r}")
    if not clean_env or "/" in clean_env:
        raise ValueError(f"Nom d'environnement Pulumi invalide : {env!r}")

    ref_name = f"organization/{clean_project}/{clean_env}"
    root = pulumi.runtime.get_root_resource()
    if root is None:
        return pulumi.StackReference(ref_name)

    stack_refs = _STACK_REFERENCE_CACHE.setdefault(root, {})
    if ref_name not in stack_refs:
        stack_refs[ref_name] = pulumi.StackReference(ref_name)
    return stack_refs[ref_name]


def get_stack_data(project_name: str, env: str) -> pulumi.Output[Any]:
    """Récupère l'output standard `stack_data` exporté par une autre stack."""
    return get_stack_reference(project_name, env).require_output(STACK_DATA_KEY)


def get_stack_secrets(project_name: str, env: str) -> pulumi.Output[Any]:
    """Récupère l'output sensible `stack_secrets` exporté par une autre stack.

    L'output est systématiquement ré-enveloppé dans `pulumi.Output.secret(...)`
    (défense en profondeur).
    """
    return pulumi.Output.secret(
        get_stack_reference(project_name, env).require_output(STACK_SECRETS_KEY)
    )


def export_stack_data(data: Mapping[str, Any]) -> None:
    """Exporte les données non sensibles de la stack sous la clé standard `stack_data`."""
    pulumi.export(STACK_DATA_KEY, dict(data))


def export_stack_secrets(secrets: Mapping[str, Any]) -> None:
    """Exporte les données sensibles de la stack sous `stack_secrets` (chiffré Pulumi)."""
    pulumi.export(STACK_SECRETS_KEY, pulumi.Output.secret(dict(secrets)))
