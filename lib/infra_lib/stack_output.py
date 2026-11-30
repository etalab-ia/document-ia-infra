from __future__ import annotations

from collections.abc import Mapping
from typing import Any

import pulumi

STACK_DATA_KEY = "stack_data"
STACK_SECRETS_KEY = "stack_secrets"


def get_stack_reference(project_name: str, env: str) -> pulumi.StackReference:
    """Retourne une StackReference pour le backend S3 auto-hébergé (préfixe 'organization')."""
    return pulumi.StackReference(f"organization/{project_name}/{env}")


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
