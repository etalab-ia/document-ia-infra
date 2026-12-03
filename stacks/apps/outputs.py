from __future__ import annotations

from typing import TypedDict, cast

import pulumi

from infra_lib import get_stack_data


class AppsStackOutput(TypedDict):
    """Contrat d'outputs 100 % non sensibles exportés par `stacks/apps` sous `stack_data`."""

    env: str
    cluster_boundary: str
    namespace: str
    api_url: str
    console_url: str


def get_apps_stack_output(env: str) -> pulumi.Output[AppsStackOutput]:
    """Récupère les outputs non sensibles typés de `stacks/apps` pour un environnement donné."""
    return cast(pulumi.Output[AppsStackOutput], get_stack_data("apps", env))
