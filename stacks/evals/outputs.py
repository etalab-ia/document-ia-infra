from __future__ import annotations

from typing import TypedDict, cast

import pulumi

from infra_lib import get_stack_data


class EvalsStackOutput(TypedDict):
    """Contrat d'outputs 100 % non sensibles exportés par `stacks/evals` sous `stack_data`."""

    env: str
    cluster_boundary: str
    data_env: str
    namespace: str
    console_url: str | None
    image: str
    db_name: str
    db_user: str
    enable_evals: bool


def get_evals_stack_output(env: str = "shared") -> pulumi.Output[EvalsStackOutput]:
    """Récupère les outputs non sensibles typés de `stacks/evals` (`env=shared`)."""
    return cast(pulumi.Output[EvalsStackOutput], get_stack_data("evals", env))
