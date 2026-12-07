from __future__ import annotations

from typing import TypedDict, cast

import pulumi

from infra_lib import get_stack_data


class DbtStackOutput(TypedDict):
    """Contrat d'outputs 100 % non sensibles exportés par `stacks/dbt` sous `stack_data`."""

    env: str
    cluster_boundary: str
    namespace: str
    cronjob_name: str
    dbt_target: str
    dbt_schema: str
    image: str


def get_dbt_stack_output(env: str = "shared") -> pulumi.Output[DbtStackOutput]:
    """Récupère les outputs non sensibles typés de `stacks/dbt` (`env=shared`)."""
    return cast(pulumi.Output[DbtStackOutput], get_stack_data("dbt", env))
