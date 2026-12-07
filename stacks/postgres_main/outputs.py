from __future__ import annotations

from typing import TypedDict, cast

import pulumi

from infra_lib import get_stack_data


class PostgresMainStackOutput(TypedDict):
    """Contrat d'outputs non sensibles exportés par `stacks/postgres_main` sous `stack_data`."""

    env: str
    database_name: str
    schema_name: str
    api_role: str
    worker_role: str


def get_postgres_main_stack_output(env: str) -> pulumi.Output[PostgresMainStackOutput]:
    """Récupère les outputs non sensibles typés de `stacks/postgres_main` pour un environnement."""
    return cast(
        pulumi.Output[PostgresMainStackOutput],
        get_stack_data("postgres_main", env),
    )
