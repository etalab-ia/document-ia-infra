from __future__ import annotations

from typing import TypedDict, cast

import pulumi

from infra_lib import get_stack_data, get_stack_secrets


class AnalyticsEnvSchemaContract(TypedDict):
    """Contrat d'accès SQL par environnement applicatif dans `docia_analytics`."""

    schema_name: str
    db_user: str


class PostgresAnalyticsStackOutput(TypedDict):
    """Contrat d'outputs non sensibles exportés par `stacks/postgres_analytics`."""

    analytics_db_private_host: str
    analytics_db_port: int
    analytics_db_name: str
    metabase_cname_target: str
    metabase_url: str
    metabase_db_user: str
    dbt_db_user: str
    dbt_schemas: dict[str, str]
    env_schemas: dict[str, AnalyticsEnvSchemaContract]


class PostgresAnalyticsStackSecrets(TypedDict):
    """Contrat d'outputs sensibles exportés par `stacks/postgres_analytics`."""

    metabase_db_password: str
    dbt_db_password: str
    env_db_passwords: dict[str, str]


def get_postgres_analytics_stack_output(
    env: str = "shared",
) -> pulumi.Output[PostgresAnalyticsStackOutput]:
    """Récupère les outputs non sensibles typés de `stacks/postgres_analytics`."""
    return cast(
        pulumi.Output[PostgresAnalyticsStackOutput],
        get_stack_data("postgres_analytics", env),
    )


def get_postgres_analytics_stack_secrets(
    env: str = "shared",
) -> pulumi.Output[PostgresAnalyticsStackSecrets]:
    """Récupère les outputs sensibles typés de `stacks/postgres_analytics`."""
    return cast(
        pulumi.Output[PostgresAnalyticsStackSecrets],
        get_stack_secrets("postgres_analytics", env),
    )
