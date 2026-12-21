from __future__ import annotations

from typing import TypedDict, cast

import pulumi

from infra_lib import get_stack_data, get_stack_secrets


class AnalyticsStackOutput(TypedDict):
    """Contrat d'outputs 100 % non sensibles exportés par `stacks/analytics` sous `stack_data`."""

    analytics_private_network_id: str
    analytics_subnet_cidr: str
    analytics_instance_id: str
    analytics_db_private_host: str
    analytics_db_port: int
    analytics_db_name: str
    analytics_db_admin_user: str


class AnalyticsStackSecrets(TypedDict):
    """Contrat d'outputs sensibles exportés par `stacks/analytics` sous `stack_secrets`."""

    analytics_db_admin_password: str
    pg_ca_certificate: str


def get_analytics_stack_output(env: str = "shared") -> pulumi.Output[AnalyticsStackOutput]:
    """Récupère les outputs non sensibles typés de `stacks/analytics` (par défaut `shared`)."""
    return cast(pulumi.Output[AnalyticsStackOutput], get_stack_data("analytics", env))


def get_analytics_stack_secrets(env: str = "shared") -> pulumi.Output[AnalyticsStackSecrets]:
    """Récupère les outputs sensibles typés de `stacks/analytics` (par défaut `shared`)."""
    return cast(pulumi.Output[AnalyticsStackSecrets], get_stack_secrets("analytics", env))
