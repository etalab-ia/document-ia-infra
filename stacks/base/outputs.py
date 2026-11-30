from __future__ import annotations

from typing import TypedDict, cast

import pulumi

from infra_lib import get_stack_data


class BaseStackOutput(TypedDict):
    """Contrat d'outputs 100 % non sensibles exportés par la stack Layer 0 `base`."""

    region: str
    vpc_id: str
    analytics_subnet_cidr: str
    analytics_db_private_ip: str
    boundary_subnet_cidrs: dict[str, str]
    cockpit_grafana_url: str
    cockpit_loki_url: str
    registry_namespace_id: str
    registry_endpoint: str
    ci_registry_secret_id: str


def get_base_stack_output(env: str = "shared") -> pulumi.Output[BaseStackOutput]:
    """Récupère les outputs typés de la stack Layer 0 `base` (par défaut `shared`)."""
    return cast(pulumi.Output[BaseStackOutput], get_stack_data("base", env))
