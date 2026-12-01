from __future__ import annotations

from typing import TypedDict, cast

import pulumi

from infra_lib import get_stack_data


class ObservabilityStackOutput(TypedDict):
    """Contrat d'outputs 100 % non sensibles exportés par la stack Layer 1C `observability`."""

    grafana_url: str
    grafana_folder_uid: str
    dashboard_uids: list[str]
    alert_manager_enabled: bool
    alert_manager_webhook_configured: bool


def get_observability_stack_output(env: str = "shared") -> pulumi.Output[ObservabilityStackOutput]:
    """Récupère les outputs typés de la stack Layer 1C `observability` (par défaut `shared`)."""
    return cast(pulumi.Output[ObservabilityStackOutput], get_stack_data("observability", env))
