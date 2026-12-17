from __future__ import annotations

from typing import TypedDict, cast

import pulumi

from infra_lib import get_stack_data


class ClusterAddonsStackOutput(TypedDict):
    """Contrat d'outputs 100 % non sensibles exportés par `stacks/cluster_addons`."""

    boundary: str
    ingress_class_name: str
    cert_manager_issuer_name: str
    load_balancer_ip: str
    namespaces: dict[str, str]
    arc_runner_scale_set_name: str | None


def get_cluster_addons_stack_output(boundary: str) -> pulumi.Output[ClusterAddonsStackOutput]:
    """Récupère les outputs non sensibles typés de `stacks/cluster_addons` pour un boundary."""
    return cast(
        pulumi.Output[ClusterAddonsStackOutput],
        get_stack_data("cluster_addons", boundary),
    )
