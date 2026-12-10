from __future__ import annotations

from typing import TypedDict, cast

import pulumi

from infra_lib import get_stack_data, get_stack_secrets


class ClusterStackOutput(TypedDict):
    """Contrat d'outputs 100 % non sensibles exportés par `stacks/cluster` sous `stack_data`."""

    boundary: str
    kapsule_cluster_id: str
    kapsule_version: str
    api_system_pool_id: str
    workers_pool_id: str
    ingress_class_name: str
    cert_manager_issuer_name: str
    load_balancer_ip: str
    namespaces: dict[str, str]
    arc_runner_scale_set_name: str | None


class ClusterStackSecrets(TypedDict):
    """Contrat d'outputs sensibles exportés par `stacks/cluster` sous `stack_secrets`."""

    kubeconfig: str


def get_cluster_stack_output(boundary: str) -> pulumi.Output[ClusterStackOutput]:
    """Récupère les outputs non sensibles typés de `stacks/cluster` pour un boundary donné."""
    return cast(pulumi.Output[ClusterStackOutput], get_stack_data("cluster", boundary))


def get_cluster_stack_secrets(boundary: str) -> pulumi.Output[ClusterStackSecrets]:
    """Récupère les outputs sensibles typés de `stacks/cluster` pour un boundary donné."""
    return cast(pulumi.Output[ClusterStackSecrets], get_stack_secrets("cluster", boundary))
