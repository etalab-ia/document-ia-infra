from __future__ import annotations

from typing import TypedDict, cast

import pulumi

from infra_lib import get_stack_data, get_stack_secrets


class NetworkStackOutput(TypedDict):
    """Contrat d'outputs 100 % non sensibles exportés par `stacks/network` sous `stack_data`."""

    boundary: str
    region: str
    zone: str
    vpc_id: str
    private_network_id: str
    private_subnet_cidr: str
    pgw_id: str
    pgw_network_id: str
    pgw_public_ip: str
    pgw_bastion_enabled: bool
    pgw_bastion_host_key: str | None
    lb_reserved_ip_id: str
    lb_public_ip: str
    cockpit_loki_url: str
    cockpit_metrics_url: str


class NetworkStackSecrets(TypedDict):
    """Contrat d'outputs sensibles exportés par `stacks/network` sous `stack_secrets`."""

    cockpit_loki_token: str
    cockpit_metrics_token: str


def get_network_stack_output(boundary: str) -> pulumi.Output[NetworkStackOutput]:
    """Récupère les outputs non sensibles typés de `stacks/network` pour un boundary donné."""
    return cast(pulumi.Output[NetworkStackOutput], get_stack_data("network", boundary))


def get_network_stack_secrets(boundary: str) -> pulumi.Output[NetworkStackSecrets]:
    """Récupère les outputs sensibles typés de `stacks/network` pour un boundary donné."""
    return cast(pulumi.Output[NetworkStackSecrets], get_stack_secrets("network", boundary))
