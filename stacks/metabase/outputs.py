from __future__ import annotations

from typing import TypedDict, cast

import pulumi

from infra_lib import get_stack_data


class MetabaseStackOutput(TypedDict):
    """Contrat d'outputs 100 % non sensibles exportés par `stacks/metabase` sous `stack_data`."""

    env: str
    cluster_boundary: str
    namespace: str
    metabase_url: str | None
    metabase_image: str
    oauth2_proxy_image: str
    public_dashboards_enabled: bool
    proconnect_email_domains: list[str]


def get_metabase_stack_output(env: str = "shared") -> pulumi.Output[MetabaseStackOutput]:
    """Récupère les outputs non sensibles typés de `stacks/metabase` (`env=shared`)."""
    return cast(pulumi.Output[MetabaseStackOutput], get_stack_data("metabase", env))
