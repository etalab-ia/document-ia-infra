from __future__ import annotations

from typing import TypedDict, cast

import pulumi

from infra_lib import get_stack_data, get_stack_secrets


class DataStackOutput(TypedDict):
    """Contrat d'outputs 100 % non sensibles exportés par `stacks/data` sous `stack_data`."""

    env: str
    network_boundary: str
    s3_bucket_name: str
    s3_endpoint_url: str
    s3_region: str
    pg_main_instance_id: str
    pg_main_private_host: str
    pg_main_port: int
    pg_main_db_name: str
    pg_main_api_user: str
    pg_main_worker_user: str
    pg_main_evals_db_name: str
    pg_main_evals_user: str
    redis_cluster_id: str
    redis_private_host: str
    redis_port: int
    redis_tls_enabled: bool
    analytics_db_private_host: str
    analytics_db_port: int
    analytics_db_name: str
    analytics_db_schema: str
    analytics_db_user: str


class DataStackSecrets(TypedDict):
    """Contrat d'outputs sensibles exportés par `stacks/data` sous `stack_secrets`."""

    s3_iam_application_id: str
    s3_access_key: str
    s3_secret_key: str
    pg_main_api_password: str
    pg_main_worker_password: str
    pg_main_evals_password: str
    pg_ca_certificate: str
    redis_username: str
    redis_password: str
    redis_ca_cert: str


def get_data_stack_output(env: str) -> pulumi.Output[DataStackOutput]:
    """Récupère les outputs non sensibles typés de `stacks/data` pour un environnement donné."""
    return cast(pulumi.Output[DataStackOutput], get_stack_data("data", env))


def get_data_stack_secrets(env: str) -> pulumi.Output[DataStackSecrets]:
    """Récupère les outputs sensibles typés de `stacks/data` pour un environnement donné."""
    return cast(pulumi.Output[DataStackSecrets], get_stack_secrets("data", env))
