from __future__ import annotations

import sys
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any, TypedDict

import pulumi
import pulumi_kubernetes as k8s

from infra_lib import InfraContext, export_stack_data

_STACKS_DIR = str(Path(__file__).resolve().parent.parent)
if _STACKS_DIR not in sys.path:
    sys.path.append(_STACKS_DIR)

from apps.config import (  # noqa: E402
    MIN_COOKIE_SECRET_LENGTH,
    AppsStackConfig,
    load_apps_config,
    resolve_workload_image,
    validate_apps_config,
    validate_distinct_peppers,
    validate_document_ia_api_key,
    validate_fernet_key,
    validate_https_url,
    validate_min_length_secret,
    validate_non_empty_secret,
    validate_pem_certificate,
    validate_pepper_secret,
    validate_rfc1918_host,
    validate_tcp_port,
)
from apps.cronjobs import CronJobsBundle, create_cronjobs  # noqa: E402
from apps.ingress import create_ingress  # noqa: E402
from apps.keda import KedaBundle, create_keda_resources  # noqa: E402
from apps.network_policies import NetworkPoliciesBundle, create_network_policies  # noqa: E402
from apps.outputs import AppsStackOutput  # noqa: E402
from apps.secrets import AppSecretsBundle, AppSecretsInputs, create_app_secrets  # noqa: E402
from apps.workloads import WorkloadsBundle, create_workloads  # noqa: E402
from base import BaseStackOutput, get_base_stack_output  # noqa: E402
from cluster import (  # noqa: E402
    ClusterStackOutput,
    ClusterStackSecrets,
    get_cluster_stack_output,
    get_cluster_stack_secrets,
)
from data import (  # noqa: E402
    DataStackOutput,
    DataStackSecrets,
    get_data_stack_output,
    get_data_stack_secrets,
)
from network import NetworkStackSecrets, get_network_stack_secrets  # noqa: E402
from postgres_analytics import (  # noqa: E402
    PostgresAnalyticsStackSecrets,
    get_postgres_analytics_stack_secrets,
)

_EXPECTED_OUTPUT_KEYS: frozenset[str] = frozenset(AppsStackOutput.__annotations__)


class AppsStackResources(TypedDict):
    """Ressources Pulumi et contrat exporté retournés par `build_apps_stack`."""

    k8s_provider: k8s.Provider
    secrets: AppSecretsBundle
    network_policies: NetworkPoliciesBundle
    workloads: WorkloadsBundle
    keda: KedaBundle
    cronjobs: CronJobsBundle
    ingress: k8s.networking.v1.Ingress | None
    stack_data: dict[str, Any]


def _resolve_required_str(mapping: Mapping[str, object], key: str, source: str) -> str:
    value = mapping.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"Champ {key!r} absent ou vide dans {source} (reçu : {value!r}).")
    return value.strip()


def _resolve_required_secret(mapping: Mapping[str, object], key: str, source: str) -> str:
    value = mapping.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"Secret {key!r} absent ou vide dans {source} (valeur masquée).")
    return value.strip()


def _resolve_namespace(cluster_out: Mapping[str, object], env: str) -> str:
    raw_namespaces = cluster_out.get("namespaces")
    if not isinstance(raw_namespaces, Mapping):
        raise ValueError(
            "Champ 'namespaces' absent ou invalide dans ClusterStackOutput "
            f"(attendu un dictionnaire contenant {env!r})."
        )
    ns = raw_namespaces.get(env)
    if not isinstance(ns, str) or not ns.strip():
        raise ValueError(
            f"Namespace pour l'environnement {env!r} absent de ClusterStackOutput.namespaces "
            f"(disponibles : {sorted(raw_namespaces.keys())})."
        )
    return ns.strip()


def _resolve_analytics_env_password(
    pg_ana_secrets: Mapping[str, object],
    env: str,
) -> str:
    raw_map = pg_ana_secrets.get("env_db_passwords")
    if not isinstance(raw_map, Mapping):
        raise ValueError(
            "Champ 'env_db_passwords' absent ou invalide dans PostgresAnalyticsStackSecrets "
            "(valeur masquée)."
        )
    pwd = raw_map.get(env)
    if not isinstance(pwd, str) or not pwd.strip():
        raise ValueError(
            f"Mot de passe analytics absent ou vide pour l'environnement {env!r} "
            "dans PostgresAnalyticsStackSecrets.env_db_passwords (valeur masquée)."
        )
    return pwd.strip()


def _resolve_redis_host(data_out: Mapping[str, object]) -> str:
    """Vérifie `redis_tls_enabled is True` puis valide l'IP privée RFC 1918 de Redis."""
    if data_out.get("redis_tls_enabled") is not True:
        raise ValueError(
            "DataStackOutput.redis_tls_enabled doit être True : "
            "le chiffrement TLS Redis est obligatoire pour `stacks/apps`."
        )
    return validate_rfc1918_host(
        data_out.get("redis_private_host"),
        "DataStackOutput.redis_private_host",
    )


def _validate_secret_output(
    raw: str | pulumi.Output[str],
    validator: Callable[[object], str],
) -> pulumi.Output[str]:
    return pulumi.Output.secret(pulumi.Output.from_input(raw).apply(validator))


def _ensure_distinct_peppers(pair: list[str]) -> tuple[str, str]:
    validate_distinct_peppers(pair[0], pair[1])
    return pair[0], pair[1]


def build_apps_stack(
    ctx: InfraContext,
    cfg: AppsStackConfig,
    *,
    base_output: pulumi.Output[BaseStackOutput],
    network_secrets: pulumi.Output[NetworkStackSecrets],
    data_output: pulumi.Output[DataStackOutput],
    data_secrets: pulumi.Output[DataStackSecrets],
    pg_analytics_secrets: pulumi.Output[PostgresAnalyticsStackSecrets],
    cluster_output: pulumi.Output[ClusterStackOutput],
    cluster_secrets: pulumi.Output[ClusterStackSecrets],
) -> AppsStackResources:
    """Construit la stack Layer 4 `apps` et exporte `stack_data` (zéro `stack_secrets`)."""
    api_hostname, console_hostname = validate_apps_config(ctx, cfg)
    effective_app_env = cfg.app_env or ctx.env

    # 1. Validation & extraction des contrats amont (base, network, data, pg_analytics, cluster)
    registry_endpoint = base_output.apply(
        lambda out: _resolve_required_str(out, "registry_endpoint", "BaseStackOutput")
    )
    loki_url = base_output.apply(
        lambda out: validate_https_url(
            out.get("cockpit_loki_url"), "BaseStackOutput.cockpit_loki_url"
        )
    )
    loki_bearer_token = pulumi.Output.secret(
        network_secrets.apply(
            lambda sec: _resolve_required_secret(sec, "cockpit_loki_token", "NetworkStackSecrets")
        )
    )

    s3_bucket_name = data_output.apply(
        lambda out: _resolve_required_str(out, "s3_bucket_name", "DataStackOutput")
    )
    s3_endpoint_url = data_output.apply(
        lambda out: validate_https_url(
            out.get("s3_endpoint_url"), "DataStackOutput.s3_endpoint_url"
        )
    )
    s3_region = data_output.apply(
        lambda out: _resolve_required_str(out, "s3_region", "DataStackOutput")
    )

    pg_main_host = data_output.apply(
        lambda out: validate_rfc1918_host(
            out.get("pg_main_private_host"), "DataStackOutput.pg_main_private_host"
        )
    )
    pg_main_port = data_output.apply(
        lambda out: validate_tcp_port(out.get("pg_main_port"), "DataStackOutput.pg_main_port")
    )
    pg_main_db_name = data_output.apply(
        lambda out: _resolve_required_str(out, "pg_main_db_name", "DataStackOutput")
    )
    pg_main_api_user = data_output.apply(
        lambda out: _resolve_required_str(out, "pg_main_api_user", "DataStackOutput")
    )
    pg_main_worker_user = data_output.apply(
        lambda out: _resolve_required_str(out, "pg_main_worker_user", "DataStackOutput")
    )

    redis_host = data_output.apply(_resolve_redis_host)
    redis_port = data_output.apply(
        lambda out: validate_tcp_port(out.get("redis_port"), "DataStackOutput.redis_port")
    )

    analytics_db_host = data_output.apply(
        lambda out: validate_rfc1918_host(
            out.get("analytics_db_private_host"), "DataStackOutput.analytics_db_private_host"
        )
    )
    analytics_db_port = data_output.apply(
        lambda out: validate_tcp_port(
            out.get("analytics_db_port"), "DataStackOutput.analytics_db_port"
        )
    )
    analytics_db_name = data_output.apply(
        lambda out: _resolve_required_str(out, "analytics_db_name", "DataStackOutput")
    )
    analytics_db_schema = data_output.apply(
        lambda out: _resolve_required_str(out, "analytics_db_schema", "DataStackOutput")
    )
    analytics_db_user = data_output.apply(
        lambda out: _resolve_required_str(out, "analytics_db_user", "DataStackOutput")
    )

    # Secrets amont `stacks/data` & `stacks/postgres_analytics`
    s3_access_key = pulumi.Output.secret(
        data_secrets.apply(
            lambda sec: _resolve_required_secret(sec, "s3_access_key", "DataStackSecrets")
        )
    )
    s3_secret_key = pulumi.Output.secret(
        data_secrets.apply(
            lambda sec: _resolve_required_secret(sec, "s3_secret_key", "DataStackSecrets")
        )
    )
    pg_main_api_password = pulumi.Output.secret(
        data_secrets.apply(
            lambda sec: _resolve_required_secret(sec, "pg_main_api_password", "DataStackSecrets")
        )
    )
    pg_main_worker_password = pulumi.Output.secret(
        data_secrets.apply(
            lambda sec: _resolve_required_secret(sec, "pg_main_worker_password", "DataStackSecrets")
        )
    )
    redis_username = pulumi.Output.secret(
        data_secrets.apply(
            lambda sec: _resolve_required_secret(sec, "redis_username", "DataStackSecrets")
        )
    )
    redis_password = pulumi.Output.secret(
        data_secrets.apply(
            lambda sec: _resolve_required_secret(sec, "redis_password", "DataStackSecrets")
        )
    )
    redis_ca_cert = pulumi.Output.secret(
        data_secrets.apply(
            lambda sec: validate_pem_certificate(sec.get("redis_ca_cert"), "redis_ca_cert")
        )
    )
    analytics_db_password = pulumi.Output.secret(
        pg_analytics_secrets.apply(lambda sec: _resolve_analytics_env_password(sec, ctx.env))
    )

    # Secrets propres à `stacks/apps` (validation plan-time sur `Output[str]`, sans écho)
    openai_api_key = _validate_secret_output(
        cfg.openai_api_key,
        lambda v: validate_non_empty_secret(v, "openai_api_key"),
    )
    raw_pepper_hash = _validate_secret_output(
        cfg.api_key_pepper_hash,
        lambda v: validate_pepper_secret(v, "api_key_pepper_hash"),
    )
    raw_pepper_chk = _validate_secret_output(
        cfg.api_key_pepper_chk,
        lambda v: validate_pepper_secret(v, "api_key_pepper_chk"),
    )
    # Chaînage systématique vers `api_payload` pour garantir la séparation de domaine HMAC.
    distinct_peppers = pulumi.Output.secret(
        pulumi.Output.all(raw_pepper_hash, raw_pepper_chk).apply(_ensure_distinct_peppers)
    )
    api_key_pepper_hash = pulumi.Output.secret(distinct_peppers.apply(lambda pair: pair[0]))
    api_key_pepper_chk = pulumi.Output.secret(distinct_peppers.apply(lambda pair: pair[1]))

    webhook_secret_encryption_key = _validate_secret_output(
        cfg.webhook_secret_encryption_key,
        lambda v: validate_fernet_key(v, "webhook_secret_encryption_key"),
    )
    document_ia_api_key = _validate_secret_output(
        cfg.document_ia_api_key,
        lambda v: validate_document_ia_api_key(v, effective_app_env),
    )
    registry_pull_password = _validate_secret_output(
        cfg.registry_pull_password,
        lambda v: validate_non_empty_secret(v, "registry_pull_password"),
    )

    proconnect_client_secret: pulumi.Output[str] | None = None
    proconnect_cookie_secret: pulumi.Output[str] | None = None
    if cfg.evals_enabled:
        if cfg.proconnect_client_secret is None or cfg.proconnect_cookie_secret is None:
            raise ValueError(
                "proconnect_client_secret et proconnect_cookie_secret sont requis "
                "lorsque evals_enabled=True (valeur masquée)."
            )
        proconnect_client_secret = _validate_secret_output(
            cfg.proconnect_client_secret,
            lambda v: validate_non_empty_secret(v, "proconnect_client_secret"),
        )
        proconnect_cookie_secret = _validate_secret_output(
            cfg.proconnect_cookie_secret,
            lambda v: validate_min_length_secret(
                v, "proconnect_cookie_secret", MIN_COOKIE_SECRET_LENGTH
            ),
        )

    # 2. Provider Kubernetes alimenté par le kubeconfig chiffré de `stacks/cluster`
    namespace = cluster_output.apply(lambda out: _resolve_namespace(out, ctx.env))
    ingress_class_name = cluster_output.apply(
        lambda out: _resolve_required_str(out, "ingress_class_name", "ClusterStackOutput")
    )
    cert_manager_issuer_name = cluster_output.apply(
        lambda out: _resolve_required_str(out, "cert_manager_issuer_name", "ClusterStackOutput")
    )
    kubeconfig_secret = pulumi.Output.secret(
        cluster_secrets.apply(
            lambda sec: _resolve_required_secret(sec, "kubeconfig", "ClusterStackSecrets")
        )
    )
    k8s_provider = k8s.Provider(
        ctx.resource_name("k8s-provider"),
        kubeconfig=kubeconfig_secret,
    )

    # 3. Résolution des références d'images OCI (registry Scaleway + version unique ou override)
    api_image = registry_endpoint.apply(
        lambda ep: resolve_workload_image(
            ep, "document-ia-api", cfg.app_image_version, cfg.api_image
        )
    )
    worker_image = registry_endpoint.apply(
        lambda ep: resolve_workload_image(
            ep, "document-ia-worker", cfg.app_image_version, cfg.worker_image
        )
    )
    evals_image = registry_endpoint.apply(
        lambda ep: resolve_workload_image(
            ep, "document-ia-evals", cfg.app_image_version, cfg.evals_image
        )
    )
    remove_ppi_image = registry_endpoint.apply(
        lambda ep: resolve_workload_image(
            ep, "document-ia-remove-ppi", cfg.app_image_version, cfg.remove_ppi_image
        )
    )
    replicate_analytics_image = registry_endpoint.apply(
        lambda ep: resolve_workload_image(
            ep,
            "document-ia-replicate-analytics",
            cfg.app_image_version,
            cfg.replicate_analytics_image,
        )
    )

    # 4. Secrets K8s par rôle (6 rôles max + docia-registry-pull-secret)
    secrets_bundle = create_app_secrets(
        ctx,
        namespace=namespace,
        inputs=AppSecretsInputs(
            pg_main_host=pg_main_host,
            pg_main_port=pg_main_port,
            pg_main_db_name=pg_main_db_name,
            pg_main_api_user=pg_main_api_user,
            pg_main_api_password=pg_main_api_password,
            pg_main_worker_user=pg_main_worker_user,
            pg_main_worker_password=pg_main_worker_password,
            analytics_db_host=analytics_db_host,
            analytics_db_port=analytics_db_port,
            analytics_db_name=analytics_db_name,
            analytics_db_user=analytics_db_user,
            analytics_db_password=analytics_db_password,
            redis_host=redis_host,
            redis_port=redis_port,
            redis_username=redis_username,
            redis_password=redis_password,
            redis_ca_cert=redis_ca_cert,
            s3_access_key=s3_access_key,
            s3_secret_key=s3_secret_key,
            loki_bearer_token=loki_bearer_token,
            openai_api_key=openai_api_key,
            api_key_pepper_hash=api_key_pepper_hash,
            api_key_pepper_chk=api_key_pepper_chk,
            webhook_secret_encryption_key=webhook_secret_encryption_key,
            document_ia_api_key=document_ia_api_key,
            registry_endpoint=registry_endpoint,
            registry_pull_username=cfg.registry_pull_username,
            registry_pull_password=registry_pull_password,
            evals_enabled=cfg.evals_enabled,
            proconnect_client_secret=proconnect_client_secret,
            proconnect_cookie_secret=proconnect_cookie_secret,
        ),
        k8s_provider=k8s_provider,
    )

    # 5. NetworkPolicies Cilium / K8s (Default-Deny, CoreDNS, ACME HTTP-01, politiques par rôle)
    network_policies = create_network_policies(
        ctx,
        namespace=namespace,
        pg_main_host=pg_main_host,
        pg_main_port=pg_main_port,
        redis_host=redis_host,
        redis_port=redis_port,
        analytics_db_host=analytics_db_host,
        analytics_db_port=analytics_db_port,
        evals_enabled=cfg.evals_enabled,
        ingress_enabled=cfg.ingress_enabled,
        k8s_provider=k8s_provider,
    )

    # 6. Workloads applicatifs (API, Worker, Evals) — dépendent des NetworkPolicies (SEC-03)
    workloads = create_workloads(
        ctx,
        cfg,
        namespace=namespace,
        api_hostname=api_hostname,
        console_hostname=console_hostname,
        api_image=api_image,
        worker_image=worker_image,
        evals_image=evals_image,
        s3_endpoint_url=s3_endpoint_url,
        s3_bucket_name=s3_bucket_name,
        s3_region=s3_region,
        loki_url=loki_url,
        secrets=secrets_bundle,
        network_policies=network_policies,
        k8s_provider=k8s_provider,
    )

    # 7. Autoscaling KEDA (TriggerAuthentication TLS+CA + ScaledObject Redis Streams)
    keda = create_keda_resources(
        ctx,
        cfg,
        namespace=namespace,
        redis_host=redis_host,
        redis_port=redis_port,
        keda_redis_secret=secrets_bundle.keda_redis_secret,
        worker_deployment=workloads.worker_deployment,
        k8s_provider=k8s_provider,
    )

    # 8. CronJobs (remove-ppi 03:00 UTC + replicate-analytics 05:00 UTC)
    cronjobs = create_cronjobs(
        ctx,
        cfg,
        namespace=namespace,
        remove_ppi_image=remove_ppi_image,
        replicate_analytics_image=replicate_analytics_image,
        analytics_db_schema=analytics_db_schema,
        loki_url=loki_url,
        secrets=secrets_bundle,
        network_policies=network_policies,
        k8s_provider=k8s_provider,
    )

    # 9. Ingress Traefik HTTPS exclusif + cert-manager (conditionnel sur cfg.ingress_enabled)
    ingress = create_ingress(
        ctx,
        cfg,
        namespace=namespace,
        ingress_class_name=ingress_class_name,
        cert_manager_issuer_name=cert_manager_issuer_name,
        api_hostname=api_hostname,
        console_hostname=console_hostname,
        api_service=workloads.api_service,
        evals_service=workloads.evals_service,
        network_policies=network_policies,
        k8s_provider=k8s_provider,
    )

    # 10. Contrat exporté `AppsStackOutput` sous `stack_data` (ZERO `stack_secrets` exporté)
    api_url = f"https://{api_hostname}"
    console_url = f"https://{console_hostname}" if cfg.evals_enabled else ""

    stack_data: dict[str, Any] = {
        "env": ctx.env,
        "cluster_boundary": cfg.cluster_env,
        "namespace": namespace,
        "api_url": api_url,
        "console_url": console_url,
    }
    if frozenset(stack_data) != _EXPECTED_OUTPUT_KEYS:
        raise RuntimeError(
            "Contrat AppsStackOutput rompu : "
            f"attendu={sorted(_EXPECTED_OUTPUT_KEYS)}, obtenu={sorted(stack_data)}"
        )

    export_stack_data(stack_data)

    return {
        "k8s_provider": k8s_provider,
        "secrets": secrets_bundle,
        "network_policies": network_policies,
        "workloads": workloads,
        "keda": keda,
        "cronjobs": cronjobs,
        "ingress": ingress,
        "stack_data": stack_data,
    }


if __name__ == "__main__":
    _ctx = InfraContext.from_pulumi()
    _cfg = load_apps_config(pulumi.Config(), env=_ctx.env, is_prod=_ctx.is_prod)
    build_apps_stack(
        _ctx,
        _cfg,
        base_output=get_base_stack_output(_cfg.base_env),
        network_secrets=get_network_stack_secrets(_cfg.network_env),
        data_output=get_data_stack_output(_ctx.env),
        data_secrets=get_data_stack_secrets(_ctx.env),
        pg_analytics_secrets=get_postgres_analytics_stack_secrets(_cfg.postgres_analytics_env),
        cluster_output=get_cluster_stack_output(_cfg.cluster_env),
        cluster_secrets=get_cluster_stack_secrets(_cfg.cluster_env),
    )
