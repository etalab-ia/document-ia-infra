from __future__ import annotations

from dataclasses import dataclass

import pulumi
import pulumi_kubernetes as k8s

from apps.config import AppsStackConfig
from apps.secrets import SECRET_NAMES
from infra_lib import InfraContext

KEDA_API_VERSION = "keda.sh/v1alpha1"
KEDA_TRIGGER_AUTH_NAME = "docia-keda-redis-auth"
KEDA_SCALED_OBJECT_NAME = "document-ia-worker-scaler"


@dataclass(frozen=True, slots=True)
class KedaBundle:
    """Ressources KEDA (TriggerAuthentication TLS+CA + ScaledObject Redis Streams)."""

    trigger_authentication: k8s.apiextensions.CustomResource
    scaled_object: k8s.apiextensions.CustomResource


def create_keda_resources(
    ctx: InfraContext,
    cfg: AppsStackConfig,
    *,
    namespace: pulumi.Input[str],
    redis_host: pulumi.Output[str],
    redis_port: pulumi.Output[int],
    keda_redis_secret: k8s.core.v1.Secret,
    worker_deployment: k8s.apps.v1.Deployment,
    k8s_provider: k8s.Provider,
) -> KedaBundle:
    """Provisionne `TriggerAuthentication` (Redis TLS + CA) et `ScaledObject` pour le worker."""
    labels = ctx.k8s_labels("document-ia-worker")

    trigger_authentication = k8s.apiextensions.CustomResource(
        ctx.resource_name("keda-auth", "redis"),
        api_version=KEDA_API_VERSION,
        kind="TriggerAuthentication",
        metadata=k8s.meta.v1.ObjectMetaArgs(
            name=KEDA_TRIGGER_AUTH_NAME,
            namespace=namespace,
            labels=labels,
        ),
        spec={
            "secretTargetRef": [
                {
                    "parameter": "username",
                    "name": SECRET_NAMES["keda-redis"],
                    "key": "username",
                },
                {
                    "parameter": "password",
                    "name": SECRET_NAMES["keda-redis"],
                    "key": "password",
                },
                {
                    "parameter": "ca",
                    "name": SECRET_NAMES["keda-redis"],
                    "key": "ca",
                },
            ]
        },
        opts=pulumi.ResourceOptions(
            provider=k8s_provider,
            depends_on=[keda_redis_secret],
        ),
    )

    redis_address = pulumi.Output.all(redis_host, redis_port).apply(
        lambda pair: f"{pair[0]}:{pair[1]}"
    )

    scaled_object = k8s.apiextensions.CustomResource(
        ctx.resource_name("keda-scaler", "worker"),
        api_version=KEDA_API_VERSION,
        kind="ScaledObject",
        metadata=k8s.meta.v1.ObjectMetaArgs(
            name=KEDA_SCALED_OBJECT_NAME,
            namespace=namespace,
            labels=labels,
        ),
        spec={
            "scaleTargetRef": {
                "apiVersion": "apps/v1",
                "kind": "Deployment",
                "name": "document-ia-worker",
            },
            "pollingInterval": cfg.keda_polling_interval,
            "minReplicaCount": cfg.keda_min_replicas,
            "maxReplicaCount": cfg.keda_max_replicas,
            "advanced": {
                "horizontalPodAutoscalerConfig": {
                    "behavior": {
                        "scaleUp": {
                            "stabilizationWindowSeconds": 30,
                            "policies": [
                                {
                                    "type": "Pods",
                                    "value": 1,
                                    "periodSeconds": 120,
                                }
                            ],
                        },
                        "scaleDown": {
                            "stabilizationWindowSeconds": 300,
                            "policies": [
                                {
                                    "type": "Pods",
                                    "value": 1,
                                    "periodSeconds": 300,
                                }
                            ],
                        },
                    }
                }
            },
            "triggers": [
                {
                    "type": "redis-streams",
                    "metadata": {
                        "address": redis_address,
                        "stream": "event_stream",
                        "consumerGroup": cfg.event_consumer_group,
                        "lagCount": str(cfg.keda_lag_count),
                        "enableTLS": "true",
                    },
                    "authenticationRef": {
                        "name": KEDA_TRIGGER_AUTH_NAME,
                    },
                }
            ],
        },
        opts=pulumi.ResourceOptions(
            provider=k8s_provider,
            depends_on=[worker_deployment, trigger_authentication],
        ),
    )

    return KedaBundle(
        trigger_authentication=trigger_authentication,
        scaled_object=scaled_object,
    )
