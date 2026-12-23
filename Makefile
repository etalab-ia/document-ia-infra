env ?= dev
stack ?= test
version ?=
app ?=
limit ?= 20

.PHONY: help bootstrap stack-init stack-order preview up refresh destroy output mirror-metabase mirror-oauth2-proxy resolve-app-digests registry-tags lint format-check typecheck test gitleaks check
.DEFAULT_GOAL := help

help: ## Affiche cette aide
	@echo "Usage: make <target> [stack=<nom_stack>] [env=<shared|staging|sandbox|prod|dev>]"
	@echo ""
	@echo "Variables par défaut : stack=$(stack) | env=$(env)"
	@echo "Environnements cibles : shared, staging, sandbox, prod (dev pour stacks/test)"
	@echo ""
	@echo "Cibles disponibles :"
	@awk 'BEGIN {FS = ":.*?## "} /^[a-zA-Z0-9_-]+:.*?## / {printf "  \033[36m%-20s\033[0m %s\n", $$1, $$2}' $(MAKEFILE_LIST)

bootstrap: ## Initialise une 1ère fois le bucket S3 de state + le secret Scaleway Vault
	@bash scripts/bootstrap.sh

stack-init: ## Crée ou sélectionne la stack Pulumi (stack=$(stack), env=$(env))
	@echo "--> Init/Select stacks/$(stack) ($(env))"
	@pulumi -C stacks/$(stack) stack select $(env) --create

stack-order: ## Affiche l'ordre de déploiement et les dépendances entre stacks
	@echo "================================================================================"
	@echo "  Document IA Infra — Ordre de déploiement & dépendances des stacks (DAG)"
	@echo "================================================================================"
	@echo ""
	@echo "  Layer 0  (singleton, 0 SSH) : stacks/base (env=shared)"
	@echo "           └── VPC vpc-documentia-shared, Cockpit logs/métriques, Container Registry, durcissement S3 state (SEC-01)"
	@echo "           Commande : make up stack=base env=shared"
	@echo ""
	@echo "  Layer 1A (par boundary)     : stacks/network (env=staging | sandbox | prod)"
	@echo "           ├── Dépend de : stacks/base (shared)"
	@echo "           ├── PrivateNetwork, Public Gateway NAT/Bastion, LB IP, Cockpit token"
	@echo "           └── Commandes :"
	@echo "                 make up stack=network env=staging   # Bastion break-glass off par défaut (SEC-03)"
	@echo "                 make up stack=network env=sandbox   # Bastion break-glass off par défaut (SEC-03)"
	@echo "                 make up stack=network env=prod      # Bastion break-glass off par défaut"
	@echo ""
	@echo "  Layer 1B-1 (singleton, 0 SSH) : stacks/analytics (env=shared)"
	@echo "           ├── Dépend de : stacks/base (shared)"
	@echo "           ├── pn-analytics, PG 16 privé (enable_ipam=True), VPC ACLs IPv4/IPv6 (drop)"
	@echo "           ├── ⚠️  INVARIANT SÉCURITÉ : déployer AVANT Layer 2 / 3 / 4"
	@echo "           └── Commande : make up stack=analytics env=shared"
	@echo ""
	@echo "  Layer 1B-2 (singleton, SSH break-glass local / in-VPC ARC CI) : stacks/postgres_analytics (env=shared)"
	@echo "           ├── Dépend de : stacks/base (shared), stacks/network (staging), stacks/analytics (shared)"
	@echo "           ├── Schémas SQL (data_*, dbt_dev, dbt_prod), RBAC PG 16 (rôles applicatifs, dbt, metabase)"
	@echo "           └── Commande : make up stack=postgres_analytics env=shared"
	@echo "               (Fallback Bastion : ANALYTICS_BASTION_ENV=sandbox make up stack=postgres_analytics env=shared)"
	@echo ""
	@echo "  Layer 1C (singleton, 0 SSH) : stacks/observability (env=shared)"
	@echo "           ├── Dépend de : stacks/base (shared)"
	@echo "           ├── Dashboards Grafana (IAM SSO), AlertManager (100% Webhook), Loki & Metrics Ruler"
	@echo "           └── Commande : make up stack=observability env=shared"
	@echo ""
	@echo "  Layer 2  (par env, 0 SSH)   : stacks/data (env=staging | sandbox | prod)"
	@echo "           ├── Dépend de : stacks/network (network_env), stacks/postgres_analytics (shared)"
	@echo "           ├── S3 documents isolé per-bucket (RGPD 7j, 0 scaleway.iam.*),"
	@echo "           │   PG 16 Main privé (IPAM, RGPD 7j, users api+worker), Redis 8.6.6 privé TLS"
	@echo "           └── Commandes :"
	@echo "                 make up stack=data env=staging"
	@echo "                 make up stack=data env=sandbox"
	@echo "                 make up stack=data env=prod        # HA PG + Redis HA + protect=True"
	@echo ""
	@echo "  Layer 2B (par env, SSH break-glass local / MAIN_DB_DIRECT_CONNECT=1 en CI in-VPC) : stacks/postgres_main (env=staging | sandbox | prod)"
	@echo "           ├── Dépend de : stacks/data (<env>), stacks/network (network_boundary)"
	@echo "           ├── RBAC déclaratif PG 16 Main (document_ia) : droits docia_<env>_worker"
	@echo "           │   sur les tables/séquences existantes et futures (Alembic) de docia_<env>_api"
	@echo "           └── Commandes :"
	@echo "                 make up stack=postgres_main env=staging"
	@echo "                 make up stack=postgres_main env=sandbox"
	@echo "                 make up stack=postgres_main env=prod"
	@echo ""
	@echo "  Layer 3A (par boundary, 0 SSH, Scaleway API :443) : stacks/cluster (env=staging | sandbox | prod)"
	@echo "           ├── Dépend de : stacks/network (network_env)"
	@echo "           ├── Kapsule 1.37.2 (Cilium, 100% privé), pools api-system + workers (autoscaling),"
	@echo "           │   scaleway.kubernetes.Acl (SEC-04 : scaleway_ranges=True + break-glass /32, protect=True)"
	@echo "           └── Commandes :"
	@echo "                 make up stack=cluster env=staging"
	@echo "                 make up stack=cluster env=sandbox"
	@echo "                 make up stack=cluster env=prod     # PRO2-XXS fr-par-2, protect=True"
	@echo "                 scripts/kubeconfig.sh staging      # Extraction kubeconfig sécurisée (chmod 600)"
	@echo ""
	@echo "  Layer 3B (par boundary, K8s API :6443 / ARC CI) : stacks/cluster_addons (env=staging | sandbox | prod)"
	@echo "           ├── Dépend de : stacks/cluster (cluster_env), stacks/network (network_env)"
	@echo "           ├── Namespaces docia-<env>, Traefik (IP LB réservée + PPv2), cert-manager, KEDA,"
	@echo "           │   k8s-monitoring (Alloy), ARC scale-to-zero (+ CiliumNetworkPolicy FQDN :6443)"
	@echo "           └── Commandes :"
	@echo "                 make up stack=cluster_addons env=staging"
	@echo "                 make up stack=cluster_addons env=sandbox"
	@echo "                 make up stack=cluster_addons env=prod   # LB-GP-M, Traefik HA, ARC analytics, protect=True"
	@echo ""
	@echo "  Layer 4  (par env, K8s API :6443 / ARC CI)   : stacks/apps (env=staging | sandbox | prod)"
	@echo "           ├── Dépend de : stacks/base (shared), stacks/network (network_env), stacks/postgres_analytics (shared),"
	@echo "           │               stacks/data (env), stacks/cluster (cluster_env), stacks/cluster_addons (cluster_env)"
	@echo "           ├── 8 Secrets K8s (5 par rôle + 3 CA volume seul) + pull secret Scaleway, NetworkPolicies Cilium,"
	@echo "           │   Deployments API/Worker/Evals, KEDA Redis TLS, 2 CronJobs, Ingress TLS 1.3, digests @sha256 prod (SEC-10)"
	@echo "           └── Commandes :"
	@echo "                 make up stack=apps env=staging"
	@echo "                 make up stack=apps env=sandbox"
	@echo "                 make resolve-app-digests version=v1.1.1 # Prérequis prod (SEC-10) : 4 digests @sha256 dans Pulumi.prod.yaml"
	@echo "                 make up stack=apps env=prod             # API 1 replica (AUTO_MIGRATE), KEDA 2..5, Ingress TLS"
	@echo ""
	@echo "  Layer 4B (singleton, K8s API :6443 / ARC CI) : stacks/dbt (env=shared)"
	@echo "           ├── Dépend de : stacks/base (shared), stacks/postgres_analytics (shared),"
	@echo "           │               stacks/network (network_env), stacks/cluster (cluster_env)"
	@echo "           ├── Namespace dédié docia-dbt, docia-cron-dbt-secret (DBT_PASSWORD + Loki),"
	@echo "           │   NetworkPolicies Cilium (PG Analytics /32:5432 + Loki :443), CronJob dbt-transform (05:30 UTC)"
	@echo "           └── Commande : make up stack=dbt env=shared"
	@echo ""
	@echo "  Layer 4C (singleton, K8s API :6443 / ARC CI) : stacks/evals (env=shared)"
	@echo "           ├── Dépend de : stacks/base (shared), stacks/network (network_env), stacks/data (data_env),"
	@echo "           │               stacks/cluster (cluster_env), stacks/cluster_addons (cluster_env)"
	@echo "           ├── Namespace dédié docia-evals, docia-evals-secret (PG document_ia_evals + ProConnect + Loki),"
	@echo "           │   NetworkPolicies Cilium (Traefik :8501, PG Main /32:5432, Public :443),"
	@echo "           │   Deployment/Service document-ia-evals (1 replica, Recreate), Ingress TLS 1.2+/1.3 ANSSI (SAMEORIGIN)"
	@echo "           └── Commande : make up stack=evals env=shared"
	@echo ""
	@echo "  Layer 4D (singleton, K8s API :6443 / ARC CI) : stacks/metabase (env=shared)"
	@echo "           ├── Dépend de : stacks/base (shared), stacks/postgres_analytics (shared), stacks/network (network_env),"
	@echo "           │               stacks/cluster (cluster_env), stacks/cluster_addons (cluster_env)"
	@echo "           ├── Namespace dédié docia-metabase, Metabase OSS + oauth2-proxy (ProConnect OIDC),"
	@echo "           │   Traefik ForwardAuth + Ingresses (protégé / + /oauth2 + dashboards publics),"
	@echo "           │   NetworkPolicies Cilium (Metabase -> PG Analytics /32 uniquement, oauth2-proxy -> HTTPS :443)"
	@echo "           ├── 1) Miroirer Metabase     : make mirror-metabase version=v0.65.7"
	@echo "           ├── 2) Miroirer oauth2-proxy : make mirror-oauth2-proxy version=v7.15.5"
	@echo "           └── 3) Déployer              : make up stack=metabase env=shared"
	@echo "================================================================================"

preview: ## Lance un pulumi preview sur stacks/$(stack) pour $(env)
ifeq ($(stack),postgres_analytics)
	@bash scripts/with_analytics_tunnel.sh preview "$(env)"
else ifeq ($(stack),postgres_main)
	@bash scripts/with_main_db_tunnel.sh preview "$(env)"
else ifeq ($(stack),observability)
	@bash scripts/with_observability_auth.sh preview "$(env)"
else ifneq ($(filter $(stack),cluster_addons apps evals dbt metabase),)
	@bash scripts/with_k8s_access.sh preview "$(stack)" "$(env)"
else
	@echo "--> Preview stacks/$(stack) ($(env))"
	@pulumi -C stacks/$(stack) stack select $(env) --create
	@pulumi -C stacks/$(stack) preview --stack $(env) --diff
endif

up: ## Déploie stacks/$(stack) pour $(env)
ifeq ($(stack),postgres_analytics)
	@bash scripts/with_analytics_tunnel.sh up "$(env)"
else ifeq ($(stack),postgres_main)
	@bash scripts/with_main_db_tunnel.sh up "$(env)"
else ifeq ($(stack),observability)
	@bash scripts/with_observability_auth.sh up "$(env)"
else ifneq ($(filter $(stack),cluster_addons apps evals dbt metabase),)
	@bash scripts/with_k8s_access.sh up "$(stack)" "$(env)"
else
	@echo "--> Deploy stacks/$(stack) ($(env))"
	@pulumi -C stacks/$(stack) stack select $(env) --create
	@pulumi -C stacks/$(stack) up --stack $(env)
endif

refresh: ## Synchronise l'état Pulumi avec les ressources réelles (contrôle de drift)
ifeq ($(stack),postgres_analytics)
	@bash scripts/with_analytics_tunnel.sh refresh "$(env)"
else ifeq ($(stack),postgres_main)
	@bash scripts/with_main_db_tunnel.sh refresh "$(env)"
else ifeq ($(stack),observability)
	@bash scripts/with_observability_auth.sh refresh "$(env)"
else ifneq ($(filter $(stack),cluster_addons apps evals dbt metabase),)
	@bash scripts/with_k8s_access.sh refresh "$(stack)" "$(env)"
else
	@echo "--> Refresh stacks/$(stack) ($(env))"
	@pulumi -C stacks/$(stack) stack select $(env)
	@pulumi -C stacks/$(stack) refresh --stack $(env) --diff
endif

destroy: ## Détruit les ressources de stacks/$(stack) pour $(env)
ifeq ($(stack),postgres_analytics)
	@bash scripts/with_analytics_tunnel.sh destroy "$(env)"
else ifeq ($(stack),postgres_main)
	@bash scripts/with_main_db_tunnel.sh destroy "$(env)"
else ifeq ($(stack),observability)
	@bash scripts/with_observability_auth.sh destroy "$(env)"
else ifneq ($(filter $(stack),cluster_addons apps evals dbt metabase),)
	@bash scripts/with_k8s_access.sh destroy "$(stack)" "$(env)"
else
	@echo "--> Destroy stacks/$(stack) ($(env))"
	@pulumi -C stacks/$(stack) stack select $(env)
	@pulumi -C stacks/$(stack) destroy --stack $(env)
endif

output: ## Affiche les outputs de stacks/$(stack) pour $(env)
	@pulumi -C stacks/$(stack) stack output --stack $(env) --json

mirror-metabase: ## Miroire l'image Metabase (linux/amd64) vers le registry privé Scaleway (version=vX.Y.Z)
	@if [ -z "$(version)" ]; then echo "Usage: make mirror-metabase version=v0.65.7" >&2; exit 1; fi
	@bash scripts/mirror_metabase.sh "$(version)"

mirror-oauth2-proxy: ## Miroire l'image oauth2-proxy (linux/amd64) vers le registry privé Scaleway (version=vX.Y.Z)
	@if [ -z "$(version)" ]; then echo "Usage: make mirror-oauth2-proxy version=v7.15.5" >&2; exit 1; fi
	@bash scripts/mirror_oauth2_proxy.sh "$(version)"

resolve-app-digests: ## Résout en lecture seule les 4 digests OCI (linux/amd64) de stacks/apps (version=vX.Y.Z)
	@if [ -z "$(version)" ]; then echo "Usage: make resolve-app-digests version=v1.1.1" >&2; exit 1; fi
	@bash scripts/resolve_app_digests.sh "$(version)"

registry-tags: ## Liste les tags et digests d'un sous-projet dans le registry (app=api|worker|eval|dbt|remove-ppi|replicate-analytics [limit=20])
	@if [ -z "$(app)" ]; then echo "Usage: make registry-tags app=<api|worker|eval|dbt|remove-ppi|replicate-analytics> [limit=20]" >&2; exit 1; fi
	@bash scripts/list_registry_images.sh "$(app)" "$(limit)"

lint: ## Vérifie le linting Python avec Ruff
	@uv run ruff check lib stacks scripts tests

format-check: ## Vérifie le formatage Python avec Ruff
	@uv run ruff format --check lib stacks scripts tests

typecheck: ## Vérifie le typage statique Python avec Pyright
	@uv run pyright

test: ## Exécute la suite de tests Pytest
	@uv run pytest -v

gitleaks: ## Scanne l'historique Git et exécute la sonde synthétique Gitleaks
	@gitleaks git --config .gitleaks.toml --verbose --redact .
	@bash scripts/verify_gitleaks_synthetic.sh

check: lint format-check typecheck test ## Exécute tous les contrôles statiques et tests (ruff + format + pyright + pytest)
