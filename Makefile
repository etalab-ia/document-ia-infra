env ?= dev
stack ?= test
version ?=

.PHONY: help bootstrap stack-init preview up refresh destroy output mirror-metabase lint format-check typecheck test gitleaks check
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

preview: ## Lance un pulumi preview sur stacks/$(stack) pour $(env)
ifeq ($(stack),postgres_analytics)
	@bash scripts/with_analytics_tunnel.sh preview "$(env)"
else
	@echo "--> Preview stacks/$(stack) ($(env))"
	@pulumi -C stacks/$(stack) stack select $(env) --create
	@pulumi -C stacks/$(stack) preview --stack $(env) --diff
endif

up: ## Déploie stacks/$(stack) pour $(env)
ifeq ($(stack),postgres_analytics)
	@bash scripts/with_analytics_tunnel.sh up "$(env)"
else
	@echo "--> Deploy stacks/$(stack) ($(env))"
	@pulumi -C stacks/$(stack) stack select $(env) --create
	@pulumi -C stacks/$(stack) up --stack $(env)
endif

refresh: ## Synchronise l'état Pulumi avec les ressources réelles (contrôle de drift)
ifeq ($(stack),postgres_analytics)
	@bash scripts/with_analytics_tunnel.sh refresh "$(env)"
else
	@echo "--> Refresh stacks/$(stack) ($(env))"
	@pulumi -C stacks/$(stack) stack select $(env)
	@pulumi -C stacks/$(stack) refresh --stack $(env) --diff
endif

destroy: ## Détruit les ressources de stacks/$(stack) pour $(env)
ifeq ($(stack),postgres_analytics)
	@bash scripts/with_analytics_tunnel.sh destroy "$(env)"
else
	@echo "--> Destroy stacks/$(stack) ($(env))"
	@pulumi -C stacks/$(stack) destroy --stack $(env)
endif

output: ## Affiche les outputs de stacks/$(stack) pour $(env)
	@pulumi -C stacks/$(stack) stack output --stack $(env) --json

mirror-metabase: ## Miroire l'image Metabase (linux/amd64) vers le registry privé Scaleway (version=vX.Y.Z)
	@if [ -z "$(version)" ]; then echo "Usage: make mirror-metabase version=v0.54.5" >&2; exit 1; fi
	@bash scripts/mirror_metabase.sh "$(version)"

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
