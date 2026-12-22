#!/usr/bin/env bash
# =============================================================================
# Déploiement non-interactif d'une stack Pulumi en CI/CD.
# =============================================================================
# Usage :
#   scripts/ci_pulumi_deploy.sh <stack> <env>
#
# Invariants :
#   - Allowlist stricte des stacks et de leur cohérence avec <env>
#   - Credentials Scaleway requis (SCW_ACCESS_KEY, SCW_SECRET_KEY, SCW_DEFAULT_PROJECT_ID)
#   - Chargement du backend S3 et de la passphrase via scripts/load_env.sh (fail-closed)
#   - Masquage GitHub Actions (::add-mask::) de PULUMI_STATE_BUCKET et PULUMI_BACKEND_URL
#   - Nettoyage garanti de DOCIA_INFRA_RUNTIME_DIR via trap EXIT / INT / TERM
#   - Connexion directe VPC activée pour postgres_main et postgres_analytics (runners ARC)
#   - Injection runtime GRAFANA_HTTP_HEADERS (+ ::add-mask::) uniquement pour observability (SEC-08)
# =============================================================================
set -euo pipefail

if [ "$#" -ne 2 ]; then
  echo "::error::Usage: $0 <stack> <env>" >&2
  exit 1
fi

STACK="$1"
ENV="$2"

safe_stack="${STACK//$'\n'/ }"
safe_stack="${safe_stack//$'\r'/ }"
safe_env="${ENV//$'\n'/ }"
safe_env="${safe_env//$'\r'/ }"

case "${STACK}" in
  base|analytics|observability|postgres_analytics|dbt|evals|metabase)
    if [ "${ENV}" != "shared" ]; then
      echo "::error::La stack '${safe_stack}' est réservée à l'environnement 'shared' (reçu : '${safe_env}')." >&2
      exit 1
    fi
    ;;
  network|data|cluster|cluster_addons|postgres_main|apps)
    case "${ENV}" in
      staging|sandbox|prod)
        ;;
      *)
        echo "::error::Environnement invalide '${safe_env}' pour la stack '${safe_stack}' (attendu : staging, sandbox ou prod)." >&2
        exit 1
        ;;
    esac
    ;;
  *)
    echo "::error::Stack inconnue '${safe_stack}'." >&2
    exit 1
    ;;
esac

if [ -z "${SCW_ACCESS_KEY:-}" ] || [ -z "${SCW_SECRET_KEY:-}" ] || [ -z "${SCW_DEFAULT_PROJECT_ID:-}" ]; then
  echo "::error::Variables Scaleway manquantes : SCW_ACCESS_KEY, SCW_SECRET_KEY et SCW_DEFAULT_PROJECT_ID sont requises." >&2
  exit 1
fi

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export PROJECT_ROOT

cleanup() {
  if [ -n "${DOCIA_INFRA_RUNTIME_DIR:-}" ] && [ -d "${DOCIA_INFRA_RUNTIME_DIR}" ]; then
    rm -rf "${DOCIA_INFRA_RUNTIME_DIR}"
  fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# shellcheck source=scripts/load_env.sh
source "${PROJECT_ROOT}/scripts/load_env.sh"

# Le secret Scaleway /pulumi/config ne doit contenir que PULUMI_STATE_BUCKET et PULUMI_CONFIG_PASSPHRASE.
if [ "${GITHUB_ACTIONS:-}" = "true" ]; then
  if [ -n "${PULUMI_STATE_BUCKET:-}" ]; then
    printf '::add-mask::%s\n' "${PULUMI_STATE_BUCKET}"
  fi
  if [ -n "${PULUMI_BACKEND_URL:-}" ]; then
    printf '::add-mask::%s\n' "${PULUMI_BACKEND_URL}"
  fi
fi

if [ -z "${PULUMI_BACKEND_URL:-}" ]; then
  echo "::error::PULUMI_BACKEND_URL vide après chargement de scripts/load_env.sh (accès Scaleway Secret Manager en échec ?)." >&2
  exit 1
fi

if [ -z "${PULUMI_CONFIG_PASSPHRASE_FILE:-}" ] \
  || [ ! -f "${PULUMI_CONFIG_PASSPHRASE_FILE}" ] \
  || [ -L "${PULUMI_CONFIG_PASSPHRASE_FILE}" ] \
  || [ ! -s "${PULUMI_CONFIG_PASSPHRASE_FILE}" ]; then
  echo "::error::PULUMI_CONFIG_PASSPHRASE_FILE absent ou vide après chargement de scripts/load_env.sh." >&2
  exit 1
fi

export PATH="${PROJECT_ROOT}/.venv/bin:${PATH}"

if [ "${STACK}" = "postgres_main" ]; then
  export MAIN_DB_DIRECT_CONNECT=1
elif [ "${STACK}" = "postgres_analytics" ]; then
  export ANALYTICS_DIRECT_CONNECT=1
elif [ "${STACK}" = "observability" ]; then
  # SEC-08 : sérialisation JSON sûre via environnement (jamais en argument CLI)
  if ! GRAFANA_HTTP_HEADERS="$(python3 -c '
import json, os, sys
raw = os.environ.get("SCW_SECRET_KEY", "")
if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
    sys.stderr.write(
        "::error::SCW_SECRET_KEY contient des caractères de contrôle ou retours à la ligne interdits.\n"
    )
    sys.exit(1)
token = raw.strip()
if not token:
    sys.stderr.write(
        "::error::SCW_SECRET_KEY vide après trim — impossible de construire GRAFANA_HTTP_HEADERS.\n"
    )
    sys.exit(1)
sys.stdout.write(json.dumps({"X-Auth-Token": token}))
')"; then
    exit 1
  fi
  export GRAFANA_HTTP_HEADERS
  if [ "${GITHUB_ACTIONS:-}" = "true" ]; then
    printf '::add-mask::%s\n' "${GRAFANA_HTTP_HEADERS}"
  fi
fi

STACK_DIR="${PROJECT_ROOT}/stacks/${STACK}"
if [ ! -d "${STACK_DIR}" ]; then
  echo "::error::Répertoire de stack introuvable : ${STACK_DIR}" >&2
  exit 1
fi

echo "==> Déploiement Pulumi : stacks/${STACK} (env=${ENV})"
pulumi -C "${STACK_DIR}" stack select "${ENV}"
pulumi -C "${STACK_DIR}" up --stack "${ENV}" --yes --non-interactive --diff --suppress-outputs --color=never

if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  printf -- '- ✅ `stacks/%s` (`%s`) déployée avec succès.\n' "${STACK}" "${ENV}" >> "${GITHUB_STEP_SUMMARY}"
fi
