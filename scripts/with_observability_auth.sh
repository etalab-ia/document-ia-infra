#!/usr/bin/env bash
# =============================================================================
# Wrapper d'authentification runtime Grafana IAM SSO pour `stacks/observability`
# (SEC-08 : injecte GRAFANA_HTTP_HEADERS au runtime sans persister SCW_SECRET_KEY
# dans le state Pulumi)
# =============================================================================
# Usage: scripts/with_observability_auth.sh <preview|up|refresh|destroy> <env>
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="${PROJECT_ROOT:-$(cd "${SCRIPT_DIR}/.." && pwd)}"

if [ "$#" -ne 2 ]; then
  echo "Usage: $0 <preview|up|refresh|destroy> <env>" >&2
  exit 1
fi

PULUMI_CMD="$1"
STACK_ENV="$2"

case "$PULUMI_CMD" in
  preview|up|refresh|destroy) ;;
  *)
    echo "❌ Commande Pulumi invalide : '${PULUMI_CMD}' (attendu : preview, up, refresh, destroy)." >&2
    exit 1
    ;;
esac

if ! [[ "$STACK_ENV" =~ ^[a-z0-9][a-z0-9-]{0,31}$ ]]; then
  echo "❌ Nom d'environnement invalide : '${STACK_ENV}'." >&2
  exit 1
fi

if ! command -v python3 >/dev/null 2>&1; then
  echo "❌ Binaire requis introuvable dans PATH : python3" >&2
  exit 1
fi

if ! command -v pulumi >/dev/null 2>&1; then
  echo "❌ Binaire requis introuvable dans PATH : pulumi" >&2
  exit 1
fi

# Sérialisation JSON sûre via l'environnement (jamais en argument CLI pour éviter l'exposition via ps).
if ! GRAFANA_HTTP_HEADERS="$(python3 -c '
import json, os, sys
raw = os.environ.get("SCW_SECRET_KEY", "")
if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
    sys.stderr.write(
        "❌ SCW_SECRET_KEY contient des caractères de contrôle ou retours à la ligne interdits.\n"
    )
    sys.exit(1)
token = raw.strip()
if not token:
    sys.stderr.write(
        "❌ SCW_SECRET_KEY est requis pour authentifier le provider Grafana Cockpit "
        "(Scaleway IAM SSO via X-Auth-Token). Renseignez-le dans .env.local puis exécutez "
        "\x27infra-reload\x27.\n"
    )
    sys.exit(1)
sys.stdout.write(json.dumps({"X-Auth-Token": token}))
')"; then
  exit 1
fi
export GRAFANA_HTTP_HEADERS

run_pulumi() {
  local stack_dir="${PROJECT_ROOT}/stacks/observability"
  case "$PULUMI_CMD" in
    preview)
      echo "--> Preview stacks/observability (${STACK_ENV})"
      pulumi -C "$stack_dir" stack select "$STACK_ENV" --create
      pulumi -C "$stack_dir" preview --stack "$STACK_ENV" --diff
      ;;
    up)
      echo "--> Deploy stacks/observability (${STACK_ENV})"
      pulumi -C "$stack_dir" stack select "$STACK_ENV" --create
      pulumi -C "$stack_dir" up --stack "$STACK_ENV"
      ;;
    refresh)
      echo "--> Refresh stacks/observability (${STACK_ENV})"
      pulumi -C "$stack_dir" stack select "$STACK_ENV"
      pulumi -C "$stack_dir" refresh --stack "$STACK_ENV" --diff
      ;;
    destroy)
      echo "--> Destroy stacks/observability (${STACK_ENV})"
      pulumi -C "$stack_dir" stack select "$STACK_ENV"
      pulumi -C "$stack_dir" destroy --stack "$STACK_ENV"
      ;;
  esac
}

run_pulumi
