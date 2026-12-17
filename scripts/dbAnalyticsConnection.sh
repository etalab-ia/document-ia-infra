#!/usr/bin/env bash
# =============================================================================
# Tunnel SSH en avant-plan vers PostgreSQL Analytics pour connexion IDE
# =============================================================================
# Usage: scripts/dbAnalyticsConnection.sh [admin|dbt|metabase|staging|sandbox|prod]
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="${PROJECT_ROOT:-$(cd "${SCRIPT_DIR}/.." && pwd)}"

# shellcheck source=lib/analytics_ssh_common.sh
source "${SCRIPT_DIR}/lib/analytics_ssh_common.sh"

if [ "$#" -gt 1 ]; then
  echo "Usage: $0 [admin|dbt|metabase|staging|sandbox|prod]" >&2
  exit 1
fi

ROLE="${1:-admin}"

case "$ROLE" in
  admin|dbt|metabase|staging|sandbox|prod) ;;
  *)
    echo "❌ Rôle invalide : '${ROLE}' (attendu : admin, dbt, metabase, staging, sandbox, prod)." >&2
    exit 1
    ;;
esac

require_bins ssh jq pulumi
resolve_analytics_ssh_env
fetch_analytics_tunnel_endpoints

BASTION_HOST_KEY="${ANALYTICS_BASTION_HOST_KEY:-${BASTION_HOST_KEY:-}}"

umask 077
TMP_DIR="$(mktemp -d /tmp/docia-db-conn.XXXXXX)"
chmod 700 "$TMP_DIR"

cleanup() {
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# Fail-fast AVANT toute lecture `--show-secrets` et AVANT toute copie presse-papiers
prepare_pinned_known_hosts_file \
  "$TMP_DIR" \
  "$BASTION_IP" \
  "$BASTION_PORT" \
  "$BASTION_HOST_KEY" \
  "${ANALYTICS_SSH_KNOWN_HOSTS_FILE:-}" \
  "ANALYTICS_SSH_KNOWN_HOSTS_FILE" \
  "$BASTION_ENV" \
  "ANALYTICS_BASTION_ENV"

DB_USER=""
DB_PASS=""

if [ "$ROLE" = "admin" ]; then
  DB_USER="$(printf '%s' "$ANALYTICS_OUTPUT_JSON" | jq -r '.stack_data.analytics_db_admin_user // empty')"
  DB_PASS="$(
    pulumi -C "${PROJECT_ROOT}/stacks/analytics" stack output --stack "$ANALYTICS_STACK_ENV" --json --show-secrets \
      | jq -r '.stack_secrets.analytics_db_admin_password // empty'
  )"
else
  PG_ANALYTICS_OUTPUT_JSON="$(pulumi -C "${PROJECT_ROOT}/stacks/postgres_analytics" stack output --stack "$ANALYTICS_STACK_ENV" --json)"
  case "$ROLE" in
    dbt)
      DB_USER="$(printf '%s' "$PG_ANALYTICS_OUTPUT_JSON" | jq -r '.stack_data.dbt_db_user // empty')"
      DB_PASS="$(
        pulumi -C "${PROJECT_ROOT}/stacks/postgres_analytics" stack output --stack "$ANALYTICS_STACK_ENV" --json --show-secrets \
          | jq -r '.stack_secrets.dbt_db_password // empty'
      )"
      ;;
    metabase)
      DB_USER="$(printf '%s' "$PG_ANALYTICS_OUTPUT_JSON" | jq -r '.stack_data.metabase_db_user // empty')"
      DB_PASS="$(
        pulumi -C "${PROJECT_ROOT}/stacks/postgres_analytics" stack output --stack "$ANALYTICS_STACK_ENV" --json --show-secrets \
          | jq -r '.stack_secrets.metabase_db_password // empty'
      )"
      ;;
    staging|sandbox|prod)
      DB_USER="$(printf '%s' "$PG_ANALYTICS_OUTPUT_JSON" | jq -r --arg role "$ROLE" '.stack_data.env_schemas[$role].db_user // empty')"
      DB_PASS="$(
        pulumi -C "${PROJECT_ROOT}/stacks/postgres_analytics" stack output --stack "$ANALYTICS_STACK_ENV" --json --show-secrets \
          | jq -r --arg role "$ROLE" '.stack_secrets.env_db_passwords[$role] // empty'
      )"
      ;;
  esac
fi

if [ -z "$DB_USER" ]; then
  echo "❌ Impossible de résoudre l'utilisateur PostgreSQL pour le rôle '${ROLE}'." >&2
  exit 1
fi

if [ -z "$DB_PASS" ] || [ "$DB_PASS" = "[secret]" ]; then
  unset DB_PASS
  echo "❌ Impossible de récupérer le mot de passe PostgreSQL pour le rôle '${ROLE}'." >&2
  exit 1
fi

CLIPBOARD_NOTE=""
if [ "${NO_CLIPBOARD:-0}" = "1" ]; then
  CLIPBOARD_NOTE="non copié (NO_CLIPBOARD=1)"
elif command -v pbcopy >/dev/null 2>&1; then
  printf '%s' "$DB_PASS" | pbcopy
  CLIPBOARD_NOTE="copié dans le presse-papiers (pbcopy) — videz-le après collage : pbcopy < /dev/null"
elif command -v wl-copy >/dev/null 2>&1; then
  printf '%s' "$DB_PASS" | wl-copy
  CLIPBOARD_NOTE="copié dans le presse-papiers (wl-copy) — videz-le après collage : wl-copy --clear"
elif command -v xclip >/dev/null 2>&1; then
  printf '%s' "$DB_PASS" | xclip -selection clipboard >/dev/null 2>&1
  CLIPBOARD_NOTE="copié dans le presse-papiers (xclip) — videz-le après collage : printf '' | xclip -selection clipboard"
else
  CLIPBOARD_NOTE="aucun outil de presse-papiers disponible (pbcopy/wl-copy/xclip)"
fi
unset DB_PASS

cat <<EOF
================================================================================
  Connexion PostgreSQL Analytics via tunnel SSH (rôle : ${ROLE})
================================================================================
  Host     : 127.0.0.1
  Port     : ${LOCAL_PORT}
  Database : ${DB_NAME}
  User     : ${DB_USER}
  SSL Mode : require
  Password : ${CLIPBOARD_NOTE}
================================================================================
--> Tunnel actif (127.0.0.1:${LOCAL_PORT} -> ${DB_HOST}:${DB_PORT} via bastion ${BASTION_ENV}). Appuyez sur Ctrl+C pour fermer.
EOF

SSH_STATUS=0
ssh -N \
  -o ExitOnForwardFailure=yes \
  -o BatchMode=yes \
  -o ServerAliveInterval=15 \
  -o ServerAliveCountMax=3 \
  -o ConnectTimeout=10 \
  -o StrictHostKeyChecking=yes \
  -o UserKnownHostsFile="${KNOWN_HOSTS_FILE}" \
  ${SSH_IDENTITY_ARGS[@]+"${SSH_IDENTITY_ARGS[@]}"} \
  -L "127.0.0.1:${LOCAL_PORT}:${DB_HOST}:${DB_PORT}" \
  -p "${BASTION_PORT}" \
  -- "bastion@${BASTION_IP}" || SSH_STATUS=$?

if [ "$SSH_STATUS" -eq 130 ] || [ "$SSH_STATUS" -eq 143 ]; then
  exit 0
fi

if [ "$SSH_STATUS" -ne 0 ]; then
  print_bastion_ssh_help "ANALYTICS_BASTION_ENV"
  exit "$SSH_STATUS"
fi
