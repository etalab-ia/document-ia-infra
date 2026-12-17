#!/usr/bin/env bash
# =============================================================================
# Tunnel SSH en avant-plan vers PostgreSQL Main (stacks/data) pour connexion IDE
# =============================================================================
# Usage: scripts/dbMainConnection.sh [staging|sandbox|prod] [api|worker]
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="${PROJECT_ROOT:-$(cd "${SCRIPT_DIR}/.." && pwd)}"

# shellcheck source=lib/analytics_ssh_common.sh
source "${SCRIPT_DIR}/lib/analytics_ssh_common.sh"

if [ "$#" -gt 2 ]; then
  echo "Usage: $0 [staging|sandbox|prod] [api|worker]" >&2
  exit 1
fi

ENV="${1:-staging}"
ROLE="${2:-api}"

case "$ENV" in
  staging|sandbox|prod) ;;
  *)
    echo "❌ Environnement invalide : '${ENV}' (attendu : staging, sandbox, prod)." >&2
    exit 1
    ;;
esac

case "$ROLE" in
  api|worker) ;;
  *)
    echo "❌ Rôle invalide : '${ROLE}' (attendu : api, worker)." >&2
    exit 1
    ;;
esac

require_bins ssh jq pulumi

BASTION_PORT="${DATA_BASTION_PORT:-61000}"
LOCAL_PORT="${DATA_PG_TUNNEL_PORT:-15433}"
validate_port "$BASTION_PORT" "DATA_BASTION_PORT"
validate_port "$LOCAL_PORT" "DATA_PG_TUNNEL_PORT"

SSH_KEY_FILE=""
if [ -n "${DATA_SSH_KEY_FILE:-}" ]; then
  SSH_KEY_FILE="$DATA_SSH_KEY_FILE"
elif [ -n "${DOCIA_BASTION_SSH_KEY:-}" ]; then
  SSH_KEY_FILE="$DOCIA_BASTION_SSH_KEY"
elif [ -f "${PROJECT_ROOT}/.ssh/id_ed25519_docia_bastion" ] && [ ! -L "${PROJECT_ROOT}/.ssh/id_ed25519_docia_bastion" ]; then
  SSH_KEY_FILE="${PROJECT_ROOT}/.ssh/id_ed25519_docia_bastion"
fi

SSH_IDENTITY_ARGS=()
if [ -n "$SSH_KEY_FILE" ]; then
  if [ -L "$SSH_KEY_FILE" ] || [ ! -f "$SSH_KEY_FILE" ]; then
    echo "❌ Clé SSH Bastion invalide (fichier régulier non-symlink requis) : '${SSH_KEY_FILE}'." >&2
    exit 1
  fi
  SSH_IDENTITY_ARGS=(-i "$SSH_KEY_FILE" -o IdentitiesOnly=yes)
fi

DATA_OUTPUT_JSON="$(pulumi -C "${PROJECT_ROOT}/stacks/data" stack output --stack "$ENV" --json)"
NETWORK_BOUNDARY="$(printf '%s' "$DATA_OUTPUT_JSON" | jq -r --arg fallback "$ENV" '.stack_data.network_boundary // $fallback')"
if ! [[ "$NETWORK_BOUNDARY" =~ ^[a-z0-9][a-z0-9-]{0,31}$ ]]; then
  echo "❌ network_boundary invalide : '${NETWORK_BOUNDARY}'." >&2
  exit 1
fi

BASTION_ENV="${DATA_BASTION_ENV:-$NETWORK_BOUNDARY}"
if ! [[ "$BASTION_ENV" =~ ^[a-z0-9][a-z0-9-]{0,31}$ ]]; then
  echo "❌ DATA_BASTION_ENV invalide : '${BASTION_ENV}'." >&2
  exit 1
fi

DB_HOST="$(printf '%s' "$DATA_OUTPUT_JSON" | jq -r '.stack_data.pg_main_private_host // empty')"
DB_PORT="$(printf '%s' "$DATA_OUTPUT_JSON" | jq -r '.stack_data.pg_main_port // 5432')"
DB_NAME="$(printf '%s' "$DATA_OUTPUT_JSON" | jq -r '.stack_data.pg_main_db_name // "document_ia"')"
if [ -z "$DB_HOST" ]; then
  echo "❌ Impossible de lire stack_data.pg_main_private_host depuis stacks/data (${ENV})." >&2
  exit 1
fi
validate_private_ipv4 "$DB_HOST" "pg_main_private_host"
validate_port "$DB_PORT" "pg_main_port"

NETWORK_OUTPUT_JSON="$(pulumi -C "${PROJECT_ROOT}/stacks/network" stack output --stack "$BASTION_ENV" --json)"
BASTION_IP="$(printf '%s' "$NETWORK_OUTPUT_JSON" | jq -r '.stack_data.pgw_public_ip // empty')"
if [ -z "$BASTION_IP" ]; then
  echo "❌ Impossible de lire stack_data.pgw_public_ip depuis stacks/network (${BASTION_ENV})." >&2
  exit 1
fi
validate_ipv4 "$BASTION_IP" "pgw_public_ip"

# Fail-fast AVANT toute lecture `--show-secrets` et AVANT toute copie presse-papiers
check_bastion_enabled "$NETWORK_OUTPUT_JSON" "$BASTION_ENV"

BASTION_HOST_KEY="$(printf '%s' "$NETWORK_OUTPUT_JSON" | jq -r '.stack_data.pgw_bastion_host_key // empty')"
BASTION_HOST_KEY="${DATA_BASTION_HOST_KEY:-$BASTION_HOST_KEY}"

umask 077
TMP_DIR="$(mktemp -d /tmp/docia-pg-main.XXXXXX)"
chmod 700 "$TMP_DIR"

cleanup() {
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

prepare_pinned_known_hosts_file \
  "$TMP_DIR" \
  "$BASTION_IP" \
  "$BASTION_PORT" \
  "$BASTION_HOST_KEY" \
  "${DATA_SSH_KNOWN_HOSTS_FILE:-}" \
  "DATA_SSH_KNOWN_HOSTS_FILE" \
  "$BASTION_ENV"

DB_USER=""
DB_PASS=""
case "$ROLE" in
  api)
    DB_USER="$(printf '%s' "$DATA_OUTPUT_JSON" | jq -r '.stack_data.pg_main_api_user // empty')"
    DB_PASS="$(
      pulumi -C "${PROJECT_ROOT}/stacks/data" stack output --stack "$ENV" --json --show-secrets \
        | jq -r '.stack_secrets.pg_main_api_password // empty'
    )"
    ;;
  worker)
    DB_USER="$(printf '%s' "$DATA_OUTPUT_JSON" | jq -r '.stack_data.pg_main_worker_user // empty')"
    DB_PASS="$(
      pulumi -C "${PROJECT_ROOT}/stacks/data" stack output --stack "$ENV" --json --show-secrets \
        | jq -r '.stack_secrets.pg_main_worker_password // empty'
    )"
    ;;
esac

if [ -z "$DB_USER" ]; then
  echo "❌ Impossible de résoudre l'utilisateur PostgreSQL Main pour '${ENV}' (rôle '${ROLE}')." >&2
  exit 1
fi

if [ -z "$DB_PASS" ] || [ "$DB_PASS" = "[secret]" ]; then
  unset DB_PASS
  echo "❌ Impossible de récupérer le mot de passe PostgreSQL Main pour '${ENV}' (rôle '${ROLE}')." >&2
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
  Connexion PostgreSQL Main via tunnel SSH (env : ${ENV}, rôle : ${ROLE})
================================================================================
  Host     : 127.0.0.1
  Port     : ${LOCAL_PORT}
  Database : ${DB_NAME}
  User     : ${DB_USER}
  SSL Mode : require
  Password : ${CLIPBOARD_NOTE}
  psql     : psql "host=127.0.0.1 port=${LOCAL_PORT} dbname=${DB_NAME} user=${DB_USER} sslmode=require"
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
  print_bastion_ssh_help
  exit "$SSH_STATUS"
fi
