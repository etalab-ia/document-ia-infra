#!/usr/bin/env bash
# =============================================================================
# Wrapper tunnel SSH ControlSocket pour `stacks/postgres_main`
# =============================================================================
# Usage: scripts/with_main_db_tunnel.sh <preview|up|refresh|destroy> <env>
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="${PROJECT_ROOT:-$(cd "${SCRIPT_DIR}/.." && pwd)}"

# shellcheck source=lib/analytics_ssh_common.sh
source "${SCRIPT_DIR}/lib/analytics_ssh_common.sh"

if [ "$#" -ne 2 ]; then
  echo "Usage: $0 <preview|up|refresh|destroy> <env>" >&2
  exit 1
fi

PULUMI_CMD="$1"
STACK_ENV="$2"

case "$PULUMI_CMD" in
  preview|up|refresh|destroy) ;;
  *)
    echo "❌ Commande Pulumi invalide : '$PULUMI_CMD' (attendu : preview, up, refresh, destroy)." >&2
    exit 1
    ;;
esac

if [ "$STACK_ENV" = "shared" ]; then
  echo "❌ Environnement interdit pour stacks/postgres_main : 'shared' (attendu : staging, sandbox, prod)." >&2
  exit 1
fi

if ! [[ "$STACK_ENV" =~ ^[a-z]([a-z0-9-]{0,17}[a-z0-9])?$ ]]; then
  echo "❌ Nom d'environnement invalide : '$STACK_ENV'." >&2
  exit 1
fi

run_pulumi() {
  local stack_dir="${PROJECT_ROOT}/stacks/postgres_main"
  case "$PULUMI_CMD" in
    preview)
      echo "--> Preview stacks/postgres_main (${STACK_ENV})"
      pulumi -C "$stack_dir" stack select "$STACK_ENV" --create
      pulumi -C "$stack_dir" preview --stack "$STACK_ENV" --diff
      ;;
    up)
      echo "--> Deploy stacks/postgres_main (${STACK_ENV})"
      pulumi -C "$stack_dir" stack select "$STACK_ENV" --create
      pulumi -C "$stack_dir" up --stack "$STACK_ENV"
      ;;
    refresh)
      echo "--> Refresh stacks/postgres_main (${STACK_ENV})"
      pulumi -C "$stack_dir" stack select "$STACK_ENV"
      pulumi -C "$stack_dir" refresh --stack "$STACK_ENV" --diff
      ;;
    destroy)
      echo "--> Destroy stacks/postgres_main (${STACK_ENV})"
      pulumi -C "$stack_dir" destroy --stack "$STACK_ENV"
      ;;
  esac
}

require_bins pulumi

if [ "${MAIN_DB_DIRECT_CONNECT:-0}" = "1" ]; then
  echo "--> Connexion directe activée (MAIN_DB_DIRECT_CONNECT=1, sans tunnel SSH)"
  run_pulumi
  exit 0
fi

require_bins ssh jq

BASTION_PORT="${MAIN_DB_BASTION_PORT:-61000}"
LOCAL_PORT="${MAIN_DB_TUNNEL_PORT:-15433}"
validate_port "$BASTION_PORT" "MAIN_DB_BASTION_PORT"
validate_port "$LOCAL_PORT" "MAIN_DB_TUNNEL_PORT"

SSH_KEY_FILE=""
if [ -n "${MAIN_DB_SSH_KEY_FILE:-}" ]; then
  SSH_KEY_FILE="$MAIN_DB_SSH_KEY_FILE"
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

DATA_OUTPUT_JSON="$(pulumi -C "${PROJECT_ROOT}/stacks/data" stack output --stack "$STACK_ENV" --json)"
NETWORK_BOUNDARY="$(printf '%s' "$DATA_OUTPUT_JSON" | jq -r --arg fallback "$STACK_ENV" '.stack_data.network_boundary // $fallback')"
if ! [[ "$NETWORK_BOUNDARY" =~ ^[a-z0-9][a-z0-9-]{0,31}$ ]]; then
  echo "❌ network_boundary invalide : '${NETWORK_BOUNDARY}'." >&2
  exit 1
fi

BASTION_ENV="${MAIN_DB_BASTION_ENV:-$NETWORK_BOUNDARY}"
if ! [[ "$BASTION_ENV" =~ ^[a-z0-9][a-z0-9-]{0,31}$ ]]; then
  echo "❌ MAIN_DB_BASTION_ENV invalide : '${BASTION_ENV}'." >&2
  exit 1
fi

DB_HOST="$(printf '%s' "$DATA_OUTPUT_JSON" | jq -r '.stack_data.pg_main_private_host // empty')"
DB_PORT="$(printf '%s' "$DATA_OUTPUT_JSON" | jq -r '.stack_data.pg_main_port // 5432')"
if [ -z "$DB_HOST" ]; then
  echo "❌ Impossible de lire stack_data.pg_main_private_host depuis stacks/data (${STACK_ENV})." >&2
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
check_bastion_enabled "$NETWORK_OUTPUT_JSON" "$BASTION_ENV"

BASTION_HOST_KEY="$(printf '%s' "$NETWORK_OUTPUT_JSON" | jq -r '.stack_data.pgw_bastion_host_key // empty')"
BASTION_HOST_KEY="${MAIN_DB_BASTION_HOST_KEY:-$BASTION_HOST_KEY}"

umask 077
SOCK_DIR="$(mktemp -d /tmp/docia-main-tun.XXXXXX)"
chmod 700 "$SOCK_DIR"
CTL_SOCK="${SOCK_DIR}/s"

cleanup() {
  if [ -S "$CTL_SOCK" ]; then
    ssh -S "$CTL_SOCK" -O exit -- "bastion@${BASTION_IP}" >/dev/null 2>&1 || true
  fi
  rm -rf "$SOCK_DIR"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

prepare_pinned_known_hosts_file \
  "$SOCK_DIR" \
  "$BASTION_IP" \
  "$BASTION_PORT" \
  "$BASTION_HOST_KEY" \
  "${MAIN_DB_SSH_KNOWN_HOSTS_FILE:-}" \
  "MAIN_DB_SSH_KNOWN_HOSTS_FILE" \
  "$BASTION_ENV"

echo "--> Ouverture du tunnel SSH (127.0.0.1:${LOCAL_PORT} -> ${DB_HOST}:${DB_PORT} via bastion ${BASTION_ENV})"
if ! ssh -M -S "$CTL_SOCK" -f -N \
  -o ExitOnForwardFailure=yes \
  -o BatchMode=yes \
  -o ControlPersist=no \
  -o ServerAliveInterval=15 \
  -o ServerAliveCountMax=3 \
  -o ConnectTimeout=10 \
  -o StrictHostKeyChecking=yes \
  -o UserKnownHostsFile="${KNOWN_HOSTS_FILE}" \
  ${SSH_IDENTITY_ARGS[@]+"${SSH_IDENTITY_ARGS[@]}"} \
  -L "127.0.0.1:${LOCAL_PORT}:${DB_HOST}:${DB_PORT}" \
  -p "${BASTION_PORT}" \
  -- "bastion@${BASTION_IP}"; then
  print_bastion_ssh_help
  exit 1
fi

export MAIN_DB_TUNNEL_PORT="$LOCAL_PORT"
run_pulumi
