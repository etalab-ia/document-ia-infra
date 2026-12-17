#!/usr/bin/env bash
# =============================================================================
# Wrapper tunnel SSH ControlSocket pour `stacks/postgres_analytics`
# =============================================================================
# Usage: scripts/with_analytics_tunnel.sh <preview|up|refresh|destroy> <env>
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

if ! [[ "$STACK_ENV" =~ ^[a-z0-9][a-z0-9-]{0,31}$ ]]; then
  echo "❌ Nom d'environnement invalide : '$STACK_ENV'." >&2
  exit 1
fi

run_pulumi() {
  local stack_dir="${PROJECT_ROOT}/stacks/postgres_analytics"
  case "$PULUMI_CMD" in
    preview)
      echo "--> Preview stacks/postgres_analytics (${STACK_ENV})"
      pulumi -C "$stack_dir" stack select "$STACK_ENV" --create
      pulumi -C "$stack_dir" preview --stack "$STACK_ENV" --diff
      ;;
    up)
      echo "--> Deploy stacks/postgres_analytics (${STACK_ENV})"
      pulumi -C "$stack_dir" stack select "$STACK_ENV" --create
      pulumi -C "$stack_dir" up --stack "$STACK_ENV"
      ;;
    refresh)
      echo "--> Refresh stacks/postgres_analytics (${STACK_ENV})"
      pulumi -C "$stack_dir" stack select "$STACK_ENV"
      pulumi -C "$stack_dir" refresh --stack "$STACK_ENV" --diff
      ;;
    destroy)
      echo "--> Destroy stacks/postgres_analytics (${STACK_ENV})"
      pulumi -C "$stack_dir" destroy --stack "$STACK_ENV"
      ;;
  esac
}

if [ "${ANALYTICS_DIRECT_CONNECT:-0}" = "1" ]; then
  echo "--> Connexion directe activée (ANALYTICS_DIRECT_CONNECT=1, sans tunnel SSH)"
  run_pulumi
  exit 0
fi

require_bins ssh jq pulumi
resolve_analytics_ssh_env
fetch_analytics_tunnel_endpoints

BASTION_HOST_KEY="${ANALYTICS_BASTION_HOST_KEY:-${BASTION_HOST_KEY:-}}"

umask 077
SOCK_DIR="$(mktemp -d /tmp/docia-tun.XXXXXX)"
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
  "${ANALYTICS_SSH_KNOWN_HOSTS_FILE:-}" \
  "ANALYTICS_SSH_KNOWN_HOSTS_FILE" \
  "$BASTION_ENV" \
  "ANALYTICS_BASTION_ENV"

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
  print_bastion_ssh_help "ANALYTICS_BASTION_ENV"
  exit 1
fi

export ANALYTICS_TUNNEL_PORT="$LOCAL_PORT"
run_pulumi
