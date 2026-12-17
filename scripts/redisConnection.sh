#!/usr/bin/env bash
# =============================================================================
# Tunnel SSH en avant-plan vers Managed Redis TLS (stacks/data)
# =============================================================================
# Usage: scripts/redisConnection.sh [staging|sandbox|prod]
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="${PROJECT_ROOT:-$(cd "${SCRIPT_DIR}/.." && pwd)}"

# shellcheck source=lib/analytics_ssh_common.sh
source "${SCRIPT_DIR}/lib/analytics_ssh_common.sh"

if [ "$#" -gt 1 ]; then
  echo "Usage: $0 [staging|sandbox|prod]" >&2
  exit 1
fi

ENV="${1:-staging}"

case "$ENV" in
  staging|sandbox|prod) ;;
  *)
    echo "❌ Environnement invalide : '${ENV}' (attendu : staging, sandbox, prod)." >&2
    exit 1
    ;;
esac

require_bins ssh jq pulumi

BASTION_PORT="${DATA_BASTION_PORT:-61000}"
LOCAL_PORT="${DATA_REDIS_TUNNEL_PORT:-16379}"
validate_port "$BASTION_PORT" "DATA_BASTION_PORT"
validate_port "$LOCAL_PORT" "DATA_REDIS_TUNNEL_PORT"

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

REDIS_HOST="$(printf '%s' "$DATA_OUTPUT_JSON" | jq -r '.stack_data.redis_private_host // empty')"
REDIS_PORT="$(printf '%s' "$DATA_OUTPUT_JSON" | jq -r '.stack_data.redis_port // 6379')"
REDIS_TLS_ENABLED="$(printf '%s' "$DATA_OUTPUT_JSON" | jq -r 'if .stack_data.redis_tls_enabled == null then "true" else (.stack_data.redis_tls_enabled | tostring) end')"
if [ -z "$REDIS_HOST" ]; then
  echo "❌ Impossible de lire stack_data.redis_private_host depuis stacks/data (${ENV})." >&2
  exit 1
fi
validate_private_ipv4 "$REDIS_HOST" "redis_private_host"
validate_port "$REDIS_PORT" "redis_port"

if [ "$REDIS_TLS_ENABLED" != "true" ]; then
  echo "❌ Redis TLS doit être activé (redis_tls_enabled=${REDIS_TLS_ENABLED}) dans stacks/data (${ENV})." >&2
  exit 1
fi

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
TMP_DIR="$(mktemp -d /tmp/docia-redis.XXXXXX)"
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

DATA_SECRETS_JSON="$(pulumi -C "${PROJECT_ROOT}/stacks/data" stack output --stack "$ENV" --json --show-secrets)"
REDIS_USER="$(printf '%s' "$DATA_SECRETS_JSON" | jq -r '.stack_secrets.redis_username // empty')"
REDIS_PASS="$(printf '%s' "$DATA_SECRETS_JSON" | jq -r '.stack_secrets.redis_password // empty')"
REDIS_CA_CERT="$(printf '%s' "$DATA_SECRETS_JSON" | jq -r '.stack_secrets.redis_ca_cert // empty')"
unset DATA_SECRETS_JSON

if [ -z "$REDIS_USER" ] || [ "$REDIS_USER" = "[secret]" ]; then
  unset REDIS_PASS REDIS_CA_CERT
  echo "❌ Impossible de récupérer l'utilisateur Redis pour '${ENV}'." >&2
  exit 1
fi

if [ -z "$REDIS_PASS" ] || [ "$REDIS_PASS" = "[secret]" ]; then
  unset REDIS_PASS REDIS_CA_CERT
  echo "❌ Impossible de récupérer le mot de passe Redis pour '${ENV}'." >&2
  exit 1
fi

if [ -z "$REDIS_CA_CERT" ] \
  || [ "$REDIS_CA_CERT" = "[secret]" ] \
  || [[ "$REDIS_CA_CERT" != *"-----BEGIN CERTIFICATE-----"* ]] \
  || [[ "$REDIS_CA_CERT" != *"-----END CERTIFICATE-----"* ]]; then
  unset REDIS_PASS REDIS_CA_CERT
  echo "❌ Certificat CA TLS Redis absent ou invalide dans stacks/data (${ENV})." >&2
  exit 1
fi

CLIPBOARD_NOTE=""
if [ "${NO_CLIPBOARD:-0}" = "1" ]; then
  CLIPBOARD_NOTE="non copié (NO_CLIPBOARD=1)"
elif command -v pbcopy >/dev/null 2>&1; then
  printf '%s' "$REDIS_PASS" | pbcopy
  CLIPBOARD_NOTE="copié dans le presse-papiers (pbcopy) — videz-le après collage : pbcopy < /dev/null"
elif command -v wl-copy >/dev/null 2>&1; then
  printf '%s' "$REDIS_PASS" | wl-copy
  CLIPBOARD_NOTE="copié dans le presse-papiers (wl-copy) — videz-le après collage : wl-copy --clear"
elif command -v xclip >/dev/null 2>&1; then
  printf '%s' "$REDIS_PASS" | xclip -selection clipboard >/dev/null 2>&1
  CLIPBOARD_NOTE="copié dans le presse-papiers (xclip) — videz-le après collage : printf '' | xclip -selection clipboard"
else
  CLIPBOARD_NOTE="aucun outil de presse-papiers disponible (pbcopy/wl-copy/xclip)"
fi
unset REDIS_PASS

REDIS_CA_FILE="${TMP_DIR}/redis-ca.pem"
printf '%s\n' "$REDIS_CA_CERT" > "$REDIS_CA_FILE"
chmod 600 "$REDIS_CA_FILE"
unset REDIS_CA_CERT

cat <<EOF
================================================================================
  Connexion Managed Redis TLS via tunnel SSH (env : ${ENV})
================================================================================
  Host      : 127.0.0.1
  Port      : ${LOCAL_PORT}
  TLS       : enabled
  CA Cert   : ${REDIS_CA_FILE}
  User      : ${REDIS_USER}
  Password  : ${CLIPBOARD_NOTE}
  redis-cli : redis-cli --tls --cacert "${REDIS_CA_FILE}" -h 127.0.0.1 -p "${LOCAL_PORT}" --user "${REDIS_USER}" --askpass
================================================================================
--> Tunnel actif (127.0.0.1:${LOCAL_PORT} -> ${REDIS_HOST}:${REDIS_PORT} via bastion ${BASTION_ENV}). Appuyez sur Ctrl+C pour fermer.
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
  -L "127.0.0.1:${LOCAL_PORT}:${REDIS_HOST}:${REDIS_PORT}" \
  -p "${BASTION_PORT}" \
  -- "bastion@${BASTION_IP}" || SSH_STATUS=$?

if [ "$SSH_STATUS" -eq 130 ] || [ "$SSH_STATUS" -eq 143 ]; then
  exit 0
fi

if [ "$SSH_STATUS" -ne 0 ]; then
  print_bastion_ssh_help
  exit "$SSH_STATUS"
fi
