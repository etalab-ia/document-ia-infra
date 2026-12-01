#!/usr/bin/env bash
# =============================================================================
# Tunnel SSH en avant-plan vers PostgreSQL Analytics pour connexion IDE
# =============================================================================
# Usage: scripts/dbAnalyticsConnection.sh [admin|dbt|metabase|staging|sandbox|prod]
set -euo pipefail

PROJECT_ROOT="${PROJECT_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"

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

for required_bin in ssh jq pulumi; do
  if ! command -v "$required_bin" >/dev/null 2>&1; then
    echo "❌ Binaire requis introuvable dans le PATH : '${required_bin}'." >&2
    exit 1
  fi
done

validate_ipv4() {
  local ip="$1"
  local label="$2"
  if ! [[ "$ip" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
    echo "❌ Adresse IPv4 invalide pour ${label} : '${ip}'." >&2
    return 1
  fi
  local IFS='.'
  local -a octets=()
  read -r -a octets <<< "$ip"
  local octet
  for octet in "${octets[@]}"; do
    if [ "${#octet}" -gt 1 ] && [[ "$octet" == 0* ]]; then
      echo "❌ Adresse IPv4 invalide (zéro en tête) pour ${label} : '${ip}'." >&2
      return 1
    fi
    if [ "$octet" -lt 0 ] || [ "$octet" -gt 255 ]; then
      echo "❌ Adresse IPv4 hors plage pour ${label} : '${ip}'." >&2
      return 1
    fi
  done
}

validate_private_ipv4() {
  local ip="$1"
  local label="$2"
  validate_ipv4 "$ip" "$label"
  local IFS='.'
  local -a octets=()
  read -r -a octets <<< "$ip"
  local o1="${octets[0]}"
  local o2="${octets[1]}"
  if [ "$o1" -eq 10 ]; then
    return 0
  fi
  if [ "$o1" -eq 172 ] && [ "$o2" -ge 16 ] && [ "$o2" -le 31 ]; then
    return 0
  fi
  if [ "$o1" -eq 192 ] && [ "$o2" -eq 168 ]; then
    return 0
  fi
  echo "❌ Adresse IPv4 non privée (RFC 1918 requis) pour ${label} : '${ip}'." >&2
  return 1
}

validate_port() {
  local port="$1"
  local label="$2"
  if ! [[ "$port" =~ ^[1-9][0-9]{0,4}$ ]] || [ "$port" -lt 1 ] || [ "$port" -gt 65535 ]; then
    echo "❌ Port TCP invalide pour ${label} : '${port}' (entier 1..65535 attendu)." >&2
    return 1
  fi
}

BASTION_ENV="${ANALYTICS_BASTION_ENV:-staging}"
if ! [[ "$BASTION_ENV" =~ ^[a-z0-9][a-z0-9-]{0,31}$ ]]; then
  echo "❌ ANALYTICS_BASTION_ENV invalide : '${BASTION_ENV}'." >&2
  exit 1
fi

ANALYTICS_STACK_ENV="${ANALYTICS_ENV:-shared}"
if ! [[ "$ANALYTICS_STACK_ENV" =~ ^[a-z0-9][a-z0-9-]{0,31}$ ]]; then
  echo "❌ ANALYTICS_ENV invalide : '${ANALYTICS_STACK_ENV}'." >&2
  exit 1
fi

BASTION_PORT="${ANALYTICS_BASTION_PORT:-61000}"
LOCAL_PORT="${ANALYTICS_TUNNEL_PORT:-15432}"
validate_port "$BASTION_PORT" "ANALYTICS_BASTION_PORT"
validate_port "$LOCAL_PORT" "ANALYTICS_TUNNEL_PORT"

SSH_KEY_FILE=""
if [ -n "${ANALYTICS_SSH_KEY_FILE:-}" ]; then
  SSH_KEY_FILE="$ANALYTICS_SSH_KEY_FILE"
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

NETWORK_OUTPUT_JSON="$(pulumi -C "${PROJECT_ROOT}/stacks/network" stack output --stack "$BASTION_ENV" --json)"
BASTION_IP="$(printf '%s' "$NETWORK_OUTPUT_JSON" | jq -r '.stack_data.pgw_public_ip // empty')"
if [ -z "$BASTION_IP" ]; then
  echo "❌ Impossible de lire stack_data.pgw_public_ip depuis stacks/network (${BASTION_ENV})." >&2
  exit 1
fi
validate_ipv4 "$BASTION_IP" "pgw_public_ip"

ANALYTICS_OUTPUT_JSON="$(pulumi -C "${PROJECT_ROOT}/stacks/analytics" stack output --stack "$ANALYTICS_STACK_ENV" --json)"
DB_HOST="$(printf '%s' "$ANALYTICS_OUTPUT_JSON" | jq -r '.stack_data.analytics_db_private_host // empty')"
DB_PORT="$(printf '%s' "$ANALYTICS_OUTPUT_JSON" | jq -r '.stack_data.analytics_db_port // 5432')"
DB_NAME="$(printf '%s' "$ANALYTICS_OUTPUT_JSON" | jq -r '.stack_data.analytics_db_name // "docia_analytics"')"
if [ -z "$DB_HOST" ]; then
  echo "❌ Impossible de lire stack_data.analytics_db_private_host depuis stacks/analytics (${ANALYTICS_STACK_ENV})." >&2
  exit 1
fi
validate_private_ipv4 "$DB_HOST" "analytics_db_private_host"
validate_port "$DB_PORT" "analytics_db_port"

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
  printf '%s' "$DB_PASS" | xclip -selection clipboard
  CLIPBOARD_NOTE="copié dans le presse-papiers (xclip) — videz-le après collage : printf '' | xclip -selection clipboard"
else
  CLIPBOARD_NOTE="aucun outil de presse-papiers disponible (pbcopy/wl-copy/xclip)"
fi
unset DB_PASS

umask 077
TMP_DIR="$(mktemp -d /tmp/docia-db-conn.XXXXXX)"
chmod 700 "$TMP_DIR"

KNOWN_HOSTS_FILE="${ANALYTICS_SSH_KNOWN_HOSTS_FILE:-${DOCIA_INFRA_RUNTIME_DIR:-$TMP_DIR}/ssh_known_hosts}"
mkdir -p "$(dirname "$KNOWN_HOSTS_FILE")"
touch "$KNOWN_HOSTS_FILE"
chmod 600 "$KNOWN_HOSTS_FILE"

cleanup() {
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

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
  -o StrictHostKeyChecking=accept-new \
  -o UserKnownHostsFile="${KNOWN_HOSTS_FILE}" \
  ${SSH_IDENTITY_ARGS[@]+"${SSH_IDENTITY_ARGS[@]}"} \
  -L "127.0.0.1:${LOCAL_PORT}:${DB_HOST}:${DB_PORT}" \
  -p "${BASTION_PORT}" \
  -- "bastion@${BASTION_IP}" || SSH_STATUS=$?

if [ "$SSH_STATUS" -eq 130 ] || [ "$SSH_STATUS" -eq 143 ]; then
  exit 0
fi

if [ "$SSH_STATUS" -ne 0 ]; then
  echo "❌ Échec de l'ouverture du tunnel SSH vers le Bastion Scaleway (${BASTION_ENV})." >&2
  if [ -n "$SSH_KEY_FILE" ]; then
    echo "   → Vérifiez que la clé publique '${SSH_KEY_FILE}.pub' est bien enregistrée dans" >&2
    echo "     Scaleway Console (Projet DocumentIA → IAM & API Keys → SSH Keys → Add SSH Key)." >&2
    echo "   → Si votre clé a une passphrase, chargez-la dans ssh-agent : ssh-add '${SSH_KEY_FILE}'" >&2
  else
    echo "   → Aucune clé SSH dédiée détectée : relancez 'nix develop' pour générer .ssh/id_ed25519_docia_bastion" >&2
    echo "     puis ajoutez sa clé publique dans Scaleway Console (Projet DocumentIA → IAM → SSH Keys)." >&2
  fi
  exit "$SSH_STATUS"
fi
