#!/usr/bin/env bash
# =============================================================================
# Extraction sécurisée du kubeconfig Kapsule depuis Pulumi (`stacks/cluster`)
# =============================================================================
# Usage: scripts/kubeconfig.sh <env> [output_path]
#   ex.  scripts/kubeconfig.sh staging
#        scripts/kubeconfig.sh prod /tmp/docia-kubeconfig-prod.yaml
#
# Sécurité :
#   - Écrit le kubeconfig hors du dépôt Git avec permissions strictes (chmod 600).
#   - N'imprime JAMAIS le contenu du kubeconfig sur stdout/stderr.
set -euo pipefail

PROJECT_ROOT="${PROJECT_ROOT:-$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)}"

if [ "$#" -lt 1 ] || [ "$#" -gt 2 ] || [ -z "$1" ]; then
  echo "Usage: $0 <env> [output_path]" >&2
  echo "  ex.  $0 staging" >&2
  exit 1
fi

ENV="$1"
if [ "$ENV" = "shared" ] || ! [[ "$ENV" =~ ^[a-z0-9]([a-z0-9-]{0,30}[a-z0-9])?$ ]]; then
  echo "❌ Environnement invalide : '${ENV}' (attendu : staging, sandbox, prod...)." >&2
  exit 1
fi

for required_bin in pulumi jq; do
  if ! command -v "$required_bin" >/dev/null 2>&1; then
    echo "❌ Binaire requis introuvable dans le PATH : '${required_bin}' (lancez depuis 'nix develop')." >&2
    exit 1
  fi
done

DEFAULT_BASE_DIR="${TMPDIR:-/tmp}"
DEFAULT_BASE_DIR="${DEFAULT_BASE_DIR%/}"
OUTPUT_PATH="${2:-${DEFAULT_BASE_DIR}/docia-kubeconfig-${ENV}.yaml}"

if [[ "$OUTPUT_PATH" == */ ]]; then
  echo "❌ Chemin de destination invalide (ne doit pas se terminer par '/') : '${OUTPUT_PATH}'." >&2
  exit 1
fi

OUTPUT_DIR="$(dirname -- "$OUTPUT_PATH")"
OUTPUT_BASENAME="$(basename -- "$OUTPUT_PATH")"
if [ -z "$OUTPUT_BASENAME" ] \
  || [ "$OUTPUT_BASENAME" = "." ] \
  || [ "$OUTPUT_BASENAME" = ".." ] \
  || [ "$OUTPUT_BASENAME" = "/" ] \
  || [[ "$OUTPUT_BASENAME" == -* ]]; then
  echo "❌ Nom de fichier de destination invalide : '${OUTPUT_PATH}'." >&2
  exit 1
fi

if [ ! -d "$OUTPUT_DIR" ]; then
  echo "❌ Répertoire de destination inexistant : '${OUTPUT_DIR}'." >&2
  exit 1
fi

RESOLVED_REPO_ROOT="$(cd -- "$PROJECT_ROOT" && pwd -P)"
RESOLVED_OUTPUT_DIR="$(cd -- "$OUTPUT_DIR" && pwd -P)"
RESOLVED_OUTPUT_PATH="${RESOLVED_OUTPUT_DIR}/${OUTPUT_BASENAME}"

if [ -L "$RESOLVED_OUTPUT_PATH" ] || [ -d "$RESOLVED_OUTPUT_PATH" ]; then
  echo "❌ Refus d'écrire sur un lien symbolique ou un répertoire existant : '${RESOLVED_OUTPUT_PATH}'." >&2
  exit 1
fi

case "$RESOLVED_OUTPUT_PATH" in
  "${RESOLVED_REPO_ROOT}"|"${RESOLVED_REPO_ROOT}/"*)
    echo "❌ Refus d'écrire le kubeconfig dans le dépôt Git (${RESOLVED_REPO_ROOT})." >&2
    echo "   Choisissez un chemin hors dépôt (ex. /tmp/docia-kubeconfig-${ENV}.yaml)." >&2
    exit 1
    ;;
esac

umask 077
TMP_FILE=""
cleanup() {
  if [ -n "${TMP_FILE:-}" ] && [ -e "$TMP_FILE" ]; then
    rm -f -- "$TMP_FILE"
  fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

TMP_FILE="$(mktemp "${RESOLVED_OUTPUT_DIR}/.docia-kubeconfig-${ENV}.XXXXXX")"
chmod -- 600 "$TMP_FILE"

if ! pulumi -C "${PROJECT_ROOT}/stacks/cluster" stack output stack_secrets \
  --stack "$ENV" --show-secrets --json \
  | jq -ej '(.kubeconfig | strings) // empty' > "$TMP_FILE"; then
  echo "❌ Impossible d'extraire stack_secrets.kubeconfig depuis stacks/cluster (${ENV})." >&2
  exit 1
fi

if [ ! -s "$TMP_FILE" ]; then
  echo "❌ Le kubeconfig extrait depuis stacks/cluster (${ENV}) est vide." >&2
  exit 1
fi

chmod -- 600 "$TMP_FILE"
mv -f -- "$TMP_FILE" "$RESOLVED_OUTPUT_PATH"
TMP_FILE=""

echo "✅ Kubeconfig extrait (chmod 600) : ${RESOLVED_OUTPUT_PATH}"
printf '   export KUBECONFIG=%q\n' "${RESOLVED_OUTPUT_PATH}"
cat <<EOF

ℹ️  Accès API Server Kapsule restreint par ACL (SEC-04).
   Si kubectl échoue (timeout / refus réseau), autorisez temporairement votre IPv4 (/32) :

   # 1. Ouvrir l'accès API Kapsule pour votre IPv4 publique (/32) :
   MY_IP="\$(curl -4 -fsS https://ifconfig.me)" && \\
     pulumi -C stacks/cluster config set --stack ${ENV} --path 'cluster:k8s_api_allowed_cidrs[0]' "\${MY_IP}/32" && \\
     make up stack=cluster env=${ENV}

   # 2. Refermer immédiatement après l'intervention (et vérifier git diff) :
   pulumi -C stacks/cluster config rm --stack ${ENV} cluster:k8s_api_allowed_cidrs && \\
     make up stack=cluster env=${ENV}
   # ⚠️  Ne jamais commiter votre IP dans stacks/cluster/Pulumi.${ENV}.yaml (vérifiez : git diff stacks/cluster/Pulumi.${ENV}.yaml)
EOF
