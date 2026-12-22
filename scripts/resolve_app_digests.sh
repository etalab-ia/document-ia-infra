#!/usr/bin/env bash
# =============================================================================
# Résolution lecture seule des 4 digests OCI (linux/amd64) de `stacks/apps`
# depuis le Container Registry privé Scaleway (SEC-10)
# =============================================================================
# Usage: scripts/resolve_app_digests.sh <tag>   (ex. v1.1.1, staging-372ed6e)
set -euo pipefail

PROJECT_ROOT="${PROJECT_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
PLACEHOLDER_DIGEST="sha256:0000000000000000000000000000000000000000000000000000000000000000"

if [ "$#" -ne 1 ] || [ -z "$1" ]; then
  echo "Usage: $0 <tag> (ex. v1.1.1, staging-372ed6e)" >&2
  exit 1
fi

TAG="$1"
TAG_LOWER="$(printf '%s' "$TAG" | tr '[:upper:]' '[:lower:]')"
if [ "$TAG_LOWER" = "latest" ] || ! [[ "$TAG" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$ ]]; then
  echo "❌ Format de tag OCI invalide : '${TAG}' (attendu : ^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$, ':latest' interdit)." >&2
  exit 1
fi

for required_bin in skopeo jq pulumi; do
  if ! command -v "$required_bin" >/dev/null 2>&1; then
    echo "❌ Binaire requis introuvable dans le PATH : '${required_bin}' (lancez depuis 'nix develop')." >&2
    exit 1
  fi
done

if [ -z "${SCW_SECRET_KEY:-}" ]; then
  echo "❌ SCW_SECRET_KEY doit être défini dans l'environnement (lancez depuis 'nix develop')." >&2
  exit 1
fi

BASE_OUTPUT_JSON="$(pulumi -C "${PROJECT_ROOT}/stacks/base" stack output --stack shared --json)"
REGISTRY_ENDPOINT="$(printf '%s' "$BASE_OUTPUT_JSON" | jq -r '.stack_data.registry_endpoint // empty')"
if [ -z "$REGISTRY_ENDPOINT" ]; then
  echo "❌ Impossible de lire stack_data.registry_endpoint depuis stacks/base (shared)." >&2
  exit 1
fi

if ! [[ "$REGISTRY_ENDPOINT" =~ ^rg\.[a-z0-9-]+\.scw\.cloud/[a-z0-9][a-z0-9._-]*$ ]] || [[ "$REGISTRY_ENDPOINT" == *".."* ]]; then
  echo "❌ Format de registry_endpoint invalide : '${REGISTRY_ENDPOINT}'." >&2
  exit 1
fi

REGISTRY_HOST="${REGISTRY_ENDPOINT%%/*}"
umask 077
TMP_DIR="$(mktemp -d /tmp/docia-resolve-digests.XXXXXX)"
chmod 700 "$TMP_DIR"
AUTH_FILE="${TMP_DIR}/auth.json"

cleanup() {
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# Générer auth.json sans exposer SCW_SECRET_KEY dans les arguments de processus (ps)
jq -n --arg host "$REGISTRY_HOST" \
  '{auths: {($host): {auth: ("nologin:" + env.SCW_SECRET_KEY | @base64)}}}' \
  > "$AUTH_FILE"
chmod 600 "$AUTH_FILE"

IMAGES=(
  "document-ia-api"
  "document-ia-worker"
  "document-ia-remove-ppi"
  "document-ia-replicate-analytics"
)
CONFIG_KEYS=(
  "api_image_digest"
  "worker_image_digest"
  "remove_ppi_image_digest"
  "replicate_analytics_image_digest"
)
DIGESTS=()

for idx in 0 1 2 3; do
  image="${IMAGES[$idx]}"
  ref="docker://${REGISTRY_ENDPOINT}/${image}:${TAG}"
  raw_digest="$(skopeo inspect \
    --override-os linux \
    --override-arch amd64 \
    --authfile "$AUTH_FILE" \
    --format '{{.Digest}}' \
    "$ref")"
  digest="$(printf '%s' "$raw_digest" | tr -d '[:space:]')"
  if ! [[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]] || [ "$digest" = "$PLACEHOLDER_DIGEST" ]; then
    echo "❌ Digest SHA-256 invalide retourné par skopeo pour ${image}:${TAG} : '${digest}'." >&2
    exit 1
  fi
  DIGESTS+=("$digest")
done

echo "# Bloc YAML prêt à coller dans stacks/apps/Pulumi.prod.yaml (${REGISTRY_ENDPOINT}, tag=${TAG}) :"
echo "  apps:app_image_version: \"${TAG}\""
for idx in 0 1 2 3; do
  echo "  apps:${CONFIG_KEYS[$idx]}: \"${DIGESTS[$idx]}\""
done
echo ""
echo "# Commandes Pulumi équivalentes :"
echo "pulumi -C stacks/apps config set --stack prod apps:app_image_version \"${TAG}\""
for idx in 0 1 2 3; do
  echo "pulumi -C stacks/apps config set --stack prod apps:${CONFIG_KEYS[$idx]} \"${DIGESTS[$idx]}\""
done
