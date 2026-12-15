#!/usr/bin/env bash
# =============================================================================
# Liste les tags et digests d'une image dans le Scaleway Container Registry
# =============================================================================
# Usage: scripts/list_registry_images.sh <app> [limit]
#   app   : api | worker | remove-ppi | replicate-analytics | eval | evals | dbt
#   limit : entier strictement positif (défaut : 20)
set -euo pipefail

PROJECT_ROOT="${PROJECT_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"

if [ "$#" -lt 1 ] || [ "$#" -gt 2 ] || [ -z "$1" ]; then
  echo "Usage: $0 <api|worker|remove-ppi|replicate-analytics|eval|evals|dbt> [limit]" >&2
  exit 1
fi

APP="$1"
if [ "$#" -eq 2 ]; then
  LIMIT="$2"
else
  LIMIT="20"
fi

case "$APP" in
  api)
    IMAGE_NAME="document-ia-api"
    ;;
  worker)
    IMAGE_NAME="document-ia-worker"
    ;;
  remove-ppi)
    IMAGE_NAME="document-ia-remove-ppi"
    ;;
  replicate-analytics)
    IMAGE_NAME="document-ia-replicate-analytics"
    ;;
  eval|evals)
    IMAGE_NAME="document-ia-evals"
    ;;
  dbt)
    IMAGE_NAME="docia-dbt"
    ;;
  *)
    echo "❌ Sous-projet inconnu : '${APP}'. Valeurs autorisées : api, worker, remove-ppi, replicate-analytics, eval, evals, dbt." >&2
    exit 1
    ;;
esac

if ! [[ "$LIMIT" =~ ^[1-9][0-9]*$ ]]; then
  echo "❌ Limite invalide : '${LIMIT}' (entier strictement positif attendu, ex. 20)." >&2
  exit 1
fi

for required_bin in scw jq pulumi; do
  if ! command -v "$required_bin" >/dev/null 2>&1; then
    echo "❌ Binaire requis introuvable dans le PATH : '${required_bin}' (lancez depuis 'nix develop')." >&2
    exit 1
  fi
done

BASE_OUTPUT_JSON="$(pulumi -C "${PROJECT_ROOT}/stacks/base" stack output --stack shared --json)"

REGION="$(printf '%s' "$BASE_OUTPUT_JSON" | jq -r '.stack_data.region // empty')"
if [ -z "$REGION" ]; then
  echo "❌ Impossible de lire stack_data.region depuis stacks/base (shared)." >&2
  exit 1
fi

REGISTRY_NAMESPACE_ID="$(printf '%s' "$BASE_OUTPUT_JSON" | jq -r '.stack_data.registry_namespace_id // empty')"
if [ -z "$REGISTRY_NAMESPACE_ID" ]; then
  echo "❌ Impossible de lire stack_data.registry_namespace_id depuis stacks/base (shared)." >&2
  exit 1
fi

NAMESPACE_UUID="${REGISTRY_NAMESPACE_ID#*/}"
if [ -z "$NAMESPACE_UUID" ]; then
  echo "❌ Format de registry_namespace_id invalide : '${REGISTRY_NAMESPACE_ID}'." >&2
  exit 1
fi

REGISTRY_ENDPOINT="$(printf '%s' "$BASE_OUTPUT_JSON" | jq -r '.stack_data.registry_endpoint // empty')"
if [ -z "$REGISTRY_ENDPOINT" ]; then
  echo "❌ Impossible de lire stack_data.registry_endpoint depuis stacks/base (shared)." >&2
  exit 1
fi

IMAGES_JSON="$(scw registry image list region="${REGION}" namespace-id="${NAMESPACE_UUID}" name="${IMAGE_NAME}" -o json)"

IMAGE_ID="$(printf '%s' "$IMAGES_JSON" | jq -r --arg name "$IMAGE_NAME" '
  (if type == "array" then . else [] end)
  | map(select(.name == $name))
  | .[0].id // empty
')"

if [ -z "$IMAGE_ID" ]; then
  echo "❌ Image '${IMAGE_NAME}' introuvable dans le namespace '${NAMESPACE_UUID}' (région '${REGION}')." >&2
  exit 1
fi

TAGS_JSON="$(scw registry tag list image-id="${IMAGE_ID}" region="${REGION}" order-by=created_at_desc -o json)"

TAG_COUNT="$(printf '%s' "$TAGS_JSON" | jq -r '(if type == "array" then length else 0 end)')"

echo "Image : ${REGISTRY_ENDPOINT}/${IMAGE_NAME}"

if [ "$TAG_COUNT" -eq 0 ]; then
  echo "(aucun tag trouvé)"
  exit 0
fi

TABLE_TSV="$(printf '%s' "$TAGS_JSON" | jq -r --argjson limit "$LIMIT" '
  ["TAG", "DIGEST", "CREATED_AT", "STATUS"],
  ((if type == "array" then . else [] end)[:$limit][] | [(.name // "-"), (.digest // "-"), (.created_at // "-"), (.status // "-")])
  | @tsv
')"

if command -v column >/dev/null 2>&1; then
  printf '%s\n' "$TABLE_TSV" | column -t -s $'\t'
else
  printf '%s\n' "$TABLE_TSV"
fi
