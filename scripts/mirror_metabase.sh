#!/usr/bin/env bash
# =============================================================================
# Miroir d'image Metabase (linux/amd64) vers le Container Registry privé Scaleway
# =============================================================================
# Usage: scripts/mirror_metabase.sh <version>   (ex. v0.54.5)
set -euo pipefail

PROJECT_ROOT="${PROJECT_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"

if [ "$#" -ne 1 ] || [ -z "$1" ]; then
  echo "Usage: $0 <version> (ex. v0.54.5)" >&2
  exit 1
fi

VERSION="$1"
if ! [[ "$VERSION" =~ ^v?[0-9]+\.[0-9]+\.[0-9]+([.-][A-Za-z0-9]+)*$ ]]; then
  echo "❌ Format de version Metabase invalide : '${VERSION}' (attendu : ex. v0.54.5, ':latest' interdit)." >&2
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
TMP_DIR="$(mktemp -d /tmp/docia-mirror.XXXXXX)"
chmod 700 "$TMP_DIR"
AUTH_FILE="${TMP_DIR}/auth.json"
POLICY_FILE="${TMP_DIR}/policy.json"
DIGEST_FILE="${TMP_DIR}/digest.txt"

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

# Politique OCI éphémère moindre privilège (indépendante de ~/.config/containers/policy.json)
cat > "$POLICY_FILE" <<'POLICY'
{
  "default": [{"type": "reject"}],
  "transports": {
    "docker": {
      "docker.io/metabase/metabase": [{"type": "insecureAcceptAnything"}]
    }
  }
}
POLICY
chmod 600 "$POLICY_FILE"

SRC_REF="docker://docker.io/metabase/metabase:${VERSION}"
DST_REF="docker://${REGISTRY_ENDPOINT}/metabase:${VERSION}"

echo "--> Copie de ${SRC_REF} (linux/amd64) vers ${DST_REF}"
skopeo --policy "$POLICY_FILE" copy \
  --override-os linux \
  --override-arch amd64 \
  --dest-authfile "$AUTH_FILE" \
  --digestfile "$DIGEST_FILE" \
  "$SRC_REF" \
  "$DST_REF"

DIGEST="$(tr -d '[:space:]' < "$DIGEST_FILE")"
if ! [[ "$DIGEST" =~ ^sha256:[0-9a-f]{64}$ ]]; then
  echo "❌ Digest SHA-256 invalide produit par skopeo : '${DIGEST}'." >&2
  exit 1
fi

echo "--> Sélection/création de la stack postgres_analytics (shared)"
pulumi -C "${PROJECT_ROOT}/stacks/postgres_analytics" stack select shared --create

echo "--> Mise à jour de stacks/postgres_analytics/Pulumi.shared.yaml (${VERSION} @ ${DIGEST})"
pulumi -C "${PROJECT_ROOT}/stacks/postgres_analytics" config set --stack shared \
  postgres_analytics:metabase_version "$VERSION"
pulumi -C "${PROJECT_ROOT}/stacks/postgres_analytics" config set --stack shared \
  postgres_analytics:metabase_image_digest "$DIGEST"

echo "✅ Image Metabase ${VERSION} miroirée avec succès : ${REGISTRY_ENDPOINT}/metabase@${DIGEST}"
