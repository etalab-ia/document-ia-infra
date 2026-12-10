#!/usr/bin/env bash
# =============================================================================
# Validation stricte d'un tag de release GitHub et de son ancêtre Git.
# =============================================================================
# Usage :
#   scripts/verify_release_tag.sh <prod|sandbox> <tag_name>
#
# Règles (fail-closed) :
#   - prod    : regex ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$
#               le commit du tag doit être ancêtre de origin/main
#   - sandbox : regex ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)-sandbox$
#               le commit du tag doit être ancêtre de origin/sandbox
# =============================================================================
set -euo pipefail

if [ "$#" -ne 2 ]; then
  echo "::error::Usage: $0 <prod|sandbox> <tag_name>" >&2
  exit 1
fi

MODE="$1"
TAG_NAME="$2"

case "${MODE}" in
  prod)
    TAG_REGEX='^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$'
    TARGET_BRANCH="main"
    ;;
  sandbox)
    TAG_REGEX='^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)-sandbox$'
    TARGET_BRANCH="sandbox"
    ;;
  *)
    echo "::error::Mode invalide '${MODE}'. Valeurs autorisées : prod, sandbox." >&2
    exit 1
    ;;
esac

if [[ ! "${TAG_NAME}" =~ ${TAG_REGEX} ]]; then
  safe_tag="${TAG_NAME//$'\n'/ }"
  safe_tag="${safe_tag//$'\r'/ }"
  echo "::error::Tag '${safe_tag}' invalide pour le mode '${MODE}' (attendu : ${TAG_REGEX})." >&2
  exit 1
fi

if ! TAG_COMMIT="$(git rev-parse --verify "refs/tags/${TAG_NAME}^{commit}" 2>/dev/null)"; then
  echo "::error::Impossible de résoudre le commit du tag 'refs/tags/${TAG_NAME}'." >&2
  exit 1
fi

if ! BRANCH_COMMIT="$(git rev-parse --verify "refs/remotes/origin/${TARGET_BRANCH}^{commit}" 2>/dev/null)"; then
  echo "::error::Impossible de résoudre la branche distante 'refs/remotes/origin/${TARGET_BRANCH}'." >&2
  exit 1
fi

HEAD_COMMIT="$(git rev-parse --verify HEAD)"
if [ "${HEAD_COMMIT}" != "${TAG_COMMIT}" ]; then
  echo "::error::HEAD (${HEAD_COMMIT}) ne correspond pas au commit du tag '${TAG_NAME}' (${TAG_COMMIT})." >&2
  exit 1
fi

if ! git merge-base --is-ancestor "${TAG_COMMIT}" "${BRANCH_COMMIT}"; then
  echo "::error::Le commit ${TAG_COMMIT} du tag '${TAG_NAME}' n'est pas un ancêtre de origin/${TARGET_BRANCH} (${BRANCH_COMMIT})." >&2
  exit 1
fi

if [ -n "${GITHUB_OUTPUT:-}" ]; then
  printf 'verified_sha=%s\n' "${TAG_COMMIT}" >> "${GITHUB_OUTPUT}"
fi

echo "✅ Tag '${TAG_NAME}' (${TAG_COMMIT}) validé pour '${MODE}' (ancêtre confirmé de origin/${TARGET_BRANCH})."
