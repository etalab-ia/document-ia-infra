#!/usr/bin/env bash
# =============================================================================
# Wrapper preflight d'accès API Server Kapsule pour les stacks K8s en local
# (`cluster_addons`, `apps`, `evals`, `dbt`, `metabase`)
# =============================================================================
# Usage: scripts/with_k8s_access.sh <preview|up|refresh|destroy> <stack> <env>
#
# Invariants :
#   - Allowlist stricte des commandes, stacks K8s et cohérence <stack>/<env>
#   - Court-circuitable via K8S_DIRECT_CONNECT=1 (ex. environnement in-VPC)
#   - Vérifie l'accessibilité TCP :6443 de l'API Server Kapsule (timeout 3s)
#     AVANT de lancer Pulumi afin d'échouer fail-fast avec la procédure
#     copier-coller d'ajout/retrait temporaire de son IPv4 /32 (SEC-04).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="${PROJECT_ROOT:-$(cd "${SCRIPT_DIR}/.." && pwd)}"

if [ "$#" -ne 3 ]; then
  echo "Usage: $0 <preview|up|refresh|destroy> <stack> <env>" >&2
  exit 1
fi

PULUMI_CMD="$1"
STACK="$2"
STACK_ENV="$3"

case "$PULUMI_CMD" in
  preview|up|refresh|destroy) ;;
  *)
    echo "❌ Commande Pulumi invalide : '${PULUMI_CMD}' (attendu : preview, up, refresh, destroy)." >&2
    exit 1
    ;;
esac

DEFAULT_CLUSTER_ENV=""
case "$STACK" in
  cluster_addons|apps)
    if [ "$STACK_ENV" = "shared" ] || ! [[ "$STACK_ENV" =~ ^[a-z0-9]([a-z0-9-]{0,30}[a-z0-9])?$ ]]; then
      echo "❌ Environnement invalide '${STACK_ENV}' pour stacks/${STACK} (attendu : staging, sandbox, prod)." >&2
      exit 1
    fi
    DEFAULT_CLUSTER_ENV="$STACK_ENV"
    ;;
  evals)
    if [ "$STACK_ENV" != "shared" ]; then
      echo "❌ La stack '${STACK}' est réservée à l'environnement 'shared' (reçu : '${STACK_ENV}')." >&2
      exit 1
    fi
    DEFAULT_CLUSTER_ENV="staging"
    ;;
  dbt|metabase)
    if [ "$STACK_ENV" != "shared" ]; then
      echo "❌ La stack '${STACK}' est réservée à l'environnement 'shared' (reçu : '${STACK_ENV}')." >&2
      exit 1
    fi
    DEFAULT_CLUSTER_ENV="prod"
    ;;
  *)
    echo "❌ Stack K8s non supportée par with_k8s_access.sh : '${STACK}' (attendu : cluster_addons, apps, evals, dbt, metabase)." >&2
    exit 1
    ;;
esac

print_k8s_acl_break_glass_instructions() {
  local cluster_env="$1"
  cat >&2 <<EOF

   Procédure break-glass API Server Kapsule (SEC-04) pour stacks/cluster (${cluster_env}) :

   # 1. Autoriser temporairement votre IPv4 publique (/32) sur l'API Kapsule :
   MY_IP="\$(curl -4 -fsS https://ifconfig.me)" && \\
     pulumi -C stacks/cluster config set --stack ${cluster_env} --path 'cluster:k8s_api_allowed_cidrs[0]' "\${MY_IP}/32" && \\
     make up stack=cluster env=${cluster_env}

   # 2. Relancer votre commande locale :
   make ${PULUMI_CMD} stack=${STACK} env=${STACK_ENV}

   # 3. Refermer immédiatement après l'intervention (et vérifier git diff) :
   pulumi -C stacks/cluster config rm --stack ${cluster_env} cluster:k8s_api_allowed_cidrs && \\
     make up stack=cluster env=${cluster_env}
   # ⚠️  Ne jamais commiter votre IP dans stacks/cluster/Pulumi.${cluster_env}.yaml (vérifiez : git diff stacks/cluster/Pulumi.${cluster_env}.yaml)
EOF
}

run_pulumi() {
  local stack_dir="${PROJECT_ROOT}/stacks/${STACK}"
  case "$PULUMI_CMD" in
    preview)
      echo "--> Preview stacks/${STACK} (${STACK_ENV})"
      pulumi -C "$stack_dir" stack select "$STACK_ENV" --create
      pulumi -C "$stack_dir" preview --stack "$STACK_ENV" --diff
      ;;
    up)
      echo "--> Deploy stacks/${STACK} (${STACK_ENV})"
      pulumi -C "$stack_dir" stack select "$STACK_ENV" --create
      pulumi -C "$stack_dir" up --stack "$STACK_ENV"
      ;;
    refresh)
      echo "--> Refresh stacks/${STACK} (${STACK_ENV})"
      pulumi -C "$stack_dir" stack select "$STACK_ENV"
      pulumi -C "$stack_dir" refresh --stack "$STACK_ENV" --diff
      ;;
    destroy)
      echo "--> Destroy stacks/${STACK} (${STACK_ENV})"
      pulumi -C "$stack_dir" stack select "$STACK_ENV"
      pulumi -C "$stack_dir" destroy --stack "$STACK_ENV"
      ;;
  esac
}

for required_bin in pulumi; do
  if ! command -v "$required_bin" >/dev/null 2>&1; then
    echo "❌ Binaire requis introuvable dans le PATH : '${required_bin}' (lancez depuis 'nix develop')." >&2
    exit 1
  fi
done

if [ "${K8S_DIRECT_CONNECT:-0}" = "1" ]; then
  echo "--> Connexion directe Kubernetes activée (K8S_DIRECT_CONNECT=1, preflight ACL ignoré)"
  run_pulumi
  exit 0
fi

for required_bin in jq python3; do
  if ! command -v "$required_bin" >/dev/null 2>&1; then
    echo "❌ Binaire requis introuvable dans le PATH : '${required_bin}' (lancez depuis 'nix develop')." >&2
    exit 1
  fi
done

CLUSTER_ENV="${K8S_CLUSTER_ENV:-}"
if [ -z "$CLUSTER_ENV" ]; then
  CONFIG_CLUSTER_ENV="$(pulumi -C "${PROJECT_ROOT}/stacks/${STACK}" config get --stack "${STACK_ENV}" cluster_env 2>/dev/null || true)"
  CLUSTER_ENV="${CONFIG_CLUSTER_ENV:-$DEFAULT_CLUSTER_ENV}"
fi

if [ "$CLUSTER_ENV" = "shared" ] || ! [[ "$CLUSTER_ENV" =~ ^[a-z0-9]([a-z0-9-]{0,30}[a-z0-9])?$ ]]; then
  echo "❌ cluster_env résolu invalide : '${CLUSTER_ENV}'." >&2
  exit 1
fi

CLUSTER_DATA_JSON="$(pulumi -C "${PROJECT_ROOT}/stacks/cluster" stack output stack_data --stack "${CLUSTER_ENV}" --json 2>/dev/null || true)"
APISERVER_URL="$(printf '%s' "$CLUSTER_DATA_JSON" | jq -r '.apiserver_url // empty' 2>/dev/null || true)"
if [ -z "$APISERVER_URL" ]; then
  echo "❌ Impossible de lire stack_data.apiserver_url depuis stacks/cluster (${CLUSTER_ENV})." >&2
  echo "   Vérifiez que stacks/cluster (${CLUSTER_ENV}) est déployée (make up stack=cluster env=${CLUSTER_ENV})." >&2
  exit 1
fi

TIMEOUT_SECONDS="${K8S_PREFLIGHT_TIMEOUT_SECONDS:-3}"
if ! [[ "$TIMEOUT_SECONDS" =~ ^[1-9][0-9]*$ ]]; then
  echo "❌ K8S_PREFLIGHT_TIMEOUT_SECONDS invalide : '${TIMEOUT_SECONDS}' (entier positif attendu)." >&2
  exit 1
fi

probe_rc=0
python3 - "$APISERVER_URL" "$TIMEOUT_SECONDS" <<'PY' || probe_rc=$?
import socket
import ssl
import sys
from urllib.parse import urlsplit

url = sys.argv[1].strip()
timeout = float(sys.argv[2])
parsed = urlsplit(url)
if parsed.scheme != "https" or not parsed.hostname or parsed.port != 6443:
    sys.stderr.write(f"❌ apiserver_url invalide : {url!r}\n")
    sys.exit(2)

# Scaleway Kapsule ACL accepte parfois le 3-way TCP puis coupe via TCP RST au
# handshake TLS : on exécute donc le handshake TLS complet (la CA privée du cluster
# est vérifiée ensuite par kubeconfig/pulumi-kubernetes).
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE

try:
    with socket.create_connection((parsed.hostname, parsed.port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=parsed.hostname):
            pass
except OSError:
    sys.exit(1)
PY
if [ "$probe_rc" -eq 2 ]; then
  exit 1
elif [ "$probe_rc" -ne 0 ]; then
  echo "❌ API Server Kubernetes (${CLUSTER_ENV}) inaccessible : ${APISERVER_URL} (timeout ${TIMEOUT_SECONDS}s)." >&2
  echo "   L'ACL Kapsule (SEC-04) bloque probablement votre IP locale." >&2
  print_k8s_acl_break_glass_instructions "$CLUSTER_ENV"
  exit 1
fi

run_pulumi
