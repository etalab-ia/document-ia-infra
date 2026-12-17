# =============================================================================
# Helpers SSH / validation partagés pour les tunnels Bastion Scaleway
# =============================================================================
# Sourcé par `scripts/with_analytics_tunnel.sh`, `scripts/with_main_db_tunnel.sh`,
# `scripts/dbAnalyticsConnection.sh`, `scripts/dbMainConnection.sh` et `scripts/redisConnection.sh`.

require_bins() {
  local required_bin
  for required_bin in "$@"; do
    if ! command -v "$required_bin" >/dev/null 2>&1; then
      echo "❌ Binaire requis introuvable dans le PATH : '${required_bin}'." >&2
      exit 1
    fi
  done
}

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

validate_ssh_host_key() {
  local key="$1"
  local label="$2"
  if [ -z "$key" ] || [[ "$key" == *$'\n'* ]] || [[ "$key" == *$'\r'* ]] || [[ "$key" == *$'\t'* ]]; then
    echo "❌ Clé d'hôte SSH invalide pour ${label} (format strict attendu : '<algo> <base64>' sans saut de ligne)." >&2
    return 1
  fi
  local host_key_re='^(ssh-ed25519|ecdsa-sha2-nistp256|ecdsa-sha2-nistp384|ecdsa-sha2-nistp521|ssh-rsa) [A-Za-z0-9+/]{16,}={0,2}$'
  if ! [[ "$key" =~ $host_key_re ]]; then
    echo "❌ Clé d'hôte SSH invalide pour ${label} (format strict attendu : '<algo> <base64>' sans IP, directive ni commentaire)." >&2
    return 1
  fi
  local blob="${key#* }"
  if (( ${#blob} % 4 != 0 )); then
    echo "❌ Clé d'hôte SSH invalide pour ${label} (longueur base64 invalide)." >&2
    return 1
  fi
}

print_bastion_break_glass_instructions() {
  local bastion_env="$1"
  local override_var="${2:-}"
  cat >&2 <<EOF
   Procédure break-glass (ADR-008 / SEC-03) pour stacks/network (${bastion_env}) :

   # 1. Ouvrir le Bastion temporairement pour votre IPv4 publique (/32) :
   MY_IP="\$(curl -4 -fsS https://ifconfig.me)" && \\
     pulumi -C stacks/network config set --stack ${bastion_env} network:bastion_enabled true && \\
     pulumi -C stacks/network config set --stack ${bastion_env} --path 'network:bastion_allowed_ips[0]' "\${MY_IP}/32" && \\
     make up stack=network env=${bastion_env}

   # 2. Refermer immédiatement après l'intervention (et vérifier git diff) :
   pulumi -C stacks/network config set --stack ${bastion_env} network:bastion_enabled false && \\
     pulumi -C stacks/network config rm --stack ${bastion_env} network:bastion_allowed_ips && \\
     make up stack=network env=${bastion_env}
   # ⚠️  Ne jamais commiter stacks/network/Pulumi.${bastion_env}.yaml (vérifiez : git diff stacks/network/Pulumi.${bastion_env}.yaml)
EOF
  if [ -n "$override_var" ]; then
    echo "   → Surcharge d'environnement Bastion possible : ${override_var}=sandbox|prod (défaut : staging)." >&2
  fi
}

check_bastion_enabled() {
  local network_output_json="$1"
  local bastion_env="$2"
  local override_var="${3:-}"
  local bastion_enabled
  bastion_enabled="$(printf '%s' "$network_output_json" | jq -r 'if .stack_data.pgw_bastion_enabled == null then "" else (.stack_data.pgw_bastion_enabled | tostring) end')"
  if [ "$bastion_enabled" = "false" ]; then
    echo "❌ Le Bastion SSH de stacks/network (${bastion_env}) est fermé (pgw_bastion_enabled=false, mode break-glass)." >&2
    print_bastion_break_glass_instructions "$bastion_env" "$override_var"
    exit 1
  fi
}

resolve_analytics_ssh_env() {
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
}

fetch_analytics_tunnel_endpoints() {
  NETWORK_OUTPUT_JSON="$(pulumi -C "${PROJECT_ROOT}/stacks/network" stack output --stack "$BASTION_ENV" --json)"
  BASTION_IP="$(printf '%s' "$NETWORK_OUTPUT_JSON" | jq -r '.stack_data.pgw_public_ip // empty')"
  if [ -z "$BASTION_IP" ]; then
    echo "❌ Impossible de lire stack_data.pgw_public_ip depuis stacks/network (${BASTION_ENV})." >&2
    exit 1
  fi
  validate_ipv4 "$BASTION_IP" "pgw_public_ip"
  check_bastion_enabled "$NETWORK_OUTPUT_JSON" "$BASTION_ENV" "ANALYTICS_BASTION_ENV"
  BASTION_HOST_KEY="$(printf '%s' "$NETWORK_OUTPUT_JSON" | jq -r '.stack_data.pgw_bastion_host_key // empty')"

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
}

prepare_pinned_known_hosts_file() {
  local work_dir="$1"
  local bastion_ip="$2"
  local bastion_port="$3"
  local bastion_host_key="$4"
  local override_known_hosts_file="$5"
  local env_var_name="$6"
  local bastion_env="$7"
  local override_var="${8:-}"

  if [ -n "$override_known_hosts_file" ]; then
    if [ -L "$override_known_hosts_file" ]; then
      echo "❌ Fichier known_hosts invalide (lien symbolique refusé) : '${override_known_hosts_file}'." >&2
      exit 1
    fi
    if [ ! -f "$override_known_hosts_file" ] || [ ! -s "$override_known_hosts_file" ]; then
      echo "❌ Fichier known_hosts introuvable ou vide (${env_var_name}) : '${override_known_hosts_file}' (mode fail-closed : un fichier pré-rempli est requis)." >&2
      exit 1
    fi
    KNOWN_HOSTS_FILE="$override_known_hosts_file"
    return 0
  fi

  if [ -n "$bastion_host_key" ]; then
    validate_ssh_host_key "$bastion_host_key" "pgw_bastion_host_key"
    local pinned_file="${work_dir}/ssh_known_hosts"
    if [ -L "$work_dir" ] || [ -L "$pinned_file" ]; then
      echo "❌ Fichier known_hosts invalide (lien symbolique refusé) : '${pinned_file}'." >&2
      exit 1
    fi
    printf '[%s]:%s %s\n' "$bastion_ip" "$bastion_port" "$bastion_host_key" > "$pinned_file"
    chmod 600 "$pinned_file"
    KNOWN_HOSTS_FILE="$pinned_file"
    return 0
  fi

  echo "❌ Clé d'hôte SSH du Bastion non pinnée (mode fail-closed : StrictHostKeyChecking=yes)." >&2
  echo "   Le Bastion (${bastion_env}) est probablement fermé ou stack_data.pgw_bastion_host_key n'est pas encore capturée." >&2
  print_bastion_break_glass_instructions "$bastion_env" "$override_var"
  echo "   Ou fournissez un fichier known_hosts pré-rempli via ${env_var_name}=/chemin/vers/known_hosts." >&2
  exit 1
}

print_bastion_ssh_help() {
  local override_var="${1:-}"
  echo "❌ Échec de l'ouverture du tunnel SSH vers le Bastion Scaleway (${BASTION_ENV})." >&2
  if [ -n "$SSH_KEY_FILE" ]; then
    echo "   → Vérifiez que la clé publique '${SSH_KEY_FILE}.pub' est bien enregistrée dans" >&2
    echo "     Scaleway Console (Projet DocumentIA → IAM & API Keys → SSH Keys → Add SSH Key)." >&2
    echo "   → Si votre clé a une passphrase, chargez-la dans ssh-agent : ssh-add '${SSH_KEY_FILE}'" >&2
  else
    echo "   → Aucune clé SSH dédiée détectée : relancez 'nix develop' pour générer .ssh/id_ed25519_docia_bastion" >&2
    echo "     puis ajoutez sa clé publique dans Scaleway Console (Projet DocumentIA → IAM → SSH Keys)." >&2
  fi
  echo "   → Vérifiez également que le Bastion (${BASTION_ENV}) est ouvert et que votre IPv4 publique" >&2
  echo "     actuelle est bien autorisée dans network:bastion_allowed_ips (une IP dynamique a pu changer) :" >&2
  print_bastion_break_glass_instructions "$BASTION_ENV" "$override_var"
}
