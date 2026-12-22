#!/usr/bin/env bash
# =============================================================================
# Chargement isolé de l'environnement Document IA Infra (sourcé par flake.nix)
# =============================================================================
# Objectifs :
#   1. Ne jamais lire ni modifier ~/.pulumi, ~/.config/scw, ~/.aws, ~/.kube,
#      ~/.config/helm, ~/.pgpass, ~/.psql_history, ~/.rediscli_history ou ~/.ssh
#   2. Ne stocker aucun secret ni identifiant interne (Project ID, nom de bucket) dans Git
#   3. Utiliser la clé API IAM personnelle du développeur (traçabilité Grafana/Audit Trail)
#   4. Charger PULUMI_STATE_BUCKET & PULUMI_CONFIG_PASSPHRASE depuis Scaleway Secret Manager
#   5. Configurer le backend Pulumi S3 sur Scaleway Object Storage avec profil éphémère
#   6. Gérer une clé SSH Ed25519 dédiée au projet (.ssh/id_ed25519_docia_bastion) pour le Bastion
#
# NOTE : ce fichier est SOURCÉ dans un shell interactif -> ne jamais appeler `exit` ni `set -e`.

_docia_load_env() {
  local project_root="${PROJECT_ROOT:-$PWD}"
  local infra_env_file="$project_root/infra.env"
  local local_env_file="$project_root/.env.local"

  # ---------------------------------------------------------------------------
  # 1. Isolation totale des configurations locales de la machine hôte
  # ---------------------------------------------------------------------------
  export PULUMI_HOME="$project_root/.pulumi"
  mkdir -p "$PULUMI_HOME"

  # Répertoire runtime éphémère hors dépôt (chmod 700)
  local runtime_dir=""
  if [ "$(uname -s)" = "Darwin" ]; then
    runtime_dir="$HOME/Library/Caches/TemporaryItems/document-ia-infra"
  else
    runtime_dir="${XDG_RUNTIME_DIR:-/tmp}/document-ia-infra-${USER:-user}"
  fi
  (
    umask 077
    mkdir -p \
      "$runtime_dir" \
      "$runtime_dir/kube/cache" \
      "$runtime_dir/helm/cache" \
      "$runtime_dir/helm/config" \
      "$runtime_dir/helm/data"
    chmod 700 \
      "$runtime_dir" \
      "$runtime_dir/kube" \
      "$runtime_dir/kube/cache" \
      "$runtime_dir/helm" \
      "$runtime_dir/helm/cache" \
      "$runtime_dir/helm/config" \
      "$runtime_dir/helm/data"
    : > "$runtime_dir/scw-config.yaml"
    chmod 600 "$runtime_dir/scw-config.yaml"
    if [ -f "$runtime_dir/kubeconfig" ] && [ ! -L "$runtime_dir/kubeconfig" ]; then
      chmod 600 "$runtime_dir/kubeconfig"
    fi
  )
  export DOCIA_INFRA_RUNTIME_DIR="$runtime_dir"

  # Isolation kubectl & helm (ne jamais exposer ~/.kube ni ~/.config/helm)
  export KUBECONFIG="$runtime_dir/kubeconfig"
  export KUBECACHEDIR="$runtime_dir/kube/cache"
  unset HELM_KUBECONTEXT HELM_NAMESPACE HELM_KUBEAPISERVER HELM_KUBETOKEN \
    HELM_REPOSITORY_CONFIG HELM_REPOSITORY_CACHE HELM_PLUGINS HELM_DRIVER
  export HELM_CACHE_HOME="$runtime_dir/helm/cache"
  export HELM_CONFIG_HOME="$runtime_dir/helm/config"
  export HELM_DATA_HOME="$runtime_dir/helm/data"

  # Isolation psql & redis-cli (éviter ~/.pgpass, ~/.psql_history et ~/.rediscli_history)
  unset PGHOST PGPORT PGDATABASE PGUSER PGPASSWORD PGSERVICE PGSERVICEFILE PGREALM PGSYSCONFDIR PGLOCALEDIR
  export PGPASSFILE="$runtime_dir/pgpass"
  export PSQL_HISTORY="/dev/null"
  unset REDISCLI_AUTH
  export REDISCLI_HISTFILE="/dev/null"

  # Fichier scw vide en chmod 600 pour isoler ~/.config/scw sans warning de permissions
  export SCW_CONFIG_PATH="$runtime_dir/scw-config.yaml"
  export SCW_CLI_CHECK_VERSION="false"
  # Nettoyer les éventuelles variables Scaleway héritées du shell hôte (~/.zshrc, autre projet)
  unset SCW_PROFILE SCW_DEFAULT_ORGANIZATION_ID SCW_ORGANIZATION_ID SCW_PROJECT_ID SCW_REGION SCW_ZONE

  # Empêcher tout profil ~/.aws local d'interférer avec Scaleway Object Storage
  unset AWS_PROFILE AWS_DEFAULT_PROFILE AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN
  export AWS_CONFIG_FILE="/dev/null"
  export AWS_SHARED_CREDENTIALS_FILE="/dev/null"

  # Requis par AWS SDK Go v2 (Pulumi >= 3.x) pour éviter les erreurs InvalidDigest sur Scaleway S3
  export AWS_REQUEST_CHECKSUM_CALCULATION="when_required"
  export AWS_RESPONSE_CHECKSUM_VALIDATION="when_required"

  # Réinitialiser les variables Pulumi sensibles avant rechargement
  unset PULUMI_BACKEND_URL PULUMI_STATE_BUCKET PULUMI_CONFIG_PASSPHRASE PULUMI_CONFIG_PASSPHRASE_FILE

  # Nettoyer les éventuelles variables Grafana héritées du shell hôte (SEC-08 :
  # GRAFANA_HTTP_HEADERS est injecté uniquement au runtime par with_observability_auth.sh / ci_pulumi_deploy.sh)
  unset GRAFANA_HTTP_HEADERS GRAFANA_AUTH GRAFANA_URL

  # ---------------------------------------------------------------------------
  # 2. Chargement de la configuration publique générique (infra.env)
  # ---------------------------------------------------------------------------
  if [ ! -f "$infra_env_file" ]; then
    echo "❌ Fichier $infra_env_file introuvable." >&2
    return 1
  fi

  set -a
  # shellcheck disable=SC1090
  source "$infra_env_file"
  set +a

  # ---------------------------------------------------------------------------
  # 3. Chargement des credentials personnels Scaleway (.env.local ou interactif)
  # ---------------------------------------------------------------------------
  if [ -f "$local_env_file" ]; then
    local perms=""
    if stat -f "%Lp" "$local_env_file" >/dev/null 2>&1; then
      perms="$(stat -f "%Lp" "$local_env_file")"
    elif stat -c "%a" "$local_env_file" >/dev/null 2>&1; then
      perms="$(stat -c "%a" "$local_env_file")"
    fi
    if [ -n "$perms" ] && [ "$perms" != "600" ]; then
      echo "⚠️  Permissions trop larges sur .env.local ($perms) -> application de chmod 600."
      chmod 600 "$local_env_file"
    fi

    # En local, .env.local a toujours la priorité sur les variables SCW_* du shell hôte
    # (en CI, .env.local n'existe pas et les variables d'env CI sont utilisées directement).
    unset SCW_ACCESS_KEY SCW_SECRET_KEY SCW_DEFAULT_PROJECT_ID
    set -a
    # shellcheck disable=SC1090
    source "$local_env_file"
    set +a
  fi

  local need_save="false"

  if [ "${INFRA_SKIP_VAULT:-0}" != "1" ] && { [ -z "${SCW_ACCESS_KEY:-}" ] || [ -z "${SCW_SECRET_KEY:-}" ]; }; then
    if [ -t 0 ]; then
      echo ""
      echo "🔑 Identifiants API Scaleway personnels requis (projet DocumentIA)."
      echo "   (Appuyez sur Entrée sans rien saisir pour ouvrir le shell en mode hors-ligne)"
      local input_access=""
      local input_secret=""
      read -r -p "   SCW_ACCESS_KEY : " input_access
      if [ -n "$input_access" ]; then
        read -r -s -p "   SCW_SECRET_KEY : " input_secret
        echo ""
        if [ -n "$input_secret" ]; then
          export SCW_ACCESS_KEY="$input_access"
          export SCW_SECRET_KEY="$input_secret"
          need_save="true"
        fi
      fi
    fi
  fi

  # Auto-découverte du SCW_DEFAULT_PROJECT_ID depuis la clé API IAM (si absent)
  if [ "${INFRA_SKIP_VAULT:-0}" != "1" ] && [ -n "${SCW_ACCESS_KEY:-}" ] && [ -n "${SCW_SECRET_KEY:-}" ] && [ -z "${SCW_DEFAULT_PROJECT_ID:-}" ]; then
    local discovered_project_id=""
    discovered_project_id="$(scw iam api-key get "${SCW_ACCESS_KEY}" -o json 2>/dev/null | jq -r '.default_project_id // empty' 2>/dev/null || true)"
    if [ -n "$discovered_project_id" ]; then
      export SCW_DEFAULT_PROJECT_ID="$discovered_project_id"
      echo "🔎 SCW_DEFAULT_PROJECT_ID auto-découvert depuis votre clé API Scaleway."
    elif [ -t 0 ]; then
      echo "ℹ️  Auto-découverte du Project ID indisponible avec vos droits IAM actuels."
      local input_project=""
      read -r -p "   SCW_DEFAULT_PROJECT_ID (UUID du projet DocumentIA) : " input_project
      if [ -n "$input_project" ]; then
        export SCW_DEFAULT_PROJECT_ID="$input_project"
        need_save="true"
      fi
    fi
  fi

  if [ "$need_save" = "true" ] && [ -t 0 ]; then
    local save_choice=""
    read -r -p "   Mémoriser dans .env.local (chmod 600, ignoré par Git) ? [O/n] : " save_choice
    if [ -z "$save_choice" ] || [[ "$save_choice" =~ ^[OoYy]$ ]]; then
      (
        umask 077
        {
          printf 'SCW_ACCESS_KEY=%q\n' "${SCW_ACCESS_KEY}"
          printf 'SCW_SECRET_KEY=%q\n' "${SCW_SECRET_KEY}"
          if [ -n "${SCW_DEFAULT_PROJECT_ID:-}" ]; then
            printf 'SCW_DEFAULT_PROJECT_ID=%q\n' "${SCW_DEFAULT_PROJECT_ID}"
          fi
        } > "$local_env_file"
      )
      echo "   ✅ Enregistré dans .env.local (chmod 600)."
    fi
  fi

  # ---------------------------------------------------------------------------
  # 4. Gestion dédiée et isolée de la clé SSH Bastion (hors ~/.ssh)
  # ---------------------------------------------------------------------------
  local ssh_dir="$project_root/.ssh"
  local ssh_key_file="$ssh_dir/id_ed25519_docia_bastion"
  unset DOCIA_BASTION_SSH_KEY

  if [ -L "$ssh_dir" ] || [ -L "$ssh_key_file" ]; then
    echo "⚠️  Lien symbolique refusé pour la clé SSH projet (.ssh/id_ed25519_docia_bastion)." >&2
  elif [ -f "$ssh_key_file" ]; then
    local ssh_dir_perms=""
    if stat -f "%Lp" "$ssh_dir" >/dev/null 2>&1; then
      ssh_dir_perms="$(stat -f "%Lp" "$ssh_dir")"
    elif stat -c "%a" "$ssh_dir" >/dev/null 2>&1; then
      ssh_dir_perms="$(stat -c "%a" "$ssh_dir")"
    fi
    if [ -n "$ssh_dir_perms" ] && [ "$ssh_dir_perms" != "700" ]; then
      echo "⚠️  Permissions trop larges sur .ssh ($ssh_dir_perms) -> application de chmod 700."
      chmod 700 "$ssh_dir"
    fi

    local ssh_key_perms=""
    if stat -f "%Lp" "$ssh_key_file" >/dev/null 2>&1; then
      ssh_key_perms="$(stat -f "%Lp" "$ssh_key_file")"
    elif stat -c "%a" "$ssh_key_file" >/dev/null 2>&1; then
      ssh_key_perms="$(stat -c "%a" "$ssh_key_file")"
    fi
    if [ -n "$ssh_key_perms" ] && [ "$ssh_key_perms" != "600" ]; then
      echo "⚠️  Permissions trop larges sur .ssh/id_ed25519_docia_bastion ($ssh_key_perms) -> application de chmod 600."
      chmod 600 "$ssh_key_file"
    fi

    export DOCIA_BASTION_SSH_KEY="$ssh_key_file"
  elif [ "${INFRA_SKIP_VAULT:-0}" != "1" ] && [ -t 0 ] && command -v ssh-keygen >/dev/null 2>&1; then
    local create_ssh_choice=""
    echo ""
    read -r -p "🔐 Créer une clé SSH dédiée Document IA (.ssh/id_ed25519_docia_bastion) pour le Bastion Scaleway ? [O/n] : " create_ssh_choice
    if [ -z "$create_ssh_choice" ] || [[ "$create_ssh_choice" =~ ^[OoYy]$ ]]; then
      (
        umask 077
        mkdir -p "$ssh_dir"
        chmod 700 "$ssh_dir"
      )
      if ssh-keygen -t ed25519 -f "$ssh_key_file" -C "document-ia-infra-${USER:-dev}"; then
        chmod 600 "$ssh_key_file"
        if [ -f "${ssh_key_file}.pub" ]; then
          chmod 644 "${ssh_key_file}.pub"
        fi
        export DOCIA_BASTION_SSH_KEY="$ssh_key_file"
        echo ""
        echo "✅ Clé SSH dédiée créée : .ssh/id_ed25519_docia_bastion (isolée de ~/.ssh, ignorée par Git)."
        echo ""
        echo "📋 Clé publique à ajouter dans le projet Scaleway DocumentIA :"
        echo "--------------------------------------------------------------------------------"
        cat "${ssh_key_file}.pub"
        echo "--------------------------------------------------------------------------------"
        echo ""
        echo "📖 Étapes pour autoriser cette clé sur le Bastion Scaleway :"
        echo "   Option 1 — Console Scaleway (recommandé) :"
        echo "     1. Ouvrir la Console Scaleway et sélectionner le projet 'DocumentIA'"
        echo "     2. Aller dans : IAM & API Keys → SSH Keys → Add SSH Key"
        echo "     3. Nommer la clé (ex: docia-bastion-${USER:-dev}) et coller la clé publique ci-dessus"
        echo "     4. Cliquer sur 'Add SSH key' (la synchronisation vers le Bastion est automatique)"
        echo ""
        echo "   Option 2 — CLI Scaleway (si vos droits IAM le permettent) :"
        echo "     scw iam ssh-key create name=\"docia-bastion-${USER:-dev}\" public-key=\"\$(cat .ssh/id_ed25519_docia_bastion.pub)\" project-id=\"\$SCW_DEFAULT_PROJECT_ID\""
        echo ""
      else
        echo "⚠️  Création de la clé SSH annulée ou en échec." >&2
      fi
    fi
  fi

  # Chargement automatique dans ssh-agent si la clé est protégée par passphrase
  if [ -n "${DOCIA_BASTION_SSH_KEY:-}" ] && [ -f "$DOCIA_BASTION_SSH_KEY" ] && [ -t 0 ] && command -v ssh-add >/dev/null 2>&1 && command -v ssh-keygen >/dev/null 2>&1; then
    if ! ssh-keygen -y -P "" -f "$DOCIA_BASTION_SSH_KEY" >/dev/null 2>&1; then
      local agent_keys=""
      local agent_rc=0
      if [ -z "${SSH_AUTH_SOCK:-}" ]; then
        agent_rc=2
      else
        agent_keys="$(ssh-add -l 2>/dev/null)" || agent_rc=$?
      fi
      if [ "$agent_rc" -eq 2 ]; then
        echo "⚠️  Clé SSH protégée par passphrase mais aucun ssh-agent actif (SSH_AUTH_SOCK indisponible)." >&2
        echo "   → Démarrez un agent puis chargez la clé : ssh-add .ssh/id_ed25519_docia_bastion" >&2
      else
        local key_fp=""
        local fp_target="$DOCIA_BASTION_SSH_KEY"
        if [ -f "${DOCIA_BASTION_SSH_KEY}.pub" ]; then
          fp_target="${DOCIA_BASTION_SSH_KEY}.pub"
        fi
        key_fp="$(ssh-keygen -lf "$fp_target" 2>/dev/null | awk '{print $2}')"
        if [ -n "$key_fp" ] && ! printf '%s\n' "$agent_keys" | grep -Fq "$key_fp"; then
          echo "🔓 Chargement de la clé SSH projet dans ssh-agent..."
          if [ "$(uname -s)" = "Darwin" ]; then
            ssh-add --apple-use-keychain "$DOCIA_BASTION_SSH_KEY" 2>/dev/null || ssh-add "$DOCIA_BASTION_SSH_KEY" || true
          else
            ssh-add "$DOCIA_BASTION_SSH_KEY" || true
          fi
        fi
      fi
    fi
  fi

  # ---------------------------------------------------------------------------
  # 5. Profil S3 éphémère pour Object Storage Scaleway (hors ~/.aws)
  # ---------------------------------------------------------------------------
  if [ -n "${SCW_ACCESS_KEY:-}" ] && [ -n "${SCW_SECRET_KEY:-}" ]; then
    local aws_creds_file="$runtime_dir/aws-credentials"
    local aws_config_file="$runtime_dir/aws-config"
    (
      umask 077
      cat > "$aws_creds_file" <<CREDS
[scw-pulumi-backend]
aws_access_key_id = ${SCW_ACCESS_KEY}
aws_secret_access_key = ${SCW_SECRET_KEY}
CREDS
      cat > "$aws_config_file" <<CFG
[profile scw-pulumi-backend]
region = ${SCW_DEFAULT_REGION}
output = json
request_checksum_calculation = when_required
response_checksum_validation = when_required
CFG
    )
    export AWS_SHARED_CREDENTIALS_FILE="$aws_creds_file"
    export AWS_CONFIG_FILE="$aws_config_file"
    export AWS_REGION="${SCW_DEFAULT_REGION}"
  fi

  # ---------------------------------------------------------------------------
  # 6. Chargement du vault Scaleway Secret Manager (type: key_value)
  # ---------------------------------------------------------------------------
  if [ "${INFRA_SKIP_VAULT:-0}" = "1" ]; then
    echo "ℹ️  Mode INFRA_SKIP_VAULT=1 : chargement du vault Scaleway ignoré."
    return 0
  fi

  if [ -z "${SCW_ACCESS_KEY:-}" ] || [ -z "${SCW_SECRET_KEY:-}" ]; then
    echo "⚠️  Shell Nix prêt en mode hors-ligne (SCW_ACCESS_KEY/SCW_SECRET_KEY non définis)."
    echo "   → Copiez .env.local.example vers .env.local puis lancez 'infra-reload'."
    return 0
  fi

  if [ -z "${SCW_DEFAULT_PROJECT_ID:-}" ]; then
    echo "⚠️  SCW_DEFAULT_PROJECT_ID non défini."
    echo "   → Renseignez SCW_DEFAULT_PROJECT_ID dans .env.local puis lancez 'infra-reload'."
    return 0
  fi

  local secret_json=""
  local scw_err_file="$runtime_dir/scw-secret-err.log"
  (
    umask 077
    : > "$scw_err_file"
  )
  # scw v2 exige un UUID valide dans SCW_DEFAULT_ORGANIZATION_ID lorsque SCW_CONFIG_PATH
  # pointe vers un fichier vide (la variable ayant été nettoyée en section 1 via unset).
  if ! secret_json="$(SCW_DEFAULT_ORGANIZATION_ID="${SCW_DEFAULT_ORGANIZATION_ID:-${SCW_DEFAULT_PROJECT_ID}}" scw secret version access-by-path \
      secret-path="${SCW_VAULT_SECRET_PATH}" \
      secret-name="${SCW_VAULT_SECRET_NAME}" \
      revision=latest_enabled \
      project-id="${SCW_DEFAULT_PROJECT_ID}" \
      region="${SCW_DEFAULT_REGION}" \
      -o json 2>"$scw_err_file")"; then
    local scw_err_msg=""
    if [ -s "$scw_err_file" ]; then
      scw_err_msg="$(
        head -c 400 "$scw_err_file" \
          | tr '\r\n' '  ' \
          | tr -s ' ' \
          | sed -E \
              -e 's/SCW[A-Z0-9]{17}/[REDACTED_SCW_KEY]/g' \
              -e 's/[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}/[REDACTED_UUID]/g'
      )"
    fi
    rm -f "$scw_err_file"
    echo "⚠️  Secret '${SCW_VAULT_SECRET_PATH}/${SCW_VAULT_SECRET_NAME}' introuvable ou inaccessible dans Scaleway Secret Manager."
    if [ -n "$scw_err_msg" ]; then
      echo "   → Détail scw : ${scw_err_msg}" >&2
    fi
    echo "   → Si c'est la 1ère initialisation du projet, lancez : make bootstrap"
    echo "   → Sinon vérifiez vos droits IAM (SecretManagerReadOnly + SecretManagerSecretAccess) et votre SCW_DEFAULT_PROJECT_ID."
    return 0
  fi
  rm -f "$scw_err_file"

  local loaded_keys=()
  local key=""
  local val=""

  while IFS= read -r -d '' key && IFS= read -r -d '' val; do
    if [[ ! "$key" =~ ^[A-Z_][A-Z0-9_]*$ ]]; then
      echo "⚠️  Clé ignorée dans le secret Scaleway (nom de variable invalide) : $key" >&2
      continue
    fi

    if [ "$key" = "PULUMI_CONFIG_PASSPHRASE" ]; then
      local pass_file="$runtime_dir/pulumi-passphrase"
      (
        umask 077
        printf '%s' "$val" > "$pass_file"
      )
      export PULUMI_CONFIG_PASSPHRASE_FILE="$pass_file"
      unset PULUMI_CONFIG_PASSPHRASE
      loaded_keys+=("PULUMI_CONFIG_PASSPHRASE_FILE (depuis PULUMI_CONFIG_PASSPHRASE)")
    else
      export "$key=$val"
      loaded_keys+=("$key")
    fi
  done < <(
    printf '%s' "$secret_json" | python3 -c '
import base64, json, sys
payload = json.load(sys.stdin)
raw = base64.b64decode(payload["data"]).decode("utf-8")
kv = json.loads(raw)
if not isinstance(kv, dict):
    sys.exit("Le secret Scaleway doit être de type key_value (objet JSON).")
for k, v in kv.items():
    sys.stdout.write(str(k) + "\0" + str(v) + "\0")
'
  )

  # ---------------------------------------------------------------------------
  # 7. Configuration du backend S3 Pulumi à partir du nom de bucket issu du Vault
  # ---------------------------------------------------------------------------
  if [ -n "${PULUMI_STATE_BUCKET:-}" ]; then
    export PULUMI_BACKEND_URL="s3://${PULUMI_STATE_BUCKET}?endpoint=s3.${SCW_DEFAULT_REGION}.scw.cloud&region=${SCW_DEFAULT_REGION}&s3ForcePathStyle=true&profile=scw-pulumi-backend"
  else
    echo "⚠️  PULUMI_STATE_BUCKET absent du secret '${SCW_VAULT_SECRET_PATH}/${SCW_VAULT_SECRET_NAME}'." >&2
  fi

  echo "✅ Environnement Document IA Infra prêt :"
  echo "   • Python  : $(python3 --version 2>&1) (venv: .venv)"
  echo "   • Pulumi  : $(pulumi version 2>&1) (PULUMI_HOME=.pulumi)"
  if [ -n "${DOCIA_BASTION_SSH_KEY:-}" ]; then
    echo "   • SSH     : .ssh/id_ed25519_docia_bastion (Bastion Scaleway)"
  fi
  if [ -n "${PULUMI_STATE_BUCKET:-}" ]; then
    echo "   • Backend : Scaleway Object Storage (${SCW_DEFAULT_REGION}, profil éphémère)"
  fi
  if [ "${#loaded_keys[@]}" -gt 0 ]; then
    echo "   • Vault   : ${loaded_keys[*]}"
  fi
}

_docia_load_env
unset -f _docia_load_env
