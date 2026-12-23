# Document IA — Infrastructure as Code (Pulumi Python 3.14 + Scaleway + Nix)

Dépôt d'Infrastructure as Code (**IaC**) pour le projet **Document IA**, déployé sur le projet Scaleway **`DocumentIA`** (Organisation DINUM).

* **Nix Flakes** : environnement 100 % reproductible (`python314`, `uv`, `pulumi`, `scaleway-cli`, `awscli2`, `jq`, `make`, `openssl`, `gitleaks`, `pre-commit`).
* **Isolation totale de votre machine** : aucune lecture ni écriture dans `~/.pulumi`, `~/.config/scw` ou `~/.aws`.
* **Zéro secret ni identifiant interne dans Git** : ni clés, ni UUID de projet DINUM, ni nom de bucket de state ne sont versionnés.
* **Traçabilité individuelle (Audit Trail / Cockpit Grafana)** : chaque développeur utilise sa propre clé API IAM Scaleway.
* **Pulumi multi-stacks Python 3.14 (`uv` + Pyright + Ruff)** : un seul `.venv` partagé à la racine et une librairie commune `infra_lib`.

> **Documentation technique détaillée (en anglais)** :
> * [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — Architecture globale, diagrammes et décisions techniques (ADRs).
> * [docs/SECURITY_AND_SECRETS.md](docs/SECURITY_AND_SECRETS.md) — Modèle de sécurité, matrice d'isolation locale et matrice IAM Scaleway.
> * [docs/VULNERABILITY_MANAGEMENT_POLICY.md](docs/VULNERABILITY_MANAGEMENT_POLICY.md) — Politique CI/CD de sécurité : OSV-Scanner (Politique D7), Gitleaks, Dependabot et Branch Protection.
> * [docs/CICD_DEPLOYMENT.md](docs/CICD_DEPLOYMENT.md) — Pipelines CI/CD GitHub Actions, déploiements Pulumi DAG, durcissement `SEC-12` (`robin.yml`) et configuration des GitHub Environments.
> * [docs/STACK_BASE.md](docs/STACK_BASE.md) — Layer 0 (`stacks/base`) : VPC partagé, Cockpit logs/métriques, Container Registry privé & durcissement S3 state (`SEC-01`).
> * [docs/STACK_NETWORK.md](docs/STACK_NETWORK.md) — Layer 1A (`stacks/network`) : Private Networks, Public Gateways NAT/Bastion, LB IPs & tokens Loki.
> * [docs/STACK_ANALYTICS.md](docs/STACK_ANALYTICS.md) — Layer 1B (`stacks/analytics` & `stacks/postgres_analytics`) : PG 16 privé, VPC ACLs `/32`, RBAC dbt/Metabase & tunnel SSH.
> * [docs/STACK_METABASE.md](docs/STACK_METABASE.md) — Layer 4D (`stacks/metabase`) : Metabase BI sur Kapsule derrière `oauth2-proxy` + Traefik `ForwardAuth` (ProConnect) & dashboards publics.
> * [docs/STACK_OBSERVABILITY.md](docs/STACK_OBSERVABILITY.md) — Layer 1C (`stacks/observability`) : Dashboards Grafana (IAM SSO runtime `SEC-08`), AlertManager 100 % Webhook, Loki & Metrics Ruler.
> * [docs/STACK_DATA.md](docs/STACK_DATA.md) — Layer 2 (`stacks/data`) : S3 documents isolé per-bucket (`SSE-S3 AES256`, RGPD 7j), PG 16 Main privé & Redis 8.6.6 TLS.
> * [docs/STACK_POSTGRES_MAIN.md](docs/STACK_POSTGRES_MAIN.md) — Layer 2B (`stacks/postgres_main`) : RBAC déclaratif PG 16 Main (`docia_<env>_worker` sur objets `docia_<env>_api`) & tunnel SSH ControlSocket.

---

## Onboarding d'un nouveau développeur (Setup en 5 minutes)

### Étape 1 — Prérequis : Installer Nix et activer les Flakes

Si Nix n'est pas encore installé sur votre machine (macOS ou Linux) :

```bash
sh <(curl --proto '=https' --tlsv1.2 -L https://nixos.org/nix/install) --daemon
```

Fermez puis rouvrez votre terminal, puis activez les Flakes dans `~/.config/nix/nix.conf` :

```bash
mkdir -p ~/.config/nix
echo "experimental-features = nix-command flakes" >> ~/.config/nix/nix.conf
```

*(Optionnel)* Si vous utilisez **`direnv`**, il est inclus dans le flake et permettra d'activer l'environnement automatiquement dès que vous entrez dans le répertoire.

---

### Étape 2 — Créer votre clé API IAM personnelle Scaleway

1. Connectez-vous à la [console Scaleway](https://console.scaleway.com) (Organisation DINUM).
2. Vérifiez auprès de l'équipe / admin DINUM que vous avez accès au projet **`DocumentIA`** avec au minimum :
   * `ObjectStorageFullAccess` (pour le backend d'état Pulumi S3 et les buckets applicatifs)
   * `SecretManagerReadOnly` (pour lire `/pulumi/config`)
   * Les droits sur les services provisionnés par les stacks (Kapsule, RDB, VPC, etc.)
   * Le droit côté Organisation de définir le *Preferred Project* de votre clé API (ou demandez à l'admin DINUM de le positionner sur votre clé).
3. Allez dans **IAM & API Keys → API Keys → Generate API key** :
   * **API key bearer** : **Yourself** (clé personnelle, jamais partagée).
   * **Preferred Project for Object Storage** *(obligatoire)* : sélectionnez **`DocumentIA`**.
4. Conservez temporairement :
   * `SCW_ACCESS_KEY` (`SCW...`)
   * `SCW_SECRET_KEY` (UUID)
   * L'UUID du projet **`DocumentIA`** (`SCW_DEFAULT_PROJECT_ID`, visible dans **Project Settings**).

---

### Étape 3 — Cloner le dépôt et lancer `nix develop`

```bash
git clone <url-du-repo>
cd document-ia-infra
nix develop
```

Au premier lancement, le shell Nix fait tout automatiquement :
1. Installe tous les outils nécessaires (Python 3.14, `uv`, Pulumi, `scw`, `awscli2`, etc.) sans toucher à votre système.
2. Synchronise le virtualenv partagé `.venv` via `uv sync`.
3. Isole `PULUMI_HOME` (`.pulumi/`), `SCW_CONFIG_PATH` et `~/.aws`.
4. Vous demande `SCW_ACCESS_KEY` et `SCW_SECRET_KEY` (saisie masquée), tente d'auto-découvrir `SCW_DEFAULT_PROJECT_ID` (ou vous le demande), et propose de les sauver dans **`.env.local`** (`chmod 600`, ignoré par Git).
5. Charge automatiquement depuis **Scaleway Secret Manager** (`/pulumi/config`) :
   * `PULUMI_CONFIG_PASSPHRASE` (écrite dans un fichier temporaire `chmod 600` hors dépôt via `PULUMI_CONFIG_PASSPHRASE_FILE`)
   * `PULUMI_STATE_BUCKET` (utilisé pour configurer `PULUMI_BACKEND_URL`).

Vous devez obtenir :

```text
✅ Environnement Document IA Infra prêt :
   • Python  : Python 3.14.x (venv: .venv)
   • Pulumi  : v3.x.x (PULUMI_HOME=.pulumi)
   • Backend : Scaleway Object Storage (fr-par, profil éphémère)
   • Vault   : PULUMI_CONFIG_PASSPHRASE_FILE (depuis PULUMI_CONFIG_PASSPHRASE) PULUMI_STATE_BUCKET
```

*(Optionnel — activation automatique avec `direnv`)* :
```bash
cp .envrc.example .envrc
direnv allow
```

---

### Étape 4 — Vérifier votre installation

Dans le shell `nix develop` :

```bash
# Installer les hooks locaux pre-commit et pre-push (Ruff + Gitleaks) — une fois par clone
pre-commit install
bash scripts/pre-push

# Vérifier le linting (Ruff), le formatage, le typage strict (Pyright) et les tests (Pytest)
make check

# Vérifier l'absence de secrets dans l'historique Git et exécuter les sondes Gitleaks
make gitleaks

# Vérifier l'accès au backend S3 et à la stack de test (lecture seule)
make preview stack=test env=dev
```

Si `make preview` affiche le plan sans erreur, votre environnement est 100 % opérationnel.

---

## Bootstrap initial (une seule fois par un admin du projet)

> **Les nouveaux développeurs n'ont PAS à exécuter cette étape** si le projet est déjà initialisé sur Scaleway.

Lors de la toute première mise en place sur le projet Scaleway `DocumentIA` (avec les droits `ObjectStorageFullAccess` + `SecretManagerFullAccess`) :

```bash
nix develop
make bootstrap
infra-reload
make up stack=test env=dev
```

Le script idempotent [scripts/bootstrap.sh](scripts/bootstrap.sh) :
1. Crée le bucket Object Storage de state dans `fr-par` et applique de manière idempotente l'ACL **`private`**, le **versioning** et le chiffrement **`SSE-S3` (`AES256`)**.
2. Crée le secret protégé `/pulumi/config` (`type=key_value`, `protected=true`) dans **Scaleway Secret Manager** contenant `PULUMI_STATE_BUCKET` et une `PULUMI_CONFIG_PASSPHRASE` aléatoire de 256 bits.

---

## Ordre de déploiement & dépendances des stacks

Vous pouvez afficher à tout moment le DAG de déploiement directement depuis le terminal avec **`make stack-order`**.

```mermaid
flowchart TD
    L0["Layer 0 : stacks/base (shared)<br/>VPC, Cockpit logs/métriques, Registry privé, S3 state (SEC-01)"]
    L1A["Layer 1A : stacks/network (staging / sandbox / prod)<br/>PrivateNetwork, Public Gateway NAT/Bastion, LB IP"]
    L1B1["Layer 1B-1 : stacks/analytics (shared — 0 SSH)<br/>pn-analytics, PG 16 privé, VPC ACLs IPv4 /32 + IPv6 drop"]
    L1B2["Layer 1B-2 : stacks/postgres_analytics (shared — via Bastion staging)<br/>Schémas SQL &amp; RBAC PG 16 (app/dbt/metabase)"]
    L1C["Layer 1C : stacks/observability (shared — 0 SSH)<br/>Dashboards Grafana (IAM SSO runtime SEC-08), AlertManager (100 % Webhook), Loki & Metrics Ruler"]
    L2["Layer 2 : stacks/data (staging / sandbox / prod — 0 SSH)<br/>S3 documents isolé (SSE-S3, RGPD 7j), PG 16 Main privé, Redis 8.6.6 TLS"]
    L2B["Layer 2B : stacks/postgres_main (staging / sandbox / prod — via Bastion)<br/>RBAC déclaratif PG 16 Main (docia_&lt;env&gt;_worker sur objets docia_&lt;env&gt;_api)"]
    L3A["Layer 3A : stacks/cluster (staging / sandbox / prod — Scaleway API :443)<br/>Kapsule Cilium, Node Pools privés, ACL API :6443 (SEC-04)"]
    L3B["Layer 3B : stacks/cluster_addons (staging / sandbox / prod — ARC / K8s :6443)<br/>Namespaces, Traefik, cert-manager, KEDA, Alloy, ARC (+ CNP :6443),<br/>PSA restricted &amp; System NetPols (SEC-09)"]
    L4["Layers 4 / 4B / 4C / 4D (ARC / K8s :6443)<br/>stacks/apps (digests @sha256 prod SEC-10) · stacks/dbt · stacks/evals · stacks/metabase"]

    L0 --> L1A
    L0 --> L1B1
    L0 --> L1C
    L1A -- "pgw_public_ip (staging Bastion :61000)" --> L1B2
    L1B1 -- "analytics_db_private_host" --> L1B2
    L1A --> L2
    L1B2 -- "analytics_db_*, env_schemas[env]" --> L2
    L1B1 -- "Invariant sécurité : VPC ACLs actives avant Layer 2/3/4" --> L2
    L1A -- "pgw_public_ip (Bastion :61000)" --> L2B
    L2 -- "pg_main_private_host, pg_main_*" --> L2B
    L1A --> L3A
    L3A --> L3B
    L1A --> L3B
    L3B --> L4
    L2 --> L4
    L2B --> L4
```

| Étape | Stack & environnement | Dépendances amont | Commande |
|---|---|---|---|
| **1. Layer 0** | `stacks/base` (`shared`) | Aucune | `make up stack=base env=shared` |
| **2. Layer 1A** | `stacks/network` (`staging`, `sandbox`, `prod`) | `base (shared)` | `make up stack=network env=staging` *(puis `sandbox`, `prod`)* |
| **3. Layer 1B-1** | `stacks/analytics` (`shared`) | `base (shared)` | `make up stack=analytics env=shared` |
| **4. Layer 1B-2** | `stacks/postgres_analytics` (`shared`) | `base (shared)`, `network (staging)`, `analytics (shared)` | `make up stack=postgres_analytics env=shared` |
| **5. Miroirs BI** | Images OCI `metabase` & `oauth2-proxy` → Registry privé | `base (shared)` | `make mirror-metabase version=v0.65.7` & `make mirror-oauth2-proxy version=v7.15.5` |
| **6. Layer 1C** | `stacks/observability` (`shared`) | `base (shared)` | `make up stack=observability env=shared` *(injecte `GRAFANA_HTTP_HEADERS` au runtime via `scripts/with_observability_auth.sh`, `SEC-08`)* |
| **7. Layer 2** | `stacks/data` (`staging`, `sandbox`, `prod`) | `network (network_env)`, `postgres_analytics (shared)` | `make up stack=data env=staging` *(puis `sandbox`, `prod`)* |
| **8. Layer 2B** | `stacks/postgres_main` (`staging`, `sandbox`, `prod`) | `data (<env>)`, `network (network_boundary)` | `make up stack=postgres_main env=staging` *(puis `sandbox`, `prod`)* |
| **9. Layer 3A** | `stacks/cluster` (`staging`, `sandbox`, `prod`) | `network (network_env)` *(+ VPC ACLs `analytics`)* | `make up stack=cluster env=staging` *(puis `sandbox`, `prod`)* |
| **10. Layer 3B** | `stacks/cluster_addons` (`staging`, `sandbox`, `prod`) | `cluster (cluster_env)`, `network (network_env)` | `make up stack=cluster_addons env=staging` *(puis `sandbox`, `prod`)* |
| **11. Layer 4** | `stacks/apps` (`staging`, `sandbox`, `prod`) | `base`, `network`, `postgres_analytics`, `data`, `cluster`, `cluster_addons` *(+ `SEC-10` digests `@sha256` en `prod`)* | `make up stack=apps env=staging` *(puis `sandbox` ; en `prod` : `make resolve-app-digests version=<tag>` avant `make up stack=apps env=prod`)* |
| **12. Layer 4B/4C/4D** | `stacks/dbt`, `stacks/evals`, `stacks/metabase` (`shared`) | `base`, `network`, `cluster`, `cluster_addons` *(+ `postgres_analytics` ou `data`)* | `make up stack=dbt env=shared` · `evals` · `metabase` |

> **Note ACL Kapsule `:6443` (SEC-04 — Break-glass partout)** : Les API Servers Kapsule (`:6443`) sont verrouillés par défaut via `scaleway.kubernetes.Acl` (`scaleway_ranges=True`, `protect=True` sur tous les environnements) ; en CI/CD, toutes les stacks Kubernetes (`cluster_addons`, `apps`, `evals`, `dbt`, `metabase`) s'exécutent sur les runners ARC in-VPC (`docia-arc-<env>`) confinés au FQDN `:6443` du cluster courant. En local, `make preview|up|refresh|destroy` sur ces stacks exécute le preflight `scripts/with_k8s_access.sh` (sonde TLS `:6443` de 3s, bypassable via `K8S_DIRECT_CONNECT=1`), qui échoue rapidement avec les commandes copier-coller d'ouverture temporaire IPv4 `/32` (`cluster:k8s_api_allowed_cidrs[0]`) et de révocation, également rappelées par `scripts/kubeconfig.sh`.
>
> **Note Bastion SSH (SEC-03 — Break-glass partout)** : Les Bastions SSH sont désactivés par défaut sur **tous** les environnements (`staging`, `sandbox`, `prod`) : en CI/CD, `postgres_analytics` et `postgres_main` s'exécutent en direct depuis les runners ARC in-VPC (`ANALYTICS_DIRECT_CONNECT=1` / `MAIN_DB_DIRECT_CONNECT=1`). Pour un accès opérateur local (debug / urgence), les scripts de tunnel (`scripts/dbMainConnection.sh`, `scripts/dbAnalyticsConnection.sh`, `scripts/redisConnection.sh`, `scripts/with_*_tunnel.sh`) vérifient l'état du Bastion avant toute lecture de secrets et affichent immédiatement les commandes copier-coller d'ouverture temporaire IPv4 `/32` et de fermeture. Par défaut `stacks/postgres_analytics` cible le Bastion `staging` (surchargeable via `ANALYTICS_BASTION_ENV=sandbox|prod`), et `stacks/postgres_main` cible `network_boundary` (surchargeable via `MAIN_DB_BASTION_ENV`).

---

## Utilisation quotidienne

Le shell Nix est unique et agnostique de l'environnement : **Pulumi gère les environnements via ses stacks (`dev`, `preprod`, `prod`)**.

```bash
# Afficher toutes les cibles disponibles
make help

# Prévisualiser les changements d'une stack
make preview stack=test env=dev

# Déployer une stack
make up stack=test env=dev

# Consulter les outputs JSON d'une stack
make output stack=test env=dev

# Détruire une stack
make destroy stack=test env=dev

# Recharger le vault / .env.local sans quitter le shell Nix
infra-reload

# Contrôles qualité & tests (Ruff + format + Pyright + Pytest)
make check

# Tests unitaires seuls
make test

# Scan Gitleaks (historique complet + sondes synthétiques)
make gitleaks
```

### Mode hors-ligne (sans accès Scaleway)

Pour éditer du code ou lancer `make check` sans contacter Scaleway :

```bash
INFRA_SKIP_VAULT=1 nix develop
```

### Ajouter un secret propre à un environnement Pulumi

Les secrets applicatifs d'une stack sont chiffrés dans `stacks/<nom>/Pulumi.<env>.yaml` à l'aide de `PULUMI_CONFIG_PASSPHRASE_FILE` :

```bash
pulumi -C stacks/test config set --stack dev --secret ma_cle "ma_valeur"
```

### Ajouter une nouvelle stack

1. Créez `stacks/<nom>/` avec :
   * `Pulumi.yaml` pointant vers le virtualenv partagé :
     ```yaml
     name: <nom>
     description: Description de la stack
     runtime:
       name: python
       options:
         toolchain: uv
         virtualenv: ../../.venv
         typechecker: pyright
     ```
   * `__main__.py` utilisant `InfraContext.from_pulumi()` (`infra_lib`) pour le nommage (`ctx.resource_name(...)`) et les tags (`ctx.default_tags()`).
   * `outputs.py` définissant un `TypedDict` exporté sous `STACK_DATA_KEY` (`stack_data`) et un helper `get_<nom>_stack_output(env)`.
2. Vérifiez avec `make check` puis `make preview stack=<nom> env=dev`.

---

## Structure du dépôt

```text
.
├── flake.nix                  # Environnement Nix reproductible (Python 3.14 + Pulumi + scw)
├── infra.env                  # Config publique générique (région, zone, chemin du secret vault)
├── .env.local.example         # Modèle des clés API personnelles (copié en .env.local, gitignored)
├── .envrc.example             # Modèle direnv (`use flake`)
├── Makefile                   # Commandes opérationnelles (bootstrap, preview, up, destroy, check)
├── pyproject.toml             # Dépendances Python 3.14 (uv), Ruff, Pyright & package infra_lib
├── .github/
│   ├── dependabot.yml         # Mises à jour hebdomadaires uv & github-actions (cooldown 7j)
│   ├── zizmor.yml             # Configuration audit sécurité GitHub Actions zizmor (SEC-13)
│   ├── actions/
│   │   └── install-zizmor/    # Action composite d'installation zizmor (vérifiée SHA-256)
│   └── workflows/
│       ├── document-ia-infra-ci.yml  # CI : uv lock, uv build, Ruff, Pyright, Pytest, Gitleaks, zizmor
│       ├── osv-scanner.yml    # Scan vulnérabilités OSV-Scanner & Politique D7 (bloquant)
│       └── robin.yml          # Revue de PR manuelle (/robin) avec garde-fou anti-fork SEC-12
├── .gitleaks.toml             # Règles Gitleaks (Scaleway, Document IA, exclusion .env.local.example)
├── .osv-scanner.toml          # Exceptions temporaires OSV (Politique D7, <= 30j)
├── .pre-commit-config.yaml    # Hooks locaux pre-commit / pre-push (Ruff, Gitleaks, uv lock)
├── docs/
│   ├── ARCHITECTURE.md                  # Architecture détaillée, diagrammes Mermaid & ADRs
│   ├── CICD_DEPLOYMENT.md               # Pipelines CI/CD GitHub Actions, DAG Pulumi & garde-fou SEC-12
│   ├── SECURITY_AND_SECRETS.md          # Modèle de sécurité, isolation locale & matrice IAM Scaleway
│   └── VULNERABILITY_MANAGEMENT_POLICY.md # Politique CI/CD sécurité (OSV/D7, Gitleaks, Dependabot)
├── scripts/
│   ├── load_env.sh                      # Isolation locale + chargement Scaleway Vault + profil S3 éphémère
│   ├── bootstrap.sh                     # Initialisation unique (bucket S3 : ACL private, versioning, SSE-S3 + secret vault)
│   ├── check_vulnerability_policy.py    # Validateur Politique D7 & déduplication Union-Find OSV
│   ├── verify_gitleaks_synthetic.sh     # Sondes synthétiques Gitleaks & contrôle .env.local.example
│   ├── pre-push                         # Wrapper hook Git pre-push multi-références
│   └── gitleaks_pre_push.sh             # Scan Gitleaks des commits sortants
├── lib/infra_lib/             # Helpers communs (InfraContext, nommage, tags, StackReference typées, cilium.py)
├── tests/                     # Suite de tests Pytest (infra_lib, Politique D7, sonde Gitleaks)
└── stacks/
    └── test/                  # Stack de test initiale (validation backend S3 & Pyright)
```

---

## Dépannage (Troubleshooting)

* **`AccessDenied` sur `ListBuckets` / `CreateBucket` / `ListObjectsV2` alors que la console Scaleway fonctionne** :
  Votre clé API IAM personnelle n'a pas **`DocumentIA`** comme **Preferred Project for Object Storage** (`default_project_id`). Corrigez-le dans la console Scaleway (**IAM & API Keys → API Keys → votre clé → Edit**) ou demandez à l'admin DINUM de l'appliquer.
* **`Secret '/pulumi/config' introuvable ou inaccessible`** :
  * Si le projet n'a jamais été initialisé : lancez `make bootstrap` puis `infra-reload`.
  * Sinon vérifiez `SCW_DEFAULT_PROJECT_ID` dans `.env.local` et que votre compte dispose bien de `SecretManagerReadOnly` sur `DocumentIA`.
* **Nix ignore un fichier nouvellement créé (`error: path ... does not exist`)** :
  Dans un dépôt Git, Nix Flakes ne voit que les fichiers suivis par Git. Ajoutez le fichier avec `git add <fichier>`.
* **Modifier vos identifiants `.env.local`** :
  Éditez `.env.local` (conservez `chmod 600`) puis lancez `infra-reload` dans votre shell Nix.
