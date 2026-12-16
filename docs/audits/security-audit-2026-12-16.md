# Rapport d'Audit de Sécurité — `document-ia-infra` (Pulumi Python / Scaleway)

- **Date** : 2026-12-16
- **Mode** : Audit statique en lecture seule (aucune modification d'infrastructure, aucun `pulumi up`/`destroy`)
- **Périmètre** : 12 stacks Pulumi Python (`base`, `network`, `analytics`, `postgres_analytics`, `observability`, `data`, `postgres_main`, `cluster`, `apps`, `dbt`, `evals`, `metabase` + `test`), bibliothèque `lib/infra_lib`, scripts d'exploitation (`scripts/`), workflows GitHub Actions (`.github/`).
- **Stack technique verrouillée ([`uv.lock`](../../uv.lock))** : Python 3.14, `pulumi==3.279.0` (CLI CI `3.280.0`), `pulumiverse-scaleway==1.64.0`, `pulumi-kubernetes==4.35.0`, `pulumi-postgresql==3.18.3`, `pulumi-random==4.21.6`, `pulumiverse-grafana==2.46.0`.

---

## 1. Synthèse exécutive

- **Score global de maturité sécurité : 7.0 / 10 (Bon niveau d'ingénierie, mais 2 failles structurelles `CRITICAL` et 5 failles `HIGH` avant mise en production)**
- **Points forts notables** :
  - Excellente discipline « fail-closed » dans le code Python (validations plan-time, séparation stricte `stack_data` / `stack_secrets`, masquage des erreurs, anti-SSRF dans les providers dynamiques).
  - Conteneurs applicatifs fortement durcis (`runAsNonRoot`, `readOnlyRootFilesystem: true`, `capabilities.drop: ["ALL"]`, `automountServiceAccountToken: false`, `NetworkPolicies` Cilium `default-deny` + CNP FQDN pour les CRL 2D-Doc).
  - CI/CD statique rigoureuse (actions épinglées par SHA 40 caractères, `permissions: {}` global, `gitleaks` sur tout l'historique Git, `osv-scanner` + politique D7).
- **Angle mort majeur** : La sécurité **intra-cluster** est très poussée, mais les **frontières d'isolation inter-environnements** (`staging` ↔ `prod`, projet Scaleway unique, bucket S3 de state non protégé par `BucketPolicy`, runner ARC `staging` exécutant un job `production`) et les **surfaces de contrôle managées** (API servers Kapsule sans ACL IP, Bastions non-prod ouverts sur `0.0.0.0/0`, rôles PG Main `is_admin=True`) permettent encore des scénarios d'escalade critique.

### Top 3 des priorités immédiates (bloquants Go-Live Prod)
1. **Verrouiller `$PULUMI_STATE_BUCKET`** (`SEC-01`, `CRITICAL`) : appliquer une `BucketPolicy` `Effect: "Deny"` contre les 3 `application_id` S3 applicatives (`s3-app-documentia-{staging,sandbox,prod}`) + activer SSE-S3 (`AES256`) sur le bucket de state.
2. **Supprimer la traversée de frontière Staging → Production dans la CI/CD** (`SEC-02`, `CRITICAL`) : ne plus exécuter `postgres_analytics` avec les secrets du GitHub Environment `production` sur le runner `docia-arc-staging`.
3. **Fermer les surfaces réseau & privilèges d'administration** (`SEC-03`, `SEC-04`, `SEC-05`, `HIGH`) : restreindre les Bastions `staging`/`sandbox` (actuellement `0.0.0.0/0`), ajouter `scaleway.kubernetes.Acl` sur les clusters Kapsule, et passer `docia_<env>_worker` (et `api`) à `is_admin=False`.

---

## 2. Cartographie de la surface d'exposition

### 2.1 Topologie réseau, VPC & Private Networks (`fr-par`)
Un seul **Scaleway Project** (`DocumentIA`) et un seul **VPC** (`vpc-documentia-shared`, `enable_transitivity=False` — [`stacks/base/__main__.py:197-205`](../../stacks/base/__main__.py#L197-L205)) regroupent 4 Private Networks ([`stacks/base/Pulumi.shared.yaml:2-6`](../../stacks/base/Pulumi.shared.yaml#L2-L6)) :

| Private Network | CIDR | Environnement | NAT / Bastion (Public Gateway) | VPC ACLs inter-réseaux |
| :--- | :--- | :--- | :--- | :--- |
| `pn-analytics-documentia-shared` | `172.16.0.0/24` | `shared` | Aucune PGW dédiée (accès via VPC ACL depuis boundaries) | **Stateless drop par défaut** (IPv4 + IPv6) : autorise uniquement `staging`/`sandbox`/`prod` → `<pg-analytics-ip>/32:5432` + retour `32768-65535` ([`stacks/analytics/__main__.py:253-290`](../../stacks/analytics/__main__.py#L253-L290)) |
| `pn-documentia-staging` | `172.16.4.0/22` | `staging` | `VPC-GW-S` (`fr-par-1`), Bastion **ACTIF** port `61000`, **`allowed_ip_ranges=None` (`0.0.0.0/0`)** | Aucun transit entre `staging`/`sandbox`/`prod` (transitivité désactivée + VPC ACL drop) |
| `pn-documentia-sandbox` | `172.16.8.0/22` | `sandbox` | `VPC-GW-S` (`fr-par-1`), Bastion **ACTIF** port `61000`, **`allowed_ip_ranges=None` (`0.0.0.0/0`)** | Idem |
| `pn-documentia-prod` | `172.16.12.0/22` | `prod` | `VPC-GW-M` (`fr-par-1`), Bastion **désactivé** (`false`) par défaut (break-glass) | Idem |

### 2.2 Points d'entrée publics (IPs publiques & endpoints exposés sur Internet)

| Point d'entrée | Exposition | Ports / Protocole | Protection actuelle | Fichier |
| :--- | :--- | :--- | :--- | :--- |
| **Load Balancers Traefik** (`lb-ip-documentia-{staging,sandbox,prod}`) | Public IPv4 (`fr-par-1`) | TCP `80` (redirect 301 + ACME HTTP-01) & `443` (HTTPS TLS 1.2+ ANSSI, Proxy Protocol v2) | Traefik v3 `strictTLSOptions`, HSTS, Headers sécurité. Expose : `api.*`, `scw.console.*` (ProConnect), `metabase.*` (ProConnect ForwardAuth + routes `/public` sans auth) | [`stacks/network/__main__.py:552-559`](../../stacks/network/__main__.py#L552-L559), [`stacks/cluster/__main__.py:563-620`](../../stacks/cluster/__main__.py#L563-L620) |
| **Public Gateways Bastion SSH** (`staging`, `sandbox`) | **Public IPv4 `0.0.0.0/0`** | TCP `61000` (SSH) | Clés SSH scopées au projet `DocumentIA` — **aucune allowlist IP** en `staging`/`sandbox` | [`stacks/network/Pulumi.staging.yaml:1-5`](../../stacks/network/Pulumi.staging.yaml#L1-L5), [`stacks/network/Pulumi.sandbox.yaml:1-5`](../../stacks/network/Pulumi.sandbox.yaml#L1-L5) |
| **API Servers Kubernetes Kapsule** (`staging`, `sandbox`, `prod`) | **Public HTTPS `0.0.0.0/0`** | TCP `6443` (HTTPS) | Authentification kubeconfig statique — **aucune `scaleway.kubernetes.Acl`** | [`stacks/cluster/__main__.py:805-822`](../../stacks/cluster/__main__.py#L805-L822) |
| **Scaleway S3 Object Storage** (`s3.fr-par.scw.cloud`) | Endpoint public HTTPS | TCP `443` | `documents-documentia-<env>` : ACL `private`, SSE `AES256`, `BucketPolicy` par `application_id`. **`$PULUMI_STATE_BUCKET` : aucune `BucketPolicy` ni SSE configuré dans `bootstrap.sh`** | [`stacks/data/__main__.py:704-752`](../../stacks/data/__main__.py#L704-L752), [`scripts/bootstrap.sh:57-71`](../../scripts/bootstrap.sh#L57-L71) |
| **Scaleway Container Registry** (`registry-documentia-shared`) | Endpoint public HTTPS | TCP `443` | `is_public=False`, pull via `docia-registry-pull-secret` | [`stacks/base/__main__.py:246-254`](../../stacks/base/__main__.py#L246-L254) |
| **Scaleway Cockpit (Grafana / Loki / Metrics / Alertmanager)** | Endpoint public HTTPS | TCP `443` | Tokens scopés (push logs, push metrics, rules/alerts) + IAM SSO (`X-Auth-Token`) | [`stacks/network/__main__.py:561-597`](../../stacks/network/__main__.py#L561-L597), [`stacks/observability/__main__.py:537-545`](../../stacks/observability/__main__.py#L537-L545) |

### 2.3 Endpoints Bases de Données, Security Groups & Filtrage
- **Security Groups classiques (Compute Instances)** : Non applicables (zéro instance Compute `scaleway.instance.Server` déclarée ; les nœuds Kapsule ont `public_ip_disabled=True` — [`stacks/cluster/__main__.py:834,854`](../../stacks/cluster/__main__.py#L834)). Le filtrage est assuré par **VPC ACLs** (`stacks/analytics`), **Database ACLs** (`acl_rules=[]`), et **Kubernetes `NetworkPolicy` / `CiliumNetworkPolicy`**.
- **Managed PostgreSQL Main** (`pg-main-documentia-{staging,sandbox,prod}`) : 100 % privé (IPAM dans `pn-documentia-<env>`), `acl_rules=[]`, `encryption_at_rest=True`, backup 7j RGPD, HA uniquement en `prod`. **Attention** : `docia_<env>_api` et `docia_<env>_worker` sont `is_admin=True`.
- **Managed PostgreSQL Analytics** (`pg-analytics-documentia-shared`) : 100 % privé (`172.16.0.0/24`), `acl_rules=[]`, `encryption_at_rest=True`, backup 30j, **`is_ha_cluster=False`**, `DB-DEV-M`, rôles isolés (`docia_<env>_analytics`, `dbt`, `metabase`, `PUBLIC` révoqué).
- **Managed Redis** (`redis-documentia-{staging,sandbox,prod}`) : 100 % privé (`private_networks` sans `public_network`), `tls_enabled=True` avec validation CA PEM côté `apps` et KEDA, `maxmemory-policy=noeviction`, HA 2 nœuds en `prod`.

### 2.4 IAM & Identités
- **Zéro ressource `scaleway.iam.*` dans Pulumi** (gouvernance organisationnelle DINUM).
- **Identités hors-Pulumi consommées** :
  - 3 IAM Applications S3 applicatives (`s3-app-documentia-{staging,sandbox,prod}`) scopées au projet unique `DocumentIA`.
  - 1 IAM Application CI/CD (`document-ia-ci`) cumulant **14 permission sets `*FullAccess`** sur le projet unique `DocumentIA` ([`docs/SECURITY_AND_SECRETS.md:79`](../SECURITY_AND_SECRETS.md#L79)).
  - Clés API IAM personnelles des développeurs (stockées en clair localement dans `.env.local`).
  - Tokens Scaleway Cockpit (créés par Pulumi, scopés par usage).

---

## 3. Résultats des scans statiques locaux (`gitleaks` & `trivy`)

| Outil | Commande exécutée (lecture seule) | Résultat |
| :--- | :--- | :--- |
| **`gitleaks`** (`/opt/homebrew/bin/gitleaks`) | `gitleaks detect --no-banner -v` (historique Git : 45 commits, 2.81 MB) | **PASS — 0 fuite détectée** dans l'historique Git. |
| **`gitleaks`** (working tree local) | `gitleaks detect --no-banner --no-git -v` (12.33 MB) | **16 détections locales hors Git** :<br>• **3 secrets réels non versionnés** (vérifiés ignorés par `.gitignore` via `git check-ignore`) : `.env.local:8-9` (`SCW_ACCESS_KEY`, `SCW_SECRET_KEY` — *valeurs masquées*) et `.ssh/id_ed25519_docia_bastion:1` (clé privée OpenSSH).<br>• **13 faux positifs** : sondes synthétiques de tests compilées dans `tests/__pycache__/*.pyc` et `.pytest_cache/v/cache/nodeids`. |
| **`trivy`** | `which trivy` | **Non installé** sur la machine (`trivy not found`). Aucun scan `trivy fs` n'a pu être exécuté. *(Note : la CI utilise `osv-scanner` sur `uv.lock`, mais ne dispose d'aucun scanner IaC/misconfiguration dédié sur le code Pulumi / manifestes K8s).* |

---

## 4. Tableau récapitulatif des constats

| ID | Sévérité | Domaine | Ressource / Fichier | Synthèse |
| :--- | :--- | :--- | :--- | :--- |
| **SEC-01** | **CRITICAL** | State / Object Storage | [`scripts/bootstrap.sh:57-71`](../../scripts/bootstrap.sh#L57-L71), [`stacks/data/__main__.py:702-752`](../../stacks/data/__main__.py#L702-L752) | `$PULUMI_STATE_BUCKET` accessible en lecture/écriture/suppression aux identités S3 applicatives (`staging`/`sandbox`/`prod`) et sans SSE-S3 configuré |
| **SEC-02** | **CRITICAL** | CI/CD / Isolation | [`.github/workflows/deploy-prod.yml:40-50`](../../.github/workflows/deploy-prod.yml#L40-L50), [`stacks/cluster/arc.py:134-141`](../../stacks/cluster/arc.py#L134-L141) | Secrets `production` injectés dans le runner ARC `docia-arc-staging` (cluster `staging`) pour `postgres_analytics` + ARC désactivé en `prod`/`sandbox` |
| **SEC-03** | **HIGH** | Réseau / Bastion | [`stacks/network/Pulumi.staging.yaml:1-5`](../../stacks/network/Pulumi.staging.yaml#L1-L5), [`stacks/network/__main__.py:424-440`](../../stacks/network/__main__.py#L424-L440) | Bastions SSH `staging` et `sandbox` exposés sur `0.0.0.0/0` avec accès réseau direct à `pg-analytics` (données `prod`) |
| **SEC-04** | **HIGH** | Kubernetes / Réseau | [`stacks/cluster/__main__.py:805-822`](../../stacks/cluster/__main__.py#L805-L822) | API Servers Kubernetes Kapsule (dont `prod`) ouverts sur `0.0.0.0/0` sans `scaleway.kubernetes.Acl` |
| **SEC-05** | **HIGH** | Bases de données / IAM | [`stacks/data/__main__.py:807-825`](../../stacks/data/__main__.py#L807-L825) | Utilisateurs applicatifs PG Main (`api` et `worker`) provisionnés avec `is_admin=True`, annulant le moindre privilège de `stacks/postgres_main` |
| **SEC-06** | **HIGH** | Bases de données / TLS | [`stacks/apps/config.py:60,125`](../../stacks/apps/config.py#L60), [`stacks/apps/Pulumi.prod.yaml`](../../stacks/apps/Pulumi.prod.yaml) | `POSTGRES_SSL_MODE` non forcé dans `stacks/apps` (`None` par défaut, `allow`/`prefer` autorisés) et zéro vérification CA (`verify-ca`/`verify-full`) sur PostgreSQL |
| **SEC-07** | **HIGH** | IAM / Isolation Projet | [`docs/SECURITY_AND_SECRETS.md:79`](../SECURITY_AND_SECRETS.md#L79), [`stacks/base/__main__.py:197-205`](../../stacks/base/__main__.py#L197-L205) | Projet Scaleway unique, passphrase Pulumi unique et IAM CI monolithique (`*FullAccess`) partagés entre `staging`, `sandbox` et `prod` |
| **SEC-08** | **MEDIUM** | Secrets / State Pulumi | [`stacks/observability/__main__.py:537-545`](../../stacks/observability/__main__.py#L537-L545) | `SCW_SECRET_KEY` (clé IAM personnelle du développeur ou CI) persistée dans le state S3 partagé via `grafana.Provider` |
| **SEC-09** | **MEDIUM** | Kubernetes / Hardening | [`stacks/cluster/__main__.py:883-890`](../../stacks/cluster/__main__.py#L883-L890), [`stacks/cluster/arc.py:618-633`](../../stacks/cluster/arc.py#L618-L633) | `PodSecurityAdmission` (`restricted`) absent sur `docia-<env>`, `docia-evals`, `docia-dbt`, `arc-runners` + absence de `NetworkPolicy` sur namespaces système |
| **SEC-10** | **MEDIUM** | Supply Chain / OCI | [`stacks/apps/Pulumi.prod.yaml:7`](../../stacks/apps/Pulumi.prod.yaml#L7), [`stacks/apps/config.py:630-644`](../../stacks/apps/config.py#L630-L644) | Images OCI de `stacks/apps` non épinglées par digest `@sha256:...` (tags mutables) |
| **SEC-11** | **MEDIUM** | Résilience / Protection | [`stacks/data/__main__.py:745-752,792-797`](../../stacks/data/__main__.py#L745-L752), [`stacks/analytics/__main__.py:354-359`](../../stacks/analytics/__main__.py#L354-L359), [`stacks/cluster/__main__.py:812-817`](../../stacks/cluster/__main__.py#L812-L817) | `protect=True` manquant sur les garde-fous (`s3_bucket_policy`, `pg_acl`), `auto_upgrade=False` sur Kapsule, SPOF multi-AZ/single-replica en `prod` |
| **SEC-12** | **MEDIUM** | CI/CD / Supply Chain | [`.github/workflows/robin.yml:13-53`](../../.github/workflows/robin.yml#L13-L53) | Action LLM tierce avec `pull-requests: write` et `secrets.LLM_API_KEY` déclenchable par commentaire sur PR de fork |
| **SEC-13** | **LOW** | Réseau / Hardening | [`stacks/apps/network_policies.py:67-79`](../../stacks/apps/network_policies.py#L67-L79), [`stacks/network/__main__.py:141-156`](../../stacks/network/__main__.py#L141-L156) | Egress HTTPS `:443` ouvert vers `0.0.0.0/0` (hors RFC 1918), TOFU `ssh-keyscan` sur Bastion, dérive mineure d'action CI, `aws:SecureTransport` absent des policies S3 |

---

## 5. Détail des constats par sévérité

### CRITICAL

#### [SEC-01] Bucket S3 de state Pulumi (`$PULUMI_STATE_BUCKET`) exposé aux workloads applicatifs & sans SSE-S3 configuré
- **Localisation** :
  - [`scripts/bootstrap.sh:57-71`](../../scripts/bootstrap.sh#L57-L71)
  - [`stacks/data/__main__.py:702-752`](../../stacks/data/__main__.py#L702-L752)
  - Risque explicitement identifié comme non résolu dans [`docs/STACK_DATA.md:80-83`](../STACK_DATA.md#L80-L83)
- **Problème & Scénario d'exploitation** :
  Tous les buckets S3 (documents `staging`/`sandbox`/`prod` et `$PULUMI_STATE_BUCKET`) coexistent dans le projet unique `DocumentIA`. Chaque IAM Application applicative (`s3-app-documentia-{staging,sandbox,prod}`) détient les droits `ObjectStorageObjectsRead/Write/Delete` sur le projet `DocumentIA`. Sur Scaleway Object Storage (`IAM Policy ∩ BucketPolicy`), les buckets `documents-*` sont isolés par leur `BucketPolicy`, **mais `$PULUMI_STATE_BUCKET` n'a aucune `BucketPolicy`**.
  **Exploitation** : Un attaquant compromettant un pod `document-ia-api` ou `document-ia-worker` (même en **staging**, via un PDF/image malveillant dans le pipeline OCR) récupère `S3_ACCESS_KEY_ID` et `S3_SECRET_ACCESS_KEY` depuis `os.environ`. Il devine ou découvre le nom du bucket (`docia-pulumi-state-<8 chars>` ou via `ListBuckets`), lit l'intégralité des fichiers `.pulumi/stacks/*/*.json` de tous les environnements (topologie complète, IPs privées, outputs, blobs chiffrés) et **peut corrompre ou écraser les states Pulumi de production** (`PutObject`/`DeleteObject`). De plus, `bootstrap.sh` n'active pas le chiffrement côté serveur (`SSE-S3` / `AES256`) ni l'ACL explicite `private` sur le bucket de state.
- **Correctif Pulumi recommandé** :
  1. Ajouter l'activation SSE-S3 (`AES256`) et ACL `private` dans [`scripts/bootstrap.sh`](../../scripts/bootstrap.sh).
  2. Déclarer dans `stacks/base` (ou un module dédié de gouvernance `shared`) une `scaleway.object.BucketPolicy` explicite `Effect: "Deny"` sur `$PULUMI_STATE_BUCKET` ciblant les 3 `application_id` S3 applicatifs (stockés chiffrés en config) :

  ```python
  import json
  import pulumi
  import pulumiverse_scaleway as scaleway

  def build_state_bucket_deny_policy(
      bucket_name: str,
      denied_app_ids: list[str],
  ) -> str:
      return json.dumps(
          {
              "Version": "2023-04-17",
              "Id": "deny-app-workloads-on-pulumi-state",
              "Statement": [
                  {
                      "Sid": "DenyAllAppS3Identities",
                      "Effect": "Deny",
                      "Principal": {
                          "SCW": [f"application_id:{app_id}" for app_id in denied_app_ids],
                      },
                      "Action": ["s3:*"],
                      "Resource": [bucket_name, f"{bucket_name}/*"],
                  }
              ],
          },
          indent=2,
      )

  state_bucket_policy = scaleway.object.BucketPolicy(
      ctx.resource_name("state-bucket-policy"),
      bucket=state_bucket_name,
      policy=denied_app_ids_out.apply(
          lambda ids: build_state_bucket_deny_policy(state_bucket_name, ids)
      ),
      project_id=project_id,
      region=ctx.region,
      opts=ctx.protect_options(protect=True),
  )
  ```

---

#### [SEC-02] Rupture de frontière Staging → Production dans la CI/CD : secrets `production` exécutés sur le runner ARC `docia-arc-staging`
- **Localisation** :
  - [`.github/workflows/deploy-prod.yml:40-50`](../../.github/workflows/deploy-prod.yml#L40-L50)
  - [`.github/workflows/_reusable-deploy-shared.yml:108-134`](../../.github/workflows/_reusable-deploy-shared.yml#L108-L134)
  - [`stacks/cluster/Pulumi.prod.yaml:21`](../../stacks/cluster/Pulumi.prod.yaml#L21) (`cluster:arc_enabled: "false"`)
  - [`stacks/cluster/arc.py:134-141`](../../stacks/cluster/arc.py#L134-L141) (interdit `arc_analytics_subnet_cidr` hors `staging`)
- **Problème & Scénario d'exploitation** :
  Lors d'une release de production (`deploy-prod.yml`), le job `deploy-shared` → `postgres-analytics` s'exécute avec `environment: production` (qui injecte les secrets Scaleway **de production** et déverrouille `/pulumi/config`) **sur le runner `docia-arc-staging`**, hébergé sur le cluster Kapsule **staging**.
  **Exploitation** :
  1. Le cluster `staging` a une surface d'attaque nettement plus faible que `prod` (Bastion SSH ouvert sur `0.0.0.0/0`, déploiement automatique sur tout `push` vers `develop`, hébergement d'`evals` et `apps/staging`).
  2. Toute compromission d'un nœud `workers` du cluster `staging` (ou du contrôleur ARC `staging`) permet d'intercepter en mémoire / sur disque (`/tmp` / `RUNNER_TEMP`) les credentials `production` (`SCW_ACCESS_KEY`, `SCW_SECRET_KEY`, `PULUMI_CONFIG_PASSPHRASE`) ainsi que `analytics_db_admin_password` dès la prochaine release `prod`, puis d'exfiltrer le tout via l'egress `:443` ouvert vers `0.0.0.0/0` dans [`stacks/cluster/arc.py:534-544`](../../stacks/cluster/arc.py#L534-L544).
  3. De plus, `cluster:arc_enabled: "false"` dans `stacks/cluster/Pulumi.prod.yaml:21` crée une incohérence opérationnelle avec `deploy-prod.yml:62` (`arc_runner: docia-arc-prod`).
- **Correctif Pulumi & CI recommandé** :
  1. Autoriser `arc_analytics_subnet_cidr` en `prod` (et non `staging` uniquement) dans [`stacks/cluster/arc.py:134-141`](../../stacks/cluster/arc.py#L134-L141) :

  ```python
  def _validate_analytics_subnet_cidr(raw_cidr: object, *, env: str) -> str:
      if env not in {"staging", "prod"}:
          raise ValueError(
              "Garde-fou environnement : arc_analytics_subnet_cidr est uniquement autorisé en "
              f"'staging' ou 'prod' (rejeté en {env!r})."
          )
  ```

  2. Activer ARC dans `stacks/cluster/Pulumi.prod.yaml` (`cluster:arc_enabled: "true"`, `cluster:arc_analytics_subnet_cidr: "172.16.0.0/24"`, GitHub App dédiée `prod`), puis basculer `.github/workflows/deploy-prod.yml:49` de `arc_runner: docia-arc-staging` vers **`arc_runner: docia-arc-prod`**.

---

### HIGH

#### [SEC-03] Bastions SSH `staging` et `sandbox` ouverts sur `0.0.0.0/0` avec accès réseau direct à `pg-analytics` (données de PROD)
- **Localisation** :
  - [`stacks/network/Pulumi.staging.yaml:1-5`](../../stacks/network/Pulumi.staging.yaml#L1-L5) (`bastion_enabled: "true"`, `bastion_allowed_ips` absent)
  - [`stacks/network/Pulumi.sandbox.yaml:1-5`](../../stacks/network/Pulumi.sandbox.yaml#L1-L5) (`bastion_enabled: "true"`, `bastion_allowed_ips` absent)
  - [`stacks/network/__main__.py:424-440,508-519`](../../stacks/network/__main__.py#L424-L440) (garde-fou `bastion_allowed_ips` appliqué uniquement si `ctx.is_prod`)
  - [`stacks/analytics/__main__.py:261-290`](../../stacks/analytics/__main__.py#L261-L290) (VPC ACL autorisant `172.16.4.0/22` et `172.16.8.0/22` vers `pg-analytics:5432`)
- **Problème & Scénario d'exploitation** :
  Quand `allowed_ip_ranges=None`, Scaleway Public Gateway autorise tout Internet (`0.0.0.0/0`) sur le port SSH `61000`. Or, via le Bastion `staging` (ou `sandbox`), la table de routage + VPC ACL autorisent directement les connexions TCP `5432` vers **`pg-analytics-documentia-shared`**, qui contient le schéma **`data_prod`** et `dbt_prod`. De surcroît, Scaleway synchronise toutes les clés SSH publiques au niveau du projet unique `DocumentIA` : toute clé volée ou d'un ancien prestataire non révoquée permet d'entrer depuis n'importe quelle IP Internet sur le VPC, de scanner les sous-réseaux `172.16.4.0/22`, `172.16.8.0/22` et de tenter des accès vers `pg-analytics`, `pg-main-staging`, `redis-staging` et les nœuds Kapsule `staging`.
- **Correctif Pulumi recommandé** :
  Étendre le garde-fou fail-closed à **tous** les environnements dans [`stacks/network/__main__.py:424`](../../stacks/network/__main__.py#L424) (et passer `staging`/`sandbox` à `bastion_enabled: "false"` par défaut en mode break-glass, ou exiger une allowlist IPv4 explicite) :

  ```python
  if cfg.bastion_enabled:
      if not parsed_networks:
          raise ValueError(
              "Garde-fou sécurité (fail-closed) : bastion_allowed_ips est obligatoire et "
              "non vide lorsque bastion_enabled=True (y compris en staging/sandbox)."
          )
      for net in parsed_networks:
          if net.prefixlen < _MIN_PROD_IPV4_PREFIXLEN:
              raise ValueError(
                  f"Préfixe CIDR trop large dans bastion_allowed_ips (min /16, reçu : {net})."
              )
          if any(net.overlaps(blocked) for blocked in _DISALLOWED_BASTION_IPV4_NETS):
              raise ValueError(
                  f"Plage IPv4 non routable/privée interdite dans bastion_allowed_ips : {net}."
              )
  ```

---

#### [SEC-04] API Servers Kubernetes Kapsule (`prod`, `staging`, `sandbox`) exposés sur `0.0.0.0/0` sans `scaleway.kubernetes.Acl`
- **Localisation** :
  - [`stacks/cluster/__main__.py:805-822`](../../stacks/cluster/__main__.py#L805-L822)
- **Problème & Scénario d'exploitation** :
  Aucune ressource `scaleway.kubernetes.Acl` n'est attachée aux clusters Kapsule. L'API server Kubernetes de **production** (`:6443`) répond donc à tout Internet (`0.0.0.0/0`). Par ailleurs, l'authentification repose sur un `kubeconfig` administrateur statique (certificat/token de longue durée stocké dans le state et extractible sur le poste local via [`scripts/kubeconfig.sh`](../../scripts/kubeconfig.sh)).
  **Exploitation** : En cas de fuite d'un fichier kubeconfig local (poste compromis, sauvegarde involontaire) ou de vulnérabilité zero-day sur `kube-apiserver`, un attaquant peut exécuter `kubectl get secrets -A` depuis Internet et exfiltrer l'ensemble des secrets de production (DB, Redis, S3, OpenAI, peppers HMAC, clé Fernet) ou déployer un pod privilégié.
- **Correctif Pulumi recommandé** :
  Ajouter `scaleway.kubernetes.Acl` dans [`stacks/cluster/__main__.py`](../../stacks/cluster/__main__.py) (disponible dans `pulumiverse-scaleway==1.64.0`) en n'autorisant que `scaleway_ranges=True` + les IPs de sortie légitimes (PGW, VPN DINUM, ou basculer `apps`/`dbt`/`metabase` sur ARC in-VPC pour n'autoriser que les plages Scaleway + IPs d'admin) :

  ```python
  k8s_acl_rules: list[scaleway.kubernetes.AclAclRuleArgs] = [
      scaleway.kubernetes.AclAclRuleArgs(
          scaleway_ranges=True,
          description="Allow Scaleway managed services and in-VPC traffic",
      ),
      *[
          scaleway.kubernetes.AclAclRuleArgs(
              ip=cidr,
              description=f"Allow authorized admin/CI CIDR {cidr}",
          )
          for cidr in cfg.k8s_api_allowed_cidrs
      ],
  ]

  kapsule_acl = scaleway.kubernetes.Acl(
      ctx.resource_name("k8s-acl"),
      cluster_id=kapsule_cluster.id,
      acl_rules=k8s_acl_rules,
      region=ctx.region,
      opts=ctx.protect_options(),
  )
  ```

---

#### [SEC-05] Contournement du moindre privilège PostgreSQL Main : `docia_<env>_api` et `docia_<env>_worker` sont `is_admin=True`
- **Localisation** :
  - [`stacks/data/__main__.py:807-825`](../../stacks/data/__main__.py#L807-L825) (`is_admin=True` sur `pg_user_api` ligne 812 et `pg_user_worker` ligne 822)
  - À comparer avec l'intention documentée dans [`stacks/postgres_main/__main__.py:34-35,272-328`](../../stacks/postgres_main/__main__.py#L34-L35) (DML strict sans DDL pour `worker`) et `pg_user_evals` ligne 861 (`is_admin=False`).
- **Problème & Scénario d'exploitation** :
  Sur Scaleway Managed PostgreSQL (RDB), `is_admin=True` confère au rôle l'appartenance au groupe managé `rdb` (`CREATEROLE`, `CREATEDB`, et privilèges d'administration sur l'instance RDB).
  **Exploitation** : Un pod `document-ia-worker` (qui ingère et parse des PDF/images non fiables via OCR/YOLO/Tesseract), `remove-ppi`, `replicate-analytics`, ou `document-ia-api` compromis peut utiliser ses droits `is_admin=True` pour :
  1. Créer des rôles backdoor (`CREATE ROLE ... LOGIN`), modifier les mots de passe d'autres rôles (`ALTER ROLE docia_<env>_evals ...`), ou accéder/altérer la base `document_ia_evals` hébergée sur la même instance RDB.
  2. Exécuter des opérations DDL destructrices (`DROP DATABASE`, `CREATE DATABASE`) malgré la restriction DML configurée dans `stacks/postgres_main`.
- **Correctif Pulumi recommandé** :
  Dans [`stacks/data/__main__.py:807-825`](../../stacks/data/__main__.py#L807-L825), retirer `is_admin=True` sur `pg_user_worker` (immédiatement sans impact applicatif, puisque `stacks/postgres_main` lui accorde déjà explicitement `SELECT/INSERT/UPDATE/DELETE` + `USAGE/SELECT/UPDATE`) et planifier la même migration pour `pg_user_api` (propriétaire de `document_ia` géré par `docia_<env>_admin` dans `stacks/postgres_main`, sur le modèle exact de `stacks/postgres_analytics`) :

  ```python
  pg_user_worker = scaleway.databases.User(
      ctx.resource_name("pg-main-user-worker"),
      instance_id=pg_instance.id,
      name=pg_worker_user_name,
      password=pg_worker_password.result,
      is_admin=False,  # Moindre privilège : DML uniquement via stacks/postgres_main
      region=ctx.region,
      opts=ctx.protect_options(),
  )
  ```

---

#### [SEC-06] `POSTGRES_SSL_MODE` absent par défaut dans `stacks/apps` (`allow`/`prefer` autorisés) & absence de `verify-ca` sur PostgreSQL
- **Localisation** :
  - [`stacks/apps/config.py:60,125`](../../stacks/apps/config.py#L60) (`ALLOWED_PG_SSL_MODES = {"allow", "prefer", "require"}`, `pg_ssl_mode: str | None = None`)
  - [`stacks/apps/Pulumi.prod.yaml:1-39`](../../stacks/apps/Pulumi.prod.yaml#L1-L39), [`Pulumi.staging.yaml`](../../stacks/apps/Pulumi.staging.yaml), [`Pulumi.sandbox.yaml`](../../stacks/apps/Pulumi.sandbox.yaml) (`apps:pg_ssl_mode` non renseigné)
  - [`stacks/data/__main__.py:767-790`](../../stacks/data/__main__.py#L767-L790) & [`stacks/analytics/__main__.py:329-352`](../../stacks/analytics/__main__.py#L329-L352) (aucun `settings` / `logs_policy`, certificat CA RDB non exporté)
- **Problème & Scénario d'exploitation** :
  Contrairement à `stacks/dbt` et `stacks/evals` qui imposent `require`, `stacks/apps` ne transmet **aucune variable `POSTGRES_SSL_MODE`** en production (laissant le défaut d'`asyncpg` qui tente TLS puis peut basculer selon la négociation ou autorise `allow`/`prefer`). En outre, toutes les autres stacks utilisent `sslmode=require` (qui ne vérifie pas la CA).
  **Exploitation** : En cas d'attaque MitM intra-VPC (ARP spoofing/DNS/routage depuis un pod ou nœud compromis), un downgrade SSL ou un serveur PostgreSQL usurpé permet d'intercepter en clair les identifiants DB et les données personnelles (PII) des citoyens traitées par l'API et les workers.
- **Correctif Pulumi recommandé** :
  1. Dans [`stacks/apps/config.py:60,125`](../../stacks/apps/config.py#L60), restreindre à `{"require"}` (puis `{"verify-ca", "verify-full"}` dès support côté `document-ia`) avec valeur par défaut `"require"` :

  ```python
  ALLOWED_PG_SSL_MODES: frozenset[str] = frozenset({"require"})
  # ...
  pg_ssl_mode: str = "require"
  ```

  2. Dans [`stacks/data/__main__.py:767-790`](../../stacks/data/__main__.py#L767-L790) et [`stacks/analytics/__main__.py:329-352`](../../stacks/analytics/__main__.py#L329-L352), activer la journalisation des connexions/déconnexions (`settings={"log_connections": "on", "log_disconnections": "on"}`) et exporter `pg_instance.certificate` (ou la CA RDB) dans `stack_secrets` afin de monter la CA en volume RO comme déjà fait proprement pour Redis (`docia-redis-ca-secret`).

---

#### [SEC-07] Absence d'isolation par Scaleway Project, passphrase Pulumi unique et IAM CI/CD monolithique (`*FullAccess`)
- **Localisation** :
  - [`docs/SECURITY_AND_SECRETS.md:79`](../SECURITY_AND_SECRETS.md#L79)
  - [`infra.env:14-15`](../../infra.env#L14-L15) (un seul secret `/pulumi/config` pour tous les environnements)
  - [`stacks/base/__main__.py:197-205`](../../stacks/base/__main__.py#L197-L205)
- **Problème & Scénario d'exploitation** :
  Les environnements `staging`, `sandbox`, `prod` et `shared` partagent :
  - un **seul Scaleway Project** (`DocumentIA`) → les clés SSH Bastion, le Container Registry, Secret Manager et les droits IAM projet s'appliquent à la fois au non-prod et à la prod ;
  - une **seule `PULUMI_CONFIG_PASSPHRASE`** dans `/pulumi/config` → la clé déchiffrant `staging` déchiffre également tous les secrets `prod` (`stacks/*/Pulumi.prod.yaml` et les states S3 `prod`) ;
  - une **seule IAM Application CI (`document-ia-ci`)** dotée de 14 permission sets `*FullAccess` sur ce projet unique.
  **Exploitation** : Toute personne ayant accès à la branche `develop` (qui déclenche automatiquement `deploy-staging.yml`) ou tout attaquant compromettant le GitHub Environment `staging` obtient une clé IAM + la `PULUMI_CONFIG_PASSPHRASE` lui permettant de lire/modifier les ressources et secrets **de production** dans le projet `DocumentIA` (kubeconfig prod, DB prod, S3 prod).
- **Correctif recommandé** :
  - **Cible recommandée** : demander à la DINUM la création de **2 Scaleway Projects distincts** (`DocumentIA-NonProd` pour `staging`/`sandbox` et `DocumentIA-Prod` pour `prod`/`shared`), chacun avec son propre bucket state S3, sa propre passphrase dans son Secret Manager, son propre VPC et sa propre IAM Application CI dédiée (`document-ia-ci-nonprod` vs `document-ia-ci-prod`).
  - **Atténuation court terme (si projet unique imposé)** : séparer au minimum le bucket de state et la passphrase (`/pulumi/config-nonprod` vs `/pulumi/config-prod`) avec deux IAM Applications CI distinctes et des `BucketPolicy` empêchant `ci-staging` d'accéder au bucket de state `prod` et au secret `/pulumi/config-prod`.

---

### MEDIUM

#### [SEC-08] Clé API Scaleway (`SCW_SECRET_KEY`) persistée dans le state Pulumi de `stacks/observability`
- **Localisation** :
  - [`stacks/observability/__main__.py:501,537-545`](../../stacks/observability/__main__.py#L501)
- **Problème & Scénario d'exploitation** :
  `grafana.Provider` reçoit `http_headers=pulumi.Output.secret({"X-Auth-Token": resolved_scw_secret_key})`. Dans Pulumi, les `inputs` d'un `Provider` explicite sont **enregistrés dans le state S3** de la stack `observability`. Lorsqu'un développeur exécute `make up stack=observability env=shared`, sa **clé API Scaleway personnelle** (ou celle de `document-ia-ci` en CI) est stockée de manière persistante dans le state partagé (certes chiffrée par la passphrase commune).
  **Exploitation** : Un autre utilisateur ou runner ayant accès au bucket S3 de state + `PULUMI_CONFIG_PASSPHRASE` peut lancer `pulumi stack export --show-secrets` sur `observability/shared` et récupérer la clé API personnelle d'un collègue (usurpation d'identité dans l'Audit Trail Scaleway et contournement de la règle « No shared human credentials » de [`docs/SECURITY_AND_SECRETS.md:11`](../SECURITY_AND_SECRETS.md#L11)).
- **Correctif Pulumi recommandé** :
  Utiliser un **Service Account Grafana** dédié (ou le provider par défaut configuré via les variables d'environnement `GRAFANA_URL` / `GRAFANA_AUTH` / `GRAFANA_HTTP_HEADERS` non persistées en inputs de ressource, ou un `scaleway.observability.GrafanaUser` / token Grafana dédié à portée limitée au dossier `Document IA`), plutôt que d'injecter `SCW_SECRET_KEY` dans les `inputs` d'un `grafana.Provider`. À minima, documenter et exécuter `observability` exclusivement avec une IAM Application dédiée `ObservabilityFullAccess` (jamais une clé humaine).

---

#### [SEC-09] Absence de `PodSecurityAdmission` (`restricted`) hors `docia-metabase` et absence de `NetworkPolicy` sur les namespaces système
- **Localisation** :
  - [`stacks/cluster/__main__.py:883-890,1016-1022`](../../stacks/cluster/__main__.py#L883-L890) (`docia-<env>`, `monitoring`)
  - [`stacks/cluster/arc.py:618-633`](../../stacks/cluster/arc.py#L618-L633) (`arc-systems`, `arc-runners`)
  - [`stacks/evals/__main__.py:183-190`](../../stacks/evals/__main__.py#L183-L190) (`docia-evals`)
  - [`stacks/dbt/__main__.py:199-206`](../../stacks/dbt/__main__.py#L199-L206) (`docia-dbt`)
  - *(Bon modèle déjà présent dans [`stacks/metabase/__main__.py:175-177`](../../stacks/metabase/__main__.py#L175-L177))*
- **Problème & Scénario d'exploitation** :
  Seul le namespace `docia-metabase` applique le contrôle d'admission `pod-security.kubernetes.io/enforce: restricted`. Les namespaces `docia-prod`, `docia-evals`, `docia-dbt` et `arc-runners` ne bloquent pas au niveau de l'API Kubernetes la création d'un pod `privileged`, `hostNetwork`, ou `hostPath`. De même, les namespaces opérateurs (`traefik`, `cert-manager`, `keda`, `monitoring`, `arc-systems`) n'ont aucune `NetworkPolicy` `default-deny` : un pod compromis dans `monitoring` ou `keda` peut joindre librement PostgreSQL et Redis en privé.
- **Correctif Pulumi recommandé** :
  Appliquer les labels PSA `restricted` dans `stacks/cluster/__main__.py`, `stacks/cluster/arc.py`, `stacks/evals/__main__.py` et `stacks/dbt/__main__.py` :

  ```python
  PSA_RESTRICTED_LABELS: dict[str, str] = {
      "pod-security.kubernetes.io/enforce": "restricted",
      "pod-security.kubernetes.io/audit": "restricted",
      "pod-security.kubernetes.io/warn": "restricted",
  }
  ns_labels = {**ctx.k8s_labels("namespace"), **PSA_RESTRICTED_LABELS}
  ```

  Et ajouter des `NetworkPolicy` `default-deny` + flux autorisés stricts dans `traefik`, `cert-manager`, `keda`, `monitoring` et `arc-systems`.

---

#### [SEC-10] Images OCI de `stacks/apps` épinglées par tag mutable (absence de digest `@sha256:...`)
- **Localisation** :
  - [`stacks/apps/Pulumi.prod.yaml:7`](../../stacks/apps/Pulumi.prod.yaml#L7) (`apps:app_image_version: "v1.1.1"`)
  - [`stacks/apps/Pulumi.staging.yaml:7`](../../stacks/apps/Pulumi.staging.yaml#L7) (`staging-dc61a71`)
  - [`stacks/apps/config.py:630-644`](../../stacks/apps/config.py#L630-L644)
- **Problème & Scénario d'exploitation** :
  Contrairement à `metabase`, `dbt`, `evals` et `arc`, les 4 images critiques de `stacks/apps` (`api`, `worker`, `remove-ppi`, `replicate-analytics`) sont résolues en `registry/<image>:<tag>` sans digest immuable `@sha256:...`. Un re-push malveillant ou accidentel du tag `v1.1.1` dans `registry-documentia-shared` entraînerait le déploiement silencieux de code non audité lors d'un scale-out KEDA ou d'un remplacement de nœud.
- **Correctif Pulumi recommandé** :
  Ajouter `api_image_digest`, `worker_image_digest`, `remove_ppi_image_digest`, `replicate_analytics_image_digest` (obligatoires lorsque `ctx.is_prod` est `True`) dans `AppsStackConfig` ([`stacks/apps/config.py`](../../stacks/apps/config.py)) afin de résoudre `f"{clean_registry}/{image_name}:{clean_version}@{digest}"`.

---

#### [SEC-11] Garde-fous de protection/résilience incomplets (`protect=True`, `auto_upgrade=False`, SPOF Prod)
- **Localisation** :
  - [`stacks/data/__main__.py:745-752,792-797`](../../stacks/data/__main__.py#L745-L752) (`s3_bucket_policy` et `pg_acl` sans `ctx.protect_options()`)
  - [`stacks/analytics/__main__.py:354-359`](../../stacks/analytics/__main__.py#L354-L359) (`pg_acl` sans `protect=True`)
  - [`stacks/cluster/__main__.py:812-817`](../../stacks/cluster/__main__.py#L812-L817) (`auto_upgrade.enable=False`, `upgrade_pools=False`)
  - [`stacks/apps/Pulumi.prod.yaml:13`](../../stacks/apps/Pulumi.prod.yaml#L13) (`api_replicas: "1"` + `maxSurge=0, maxUnavailable=1` dans [`stacks/apps/workloads.py:197-207`](../../stacks/apps/workloads.py#L197-L207))
  - [`stacks/analytics/Pulumi.shared.yaml:3-4`](../../stacks/analytics/Pulumi.shared.yaml#L3-L4) (`node_type: "DB-DEV-M"`, `is_ha_cluster: "false"`)
  - [`infra.env:10`](../../infra.env#L10) (`fr-par-1` pour PGW/LB/Redis) vs [`stacks/cluster/Pulumi.prod.yaml:4`](../../stacks/cluster/Pulumi.prod.yaml#L4) (`pool_zone: "fr-par-2"` pour les nœuds Kapsule)
- **Problème & Scénario d'exploitation** :
  - Une suppression accidentelle de `pg_acl` ou `s3_bucket_policy` (non protégés par `protect=True`) retire instantanément l'isolation S3 ou réinitialise les ACLs RDB sans garde-fou Pulumi.
  - Avec `auto_upgrade=False` sur Kapsule, les correctifs de sécurité patch (`1.37.x`) ne sont pas appliqués automatiquement ; un oubli d'upgrade manuel laisse le control plane exposé aux CVEs Kubernetes.
  - En production, `api_replicas=1` + `maxUnavailable=1` provoque une indisponibilité systématique à chaque mise à jour ou rotation de secret, et la dissociation de zone (`fr-par-1` pour LB/PGW/Redis vs `fr-par-2` pour les pools Kapsule) double le risque de panne zonale au lieu d'offrir de la haute disponibilité multi-AZ.
- **Correctif Pulumi recommandé** :
  - Ajouter `opts=ctx.protect_options()` sur `s3_bucket_policy` et `pg_acl` (avec `protect=True` sur `stacks/analytics`).
  - Activer `auto_upgrade=ClusterAutoUpgradeArgs(enable=True, maintenance_window_day="sunday", maintenance_window_start_hour=3)` sur Kapsule pour les correctifs patch (ou automatiser la veille + PR mensuelle de version Kapsule).
  - Passer `pg-analytics` en instance dédiée/HA avant la mise en production de Metabase, et implémenter `pg_advisory_lock` côté API pour passer à `api_replicas >= 2` + `PodDisruptionBudget`.

---

#### [SEC-12] Workflow tiers `robin.yml` exposé à la prompt injection sur PRs externes avec `pull-requests: write` et `secrets.LLM_API_KEY`
- **Localisation** :
  - [`.github/workflows/robin.yml:13-53`](../../.github/workflows/robin.yml#L13-L53)
- **Problème & Scénario d'exploitation** :
  Le déclencheur `issue_comment` vérifie l'association de l'auteur du commentaire (`OWNER`/`MEMBER`/`COLLABORATOR`), mais **ne vérifie pas que la PR provient du dépôt interne** (contrairement au bloc `pull_request` lignes 16-18). Sur ce dépôt **public**, si un attaquant ouvre une PR depuis un fork contenant une prompt injection dans le code ou la description et qu'un mainteneur commente `/review`, l'action tierce s'exécute dans le contexte privilégié du dépôt de base avec `pull-requests: write`, `issues: write` et `secrets.LLM_API_KEY`.
- **Correctif recommandé** :
  Restreindre explicitement le workflow `robin.yml` (ou ajouter une étape vérifiant via l'API GitHub que `head.repo.full_name == github.repository` avant d'invoquer `antongulin/robin`, et limiter les permissions au strict nécessaire).

---

### LOW / HARDENING

#### [SEC-13] Durcissements complémentaires (Egress FQDN Cilium, TOFU SSH, `aws:SecureTransport`, hygiène locale/CI)
1. **Egress HTTPS `:443` trop large sur les workloads et runners ARC** ([`stacks/apps/network_policies.py:67-79`](../../stacks/apps/network_policies.py#L67-L79), [`stacks/cluster/arc.py:534-544`](../../stacks/cluster/arc.py#L534-L544), [`stacks/dbt/network_policies.py:30-42`](../../stacks/dbt/network_policies.py#L30-L42), [`stacks/metabase/network_policies.py:43-55`](../../stacks/metabase/network_policies.py#L43-L55)) :
   - Les pods peuvent contacter n'importe quelle IP publique sur TCP/443 (exfiltration facile en cas de RCE). Puisque Cilium `CiliumNetworkPolicy` avec `toFQDNs` est déjà utilisé pour les CRL 2D-Doc, restreindre l'egress `:443` de `cron-ppi`, `cron-analytics`, `dbt`, `oauth2-proxy` et `arc-runners` aux FQDNs strictement requis (`*.cockpit.fr-par.scw.cloud`, `auth.agentconnect.gouv.fr`, `s3.fr-par.scw.cloud`, `api.github.com`, `github.com`, `pypi.org`, etc.).
2. **Capture TOFU non authentifiée de la clé hôte Bastion** ([`stacks/network/__main__.py:141-156`](../../stacks/network/__main__.py#L141-L156)) :
   - `BastionHostKeyProvider` lance `ssh-keyscan` sur Internet lors de la création de la Public Gateway (vulnérable au MitM initial) et accepte encore `ssh-rsa` dans `allowed_key_types` (ligne 129). Restreindre `allowed_key_types` à `{"ssh-ed25519"}` et, si disponible via l'API Scaleway ou hors-bande, vérifier l'empreinte avant validation en `prod`.
3. **Forçage HTTPS explicite sur les `BucketPolicy` S3** ([`stacks/data/__main__.py:610-636`](../../stacks/data/__main__.py#L610-L636)) :
   - Ajouter une clause `Deny` avec `"Condition": {"Bool": {"aws:SecureTransport": "false"}}` si supportée par Scaleway Object Storage v2023-04-17, en défense en profondeur contre tout client configuré en HTTP.
4. **Dérive mineure d'outillage CI & hygiène locale** :
   - Aligner `astral-sh/setup-uv` dans [`.github/actions/setup-pulumi-env/action.yml:16`](../../.github/actions/setup-pulumi-env/action.yml#L16) (`v10.4.0`) sur [`.github/workflows/document-ia-infra-ci.yml:31`](../../.github/workflows/document-ia-infra-ci.yml#L31) (`v10.4.2`).
   - Ajouter un scanner IaC/K8s (`trivy config` ou `checkov`) dans la CI pour compléter `osv-scanner`.
   - Envisager la rotation/expiration périodique des clés API personnelles stockées dans `.env.local` (et une passphrase obligatoire sur `.ssh/id_ed25519_docia_bastion`).

---

## 6. Angles morts & Questions d'architecture

1. **Isolation `staging` / `prod` & blast radius (Projet unique + Passphrase unique + Runner `docia-arc-staging`)** :
   Aujourd'hui, un développeur ou un attaquant qui compromet la branche `develop` ou le cluster `staging` se retrouve dans le **même Scaleway Project**, avec la **même `PULUMI_CONFIG_PASSPHRASE`**, le **même bucket S3 de state** (non protégé par `BucketPolicy`), et exécute même `postgres_analytics` avec les **secrets `production`** sur `docia-arc-staging`. **Quelle est la vraie barrière technique empêchant aujourd'hui une compromission de `staging` de pivoter intégralement vers `prod` — et qu'est-ce qui bloque la création d'un 2e projet Scaleway `DocumentIA-Prod` côté DINUM ?**

2. **SPOF zonal inversé en Production (`fr-par-1` vs `fr-par-2`) + `api_replicas=1` + `pg-analytics` non-HA** :
   En `prod`, ton Load Balancer, ta Public Gateway (NAT sortant) et ton cluster Redis sont dans **`fr-par-1`** (`infra.env:10`), tandis que tous tes nœuds Kapsule (`api-system` et `workers`) sont dans **`fr-par-2`** (`stacks/cluster/Pulumi.prod.yaml:4`). Une panne de **`fr-par-1`** coupe 100 % du trafic entrant/sortant et Redis, et une panne de **`fr-par-2`** coupe 100 % des pods — cumulant le risque des deux zones sans la résilience multi-AZ. Ajouté à `api_replicas=1` (downtime à chaque déploiement via `maxUnavailable=1`) et `pg-analytics` en `DB-DEV-M` mono-nœud : **quel est ton RTO/RPO cible réel en production, et pourquoi ne pas soit co-localiser proprement avec un plan de bascule testé, soit passer en multi-AZ réel ?**

3. **Cycle de vie, rotation et révocation des secrets longs (Passphrase Pulumi, clés IAM, kubeconfigs, clés SSH)** :
   La `PULUMI_CONFIG_PASSPHRASE` dans `/pulumi/config`, les `kubeconfig` administrateurs Kapsule, les clés API `s3-app-documentia-*` et la clé `registry_pull_password` n'ont aucune rotation automatisée ni date d'expiration déclarée. De plus, `stacks/observability` persiste `SCW_SECRET_KEY` (clé personnelle ou CI) dans le state S3. **En cas de départ d'un membre de l'équipe ou de suspicion de fuite du poste d'un dev (`.env.local` + `.ssh/` + passphrase connue), quel est le temps réel pour révoquer et renouveler *tous* les secrets (y compris les 12+ fichiers `Pulumi.*.yaml` chiffrés par la passphrase) sans casser la production ?**

4. **Surface de contrôle Kubernetes & PostgreSQL (API Server `0.0.0.0/0` + `is_admin=True` + `sslmode=require`)** :
   Tu as déployé des efforts remarquables sur les `NetworkPolicies` Cilium et le RBAC SQL de `stacks/postgres_main`, mais l'API Server Kapsule `prod` reste exposé à `0.0.0.0/0`, `docia_prod_worker` a toujours `is_admin=True` sur RDB, et `stacks/apps` ne force même pas `POSTGRES_SSL_MODE=require` (ni `verify-ca`). **Est-ce un héritage temporaire de migration que tu peux solder avant le Go-Live prod, ou y a-t-il une contrainte applicative bloquante (notamment côté `document-ia` / `asyncpg` et `scaleway.databases.User`) ?**

5. **Exposition de Metabase (`public_dashboards_enabled=true`) sur la même instance que les données analytiques** :
   `metabase` partage `pg-analytics` (contenant `data_prod`) et expose en clair sans authentification ProConnect les routes `/public` et `/api/public` (`stacks/metabase/Pulumi.shared.yaml:8`). **Comment garantis-tu qu'un analyste ne publiera jamais par erreur un dashboard contenant des métadonnées ou données sensibles (ou qu'une faille Metabase sur `/api/public` ne compromettra pas le schéma `dbt_prod`), alors que le Pod `metabase` n'est pas isolé sur une base dédiée aux dashboards publics ?**
