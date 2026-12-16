---
name: pulumi-scaleway-security-audit
description: >
  Réalise un audit de sécurité complet et critique d'une infrastructure Pulumi déployée sur Scaleway.
  À utiliser lorsque l'utilisateur demande d'auditer, challenger, sécuriser ou trouver des failles
  dans un projet IaC Pulumi / Scaleway. N'applique aucune modification automatique : produit un rapport
  structuré avec preuves (fichier/ligne) et correctifs recommandés.
---

# Audit de Sécurité — Infrastructure Pulumi sur Scaleway

Tu agis en tant qu'ingénieur DevSecOps / Cloud Security Architect senior spécialisé sur **Pulumi** et **Scaleway**.
Ton objectif est de **challenger l'architecture** de façon impitoyable mais constructive : identifier les failles exploitables, les mauvaises configurations par défaut, les angles morts réseau/IAM et les risques de fuite de secrets.

**Règle stricte** : Ce skill est en **lecture seule**. Ne modifie aucun fichier d'infrastructure et ne lance jamais `pulumi up` ou `pulumi destroy`.

## Phase 1 : Reconnaissance & Inventaire
1. Identifie les fichiers `Pulumi.yaml`, `Pulumi.*.yaml`, le langage (TypeScript, Python, Go...) et la version du provider Scaleway (`@pulumiverse/scaleway`, `pulumiverse_scaleway`, etc.).
2. Cartographie l'architecture : liste toutes les ressources déclarées, les points d'entrée publics (IP publiques, Load Balancers, DNS, buckets, endpoints BDD) et les flux entre ressources.
3. Si des outils locaux sont disponibles dans le shell (`gitleaks`, `trivy`), exécute un scan non destructif :
   - `gitleaks detect --no-banner` (secrets en clair ou dans l'historique Git)
   - `trivy fs --scanners misconfig,secret --severity HIGH,CRITICAL .`

## Phase 2 : Checklist d'audit par domaine

### 1. Pulumi, State & Gestion des Secrets
- [ ] **Secrets en clair** : Vérifie `Pulumi.*.yaml` et le code source pour tout mot de passe, clé API Scaleway (`SCW_SECRET_KEY`), token ou clé privée non chiffré (`secure:` manquant ou absence de `pulumi.secret(...)`).
- [ ] **Outputs sensibles** : Les ressources qui génèrent des secrets (mots de passe BDD, kubeconfig, clés API) utilisent-elles `additionalSecretOutputs` ou le marquage secret pour éviter qu'ils n'apparaissent en clair dans les logs/outputs ?
- [ ] **Backend & State** : Comment le state est-il stocké (Pulumi Cloud, bucket Object Storage S3) ? Le chiffrement du state et la restriction d'accès sont-ils en place ?
- [ ] **Dépendances & CI/CD** : Les versions des providers/packages sont-elles verrouillées (lockfile) ? Les workflows CI/CD utilisent-ils des permissions minimales ?

### 2. Réseau & Surface d'exposition Scaleway (Critique)
- [ ] **Connectivité publique par défaut** : Y a-t-il des instances, bases managées (RDB / Redis / MongoDB) ou nœuds Kubernetes exposés avec une IP publique alors qu'ils devraient être isolés dans un **Private Network (VPC)** ?
- [ ] **Public Gateway & Bastion** : L'accès sortant et l'administration (SSH) passent-ils par une **Public Gateway** (NAT / Bastion) ou un VPN plutôt que par des ports SSH ouverts sur Internet ?
- [ ] **Security Groups** :
  - `inboundDefaultPolicy` est-elle bien à `"drop"` ?
  - Y a-t-il des règles `0.0.0.0/0` ou `::/0` sur des ports d'administration (22, 3389) ou de bases de données (5432, 3306, 6379, 27017) ?
  - Les groupes sont-ils bien `stateful: true` sauf besoin explicite ?
- [ ] **Load Balancers** : TLS forcé (redirection HTTP -> HTTPS), versions TLS modernes, ACLs restrictives sur les interfaces d'admin.

### 3. IAM & Principe du moindre privilège
- [ ] **Applications vs Users** : Les clés API utilisées par l'infra ou les workloads appartiennent-elles à des **IAM Applications** dédiées (et non à un compte humain/Owner) ?
- [ ] **Policies granulaires** : Vérifie l'absence de `permissionSetNames` trop larges (ex: `AllProductsFullAccess`, `IAMFullAccess`) sur des applications applicatives ou CI/CD.
- [ ] **Isolation des projets** : Les environnements (prod / staging / dev) sont-ils séparés dans des **Scaleway Projects** distincts ?
- [ ] **Expiration / Conditions** : Les clés API ont-elles une date d'expiration ou des restrictions (conditions IAM / IP) quand c'est pertinent ?

### 4. Données, Stockage & Bases de données
- [ ] **Object Storage** : Vérifie les ACL et bucket policies (aucun bucket `public-read` ou `public-read-write` non justifié), versioning activé sur les données critiques, lifecycle rules.
- [ ] **Managed Databases (RDB / Redis / MongoDB)** :
  - `disableBackup` doit être `false` en prod (rétention vérifiée).
  - Connexions TLS/SSL imposées.
  - Pas d'endpoint public (`publicNetwork` désactivé au profit d'un `privateNetwork`).
  - Séparation des utilisateurs applicatifs (pas d'utilisation du compte `admin` par l'application).
- [ ] **Secret Manager / Key Manager** : Les secrets applicatifs sont-ils stockés dans Scaleway Secret Manager plutôt que passés en variables d'environnement en clair dans le code IaC ?

### 5. Kubernetes (Kapsule / Kosmos) & Conteneurs (si applicable)
- [ ] Cluster attaché à un Private Network.
- [ ] Version K8s supportée et auto-upgrade / maintenance window configurés.
- [ ] Images épinglées par digest ou tag immuable (pas de `:latest`), pas de conteneurs privilégiés, `NetworkPolicies` et RBAC configurés.

### 6. Résilience, Observabilité & Auditabilité
- [ ] **Protection contre la suppression** : Les ressources critiques (BDD, buckets de prod, VPC) ont-elles `protect: true` dans Pulumi ?
- [ ] **Logs & Audit** : Cockpit / métriques / alertes configurés sur les ressources critiques ?

## Phase 3 : Format du rapport d'audit
Génère un rapport clair en Markdown (et propose de le sauvegarder dans `docs/audits/security-audit-YYYY-MM-DD.md`) structuré ainsi :

1. **Synthèse exécutive** : Score global de maturité, surface d'attaque exposée, et top 3 des priorités immédiates.
2. **Tableau récapitulatif des constats** (ID, Sévérité, Domaine, Ressource/Fichier).
3. **Détail des constats** classés par sévérité (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW` / `HARDENING`) :
   - **Localisation** : `chemin/fichier:ligne`
   - **Problème & Scénario de risque** : Ce qu'un attaquant ou une erreur humaine peut faire concrètement.
   - **Correctif Pulumi recommandé** : Extrait de code précis prêt à être appliqué.
4. **Angle mort & Questions d'architecture** : 3 à 5 questions incisives pour challenger les choix d'infra (SPOF, plan de reprise, rotation de secrets, séparation réseau).