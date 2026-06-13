# Plateforme distribuée de détection et qualification d'e-mails de phishing

Projet de fin de semestre — Module *Applications réparties et cybersécurité*.

## 1. Architecture

```
                ┌──────────────────────────┐
   Navigateur   │   Interface Web (HTML/JS) │
   (client)     │  servie par l'API Gateway │
                └─────────────┬─────────────┘
                               │ HTTP/JSON (port 5000)
                               ▼
                ┌──────────────────────────┐
                │   API Gateway /           │
                │   SubmissionService       │ :5000
                │  (point d'entrée unique,  │
                │   RBAC, validation,       │
                │   rate limiting)          │
                └───┬───────┬────────┬──────┘
                    │       │        │
        HTTP/JSON   │       │XML-RPC │HTTP/JSON
                    ▼       ▼        ▼
            ┌──────────┐┌──────────┐┌──────────┐
            │AuthService││Analysis ││AuditService│
            │  :5001    ││Service  ││   :5003   │
            │ (login,   ││ :5002   ││ (logs de  │
            │  tokens,  ││(scoring ││ sécurité) │
            │  rôles)   ││ XML-RPC)││           │
            └─────┬─────┘└────┬─────┘└────┬─────┘
                  │            │           │
                  └────────────┼───────────┘
                                ▼
                       SQLite (data/platform.db)
                  tables: users, reports, audit_logs
```

- **Client** : interface web statique (HTML/CSS/JS) servie par l'API Gateway.
- **API Gateway / SubmissionService** (port 5000) : point d'entrée unique. Reçoit les
  requêtes du client, vérifie l'authentification auprès d'AuthService, délègue le
  scoring à AnalysisService (via XML-RPC), enregistre les évènements via AuditService,
  applique le contrôle d'accès basé sur les rôles (RBAC), valide toutes les entrées
  et gère les timeouts / indisponibilités.
- **AuthService** (port 5001, REST/JSON) : authentification (login/mot de passe),
  génération et vérification de tokens de session (expiration 60 min), gestion des
  rôles `administrateur` / `analyste`.
- **AnalysisService** (port 5002, **XML-RPC**) : moteur d'analyse heuristique. Calcule
  un score cumulatif (0-100) à partir de règles explicables (mots urgents, domaines
  suspects, incohérence expéditeur/URL, pièces jointes, etc.) et retourne un niveau
  `faible` / `moyen` / `élevé` avec justification textuelle.
- **AuditService** (port 5003, REST/JSON) : enregistrement structuré des évènements
  de sécurité (connexions, soumissions, accès refusés, erreurs) et consultation des
  logs (réservée aux administrateurs).
- **Stockage** : base SQLite partagée (`data/platform.db`) avec trois tables :
  `users`, `reports`, `audit_logs`.

## 2. Installation

Prérequis : Python 3.9+

```bash
cd phishing_platform
pip install -r requirements.txt
```

## 3. Lancement

### Option A — tout lancer automatiquement
```bash
python run_all.py
```
Cela démarre les 4 services (AuthService, AnalysisService, AuditService, API Gateway)
dans des processus séparés.

### Option B — lancer chaque service manuellement (4 terminaux)
```bash
python auth_service/auth_service.py
python analysis_service/analysis_service.py
python audit_service/audit_service.py
python api_gateway/api_gateway.py
```

### Accéder à l'interface
Ouvrir un navigateur sur **http://127.0.0.1:5000**

## 4. Comptes de démonstration

| Identifiant | Mot de passe   | Rôle           |
|-------------|----------------|----------------|
| admin       | Admin123!      | administrateur |
| analyste1   | Analyste123!   | analyste       |

> Les mots de passe sont stockés hachés (PBKDF2-HMAC-SHA256 + sel), jamais en clair.

## 5. Scénario de démonstration

1. **Connexion** : se connecter avec `analyste1`. Le token est obtenu auprès
   d'AuthService et utilisé pour toutes les requêtes suivantes (en-tête
   `Authorization: Bearer <token>`).
2. **Soumission d'un e-mail suspect** (onglet "Soumettre un e-mail") : exemple
   d'e-mail à coller :
   - Expéditeur : `support@banque-secure.tk`
   - Objet : `Action urgente requise: votre compte est suspendu`
   - Contenu : `Veuillez cliquez ici immédiatement pour confirmer votre identité, sinon votre compte sera bloqué.`
   - URLs :
     ```
     http://banque-secure.tk/verifier
     https://autre-domaine.xyz/login
     ```
   - Pièce jointe : cocher la case

   → La gateway appelle AnalysisService **via XML-RPC**, qui retourne un score
   **élevé (100/100)** avec la justification détaillée des règles déclenchées
   (mots alarmistes, domaines suspects `.tk`/`.xyz`, lien http non sécurisé,
   incohérence expéditeur/URL, pièce jointe annoncée).
3. **Consultation** (onglet "Signalements") : liste des signalements, recherche
   par expéditeur, par niveau de score ou par mot-clé, puis affichage du détail
   complet d'un signalement.
4. **Refus d'accès non autorisé** : se déconnecter et tenter d'accéder à
   `/api/reports` sans token → `401 accès non autorisé`. Se connecter en
   `analyste1` et tenter `/api/audit/logs` → `403 accès interdit : rôle
   administrateur requis` (RBAC).
5. **Logs d'audit** : se reconnecter en `admin`, onglet "Logs d'audit" → affiche
   tous les évènements journalisés par AuditService (connexions, soumissions,
   accès refusés, erreurs), avec horodatage UTC.
6. **Résilience** : couper AnalysisService (Ctrl+C dans son terminal) puis
   soumettre un e-mail → la gateway renvoie une erreur générique
   `503 service d'analyse indisponible` après expiration du timeout (3 s), sans
   exposer de trace technique, et journalise l'incident via AuditService.

## 6. Tableau des menaces principales et contre-mesures

| Menace                                            | Contre-mesure mise en place |
|----------------------------------------------------|------------------------------|
| Vol / fuite de mots de passe                       | Hachage PBKDF2-HMAC-SHA256 + sel, jamais stocké/affiché en clair |
| Vol de session / token                              | Tokens opaques aléatoires (`secrets.token_hex`), expiration 60 min, jamais journalisés en entier (masquage `xxxxxx...[masqué]`) |
| Accès non autorisé à une ressource                 | Vérification systématique du token auprès d'AuthService avant tout traitement, RBAC (rôles `administrateur` / `analyste`) sur les routes sensibles (ex. `/api/audit/logs`) |
| Injection / entrées malveillantes                  | Validation stricte côté serveur : types, longueurs maximales (objet, contenu, URLs), rejet des champs manquants |
| Attaque par déni de service applicatif (abus d'appels) | Rate limiting basique par IP (max 30 req/10s) sur l'API Gateway, limites de taille sur les entrées analysées (10 000 caractères, 50 URLs max) |
| Indisponibilité d'un service distant               | Timeouts (3 s) sur tous les appels inter-services (AuthService, AnalysisService, AuditService), gestion propre des erreurs (HTTP 503/504), AuditService dégradé en fallback local |
| Fuite d'informations techniques (stack traces)     | Messages d'erreur génériques côté client, exceptions interceptées et non exposées |
| Désérialisation de données non fiables             | XML-RPC standard sans `pickle`/`eval`, payloads typés et validés avant traitement par AnalysisService |
| Élévation de privilèges                             | Le rôle est défini côté serveur (AuthService) lors de l'authentification et n'est jamais transmis/modifiable par le client |
| Traçabilité insuffisante                            | Tous les évènements sensibles (connexions, échecs, soumissions, accès refusés, consultations admin) sont journalisés de façon structurée et horodatée via AuditService |

## 7. Structure du code

```
phishing_platform/
├── api_gateway/
│   └── api_gateway.py        # Point d'entrée, RBAC, orchestration, sert le client web
├── auth_service/
│   └── auth_service.py       # Login, tokens, rôles (REST/JSON)
├── analysis_service/
│   └── analysis_service.py   # Scoring heuristique (XML-RPC)
├── audit_service/
│   └── audit_service.py      # Logs de sécurité (REST/JSON)
├── client/
│   ├── index.html            # Interface web
│   ├── style.css
│   └── app.js
├── common/
│   └── db.py                 # Accès SQLite partagé, hachage de mots de passe
├── data/
│   └── platform.db           # Base SQLite (créée au premier lancement)
├── run_all.py                 # Lance les 4 services
├── requirements.txt
└── README.md
```

## 8. Pistes d'amélioration (bonus)

- Tableau de bord web enrichi (statistiques, graphiques par niveau de risque)
- Circuit breaker simplifié autour des appels à AnalysisService
- File d'attente asynchrone pour le traitement des analyses
- Historique/versionnement des décisions sur un signalement
- Comparaison du format d'échange JSON vs Protobuf pour l'appel XML-RPC
