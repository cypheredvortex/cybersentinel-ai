# CyberSentinel AI — Red Team (Membre 1)

## Dossier de preuves pour le Membre 2

Ouvrir **Evidence & export** dans le tableau de bord. Cette vue analyse les
journaux archivés, affiche les anomalies et fournit les rapports par exécution,
les fichiers d'origine et leurs empreintes SHA-256. **Validate snapshot**
inscrit le résultat de la validation dans l'historique local. **Download
handoff ZIP** produit le dossier complet. **Download experiment ZIP**, dans le détail
d'une exécution, produit un dossier limité à cette exécution.

Le ZIP contient les journaux originaux, les événements normalisés, les
expériences, les agrégats par exécution, le dictionnaire de données, le rapport
de qualité et le manifeste. La base SQLite `data/evidence_audit.sqlite3` conserve
les validations, les générations des ZIP et le cycle d'exécution approuvé.
Les journaux restent
dans `data/logs/` et les ZIP sont téléchargés par le navigateur. Les données
archivées sont identifiées comme telles dans les rapports et les exports.

- [Guide de remise au Membre 2](docs/MEMBER_2_DATA_HANDOFF.md)
- [Architecture](docs/ARCHITECTURE.md) · [Schéma des données](docs/DATA_SCHEMA.md)
- [Scénarios](docs/SCENARIOS.md) · [Restrictions du laboratoire](docs/SAFETY.md)
- [Audit de préparation à la remise](MEMBER_1_AUDIT_AND_HANDOVER_READINESS_REPORT.md) · [Rapport de validation initial](docs/VALIDATION_REPORT.md)

Composant Red Team **Membre 1** du projet universitaire **CyberSentinel AI**.
Ce dépôt ne fait que le travail du Membre 1 : lancer des scénarios
**autorisés et confinés au laboratoire local** (127.0.0.1 uniquement),
collecter les logs générés selon un schéma commun versionné, et les
consolider en un **jeu de données exportable** destiné au Membre 2 (qui
entraînera son propre modèle de recommandation de scénarios). Ce dépôt
n'entraîne et n'exécute aucun modèle de recommandation — ce n'est pas son
rôle.

Tout se pilote depuis un dashboard web lancé par une seule commande :
choisir un scénario, le lancer, regarder les événements arriver en direct,
consulter l'historique des runs, et reconstruire/télécharger le jeu de
données de remise à chaque fois que de nouveaux runs ont été exécutés.

## Scénarios autorisés

| Clé            | Description                                                        |
|----------------|---------------------------------------------------------------------|
| `baseline`     | Trafic bénin de référence (aucune attaque)                         |
| `recon`        | Reconnaissance locale contrôlée (balayage rapide de ports loopback) |
| `auth_failure` | Échecs de connexion/authentification simulés (service de login jetable) |

Tout le trafic reste sur `127.0.0.1`, contre des services jetables démarrés
par le laboratoire lui-même — aucune cible réelle, aucun identifiant réel,
aucun paquet ne quitte la machine. Aucun scénario ne s'exécute sans que
quelqu'un confirme le lancement dans le dashboard.

## Installation — à faire **une seule fois**

Utiliser Python 3.11 ou une version ultérieure.

```bash
cd cybersentinel-redteam
python -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

Sous Windows PowerShell, le même environnement fonctionne sans modifier la
stratégie d'exécution des scripts :

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe main.py
```

## Lancement — **à chaque fois**

```bash
python main.py
```

C'est tout. Le script démarre le dashboard sur `http://127.0.0.1:5050` et
ouvre automatiquement le navigateur dessus. Depuis le dashboard :

1. **Launch a scenario** — choisir un scénario et un nombre d'événements,
   cliquer sur « Review launch » et confirmer le scénario, la cible intégrée
   `127.0.0.1` et le nombre d'événements. Un seul run peut être admis à la fois.
   Les événements générés par le run (trafic réel
   contre les cibles jetables du labo) apparaissent en direct avec une
   barre de progression (flux SSE). Utiliser **Inspect this run** ou **View its evidence** à la fin.
2. **Run history** — rechercher, filtrer, trier les runs ; inspecter le
   détail d'un run (tous ses événements) ; télécharger ses logs en CSV/JSON.
3. **Evidence & export** — examiner la qualité des données, enregistrer une
   validation et télécharger le ZIP vérifié pour le Membre 2. La rubrique
   **Feature dataset (CSV / JSON)** permet de reconstruire et télécharger
   les agrégats des runs admissibles.

Si le tableau de bord indique qu'une dépendance manque, relancer l'installation
avec le même interpréteur Python. Si le port 5050 est occupé, fermer l'autre
service qui utilise ce port. Si le navigateur ne s'ouvre pas, saisir manuellement
`http://127.0.0.1:5050/`. La variable `CYBERSENTINEL_NO_BROWSER=1` désactive
l'ouverture automatique. Une erreur liée à la piste d'audit peut signaler un
problème d'accès en écriture dans `data/`.

Pour lancer le dashboard via Flask directement (sans ouverture automatique
du navigateur) :

```bash
python -m flask --app dashboard.app run --host 127.0.0.1 --port 5050
```

## Lancer les tests automatisés

```bash
python -m pytest tests/ -v
```

Les tests couvrent : génération d'événements par scénario, extraction de
features, construction du jeu de données de remise (y compris les cas où
un run est illisible/vide — jamais d'étiquette inventée), et l'API du
dashboard (liste des scénarios, lancement, flux SSE implicite via le
statut final, reconstruction/export du dataset, cas d'erreur).

## Structure du projet

```
cybersentinel-redteam/
├── main.py                     # point d'entrée unique
├── requirements.txt
├── dataset/                    # jeu de données de remise (généré/reconstruit à la demande)
│   ├── handoff_dataset.csv
│   └── handoff_dataset.json
├── scenarios/                  # générateurs de logs par scénario autorisé
│   ├── dummy_target.py         # cible jetable locale (127.0.0.1)
│   ├── baseline_traffic.py
│   ├── recon_scenario.py
│   └── auth_failure_scenario.py
├── core/
│   ├── schema.py                # schéma commun versionné (events + features)
│   ├── log_collector.py         # persistance CSV/JSON par run
│   ├── feature_extractor.py     # logs bruts -> vecteur de features
│   ├── dataset_builder.py       # export CSV/JSON compatible avec l'ancien format
│   ├── evidence.py              # validation et normalisation des journaux archivés
│   └── handoff.py               # rapports, ZIP, empreintes et piste d'audit
├── dashboard/                   # backend Flask + frontend (launch, historique, remise)
│   ├── app.py
│   ├── templates/               # opérations et espace de preuves
│   └── static/{css,js}
├── data/
│   ├── logs/                    # logs bruts par run (généré à l'exécution)
│   └── exports/                 # exports CSV/JSON par run (généré à l'exécution)
└── tests/
    ├── test_pipeline.py
    ├── test_dashboard.py
    └── test_evidence.py
```

## Le jeu de données de remise (Membre 1 → Membre 2)

`core/dataset_builder.py` valide les journaux archivés dans `data/logs/`,
calcule les agrégats à partir des observations exploitables et écrit une ligne
par run admissible dans `dataset/handoff_dataset.csv` / `.json` :

```
events_per_minute, unique_dest_ports, unique_dest_ips, failed_ratio,
timeout_ratio, avg_payload_size, avg_duration_ms, protocol_diversity,
inter_event_std_ms, off_hours_ratio, run_id, scenario, n_events
```

`scenario` est la clé de scénario enregistrée dans les événements. Les runs
illisibles, vides ou incomplets sont signalés dans `skipped`, avec la raison de
l'exclusion. Consulter `quality.json` dans le ZIP pour les anomalies détaillées
et leurs références dans les journaux d'origine.

Le choix du vocabulaire de classes de recommandation (ce que le modèle du
Membre 2 doit prédire à partir de ces features) appartient au Membre 2 :
ce n'est pas une décision que ce dépôt prend à sa place.

## Remise aux Membres 2/3 et à la Blue Team

- Schéma commun versionné : `core/schema.py` (`SCHEMA_VERSION`)
- Séparation ground truth / features : `core/feature_extractor.py` ne lit
  jamais le champ `label`
- Export par run : `GET /api/runs/<run_id>/export/csv` et `/export/json`,
  ou directement dans `data/exports/`
- Export consolidé pour le Membre 2 : `GET /api/dataset/export/csv` et
  `/export/json` (après `POST /api/dataset/rebuild`), ou directement dans
  `dataset/`
