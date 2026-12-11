# MA FORCE @ 2028 — plateforme de dons (Flask)

Application web responsive en français, reprenant l'identité visuelle MA FORCE (bleu marine, turquoise, cartes blanches, menu latéral) et intégrant les modules utiles du registre pour la gestion des dons à Uvira.

## Installation locale
Python 3.10+ recommandé.

```bash
python -m venv .venv
```
Windows :
```bash
.venv\Scripts\activate
```
Linux/macOS :
```bash
source .venv/bin/activate
```
Puis :
```bash
pip install -r requirements.txt
python app.py
```
Ouvre `http://127.0.0.1:5000`.

## Première connexion
Ouvre `/setup` pour créer le premier administrateur. Aucun utilisateur, bénéficiaire, famille, donateur ou don fictif n'est ajouté. Les communes initiales sont Kalundu, Mulongwe et Kavimvira (à confirmer auprès des autorités locales). Les quartiers sont à saisir manuellement.

## Comptes et permissions
- Inscription publique : Agent uniquement.
- Administrateur : crée des Agents, Coordinateurs et autres Administrateurs.
- Menu Utilisateurs : administrateur uniquement.
- Coordinateur : accès aux communes/quartiers, validations, rapports et historique.
- Agent : gestion des familles, bénéficiaires, donateurs et dons.
- Les routes vérifient les rôles côté serveur, pas seulement dans le menu.

## Modules
- Tableau de bord avec statistiques issues de la base.
- Familles et bénéficiaires, sans données fictives.
- Donateurs.
- Enregistrement de dons (argent ou dons en nature).
- Ajout de preuves de don (PDF/JPG/PNG/WEBP, limite 8 Mo).
- Référence automatique DON-AAAAMMJJ-XXXX.
- Validation ou rejet des dons.
- Rapports par catégorie et export CSV.
- Historique des opérations.
- Gestion des communes et saisie des quartiers.

## Déploiement pour partager un lien de démonstration
Le projet est prêt pour un hébergement Python compatible WSGI (Railway, Render ou serveur équivalent) :
1. Décompresse le ZIP et pousse le dossier dans un dépôt GitHub privé.
2. Crée un nouveau service Web depuis ce dépôt chez l'hébergeur.
3. Commande de démarrage : `gunicorn app:app` (le Procfile la fournit déjà).
4. Configure les variables `SECRET_KEY`, `DATABASE_PATH` et `UPLOAD_FOLDER`.
5. Attache un volume/disque persistant et place la base SQLite ainsi que le dossier `uploads` sur ce volume.
6. Déploie, puis ouvre `/setup` une seule fois pour créer le compte administrateur.
7. Partage l'URL HTTPS et crée un compte de test limité pour ton responsable.

IMPORTANT : je ne peux pas publier ce projet sur Internet ni créer moi-même un lien public depuis cette session. Le ZIP contient l'application prête à déployer ; l'URL de démonstration sera fournie par l'hébergeur après déploiement.

## Sécurité et limites avant données réelles
Ce prototype est une base de démonstration et doit être audité avant une utilisation réelle avec des données personnelles ou financières. Configure impérativement une clé secrète aléatoire, HTTPS, stockage persistant et sauvegardes. Restreins l'accès aux preuves, définis une politique de conservation, évite de collecter des informations sensibles non nécessaires et utilise des comptes de démonstration pour les évaluations. Le serveur de développement Flask n'est pas destiné à la production.

Le modèle actuel est centré sur les dons et l'aide sociale. Il ne contient aucun module de vote, profilage politique ou collecte de préférences électorales.
