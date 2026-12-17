# SCA PASS — MVP V1

Application web fonctionnelle pour gérer participants, formations, sessions, inscriptions, PASS QR et check-in.

## Démarrage

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --host 0.0.0.0 --port 8000
```

Puis ouvrir `http://127.0.0.1:8000`.

Compte initial :
- Email : `admin@sca.local`
- Mot de passe : `ChangeMe123!`

**À changer avant tout usage réel.**

## Parcours MVP
1. Créer une formation.
2. Créer une session.
3. Créer un participant.
4. Créer son inscription.
5. Valider l'inscription → PASS + QR générés.
6. Ouvrir « Inscriptions » → « Voir PASS ».
7. Aller à « Check-in », sélectionner la session et saisir/scanner le token QR.
8. Confirmer la présence.
9. Consulter « Présences » et le Dashboard.

## Note technique
Le prototype est volontairement autonome et utilise SQLite pour permettre un démarrage immédiat sans serveur PostgreSQL. L'architecture API et les modèles sont conçus pour migrer vers PostgreSQL en production.
