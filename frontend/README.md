# FogSec Demo (jour J)

Interface React + backend Node qui lance la VRAIE simulation `ScenarioBase` (iFogSim),
affiche la topologie, compare sans/avec protection, et montre le terminal en direct.
`resultats.csv` est supprime automatiquement avant chaque execution (et au demarrage du serveur).

## Installation (une fois)
    cd server && npm install
    cd ../web && npm install

## Configuration
Edite `server/config.json` : `javaCwd` (dossier du projet qui contient `bin/` et `lib/`),
`classpath`, `mainClass`. Le classpath utilise le separateur de ta plateforme (`;` Windows).

## Lancement
    # terminal 1
    cd server && npm start
    # terminal 2
    cd web && npm run dev      # puis ouvrir http://localhost:5173

## Repetition sans Java (valeurs illustratives, badge orange visible)
    cd server && npm run mock   # sous PowerShell : $env:MOCK=1; npm start

## Utilisation
Choisir une ou plusieurs attaques -> "Sans protection", "Avec protection" ou "Comparer".
Le premier lancement execute aussi un scenario de reference (base).
