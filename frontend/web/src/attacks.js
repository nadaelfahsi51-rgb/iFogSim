export const GROUPES = [
  "Disponibilité",
  "Confidentialité",
  "Intégrité",
  "Résilience",
  "Authentification et confiance",
];

export const METRIQUES = {
  donnees_lisibles: { label: "Données lisibles par l'espion", unit: "tuples", fmt: "int" },
  ecg_corrompus: { label: "Échantillons ECG corrompus", unit: "", fmt: "int" },
  alertes_fausses: { label: "Fausses alertes acceptées", unit: "", fmt: "int" },
  alertes_manquees: { label: "Alertes supprimées", unit: "", fmt: "int" },
  noeuds_compromis: { label: "Nœuds compromis", unit: "", fmt: "int" },
  acces_accordes: { label: "Accès non autorisés accordés", unit: "", fmt: "int" },
  acces_refuses: { label: "Accès non autorisés refusés", unit: "", fmt: "int" },
};

export const ATTAQUES = {
  ddos: {
    groupe: "Disponibilité",
    nom: "DDoS", icone: "💥", defense: "detection", defenseNom: "Détection par seuil + rate limiting",
    resume: "Plusieurs sources malveillantes envoient un grand volume de requêtes vers une passerelle Fog.",
    mesures: [],
    vecteur: { icone: "🤖", titre: "Botnet DDoS", cible: "service-0", type: "^FLOOD$" },
    phases: [
      { titre: "Attaque", texte: "5 capteurs FLOOD branchés sur service-0 envoient un tuple toutes les 1 ms.", code: "ajouterCapteur(\"attaquant-\" + a, \"FLOOD\", passerelle, 1)" },
      { titre: "Impact", texte: "La passerelle sature et retarde les tuples (latence explose).", code: "" },
      { titre: "Défense", texte: "Fenêtre glissante : au-delà de 60 tuples par source, la source est bannie.", code: "if (c > seuil) bannis.add(cle)" },
      { titre: "Résultat", texte: "Le flood est coupé. Coût : 2 MI par tuple inspecté.", code: "" },
    ],
  },
  mitm: {
    groupe: "Confidentialité",
    nom: "Man-in-the-Middle", icone: "🕵️", defense: "aesgcm", defenseNom: "TLS + AES-GCM + authentification",
    resume: "Un attaquant intercepte les communications entre un wearable et sa passerelle.",
    mesures: ["donnees_lisibles"],
    vecteur: { icone: "🕵️", titre: "Espion MITM", cible: "service-0", detail: "lit DONNEES et ALERTE", sortant: true, contre: ["aesgcm", "chiffrement", "tls"] },
    phases: [
      { titre: "Attaque", texte: "Le service-0 est espionné : chaque tuple DONNEES ou ALERTE est lu.", code: "if (ecoute && !chiffre()) lisibles++" },
      { titre: "Impact", texte: "Données médicales en clair.", code: "" },
      { titre: "Défense", texte: "Chiffrement applicatif : +30 % de calcul et +20 % d'octets.", code: "if (actif(\"aesgcm\")) { mi += CHIFFR_SURCOUT_MI }" },
      { titre: "Résultat", texte: "0 tuple lisible, au prix d'un surcoût sur la latence et l'énergie.", code: "" },
    ],
  },
  spoofing: {
    groupe: "Authentification et confiance",
    nom: "Spoofing", icone: "🎭", defense: "auth", defenseNom: "Authentification + identité unique",
    resume: "Un faux capteur se fait passer pour un wearable ECG légitime et injecte de fausses données.",
    mesures: [],
    vecteur: { icone: "🎭", titre: "Faux capteurs", cible: "wearables-0", type: "^(ECG|ECG_FAUX)$", detail: "se font passer pour des ECG", contre: ["auth"] },
    phases: [
      { titre: "Attaque", texte: "Des capteurs se font passer pour de vrais ECG toutes les 5 ms.", code: "ajouterCapteur(\"faux-\" + a, \"ECG\", wearables.get(a % n), 5)" },
      { titre: "Impact", texte: "Fausses données traitées comme légitimes.", code: "" },
      { titre: "Défense", texte: "Signature/vérification (+15 % calcul, +10 % octets).", code: "app.addAppEdge(\"ECG_FAUX\", \"collecte\", AUTH_VERIF_MI=200, ...)" },
      { titre: "Résultat", texte: "Les faux tuples sont rejetés tôt.", code: "" },
    ],
  },
  rejeu: {
    groupe: "Intégrité",
    nom: "Attaque par rejeu", icone: "🔁", defense: "nonce", defenseNom: "Timestamps + nonce + anti-rejeu",
    resume: "L'attaquant capture d'anciennes mesures ECG et les renvoie pour tromper le système.",
    mesures: ["rejeux_acceptes", "rejeux_detectes"],
    vecteur: { icone: "🔁", titre: "Rejoueur", cible: "wearable-0-0", type: "^REJEU$", detail: "rejoue des tuples capturés", contre: ["nonce"] },
    phases: [
      { titre: "Attaque", texte: "5 sources rejouent un tuple capturé toutes les 10 ms.", code: "ajouterCapteur(\"rejeu-\" + i, \"REJEU\", wearables.get(0), 10)" },
      { titre: "Impact", texte: "Les copies sont acceptées comme de vraies mesures.", code: "" },
      { titre: "Défense", texte: "Un identifiant unique (nonce) rejette les copies (+5 % de calcul).", code: "if (type == REJEU && actif(\"nonce\")) return bloquer(ev)" },
      { titre: "Résultat", texte: "Rejeux acceptés : 0.", code: "" },
    ],
  },
  compromis: {
    groupe: "Résilience",
    nom: "Compromission de passerelle", icone: "☠️", defense: "isolement", defenseNom: "Isolation + segmentation + bascule",
    resume: "Un attaquant compromet une passerelle et perturbe les données. Il tente de se propager.",
    mesures: ["noeuds_compromis"],
    vecteur: { icone: "☠️", titre: "Intrus", cible: "last-service", detail: "perd 50 % des tuples", contre: ["isolement"] },
    phases: [
      { titre: "Attaque", texte: "La dernière passerelle est contrôlée et abandonne des tuples.", code: "if (s == nbServices-1 && actif(\"compromis\")) passerelle.probPerte = 0.5" },
      { titre: "Impact", texte: "Un tuple sur deux est rejeté.", code: "if (probPerte > 0 && hasard < probPerte) { tuplesPerdus++; rejeter(ev); }" },
      { titre: "Défense", texte: "Les wearables basculent vers une passerelle saine.", code: "parent = passerelles.get(0); parent.tauxLegitime += ..." },
      { titre: "Résultat", texte: "Plus aucun tuple ne transite par le nœud compromis.", code: "" },
    ],
  },
  acces: {
    groupe: "Authentification et confiance",
    nom: "Accès non autorisé", icone: "🔓", defense: "rbac", defenseNom: "RBAC + contrôle d'accès",
    resume: "Un utilisateur ou un service sans permission tente d'accéder aux dossiers médicaux.",
    mesures: ["acces_accordes", "acces_refuses"],
    vecteur: { icone: "🥷", titre: "Intrus", cible: "hopital", type: "^ACCES$", detail: "interroge les dossiers", contre: ["rbac"] },
    phases: [
      { titre: "Attaque", texte: "5 clients intrus envoient une requête toutes les 20 ms.", code: "ajouterCapteur(\"intrus-\" + i, \"ACCES\", hopital, 20)" },
      { titre: "Impact", texte: "Les dossiers médicaux sont lisibles par n'importe qui.", code: "if (type == ACCES && !actif(\"rbac\")) accesAccordes++" },
      { titre: "Défense", texte: "Contrôle d'accès par rôle (+3 % de calcul).", code: "if (type == ACCES && actif(\"rbac\")) return bloquer(ev)" },
      { titre: "Résultat", texte: "Accès accordés : 0.", code: "" },
    ],
  },
  falsification_ecg: {
    groupe: "Intégrité",
    nom: "Falsification ECG", icone: "✂️", defense: "hmac", defenseNom: "HMAC / signature",
    resume: "5 % des échantillons ECG sont modifiés en transit.",
    mesures: ["ecg_corrompus", "falsifications_detectees"],
    vecteur: { icone: "✂️", titre: "Falsificateur ECG", cible: "wearables", detail: "modifie 5 % des échantillons", contre: ["hmac"] },
    phases: [
      { titre: "Attaque", texte: "Un attaquant modifie 5 % des échantillons ECG.", code: "if (niveau == 3 && type == ECG && hasard < prob) ecgCorrompus++" },
      { titre: "Impact", texte: "L'analyse travaille sur des mesures fausses.", code: "" },
      { titre: "Défense", texte: "Chaque tuple est signé. Toute modification est détectée (+15 % de calcul).", code: "if (actif(\"hmac\")) { falsifDetectees++; return bloquer(ev); }" },
      { titre: "Résultat", texte: "Échantillons corrompus : 0.", code: "" },
    ],
  },
  falsification_alerte: {
    groupe: "Intégrité",
    nom: "Falsification d'alertes", icone: "🚨", defense: "hmac", defenseNom: "HMAC / signature",
    resume: "10 % des alertes sont modifiées : fausses alertes ou alertes supprimées.",
    mesures: ["alertes_fausses", "alertes_manquees", "falsifications_detectees"],
    vecteur: { icone: "✂️", titre: "Falsificateur d'alertes", cible: "wearables", detail: "modifie 10 % des alertes", contre: ["hmac"] },
    phases: [
      { titre: "Attaque", texte: "10 % des alertes sont modifiées : fausse alerte ou alerte supprimée.", code: "if (niveau == 3 && type == ALERTE && hasard < prob) ..." },
      { titre: "Impact", texte: "Une alerte cardiaque manquée peut être grave.", code: "" },
      { titre: "Défense", texte: "Les alertes sont signées par analyse_ecg et vérifiées par le wearable.", code: "if (actif(\"hmac\")) { falsifDetectees++; return bloquer(ev); }" },
      { titre: "Résultat", texte: "Aucune fausse alerte acceptée.", code: "" },
    ],
  },
};

export const EXTRAS = {
  chiffrement: { nom: "Chiffrement", info: "+30 % calcul, +20 % octets par tuple" },
  confiance: { nom: "Placement de confiance", info: "analyse_ecg déplacée vers l'hôpital" },
};

export const CIBLES = {
  "service-0": "service-0",
  "last-service": "dernier service",
  services: "tous les services",
  hopital: "hôpital",
  cloud: "cloud",
  wearables: "tous les wearables",
  "wearables-0": "wearables du service-0",
  "wearable-0-0": "wearable-0-0",
};

export const PROTECTIONS = {
  detection:         { icone: "🛡", nom: "Détection par seuil", desc: "Bannit toute source qui dépasse 60 tuples par fenêtre de 200 ms.", cout: "2 MI par tuple inspecté", cible: "services" },
  aesgcm:            { icone: "🔒", nom: "AES-GCM", desc: "Chiffrement applicatif : les données interceptées sont illisibles.", cout: "+30 % calcul, +20 % octets", cible: "liens" },
  auth:              { icone: "🔑", nom: "Authentification", desc: "Rejette les tuples non authentifiés.", cout: "+15 % calcul, +10 % octets", cible: "wearables" },
  nonce:             { icone: "🧾", nom: "Nonce / timestamp", desc: "Rejette un tuple déjà vu (rejeu).", cout: "+5 % calcul", cible: "wearables" },
  isolement:         { icone: "🚧", nom: "Isolement + bascule", desc: "Isole le nœud compromis et rattache ses wearables à un service sain.", cout: "charge en plus sur le service sain", cible: "last-service" },
  rbac:              { icone: "👮", nom: "RBAC", desc: "Contrôle d'accès par rôle à l'entrée de l'hôpital.", cout: "+3 % calcul", cible: "hopital" },
  hmac:              { icone: "🔏", nom: "HMAC / signature", desc: "Détecte toute modification d'un tuple.", cout: "+15 % calcul, +10 % octets", cible: "wearables" },
};