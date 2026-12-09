// Catalogue des attaques : modes passes a ScenarioBase + explications techniques par phase.
// phases : [attaque, impact, defense, resultat]
export const ATTAQUES = {
  ddos: {
    nom: "DDoS", icone: "💥", defense: "detection", defenseNom: "Détection par seuil",
    resume: "5 capteurs malveillants inondent la passerelle service-0 (1 tuple / ms).",
    phases: [
      { titre: "Attaque : flood de tuples", texte: "5 capteurs FLOOD branchés sur service-0 envoient un tuple de 20 000 MI toutes les 1 ms vers analyse_ecg.", code: "ajouterCapteur(\"attaquant-\" + a, \"FLOOD\", passerelle, ddosIntervalMs=1)" },
      { titre: "Impact : saturation", texte: "La passerelle reçoit bien plus que 2× son trafic légitime : le modèle de saturation retarde les tuples (jusqu'à 2 s), la latence de la boucle ECG→alarme explose.", code: "if (n > capacite) { retard = min(retardMaxMs, (n-capacite)/capacite * fenetre); send(..., retard, TUPLE_ARRIVAL) }" },
      { titre: "Défense : détection par seuil", texte: "Fenêtre glissante de 200 ms : au-delà de 60 tuples par source, la source est bannie et ses tuples rejetés (ACK sans traitement).", code: "if (c > seuil) { bannis.add(cle); tuplesBloques++; rejeter(ev); }" },
      { titre: "Résultat", texte: "Le flood est coupé après quelques dizaines de tuples. Coût : 2 MI par tuple inspecté, ajouté à l'énergie.", code: "energieDetection = tuplesInspectes * detectionMI / mips * 1000 * (busy - idle)" },
    ],
  },
  compromis: {
    nom: "Nœud compromis", icone: "☠️", defense: "isolement", defenseNom: "Isolement + bascule",
    resume: "La dernière passerelle est compromise et perd 50 % des tuples.",
    phases: [
      { titre: "Attaque : passerelle compromise", texte: "La dernière passerelle service-N est contrôlée par l'attaquant : elle abandonne silencieusement des tuples.", code: "if (s == nbServices-1 && actif(\"compromis\")) passerelle.probPerte = 0.5" },
      { titre: "Impact : perte de données", texte: "Un tuple sur deux est rejeté : des mesures ECG n'atteignent jamais l'analyse, donc des alarmes sont perdues.", code: "if (probPerte > 0 && hasard.nextDouble() < probPerte) { tuplesPerdus++; rejeter(ev); }" },
      { titre: "Défense : isolement", texte: "Les wearables de la passerelle compromise basculent vers la passerelle 0, saine. Sa capacité attendue est relevée en conséquence.", code: "parent = passerelles.get(0); parent.tauxLegitime += 0.9 * 1000 / ecgIntervalMs" },
      { titre: "Résultat", texte: "Plus aucun tuple ne transite par le nœud compromis : tuples perdus = 0.", code: "" },
    ],
  },
  spoofing: {
    nom: "Spoofing", icone: "🎭", defense: "auth", defenseNom: "Authentification",
    resume: "5 faux capteurs ECG injectent de fausses mesures sur des wearables.",
    phases: [
      { titre: "Attaque : faux capteurs ECG", texte: "Des capteurs se font passer pour de vrais ECG (toutes les 5 ms) : leurs fausses données sont traitées comme légitimes et peuvent déclencher de fausses alarmes.", code: "ajouterCapteur(\"faux-\" + a, \"ECG\", wearables.get(a % n), fauxIntervalMs=5)" },
      { titre: "Impact : données non fiables", texte: "Trafic ECG supplémentaire accepté sans contrôle : charge en plus et intégrité du dossier patient compromise.", code: "" },
      { titre: "Défense : authentification", texte: "Chaque tuple est signé/vérifié (+15 % calcul, +10 % octets). Un tuple non authentifié est rejeté pour 200 MI.", code: "app.addAppEdge(\"ECG_FAUX\", \"collecte\", AUTH_VERIF_MI=200, ...)" },
      { titre: "Résultat", texte: "Les faux tuples sont rejetés tôt. Le surcoût d'authentification apparaît sur la latence et l'énergie des tuples légitimes.", code: "fMi += AUTH_SURCOUT_MI; fOct += AUTH_SURCOUT_OCTETS" },
    ],
  },
  lien: {
    nom: "Lien dégradé", icone: "📡", defense: "secours", defenseNom: "Lien de secours",
    resume: "Le lien wearable→passerelle du service 0 passe de 2 ms à 50 ms.",
    phases: [
      { titre: "Attaque : brouillage du lien", texte: "Le lien des wearables du service 0 est dégradé (brouillage / interception) : latence 2 ms → 50 ms.", code: "if (s == 0 && actif(\"lien\")) latLien = latenceLienAttaque = 50" },
      { titre: "Impact : latence", texte: "Chaque aller-retour de la boucle ECG→alarme paie la latence du lien : la latence moyenne augmente.", code: "" },
      { titre: "Défense : lien de secours", texte: "Un second chemin limite la dégradation à 10 ms.", code: "if (actif(\"lien\") && actif(\"secours\")) latLien = latenceLienSecours = 10" },
      { titre: "Résultat", texte: "La latence retombe, proche de la référence.", code: "" },
    ],
  },
  epuisement: {
    nom: "Épuisement batterie", icone: "🔋", defense: "limitation", defenseNom: "Limitation (rate limiting)",
    resume: "Un wearable est inondé de requêtes (toutes les 2 ms) pour vider sa batterie.",
    phases: [
      { titre: "Attaque : flood sur un wearable", texte: "5 sources FLOODW ciblent wearable-0-0 : chaque requête consomme 3000 MI sur un nœud de 1000 MIPS.", code: "ajouterCapteur(\"epuiseur-\" + a, \"FLOODW\", wearables.get(0), epuisementIntervalMs=2)" },
      { titre: "Impact : énergie et saturation", texte: "Le wearable est saturé et consomme plus d'énergie : sa batterie se vide.", code: "" },
      { titre: "Défense : limitation", texte: "Le wearable applique la détection par seuil et bannit la source qui l'inonde.", code: "if (actif(\"limitation\")) wearable.detection = true" },
      { titre: "Résultat", texte: "Les requêtes sont bloquées, la consommation redescend.", code: "" },
    ],
  },
};

export const EXTRAS = {
  chiffrement: { nom: "Chiffrement", info: "+30 % calcul, +20 % octets par tuple" },
  confiance: { nom: "Placement de confiance", info: "analyse_ecg déplacée vers l'hôpital" },
};
