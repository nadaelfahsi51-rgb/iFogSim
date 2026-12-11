// Catalogue des attaques : modes passes a ScenarioBase + explications techniques par phase.
// phases : [attaque, impact, defense, resultat]
//
// Champs optionnels :
//   groupe   : propriete de securite (titre de section dans la colonne de gauche)
//   inclus   : modes ajoutes dans LES DEUX simulations (ex: la detection fixe pour montrer ses limites)
//   options  : defenses alternatives [{mode, nom}] (la 1re = defense par defaut)
//   mesures  : metriques specifiques affichees dans les tuiles supplementaires

export const GROUPES = [
  "Disponibilité",
  "Confidentialité",
  "Intégrité",
  "Résilience",
  "Authentification et confiance",
  "Qualité de détection",
];

// Metriques specifiques (hors latence / energie / bloques / perdus qui ont leurs tuiles fixes)
export const METRIQUES = {
  latence_archivage_ms: { label: "Délai d'archivage", unit: "ms", fmt: "dec" },
  cout_cloud: { label: "Coût cloud", unit: "", fmt: "dec" },
  usage_reseau: { label: "Usage réseau", unit: "", fmt: "dec" },
  noeuds_compromis: { label: "Nœuds compromis", unit: "", fmt: "int" },
  donnees_lisibles: { label: "Données lisibles par l'espion", unit: "tuples", fmt: "int" },
  paquets_ecoutes: { label: "Paquets radio écoutés", unit: "", fmt: "int" },
  ecg_corrompus: { label: "Échantillons ECG corrompus", unit: "", fmt: "int" },
  alertes_fausses: { label: "Fausses alertes acceptées", unit: "", fmt: "int" },
  alertes_manquees: { label: "Alertes supprimées", unit: "", fmt: "int" },
  falsifications_detectees: { label: "Falsifications détectées", unit: "", fmt: "int" },
  rejeux_acceptes: { label: "Rejeux acceptés", unit: "", fmt: "int" },
  rejeux_detectes: { label: "Rejeux détectés", unit: "", fmt: "int" },
  resultats_faux: { label: "Résultats faux acceptés", unit: "", fmt: "int" },
  byzantins_detectes: { label: "Résultats faux détectés", unit: "", fmt: "int" },
  noeuds_exclus: { label: "Nœuds exclus (confiance)", unit: "", fmt: "int" },
  sybil_acceptes: { label: "Fausses identités acceptées", unit: "", fmt: "int" },
  sybil_bloques: { label: "Fausses identités bloquées", unit: "", fmt: "int" },
  acces_accordes: { label: "Accès non autorisés accordés", unit: "", fmt: "int" },
  acces_refuses: { label: "Accès non autorisés refusés", unit: "", fmt: "int" },
  fpr: { label: "Faux positifs (FPR)", unit: "", fmt: "pct" },
};

export const ATTAQUES = {
  // =====================================================================
  // DISPONIBILITÉ
  // =====================================================================
  ddos: {
    groupe: "Disponibilité",
    nom: "DDoS", icone: "💥", defense: "detection", defenseNom: "Détection par seuil",
    resume: "5 capteurs malveillants inondent la passerelle service-0 (1 tuple / ms).",
    mesures: [],
    vecteur: { icone: "🤖", titre: "Botnet DDoS", cible: "service-0", type: "^FLOOD$" },
    phases: [
      { titre: "Attaque : flood de tuples", texte: "5 capteurs FLOOD branchés sur service-0 envoient un tuple de 20 000 MI toutes les 1 ms vers analyse_ecg.", code: "ajouterCapteur(\"attaquant-\" + a, \"FLOOD\", passerelle, ddosIntervalMs=1)" },
      { titre: "Impact : saturation", texte: "La passerelle reçoit bien plus que 2× son trafic légitime : le modèle de saturation retarde les tuples (jusqu'à 2 s), la latence de la boucle ECG→alarme explose.", code: "if (n > capacite) { retard = min(retardMaxMs, (n-capacite)/capacite * fenetre); send(..., retard, TUPLE_ARRIVAL) }" },
      { titre: "Défense : détection par seuil", texte: "Fenêtre glissante de 200 ms : au-delà de 60 tuples par source, la source est bannie et ses tuples rejetés (ACK sans traitement).", code: "if (c > seuil) { bannis.add(cle); tuplesBloques++; rejeter(ev); }" },
      { titre: "Résultat", texte: "Le flood est coupé après quelques dizaines de tuples. Coût : 2 MI par tuple inspecté, ajouté à l'énergie.", code: "energieDetection = tuplesInspectes * detectionMI / mips * 1000 * (busy - idle)" },
    ],
  },
  ddos_bas: {
    groupe: "Disponibilité",
    nom: "DDoS sous le seuil", icone: "💧", defense: "seuil_agrege", defenseNom: "Seuil agrégé",
    inclus: ["detection"],
    resume: "5 flux de 50 tuples / 200 ms : chacun sous le seuil, énormes ensemble.",
    mesures: [],
    vecteur: { icone: "🤖", titre: "Botnet discret", cible: "service-0", type: "^FLOOD_\\d+$" },
    phases: [
      { titre: "Attaque : flux sous le seuil", texte: "5 flux, chacun avec son propre type de tuple (FLOOD_0…FLOOD_4), envoient un tuple toutes les 4 ms : 50 tuples par fenêtre de 200 ms, donc sous le seuil individuel de 60. La détection par seuil est active dans les deux simulations.", code: "ajouterCapteur(\"attaquant-bas-\" + i, \"FLOOD_\" + i, service, ddosBasIntervalMs=4)" },
      { titre: "Impact : angle mort de la détection", texte: "La détection individuelle ne voit aucun flux suspect, mais les 250 tuples cumulés de 20 000 MI saturent service-0 : la latence monte sans qu'aucune alerte ne se déclenche.", code: "if (c > seuil) // jamais vrai : c = 50 < 60" },
      { titre: "Défense : seuil agrégé", texte: "On additionne tous les types de tuples entrants et on compare le total à 1,5× le débit légitime attendu. Les sources inconnues sont alors bannies.", code: "if (total > margeAgrege*tauxLegitime*fenetre && !SRC_LEGITIMES.contains(src)) bannisAgr.add(src)" },
      { titre: "Résultat", texte: "Les 5 flux sont bannis en quelques dizaines de tuples : la latence retombe près de la référence et les tuples bloqués apparaissent.", code: "" },
    ],
  },
  low_slow: {
    groupe: "Disponibilité",
    nom: "Low and Slow", icone: "🐌", defense: "seuil_long", defenseNom: "Seuil sur fenêtre longue",
    inclus: ["detection", "seuil_agrege"],
    resume: "Un flux discret et constant, sous tous les seuils à fenêtre courte.",
    mesures: [],
    vecteur: { icone: "🐌", titre: "Flux lent", cible: "service-0", type: "^FLOOD_LS$" },
    phases: [
      { titre: "Attaque : flux lent et discret", texte: "Un seul type de tuple FLOOD_LS, ~55 tuples par fenêtre de 200 ms : sous le seuil individuel (60) et sous le seuil agrégé. Les deux détections sont actives dans les deux simulations.", code: "ajouterCapteur(\"lowslow-\" + i, \"FLOOD_LS\", service, lowSlowIntervalMs * nbAttaquants)" },
      { titre: "Impact : charge sans alerte", texte: "Aucune défense à fenêtre courte ne bloque quoi que ce soit. Le flux reste sous la capacité du nœud : l'effet sur la latence est faible, mais la charge et l'énergie augmentent sans qu'on s'en aperçoive.", code: "" },
      { titre: "Défense : fenêtre longue", texte: "On cumule le trafic sur 1 s : au-delà de 120 tuples d'un type inconnu, la source est bannie.", code: "if (compteursLong.merge(src,1,Integer::sum) > seuilLong) bannisLong.add(src)" },
      { titre: "Résultat", texte: "Le flux lent est repéré après environ 0,4 s. Résultat à lire dans les tuples bloqués et l'énergie plutôt que dans la latence.", code: "" },
    ],
  },
  lien: {
    groupe: "Disponibilité",
    nom: "Lien dégradé", icone: "📡", defense: "secours", defenseNom: "Lien de secours",
    resume: "Le lien wearable→passerelle du service 0 passe de 2 ms à 50 ms.",
    mesures: [],
    vecteur: { icone: "📡", titre: "Brouilleur radio", cible: "wearables-0", detail: "lien 2 ms → 50 ms", contre: ["secours"] },
    phases: [
      { titre: "Attaque : brouillage du lien", texte: "Le lien des wearables du service 0 est dégradé (brouillage / interception) : latence 2 ms → 50 ms.", code: "if (s == 0 && actif(\"lien\")) latLien = latenceLienAttaque = 50" },
      { titre: "Impact : latence", texte: "Chaque aller-retour de la boucle ECG→alarme paie la latence du lien : la latence moyenne augmente.", code: "" },
      { titre: "Défense : lien de secours", texte: "Un second chemin limite la dégradation à 10 ms.", code: "if (actif(\"lien\") && actif(\"secours\")) latLien = latenceLienSecours = 10" },
      { titre: "Résultat", texte: "La latence retombe, proche de la référence.", code: "" },
    ],
  },
  epuisement: {
    groupe: "Disponibilité",
    nom: "Épuisement batterie", icone: "🔋", defense: "limitation", defenseNom: "Limitation (rate limiting)",
    resume: "Un wearable est inondé de requêtes (toutes les 2 ms) pour vider sa batterie.",
    mesures: [],
    vecteur: { icone: "🔋", titre: "Vampire batterie", cible: "wearable-0-0", type: "^FLOODW$" },
    phases: [
      { titre: "Attaque : flood sur un wearable", texte: "5 sources FLOODW ciblent wearable-0-0 : chaque requête consomme 3000 MI sur un nœud de 1000 MIPS.", code: "ajouterCapteur(\"epuiseur-\" + a, \"FLOODW\", wearables.get(0), epuisementIntervalMs=2)" },
      { titre: "Impact : énergie et saturation", texte: "Le wearable est saturé et consomme plus d'énergie : sa batterie se vide.", code: "" },
      { titre: "Défense : limitation", texte: "Le wearable applique la détection par seuil et bannit la source qui l'inonde.", code: "if (actif(\"limitation\")) wearable.detection = true" },
      { titre: "Résultat", texte: "Les requêtes sont bloquées, la consommation redescend.", code: "" },
    ],
  },
  sat_cloud: {
    groupe: "Disponibilité",
    nom: "Saturation du Cloud", icone: "☁️", defense: "archivage_local", defenseNom: "Archivage et analyse en local",
    resume: "5 sources inondent l'API du cloud : analyse et archivage ralentissent.",
    mesures: ["latence_archivage_ms", "cout_cloud"],
    vecteur: { icone: "🌩️", titre: "Flood du cloud", cible: "cloud", type: "^FLOODC$" },
    phases: [
      { titre: "Attaque : flood du cloud", texte: "5 sources FLOODC envoient chaque milliseconde une requête de 5 000 MI vers le module api_cloud, placé sur le cloud.", code: "ajouterCapteur(\"flood-cloud-\" + i, \"FLOODC\", hopital, floodCloudIntervalMs=1)" },
      { titre: "Impact : cloud saturé", texte: "Le cloud sature : tout ce qui y tourne est retardé (archivage des dossiers, et analyse_ecg si le placement l'a remontée au cloud). Le délai d'archivage et la latence de la boucle ECG augmentent.", code: "cloud.tauxLegitime = debit RESULTAT legitime (modele de saturation)" },
      { titre: "Défense : traitement local Fog", texte: "stockage_dossier et analyse_ecg sont placés sur l'hôpital, hors de portée de la saturation du cloud.", code: "if (actif(\"archivage_local\")) { mapping.add(\"stockage_dossier\",\"hopital\"); mapping.add(\"analyse_ecg\",\"hopital\"); }" },
      { titre: "Résultat", texte: "Le délai d'archivage et la latence ne dépendent plus du cloud (compare les tuiles « Délai d'archivage » et « Latence »).", code: "" },
    ],
  },

  // =====================================================================
  // CONFIDENTIALITÉ
  // =====================================================================
  mitm: {
    groupe: "Confidentialité",
    nom: "MITM", icone: "🕵️", defense: "aesgcm", defenseNom: "AES-GCM",
    resume: "Un nœud espionné lit les données qui le traversent.",
    mesures: ["donnees_lisibles"],
    vecteur: { icone: "🕵️", titre: "Espion MITM", cible: "service-0", detail: "lit DONNEES et ALERTE", sortant: true, contre: ["aesgcm", "chiffrement", "tls"] },
    phases: [
      { titre: "Attaque : nœud espionné", texte: "Le service-0 est espionné : chaque tuple DONNEES ou ALERTE qui le traverse est lu par l'attaquant.", code: "if (ecoute && !chiffre() && (type == DONNEES || type == ALERTE)) lisibles++" },
      { titre: "Impact : données exposées", texte: "Des données médicales circulent en clair : la tuile « Données lisibles » compte les tuples interceptés.", code: "" },
      { titre: "Défense : AES-GCM", texte: "Chiffrement applicatif : +30 % de calcul et +20 % d'octets par tuple. Les données interceptées sont illisibles.", code: "if (actif(\"aesgcm\")) { mi += CHIFFR_SURCOUT_MI; octets += CHIFFR_SURCOUT_OCTETS }" },
      { titre: "Résultat", texte: "0 tuple lisible, au prix d'un surcoût visible sur la latence et l'énergie : c'est le compromis sécurité / performance.", code: "" },
    ],
  },
  ecoute: {
    groupe: "Confidentialité",
    nom: "Écoute réseau", icone: "👂", defense: "tls", defenseNom: "Chiffrement de liaison (TLS)",
    resume: "Sniffing du lien radio entre les wearables et leur passerelle.",
    mesures: ["paquets_ecoutes"],
    vecteur: { icone: "👂", titre: "Sniffer radio", cible: "wearables-0", detail: "capte les paquets radio", sortant: true, contre: ["tls", "aesgcm", "chiffrement"] },
    phases: [
      { titre: "Attaque : sniffer radio", texte: "Un sniffer capture les paquets ECG et ALERTE sur les liens radio des wearables du service-0.", code: "if (ecouteRadio && !chiffre() && (type == ECG || type == ALERTE)) paquetsEcoutes++" },
      { titre: "Impact : mesures capturées", texte: "Les mesures cardiaques des patients sont captées en clair, sans que personne ne le voie.", code: "" },
      { titre: "Défense : chiffrement de liaison", texte: "TLS protège le canal : +15 % de calcul et +15 % d'octets par tuple, moins que le chiffrement applicatif.", code: "if (actif(\"tls\")) { mi += TLS_SURCOUT_MI; octets += TLS_SURCOUT_OCTETS }" },
      { titre: "Résultat", texte: "Plus aucun paquet exploitable, pour un surcoût plus faible qu'AES-GCM.", code: "" },
    ],
  },

  // =====================================================================
  // INTÉGRITÉ
  // =====================================================================
  spoofing: {
    groupe: "Intégrité",
    nom: "Spoofing", icone: "🎭", defense: "auth", defenseNom: "Authentification",
    resume: "5 faux capteurs ECG injectent de fausses mesures sur des wearables.",
    mesures: [],
    vecteur: { icone: "🎭", titre: "Faux capteurs", cible: "wearables-0", type: "^(ECG|ECG_FAUX)$", detail: "se font passer pour des ECG", contre: ["auth"] },
    phases: [
      { titre: "Attaque : faux capteurs ECG", texte: "Des capteurs se font passer pour de vrais ECG (toutes les 5 ms) : leurs fausses données sont traitées comme légitimes et peuvent déclencher de fausses alarmes.", code: "ajouterCapteur(\"faux-\" + a, \"ECG\", wearables.get(a % n), fauxIntervalMs=5)" },
      { titre: "Impact : données non fiables", texte: "Trafic ECG supplémentaire accepté sans contrôle : charge en plus et intégrité du dossier patient compromise.", code: "" },
      { titre: "Défense : authentification", texte: "Chaque tuple est signé/vérifié (+15 % calcul, +10 % octets). Un tuple non authentifié est rejeté pour 200 MI.", code: "app.addAppEdge(\"ECG_FAUX\", \"collecte\", AUTH_VERIF_MI=200, ...)" },
      { titre: "Résultat", texte: "Les faux tuples sont rejetés tôt. Le surcoût d'authentification apparaît sur la latence et l'énergie des tuples légitimes.", code: "fMi += AUTH_SURCOUT_MI; fOct += AUTH_SURCOUT_OCTETS" },
    ],
  },
  falsification_ecg: {
    groupe: "Intégrité",
    nom: "Falsification ECG", icone: "✂️", defense: "hmac", defenseNom: "HMAC / signature",
    resume: "5 % des échantillons ECG sont modifiés en transit.",
    mesures: ["ecg_corrompus", "falsifications_detectees"],
    vecteur: { icone: "✂️", titre: "Falsificateur ECG", cible: "wearables", detail: "modifie 5 % des échantillons", contre: ["hmac"] },
    phases: [
      { titre: "Attaque : échantillons modifiés", texte: "Un attaquant modifie 5 % des échantillons ECG entre le capteur et le wearable.", code: "if (niveau == 3 && type == ECG && hasardF < probFalsificationEcg) ecgCorrompus++" },
      { titre: "Impact : analyse faussée", texte: "L'analyse travaille sur des mesures fausses : risque de mauvais diagnostic, sans aucun signe visible.", code: "" },
      { titre: "Défense : HMAC", texte: "Chaque tuple est signé : toute modification est détectée et le tuple rejeté (+15 % de calcul, +10 % d'octets).", code: "if (actif(\"hmac\")) { falsifDetectees++; return bloquer(ev); }" },
      { titre: "Résultat", texte: "Échantillons corrompus : 0. Falsifications détectées : > 0. Le prix : calcul et énergie en plus.", code: "" },
    ],
  },
  falsification: {
    groupe: "Intégrité",
    nom: "Falsification d'alertes", icone: "🚨", defense: "hmac", defenseNom: "HMAC / signature",
    resume: "10 % des alertes sont modifiées : fausses alertes ou alertes supprimées.",
    mesures: ["alertes_fausses", "alertes_manquees", "falsifications_detectees"],
    vecteur: { icone: "✂️", titre: "Falsificateur d'alertes", cible: "wearables", detail: "modifie 10 % des alertes", contre: ["hmac"] },
    phases: [
      { titre: "Attaque : alertes altérées", texte: "Sur le dernier saut vers le wearable, 10 % des alertes sont modifiées : une moitié devient une fausse alerte, l'autre disparaît.", code: "if (niveau == 3 && type == ALERTE && hasardF < probFalsification) ..." },
      { titre: "Impact : alerte fausse ou manquée", texte: "Une alerte cardiaque manquée peut être grave ; une fausse alerte fatigue le personnel.", code: "" },
      { titre: "Défense : HMAC", texte: "Les alertes sont signées par analyse_ecg et vérifiées par le wearable : une alerte modifiée est détectée et rejetée.", code: "if (actif(\"hmac\")) { falsifDetectees++; return bloquer(ev); }" },
      { titre: "Résultat", texte: "Aucune fausse alerte ni alerte supprimée n'est acceptée sans être détectée.", code: "" },
    ],
  },
  rejeu: {
    groupe: "Intégrité",
    nom: "Rejeu", icone: "🔁", defense: "nonce", defenseNom: "Timestamp / nonce",
    resume: "Des tuples capturés sont renvoyés pour polluer le système.",
    mesures: ["rejeux_acceptes", "rejeux_detectes"],
    vecteur: { icone: "🔁", titre: "Rejoueur", cible: "wearable-0-0", type: "^REJEU$", detail: "rejoue des tuples capturés", contre: ["nonce"] },
    phases: [
      { titre: "Attaque : tuples rejoués", texte: "5 sources rejouent un tuple capturé toutes les 10 ms vers le wearable-0-0.", code: "ajouterCapteur(\"rejeu-\" + i, \"REJEU\", wearables.get(0), rejeuIntervalMs=10)" },
      { titre: "Impact : copies acceptées", texte: "Les copies sont acceptées comme de vraies mesures et consomment du calcul sur un nœud de 1 000 MIPS.", code: "" },
      { titre: "Défense : nonce / timestamp", texte: "Un identifiant à usage unique par tuple permet de reconnaître et rejeter les copies (+5 % de calcul).", code: "if (type == REJEU && actif(\"nonce\")) { rejeuxDetectes++; return bloquer(ev); }" },
      { titre: "Résultat", texte: "Rejeux acceptés : 0 ; rejeux détectés : tous.", code: "" },
    ],
  },
  byzantine: {
    groupe: "Intégrité",
    nom: "Comportement byzantin", icone: "🧟", defense: "validation", defenseNom: "Validation des résultats",
    options: [
      { mode: "validation", nom: "Validation des résultats" },
      { mode: "gestion_confiance", nom: "Gestion de confiance" },
    ],
    resume: "Un service renvoie des résultats d'analyse faux par intermittence.",
    mesures: ["resultats_faux", "byzantins_detectes", "noeuds_exclus"],
    vecteur: { icone: "🧟", titre: "Service byzantin", cible: "last-service", detail: "30 % de résultats faux", contre: ["validation", "gestion_confiance"] },
    phases: [
      { titre: "Attaque : résultats faux", texte: "Le dernier service renvoie 30 % de résultats d'analyse faux, par intermittence : il n'est ni en panne ni évident à repérer.", code: "if (parentByzantin && type == ALERTE && hasardB < probByzantin) resultatsFaux++" },
      { titre: "Impact : alertes erronées", texte: "Des alertes erronées parviennent aux wearables des patients rattachés à ce service.", code: "" },
      { titre: "Défense : validation ou confiance", texte: "Validation : calcul redondant (+25 % de calcul d'analyse), tout résultat faux est détecté. Gestion de confiance : après 3 erreurs, le nœud est exclu (coût quasi nul, mais quelques erreurs passent).", code: "if (++erreursParent >= seuilConfiance) parentExclu = true" },
      { titre: "Résultat", texte: "Validation : 0 résultat faux accepté, mais plus de calcul. Confiance : peu d'erreurs et presque aucun surcoût. Change la défense pour comparer.", code: "" },
    ],
  },

  // =====================================================================
  // RÉSILIENCE
  // =====================================================================
  compromis: {
    groupe: "Résilience",
    nom: "Nœud compromis", icone: "☠️", defense: "isolement", defenseNom: "Isolement + bascule",
    resume: "La dernière passerelle est compromise et perd 50 % des tuples.",
    mesures: ["noeuds_compromis"],
    vecteur: { icone: "☠️", titre: "Intrus", cible: "last-service", detail: "perd 50 % des tuples", contre: ["isolement"] },
    phases: [
      { titre: "Attaque : passerelle compromise", texte: "La dernière passerelle service-N est contrôlée par l'attaquant : elle abandonne silencieusement des tuples.", code: "if (s == nbServices-1 && actif(\"compromis\")) passerelle.probPerte = 0.5" },
      { titre: "Impact : perte de données", texte: "Un tuple sur deux est rejeté : des mesures ECG n'atteignent jamais l'analyse, donc des alarmes sont perdues.", code: "if (probPerte > 0 && hasard.nextDouble() < probPerte) { tuplesPerdus++; rejeter(ev); }" },
      { titre: "Défense : isolement", texte: "Les wearables de la passerelle compromise basculent vers la passerelle 0, saine. Sa capacité attendue est relevée en conséquence.", code: "parent = passerelles.get(0); parent.tauxLegitime += 0.9 * 1000 / ecgIntervalMs" },
      { titre: "Résultat", texte: "Plus aucun tuple ne transite par le nœud compromis : tuples perdus = 0.", code: "" },
    ],
  },
  propagation: {
    groupe: "Résilience",
    nom: "Propagation latérale", icone: "🦠", defense: "segmentation", defenseNom: "Segmentation",
    options: [
      { mode: "segmentation", nom: "Segmentation" },
      { mode: "isolement", nom: "Isolation complète" },
    ],
    resume: "Le nœud compromis contamine ses voisins au bout de 500 ms.",
    mesures: ["noeuds_compromis"],
    vecteur: { icone: "🦠", titre: "Malware", cible: "last-service", detail: "se propage après 500 ms", contre: ["segmentation", "isolement"] },
    phases: [
      { titre: "Attaque : contamination", texte: "Le dernier service est compromis. Après 500 ms, il contamine les services voisins et l'hôpital.", code: "if (contagieux && !compromis && now >= propagationDelaiMs) { compromis = true; probPerte = 0.5 }" },
      { titre: "Impact : nœuds touchés", texte: "Chaque nœud contaminé perd 50 % de ses tuples : le nombre de nœuds compromis grimpe et les pertes aussi.", code: "" },
      { titre: "Défense : cloisonnement", texte: "Segmentation : les services sont cloisonnés, seul l'hôpital partagé reste exposé. Isolation : aucun nœud supplémentaire n'est contaminé.", code: "contagionServices = contagion && !actif(\"segmentation\")" },
      { titre: "Résultat", texte: "Nœuds compromis : 3 sans protection, 2 avec segmentation, 1 avec isolation. Change la défense pour le voir.", code: "" },
    ],
  },

  // =====================================================================
  // AUTHENTIFICATION ET CONFIANCE
  // =====================================================================
  sybil: {
    groupe: "Authentification et confiance",
    nom: "Sybil", icone: "👥", defense: "identite_unique", defenseNom: "Identité unique",
    options: [
      { mode: "identite_unique", nom: "Identité unique" },
      { mode: "certificats", nom: "Certificats" },
    ],
    resume: "De fausses identités se font passer pour des appareils légitimes.",
    mesures: ["sybil_acceptes", "sybil_bloques"],
    vecteur: { icone: "👥", titre: "Fausses identités", cible: "service-0", type: "^SYBIL$", contre: ["identite_unique", "certificats"] },
    phases: [
      { titre: "Attaque : fausses identités", texte: "5 identités SYBIL envoient un tuple de 20 000 MI toutes les 5 ms vers service-0, comme si c'étaient des appareils enregistrés.", code: "ajouterCapteur(\"sybil-\" + i, \"SYBIL\", service, sybilIntervalMs=5)" },
      { titre: "Impact : saturation et pollution", texte: "Elles sont acceptées comme des appareils réels, saturent l'analyse et polluent les données.", code: "if (type == SYBIL && !identiteVerifiee()) sybilAcceptes++" },
      { titre: "Défense : identité vérifiée", texte: "Identité unique (+5 % de calcul) ou certificats (+15 %) : une identité non enregistrée est refusée au premier nœud.", code: "if (type == SYBIL && identiteVerifiee()) { sybilBloques++; return bloquer(ev); }" },
      { titre: "Résultat", texte: "Les fausses identités sont bloquées à l'entrée : la latence revient près de la référence.", code: "" },
    ],
  },
  acces: {
    groupe: "Authentification et confiance",
    nom: "Accès non autorisé", icone: "🔓", defense: "rbac", defenseNom: "RBAC",
    resume: "Des clients sans droit interrogent les dossiers patients.",
    mesures: ["acces_accordes", "acces_refuses"],
    vecteur: { icone: "🥷", titre: "Intrus", cible: "hopital", type: "^ACCES$", detail: "interroge les dossiers", contre: ["rbac"] },
    phases: [
      { titre: "Attaque : requêtes d'intrus", texte: "5 clients intrus envoient une requête toutes les 20 ms vers le stockage des dossiers patients.", code: "ajouterCapteur(\"intrus-\" + i, \"ACCES\", hopital, accesIntervalMs=20)" },
      { titre: "Impact : fuite de dossiers", texte: "Sans contrôle d'accès, chaque requête est accordée : les dossiers médicaux sont lisibles par n'importe qui.", code: "if (type == ACCES && !actif(\"rbac\")) accesAccordes++" },
      { titre: "Défense : RBAC", texte: "Contrôle d'accès par rôle à l'entrée de l'hôpital : une requête sans droit est refusée (+3 % de calcul).", code: "if (type == ACCES && actif(\"rbac\")) { accesRefuses++; return bloquer(ev); }" },
      { titre: "Résultat", texte: "Accès accordés : 0, tous les accès intrus sont refusés.", code: "" },
    ],
  },

  // =====================================================================
  // QUALITÉ DE DÉTECTION
  // =====================================================================
  rafale: {
    groupe: "Qualité de détection",
    nom: "Faux positifs", icone: "⚖️", defense: "seuil_adaptatif", defenseNom: "Seuil adaptatif",
    inclus: ["detection", "limitation"],
    resume: "Un pic de trafic LÉGITIME : le seuil fixe bloque des patients sains.",
    mesures: ["fpr"],
    vecteur: { icone: "👥", titre: "Pic légitime", cible: "wearables", detail: "trafic ECG ×2 (sain)", legit: true },
    phases: [
      { titre: "Aucune attaque : un pic légitime", texte: "Le trafic ECG légitime double (rafale). La détection par seuil fixe est active dans les deux simulations.", code: "ajouterCapteur(\"capteur-ecg-rafale-\" + id, \"ECG\", wearable, ecgIntervalMs / rafaleFacteur)" },
      { titre: "Impact : patients sains bloqués", texte: "Le seuil fixe prend ce pic pour un DDoS et bloque des capteurs sains : ce sont des faux positifs (FPR élevé). Les patients concernés ne sont plus surveillés.", code: "if (legit) legitBloques++  // FPR = legitBloques / legitInspectes" },
      { titre: "Défense : seuil adaptatif", texte: "La limite suit le débit légitime attendu (×2,5) au lieu d'être fixe : le pic n'est plus pris pour une attaque.", code: "seuil = max(seuil, margeAdaptative * tauxLegitime * fenetre / 1000)" },
      { titre: "Résultat : un vrai compromis", texte: "Le FPR tombe à 0, mais le pic est désormais traité : la latence peut monter. Un détecteur plus tolérant protège moins fort contre les attaques réelles.", code: "" },
    ],
  },
};

export const EXTRAS = {
  chiffrement: { nom: "Chiffrement", info: "+30 % calcul, +20 % octets par tuple" },
  confiance: { nom: "Placement de confiance", info: "analyse_ecg déplacée vers l'hôpital" },
};

// Libelles des cibles (pour les bandeaux d'attaque)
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

// Protections : ou elles s'appliquent dans le schema (cible) et ce qu'elles coutent
export const PROTECTIONS = {
  detection:         { icone: "🛡", nom: "Détection par seuil", desc: "Bannit toute source qui dépasse 60 tuples par fenêtre de 200 ms.", cout: "2 MI par tuple inspecté", cible: "services" },
  limitation:        { icone: "🚦", nom: "Limitation de débit", desc: "Les wearables inspectent et plafonnent le débit entrant.", cout: "2 MI par tuple inspecté", cible: "wearables" },
  seuil_agrege:      { icone: "📊", nom: "Seuil agrégé", desc: "Compare le débit total entrant au débit légitime attendu (×1,5).", cout: "2 MI par tuple inspecté", cible: "services" },
  seuil_long:        { icone: "⏱", nom: "Fenêtre longue", desc: "Cumule le trafic sur 1 s pour repérer les flux lents.", cout: "2 MI par tuple inspecté", cible: "services" },
  seuil_adaptatif:   { icone: "📈", nom: "Seuil adaptatif", desc: "Le seuil suit le débit légitime attendu au lieu d'être fixe.", cout: "aucun surcoût de calcul", cible: "services" },
  secours:           { icone: "↔️", nom: "Lien de secours", desc: "Bascule sur un lien alternatif à 10 ms.", cout: "aucun", cible: "wearables-0" },
  isolement:         { icone: "🚧", nom: "Isolement + bascule", desc: "Isole le nœud compromis et rattache ses wearables à un service sain.", cout: "charge en plus sur le service sain", cible: "last-service" },
  segmentation:      { icone: "🧱", nom: "Segmentation", desc: "Cloisonne les services : la contamination ne passe pas de l'un à l'autre.", cout: "aucun", cible: "services" },
  auth:              { icone: "🔑", nom: "Authentification", desc: "Rejette les tuples non authentifiés.", cout: "+15 % calcul, +10 % octets", cible: "wearables" },
  hmac:              { icone: "🔏", nom: "HMAC / signature", desc: "Détecte toute modification d'un tuple.", cout: "+15 % calcul, +10 % octets", cible: "wearables" },
  nonce:             { icone: "🧾", nom: "Nonce / timestamp", desc: "Rejette un tuple déjà vu (rejeu).", cout: "+5 % calcul", cible: "wearables" },
  chiffrement:       { icone: "🔒", nom: "Chiffrement", desc: "Les données interceptées sont illisibles.", cout: "+30 % calcul, +20 % octets", cible: "liens" },
  aesgcm:            { icone: "🔒", nom: "AES-GCM", desc: "Chiffrement applicatif : les données interceptées sont illisibles.", cout: "+30 % calcul, +20 % octets", cible: "liens" },
  tls:               { icone: "🔐", nom: "Chiffrement de liaison (TLS)", desc: "Protège le canal contre l'écoute.", cout: "+15 % calcul, +15 % octets", cible: "liens" },
  confiance:         { icone: "🏥", nom: "Placement de confiance", desc: "analyse_ecg s'exécute sur l'hôpital, pas sur une passerelle.", cout: "un saut de plus (latence)", cible: "hopital" },
  archivage_local:   { icone: "🗄️", nom: "Traitement local Fog", desc: "Archivage et analyse sur l'hôpital, hors de portée du cloud saturé.", cout: "charge en plus sur l'hôpital", cible: "hopital" },
  validation:        { icone: "✅", nom: "Validation des résultats", desc: "Calcul redondant : tout résultat faux est détecté.", cout: "+25 % de calcul d'analyse", cible: "last-service" },
  gestion_confiance: { icone: "🤝", nom: "Gestion de confiance", desc: "Exclut un nœud après 3 erreurs.", cout: "quasi nul, mais quelques erreurs passent", cible: "last-service" },
  identite_unique:   { icone: "🪪", nom: "Identité unique", desc: "Refuse toute identité non enregistrée.", cout: "+5 % calcul", cible: "service-0" },
  certificats:       { icone: "📜", nom: "Certificats", desc: "Chaque appareil doit présenter un certificat valide.", cout: "+15 % calcul, +10 % octets", cible: "service-0" },
  rbac:              { icone: "👮", nom: "RBAC", desc: "Contrôle d'accès par rôle à l'entrée de l'hôpital.", cout: "+3 % calcul", cible: "hopital" },
};
