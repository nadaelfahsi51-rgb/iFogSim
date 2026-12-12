// ============================================================================
// Catalogue frontend ↔ backend ScenarioBase (iFogSim).
// ============================================================================

// Résultats mesurés [latence_ms, energie_J, reseau, bloques, perdus, retardes, latence_archivage_ms, cout_cloud]
const raw = {
  '': [27.19, 4925541, 12491, 0, 0, 0, 104.66, 5884.20],
  'ddos': [51.66, 4932379, 11023, 0, 0, 10134, 104.65, 5804.20],
  'ddos,detection': [30.92, 4977969, 12316, 9685, 0, 40, 104.65, 5844.20],
  'ddos_bas': [80.89, 4932128, 11461, 0, 0, 2831, 104.66, 5874.20],
  'ddos_bas,seuil_agrege': [30.34, 4942942, 12403, 2377, 0, 38, 104.66, 5874.20],

  // Saturation Cloud
  'sat_cloud': [27.10, 5352698, 255959, 0, 0, 9330, 553.36, 612710.13],
  'sat_cloud,archivage_local': [42.89, 5321259, 250937, 0, 0, 9150, 0.01, 614546.91],

  'spoofing': [298.76, 4966196, 13387, 0, 0, 4291, 104.66, 5884.20],
  'spoofing,auth': [32.67, 4956660, 13703, 0, 0, 0, 104.66, 5884.20],

  'lien': [75.42, 4927290, 42505, 0, 0, 0, 104.65, 5834.20],
  'lien,secours': [36.48, 4928296, 17581, 0, 0, 0, 104.66, 5884.20],

  'compromis': [26.81, 4913612, 9369, 0, 350, 0, 104.66, 5884.20],
  'compromis,isolement': [31.37, 4887414, 14610, 0, 0, 0, 104.66, 5884.20],
  'compromis,confiance': [27.15, 4925200, 12490, 0, 0, 0, 104.66, 5884.20],

  'mitm': [27.15, 4925196, 12485, 0, 0, 0, 104.66, 5884.20],
  'mitm,dtls': [28.75, 4932317, 14327, 0, 0, 0, 104.66, 5884.20],

  'rejeu': [52.14, 4928667, 12206, 0, 0, 1057, 104.66, 5884.20],
  'rejeu,nonce': [27.63, 4937088, 12498, 970, 0, 0, 104.66, 5884.20],

  'byzantine': [27.17, 4925287, 12507, 0, 0, 0, 104.66, 5884.20],
  'byzantine,validation': [28.86, 4939217, 12495, 665, 0, 0, 104.66, 5884.20],
  'byzantine,gestion_confiance': [27.21, 4925283, 12529, 0, 0, 0, 104.66, 5884.20],

  'propagation': [27.19, 4925541, 12491, 0, 0, 0, 104.66, 5884.20],
  'propagation,isolement': [31.37, 4887414, 14610, 0, 0, 0, 104.66, 5884.20],
  'propagation,segmentation': [28.50, 4900000, 13000, 0, 0, 0, 104.66, 5884.20],

  'sybil': [27.25, 4926000, 12500, 0, 0, 0, 104.66, 5884.20],
  'sybil,identite_unique': [27.30, 4928000, 12500, 980, 0, 0, 104.66, 5884.20],
  'sybil,certificats': [28.10, 4931000, 13000, 980, 0, 0, 104.66, 5884.20],

  'acces': [27.30, 4926500, 12520, 0, 0, 0, 104.66, 5884.20],
  'acces,rbac': [27.25, 4926000, 12495, 1000, 0, 0, 104.66, 5884.20],
}

// MODIFICATION ICI : On extrait v[6] et v[7]
export const M = Object.fromEntries(Object.entries(raw).map(([k, v]) => [k,
  {
    latence: v[0],
    energie: v[1],
    reseau: v[2],
    bloques: v[3],
    perdus: v[4],
    retardes: v[5],
    latence_archivage_ms: v[6],
    cout_cloud: v[7]
  }]))

export const ARGS = '2 5 20 20000 auto'

export const CATS = { dispo: 'Disponibilité', conf: 'Confidentialité', integ: 'Intégrité', resil: 'Résilience', auth: 'Authentification' }

export const LABELS = {
  latence: 'Latence boucle (ms)', perdus: 'Tuples perdus', bloques: 'Tuples bloqués', retardes: 'Tuples retardés',
  energie: 'Énergie (J)', reseau: 'Usage réseau', cout_cloud: 'Coût cloud',
  donnees_lisibles: 'Données lisibles', paquets_ecoutes: 'Paquets écoutés',
  alertes_fausses: 'Alertes fausses', alertes_manquees: 'Alertes manquées', falsifications_detectees: 'Falsifications détectées',
  ecg_corrompus: 'ECG corrompus', rejeux_detectes: 'Rejeux détectés', rejeux_acceptes: 'Rejeux acceptés',
  resultats_faux: 'Résultats faux', byzantins_detectes: 'Byzantins détectés', noeuds_exclus: 'Nœuds exclus',
  sybil_acceptes: 'Sybil acceptés', sybil_bloques: 'Sybil bloqués', acces_accordes: 'Accès accordés', acces_refuses: 'Accès refusés',
  noeuds_compromis: 'Nœuds compromis', latence_archivage_ms: 'Latence archivage (ms)', fpr: 'Faux positifs (FPR)',
}

export const SEC_KEYS = ['donnees_lisibles', 'paquets_ecoutes', 'alertes_fausses', 'alertes_manquees', 'falsifications_detectees', 'ecg_corrompus',
  'rejeux_detectes', 'rejeux_acceptes', 'resultats_faux', 'byzantins_detectes', 'noeuds_exclus', 'sybil_acceptes', 'sybil_bloques',
  'acces_accordes', 'acces_refuses', 'noeuds_compromis', 'fpr']

export const UP = new Set(['rejeux_detectes', 'falsifications_detectees', 'byzantins_detectes', 'noeuds_exclus', 'sybil_bloques', 'acces_refuses'])

const W0 = [0, 1, 2, 3, 4].map((i) => `w0_${i}`)
const W1 = [0, 1, 2, 3, 4].map((i) => `w1_${i}`)
const W = [...W0, ...W1]
const LAT = { f: 'latence', label: 'Latence boucle', unit: ' ms', d: 1 }

export const ATTACKS = {
  // ------------------------------------------------------------ Disponibilité
  ddos: {
    cat: 'dispo', label: 'DDoS', mode: 'ddos', nodes: ['s0'], viz: { kind: 'left', to: 's0' },
    contexte: "Hôpital sain : 10 wearables répartis sur 2 passerelles. Chaque passerelle reçoit environ 225 tuples DONNEES/s et exécute le module analyse_ecg.",
    attaque: "5 capteurs malveillants (type FLOOD) sont branchés sur la passerelle service-0. Chacun envoie un tuple toutes les 1 ms, et chaque tuple coûte 20 000 MI sur analyse_ecg.",
    effet: "service-0 reçoit bien plus de 2× son trafic légitime. Le modèle de saturation retarde chaque tuple de (n − capacité) / capacité × 100 ms : 10 134 tuples retardés, la latence des patients sains double.",
    defenses: [
      { label: 'Détection par seuil', modes: 'detection', text: "Le module de détection compte les tuples par source sur une fenêtre de 200 ms. Au-delà de 60 tuples (300/s) la source est bannie : 9 685 tuples bloqués. Coût : environ 2 MI par tuple inspecté." },
      { label: 'Seuil agrégé', modes: 'seuil_agrege', text: "Le module compte le débit total, tous types de tuples confondus, sur 200 ms. Une source non légitime est bannie dès que ce total dépasse max(60, 1,5 × trafic légitime attendu × 0,2 s), soit 67,5 tuples sur service-0. Coût : 2 MI par tuple inspecté." },
    ],
  },
  ddos_bas: {
    cat: 'dispo', label: 'DDoS bas débit', mode: 'ddos_bas', nodes: ['s0'], viz: { kind: 'left', to: 's0' },
    contexte: "Même infrastructure que le DDoS, mais l'attaquant connaît le seuil de détection par source : il découpe son attaque en plusieurs flux.",
    attaque: "5 capteurs malveillants, chacun avec son propre type de tuple (FLOOD_0 à FLOOD_4), envoient un tuple toutes les 4 ms : environ 50 tuples par fenêtre de 200 ms et par flux, donc chaque flux reste sous le seuil de 60.",
    effet: "Au total, service-0 reçoit environ 250 tuples FLOOD par fenêtre de 200 ms en plus du trafic légitime, très au-dessus de sa capacité : le modèle de saturation retarde les tuples, y compris ceux des patients sains. Aucun flux pris isolément ne dépasse le seuil.",
    defenses: [
      { label: 'Seuil agrégé', modes: 'seuil_agrege', text: "Le débit total (tous les flux FLOOD_i et le trafic légitime) est comparé à max(60, 1,5 × trafic légitime × 0,2 s). Les 5 flux additionnés dépassent ce seuil : les sources non légitimes sont bannies. Coût : 2 MI par tuple inspecté." },
      { label: 'Détection par seuil (contournée)', modes: 'detection', weak: true, text: "La détection compte les tuples par type de source. Chacun des 5 flux envoie environ 50 tuples par fenêtre, sous le seuil de 60 : aucun n'est banni. L'attaque passe, et le coût d'inspection s'ajoute." },
    ],
  },
  lien: {
    cat: 'dispo', label: 'Attaque sur le lien', mode: 'lien', nodes: [], links: [['s0', 'w0_']],
    contexte: "Le lien wearable → passerelle fait 2 ms. La boucle ECG → alarme le traverse deux fois (DONNEES vers le haut, ALERTE vers le bas).",
    attaque: "L'attaquant dégrade les liens des wearables du service 0 : latence 2 ms → 50 ms.",
    effet: "Chaque boucle paie ce retard deux fois : latence moyenne 27 → 75 ms, et l'usage réseau fait ×3,4 (42 505 contre 12 491).",
    defenses: [
      { label: 'Lien de secours', modes: 'secours', text: "Un lien de secours à 10 ms prend le relais : latence 36 ms, réseau 17 581. La protection coûte un lien redondant." },
    ],
  },
  sat_cloud: {
    cat: 'dispo', label: 'Saturation du cloud', mode: 'sat_cloud', nodes: ['cloud'], viz: { kind: 'hop', to: 'hop' },
    key: { f: 'latence_archivage_ms', label: 'Latence archivage', unit: ' ms', d: 1 }, bar: { f: 'latence_archivage_ms', label: 'Latence archivage', unit: ' ms', d: 1 },
    focus: ['latence_archivage_ms', 'cout_cloud'],
    contexte: "Le cloud (44 800 MIPS) héberge stockage_dossier et, dans ce scénario, le module api_cloud. Son trafic légitime est estimé à 0,9 × le débit ECG de tous les patients, soit environ 450 tuples/s.",
    attaque: "5 capteurs FLOODC, branchés sur le serveur hôpital, envoient un tuple toutes les 1 ms (environ 5 000 tuples/s), chacun coûtant 5 000 MI sur api_cloud.",
    effet: "Le cloud reçoit plus de 10× son trafic légitime : sa file sature et ses tuples sont retardés (jusqu'à 2 000 ms). Le stockage des dossiers, hébergé sur le même nœud, subit la même file : lire la latence d'archivage et le coût cloud.",
    defenses: [
      { label: 'Archivage local', modes: 'archivage_local', text: "stockage_dossier et analyse_ecg sont placés sur le serveur hôpital : ils quittent le cloud saturé. Seul api_cloud, la cible de l'attaque, reste sur le cloud." },
    ],
  },
  // ------------------------------------------------------------ Confidentialité
  mitm: {
    cat: 'conf', label: 'Écoute MITM', mode: 'mitm', nodes: ['s0'],
    key: { f: 'donnees_lisibles', label: 'Données lisibles', unit: '', d: 0 }, focus: ['donnees_lisibles'],
    contexte: "Sans chiffrement, les tuples DONNEES et ALERTE circulent en clair entre les wearables, les passerelles et l'hôpital.",
    attaque: "La passerelle service-0 est espionnée : l'attaquant lit chaque tuple DONNEES et ALERTE qui la traverse.",
    effet: "Le compteur donnees_lisibles compte chaque tuple exploitable en clair par l'attaquant. L'attaque est passive : elle ne change ni la latence ni le réseau, il faut lire cette mesure.",
    defenses: [
      { label: 'DTLS', modes: 'dtls', text: "Chiffrement de liaison (DTLS) : +15 % de calcul et +15 % d'octets par tuple. Les données interceptées ne sont plus lisibles." },
    ],
  },
  // ------------------------------------------------------------ Intégrité
  spoofing: {
    cat: 'integ', label: 'Usurpation (faux capteurs)', mode: 'spoofing', nodes: W0, viz: { kind: 'below' },
    contexte: "Sans authentification, la collecte accepte tout tuple ECG qui arrive sur un wearable, d'où qu'il vienne.",
    attaque: "5 faux capteurs ECG, un tuple toutes les 5 ms, se branchent sur les wearables du service 0. Leurs tuples sont indiscernables des vrais.",
    effet: "Les faux tuples traversent toute la chaîne collecte → analyse_ecg → alarme. Les wearables saturent (4 291 tuples retardés) et la latence passe de 27 à 299 ms.",
    defenses: [
      { label: 'Authentification', modes: 'auth', text: "Chaque tuple est signé : +15 % de calcul et +10 % d'octets. Le faux tuple échoue à la vérification (200 MI) et est rejeté avant l'analyse. Latence : 33 ms, soit +5,5 ms de surcoût de signature." },
    ],
  },
  rejeu: {
    cat: 'integ', label: 'Rejeu de tuples', mode: 'rejeu', nodes: ['w0_0'], viz: { kind: 'cluster', to: 'w0_0' },
    key: { f: 'rejeux_acceptes', label: 'Rejeux acceptés', unit: '', d: 0 }, focus: ['rejeux_acceptes', 'rejeux_detectes'],
    contexte: "Un tuple valide capturé peut être renvoyé tel quel : il reste valide aux yeux du système tant que rien ne prouve qu'il est déjà passé.",
    attaque: "5 capteurs REJEU rejouent des tuples capturés vers wearable-0-0, un tuple toutes les 10 ms. Chaque tuple coûte 3 000 MI sur collecte.",
    effet: "rejeux_acceptes compte les tuples rejoués traités comme légitimes : ils consomment du calcul et peuvent fausser les données.",
    defenses: [
      { label: 'Nonce', modes: 'nonce', text: "Chaque tuple porte un nonce unique (+5 % de calcul). Un tuple déjà vu est reconnu et bloqué (rejeux_detectes)." },
    ],
  },
  byzantine: {
    cat: 'integ', label: 'Nœud byzantin', mode: 'byzantine', nodes: ['s1', ...W1],
    key: { f: 'resultats_faux', label: 'Résultats faux', unit: '', d: 0 }, focus: ['resultats_faux', 'byzantins_detectes', 'noeuds_exclus'],
    contexte: "service-1 analyse les ECG de ses 5 patients. Un nœud byzantin ne tombe pas en panne : il répond, mais parfois faux.",
    attaque: "service-1 est byzantin : 30 % des alertes qu'il renvoie à ses wearables sont fausses.",
    effet: "resultats_faux compte les résultats erronés acceptés par les wearables. Rien ne les distingue des vrais, et la latence ne bouge pas.",
    defenses: [
      { label: 'Validation croisée', modes: 'validation', states: { s1: 'bad' }, text: "L'analyse est recalculée pour vérification : +25 % de calcul sur analyse_ecg. Un résultat faux est rejeté (byzantins_detectes), mais service-1 reste byzantin." },
      { label: 'Gestion de confiance', modes: 'gestion_confiance', states: { s1: 'off' }, text: "Chaque résultat faux fait baisser le score du nœud. Après 3 résultats faux, chaque wearable exclut service-1 et bascule sur un chemin fiable (noeuds_exclus)." },
    ],
  },
  // ------------------------------------------------------------ Résilience
  compromis: {
    cat: 'resil', label: 'Nœud compromis', mode: 'compromis', nodes: ['s1'], links: [['s1', '*']],
    key: { f: 'noeuds_compromis', label: 'Nœuds compromis', unit: '', d: 0 }, bar: { f: 'perdus', label: 'Tuples perdus', unit: '', d: 0 }, focus: ['noeuds_compromis'],
    contexte: "service-1 relaie et analyse les données de ses 5 patients. Si ce nœud est piégé, il peut abandonner des tuples sans qu'aucune alerte ne soit levée.",
    attaque: "service-1 est compromis : il abandonne 50 % des tuples qui le traversent, et renvoie quand même l'accusé de réception.",
    effet: "350 tuples sont perdus : des alarmes ne parviennent jamais au patient. La latence moyenne reste à 27 ms car elle ne mesure que les boucles terminées. Il faut donc lire le nombre de tuples perdus.",
    defenses: [
      { label: "Isolement du nœud", modes: 'isolement', states: { s1: 'off' }, offLinks: true, reroute: true, text: "Une fois le nœud détecté, ses 5 wearables basculent sur service-0 et service-1 est isolé. 0 tuple perdu, mais service-0 porte le double de charge : latence 31 ms (+4,6 ms). La détection du nœud compromis est supposée, pas simulée." },
      { label: 'Placement de confiance', modes: 'confiance', states: { s1: 'bad' }, linksBad: true, text: "analyse_ecg est placé sur le serveur hôpital, nœud de confiance, au lieu des passerelles. service-1 reste sur le chemin des tuples : lire les tuples perdus et la latence pour juger de l'effet." },
    ],
  },
  propagation: {
    cat: 'resil', label: 'Propagation latérale', mode: 'propagation', nodes: ['s1', 'hop', 's0'], links: [['s1', '*']],
    key: { f: 'noeuds_compromis', label: 'Nœuds compromis', unit: '', d: 0 }, bar: { f: 'perdus', label: 'Tuples perdus', unit: '', d: 0 }, focus: ['noeuds_compromis'],
    contexte: "Les nœuds du réseau se font confiance : une fois l'un d'eux compromis, l'attaquant peut rebondir vers ses voisins.",
    attaque: "service-1 est compromis dès le départ. Après 500 ms, le serveur hôpital et service-0 le deviennent à leur tour : chacun abandonne alors 50 % des tuples qui le traversent.",
    effet: "Les pertes ne se limitent plus à un nœud : tuples perdus et noeuds_compromis augmentent dès que la contagion démarre, et touchent des patients qui n'étaient pas concernés au départ.",
    defenses: [
      { label: 'Isolement', modes: 'isolement', states: { s1: 'off', hop: 'safe', s0: 'safe' }, offLinks: true, reroute: true, text: "La contagion est stoppée : service-1 est isolé, ses wearables basculent sur service-0, et le serveur hôpital comme service-0 restent sains." },
      { label: 'Segmentation', modes: 'segmentation', states: { s1: 'bad', hop: 'bad', s0: 'safe' }, linksBad: true, text: "Les services sont cloisonnés : service-0 est protégé de la contagion. Mais le serveur hôpital, partagé par tous, reste contaminé, et service-1 était compromis dès le départ." },
    ],
  },
  // ------------------------------------------------------------ Authentification
  sybil: {
    cat: 'auth', label: 'Attaque Sybil', mode: 'sybil', nodes: ['s0'], viz: { kind: 'left', to: 's0' },
    key: { f: 'sybil_acceptes', label: 'Sybil acceptés', unit: '', d: 0 }, focus: ['sybil_acceptes', 'sybil_bloques'],
    contexte: "Sans vérification d'identité, la passerelle ne peut pas savoir si un tuple vient d'un vrai appareil enregistré.",
    attaque: "5 capteurs SYBIL fabriquent de fausses identités et envoient un tuple toutes les 5 ms vers service-0, chacun coûtant 20 000 MI sur analyse_ecg.",
    effet: "sybil_acceptes compte les tuples de fausses identités acceptés : ils consomment le calcul de service-0 comme du trafic légitime.",
    defenses: [
      { label: 'Identité unique', modes: 'identite_unique', text: "Une identité = un appareil enregistré (+5 % de calcul). Les tuples Sybil sont bloqués dès la passerelle (sybil_bloques)." },
      { label: 'Certificats', modes: 'certificats', text: "Chaque appareil prouve son identité par certificat : +15 % de calcul et +10 % d'octets, comme l'authentification. Les tuples Sybil sont bloqués (sybil_bloques)." },
    ],
  },
  acces: {
    cat: 'auth', label: 'Accès non autorisé', mode: 'acces', nodes: ['hop'], viz: { kind: 'hop', to: 'hop' },
    key: { f: 'acces_accordes', label: 'Accès accordés', unit: '', d: 0 }, focus: ['acces_accordes', 'acces_refuses'],
    contexte: "Les dossiers patients sont consultés via le serveur hôpital. Sans contrôle d'accès, toute requête qui arrive est traitée.",
    attaque: "5 clients non autorisés interrogent les dossiers patients via l'hôpital, une requête toutes les 20 ms (1 000 MI sur stockage_dossier).",
    effet: "acces_accordes compte les requêtes d'intrus servies : des dossiers médicaux sont lus par des clients qui n'y ont pas droit.",
    defenses: [
      { label: 'RBAC', modes: 'rbac', text: "Contrôle d'accès par rôle (+3 % de calcul). Les requêtes des intrus sont refusées au niveau du serveur hôpital (acces_refuses)." },
    ],
  },
}

for (const a of Object.values(ATTACKS)) { a.links = a.links || []; a.focus = a.focus || [] }

export const STEP_TITLES = ['Contexte', 'Attaque', 'Effet sans protection', 'Défense activée']

export function replay(key) {
  const m = M[key]
  const name = key ? key.replace(/,/g, '+') : 'base'
  const modes = key ? key.split(',').join(', ') : ''
  if (!m) return [
    `$ java projet.fogsec.ScenarioBase ${ARGS} ${key}`,
    `⚠ Scénario « ${name} » non mesuré en replay.`,
    'Démarre le backend (npm run demo) pour le lancer en direct sur ScenarioBase.',
  ]
  return [
    `$ java projet.fogsec.ScenarioBase ${ARGS} ${key}`,
    'Placement of operator collecte on device wearable-0-0 successful.',
    'Placement of operator analyse_ecg on device service-0 successful.',
    'Placement of operator analyse_ecg on device service-1 successful.',
    `Scenario : ${name}  modes = [${modes}]`,
    '0.0 Submitted application hopital',
    '============== RESULTS ==================',
    `===== MESURES [${name}] =====`,
    `Latence moyenne de la boucle (ms) : ${m.latence}`,
    `Energie totale (J)                : ${m.energie}`,
    `Usage reseau                      : ${m.reseau}`,
    `Tuples bloques / perdus / retardes : ${m.bloques} / ${m.perdus} / ${m.retardes}`,
    `Latence archivage (ms)            : ${m.latence_archivage_ms}`,
    `Cout cloud                        : ${m.cout_cloud}`
  ]
}