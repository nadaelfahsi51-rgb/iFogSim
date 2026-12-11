// Construit une topologie (meme format que topologie_<scenario>.json) cote client
// pour montrer l'infra et l'attaque AVANT / PENDANT la simulation (apercu).
const ATT = [
  "ddos", "ddos_bas", "low_slow", "lien", "epuisement", "sat_cloud",
  "mitm", "ecoute",
  "spoofing", "falsification_ecg", "falsification", "rejeu", "byzantine",
  "compromis", "propagation",
  "sybil", "acces", "rafale",
];

export function buildTopo(modes, S = 2, P = 5, preview = true) {
  const has = (m) => modes.includes(m);
  const compromisActif = has("compromis") || has("propagation");
  const isole = has("isolement");

  // un nom d'attaque ne doit pas etre pris pour une defense (ex: "detection" ajoute par ddos_bas)
  const defServ0 =
      (has("ddos") && has("detection")) ||
      (has("ddos_bas") && has("seuil_agrege")) ||
      (has("low_slow") && has("seuil_long")) ||
      (has("sybil") && (has("identite_unique") || has("certificats")));

  const dev = [
    { nom: "cloud", niveau: 0, mips: 44800, parent: null, latence_lien_ms: 0, modules: ["stockage_dossier"], tuples_recus: 0, tuples_bloques: 0, tuples_perdus: 0 },
    {
      nom: "hopital", niveau: 1, mips: 20000, parent: "cloud", latence_lien_ms: 100,
      modules: has("confiance") || has("archivage_local") ? ["analyse_ecg"] : [],
      tuples_recus: 0,
      tuples_bloques: has("acces") && has("rbac") ? 1 : 0,
      tuples_perdus: has("propagation") && !isole ? 1 : 0,
      compromis: has("propagation") && !isole,
    },
  ];
  const sens = [];
  for (let s = 0; s < S; s++) {
    const derniere = s === S - 1;
    const bloque = defServ0 && s === 0 ? 1 : 0;
    // propagation : sans isolement, tous les services sont touches (sauf segmentation : seul le patient 0)
    const touche =
        (compromisActif && derniere) ||
        (has("propagation") && !isole && !has("segmentation"));
    const perdu = touche && !(has("compromis") && isole && derniere) ? 1 : 0;
    dev.push({
      nom: `service-${s}`, niveau: 2, mips: 10000, parent: "hopital", latence_lien_ms: 4,
      modules: has("confiance") || has("archivage_local") ? [] : ["collecte", "analyse_ecg"],
      tuples_recus: 0, tuples_bloques: bloque, tuples_perdus: perdu,
      compromis: touche && !(has("compromis") && isole),
      byzantin: has("byzantine") && derniere,
    });
    for (let p = 0; p < P; p++) {
      const parent = compromisActif && isole && derniere && S > 1 ? "service-0" : `service-${s}`;
      const bl =
          (has("limitation") && has("epuisement") && s === 0 && p === 0) ||
          (has("rejeu") && has("nonce") && s === 0 && p === 0)
              ? 1 : 0;
      dev.push({
        nom: `wearable-${s}-${p}`, niveau: 3, mips: 1000, parent,
        latence_lien_ms: s === 0 && has("lien") ? (has("secours") ? 10 : 50) : 2,
        modules: [], tuples_recus: 0, tuples_bloques: bl, tuples_perdus: 0,
      });
    }
    if (s === 0 && has("ddos")) for (let a = 0; a < 5; a++) sens.push({ nom: `attaquant-${a}`, type: "FLOOD", appareil: "service-0", intervalle_ms: 1, malveillant: true });
    if (s === 0 && has("ddos_bas")) for (let a = 0; a < 5; a++) sens.push({ nom: `attaquant-bas-${a}`, type: `FLOOD_${a}`, appareil: "service-0", intervalle_ms: 4, malveillant: true });
    if (s === 0 && has("low_slow")) for (let a = 0; a < 5; a++) sens.push({ nom: `lowslow-${a}`, type: "FLOOD_LS", appareil: "service-0", intervalle_ms: 18, malveillant: true });
    if (s === 0 && has("sybil")) for (let a = 0; a < 5; a++) sens.push({ nom: `sybil-${a}`, type: "SYBIL", appareil: "service-0", intervalle_ms: 5, malveillant: true });
  }
  if (has("spoofing")) for (let a = 0; a < 5; a++) sens.push({ nom: `faux-${a}`, type: has("auth") ? "ECG_FAUX" : "ECG", appareil: `wearable-0-${a % P}`, intervalle_ms: 5, malveillant: true });
  if (has("epuisement")) for (let a = 0; a < 5; a++) sens.push({ nom: `epuiseur-${a}`, type: "FLOODW", appareil: "wearable-0-0", intervalle_ms: 2, malveillant: true });
  if (has("rejeu")) for (let a = 0; a < 5; a++) sens.push({ nom: `rejeu-${a}`, type: "REJEU", appareil: "wearable-0-0", intervalle_ms: 10, malveillant: true });
  if (has("sat_cloud")) for (let a = 0; a < 5; a++) sens.push({ nom: `flood-cloud-${a}`, type: "FLOODC", appareil: "hopital", intervalle_ms: 1, malveillant: true });
  if (has("acces")) for (let a = 0; a < 5; a++) sens.push({ nom: `intrus-${a}`, type: "ACCES", appareil: "hopital", intervalle_ms: 20, malveillant: true });

  return { scenario: "apercu", modes, preview, mesures: null, appareils: dev, capteurs: sens };
}

export const isAttack = (m) => ATT.includes(m);
