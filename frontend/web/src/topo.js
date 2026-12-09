// Construit une topologie (meme format que topologie_<scenario>.json) cote client
// pour montrer l'infra et l'attaque AVANT / PENDANT la simulation (apercu).
const ATT = ["ddos", "compromis", "spoofing", "lien", "epuisement"];

export function buildTopo(modes, S = 2, P = 5, preview = true) {
  const has = (m) => modes.includes(m);
  const dev = [
    { nom: "cloud", niveau: 0, mips: 44800, parent: null, latence_lien_ms: 0, modules: ["stockage_dossier"], tuples_recus: 0, tuples_bloques: 0, tuples_perdus: 0 },
    { nom: "hopital", niveau: 1, mips: 20000, parent: "cloud", latence_lien_ms: 100, modules: has("confiance") ? ["analyse_ecg"] : [], tuples_recus: 0, tuples_bloques: 0, tuples_perdus: 0 },
  ];
  const sens = [];
  for (let s = 0; s < S; s++) {
    const bloque = has("detection") && has("ddos") && s === 0 ? 1 : 0;
    const perdu = has("compromis") && !has("isolement") && s === S - 1 ? 1 : 0;
    dev.push({ nom: `service-${s}`, niveau: 2, mips: 10000, parent: "hopital", latence_lien_ms: 4, modules: has("confiance") ? [] : ["collecte", "analyse_ecg"], tuples_recus: 0, tuples_bloques: bloque, tuples_perdus: perdu, compromis: has("compromis") && s === S - 1 });
    for (let p = 0; p < P; p++) {
      const parent = has("compromis") && has("isolement") && s === S - 1 && S > 1 ? "service-0" : `service-${s}`;
      const bl = has("limitation") && has("epuisement") && s === 0 && p === 0 ? 1 : 0;
      dev.push({ nom: `wearable-${s}-${p}`, niveau: 3, mips: 1000, parent, latence_lien_ms: s === 0 && has("lien") ? (has("secours") ? 10 : 50) : 2, modules: [], tuples_recus: 0, tuples_bloques: bl, tuples_perdus: 0 });
    }
    if (s === 0 && has("ddos")) for (let a = 0; a < 5; a++) sens.push({ nom: `attaquant-${a}`, type: "FLOOD", appareil: "service-0", intervalle_ms: 1, malveillant: true });
  }
  if (has("spoofing")) for (let a = 0; a < 5; a++) sens.push({ nom: `faux-${a}`, type: has("auth") ? "ECG_FAUX" : "ECG", appareil: `wearable-0-${a % P}`, intervalle_ms: 5, malveillant: true });
  if (has("epuisement")) for (let a = 0; a < 5; a++) sens.push({ nom: `epuiseur-${a}`, type: "FLOODW", appareil: "wearable-0-0", intervalle_ms: 2, malveillant: true });
  return { scenario: "apercu", modes, preview, mesures: null, appareils: dev, capteurs: sens };
}

export const isAttack = (m) => ATT.includes(m);
