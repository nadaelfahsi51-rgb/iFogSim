// Backend de la demo : lance la VRAIE simulation Java, streame sa sortie au front (SSE),
// detecte tout seul le classpath (et compile ScenarioBase.java si besoin),
// et supprime resultats.csv avant chaque execution.
import express from "express";
import cors from "cors";
import { spawn } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const cfg = JSON.parse(fs.readFileSync(path.join(here, "config.json"), "utf8"));
const MOCK = process.env.MOCK === "1";

// Modes acceptes (doivent correspondre a ScenarioBase.java et a web/src/attacks.js)
const ATTAQUES = [
  "ddos", "ddos_bas", "low_slow", "lien", "epuisement", "sat_cloud",        // disponibilite
  "mitm", "ecoute",                                                          // confidentialite
  "spoofing", "falsification_ecg", "falsification", "rejeu", "byzantine",    // integrite
  "compromis", "propagation",                                                // resilience
  "sybil", "acces",                                                          // authentification
  "rafale",                                                                  // faux positifs
];
const DEFENSES = [
  "chiffrement", "auth", "confiance", "detection", "secours", "limitation", "isolement",
  "seuil_agrege", "seuil_long", "seuil_adaptatif", "archivage_local",
  "aesgcm", "tls", "hmac", "nonce", "validation", "gestion_confiance",
  "segmentation", "identite_unique", "certificats", "rbac",
];
const VALID = new Set([...ATTAQUES, ...DEFENSES]);

const app = express();
app.use(cors());
app.use(express.json());

const runs = new Map();
let counter = 0;

const resDir = () => path.resolve(MOCK ? path.join(here, "mock-out") : cfg.javaCwd, cfg.resultsDir);

function nettoyerCsv() {
  const f = path.join(resDir(), "resultats.csv");
  try { fs.rmSync(f, { force: true }); } catch (e) { return `impossible de supprimer ${f} (ouvert dans Excel ?)`; }
  return null;
}
nettoyerCsv();

function emit(run, type, data) {
  const ev = { type, data, t: Date.now() };
  run.lines.push(ev);
  for (const res of run.listeners) res.write(`data: ${JSON.stringify(ev)}\n\n`);
}

// ---------- Detection du classpath ----------
function walk(dir, depth, cb) {
  if (depth < 0) return;
  let entries;
  try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }
  for (const e of entries) {
    if (e.name === "node_modules" || e.name === ".git" || e.name === "fogsec-demo") continue;
    const full = path.join(dir, e.name);
    if (e.isDirectory()) walk(full, depth - 1, cb);
    else cb(full, e.name);
  }
}

let javaSetup = null; // { cp: string, display: string }
async function resolveJava(run) {
  if (javaSetup) return javaSetup;
  const root = path.resolve(cfg.javaCwd);
  emit(run, "info", `Recherche de ScenarioBase dans ${root} ...`);
  let classRoot = null, classFile = null, javaFile = null, fogRoot = null;
  const jars = [];
  walk(root, 7, (full, name) => {
    const n = full.replace(/\\/g, "/");
    if (name === "ScenarioBase.class" && n.endsWith("projet/fogsec/ScenarioBase.class") && !classRoot) {
      classRoot = path.resolve(full, "..", "..", ".."); classFile = full;
    }
    if (name === "ScenarioBase.java" && !javaFile) javaFile = full;
    if (name === "FogDevice.class" && n.endsWith("org/fog/entities/FogDevice.class") && !fogRoot) fogRoot = path.resolve(full, "..", "..", "..");
    if (name.toLowerCase().endsWith(".jar")) jars.push(full);
  });
  const base = [fogRoot, ...jars, ...(cfg.classpath || []).map((p) => path.resolve(root, p.replace("/*", "")))].filter(Boolean);
  const libStars = fs.existsSync(path.join(root, "lib")) ? [path.join(root, "lib", "*")] : [];
  const deps = [...new Set([...base, ...libStars])];

  const stale = classFile && javaFile && fs.statSync(javaFile).mtimeMs > fs.statSync(classFile).mtimeMs;
  if ((!classRoot || stale) && javaFile) {
    const out = path.join(here, ".fogsec-classes");
    fs.mkdirSync(out, { recursive: true });
    emit(run, "info", `${stale ? "Source plus recente que la classe" : "Classe introuvable"} -> compilation de ${javaFile}`);
    const srcRoots = [path.resolve(javaFile, "..", "..", "..")];
    const code = await new Promise((resolve) => {
      const jc = spawn("javac", ["-encoding", "UTF-8", "-cp", deps.join(path.delimiter), "-sourcepath", srcRoots.join(path.delimiter), "-d", out, javaFile], { cwd: root });
      jc.stdout.on("data", (c) => c.toString().split(/\r?\n/).filter(Boolean).forEach((l) => emit(run, "stdout", l)));
      jc.stderr.on("data", (c) => c.toString().split(/\r?\n/).filter(Boolean).forEach((l) => emit(run, "stderr", l)));
      jc.on("error", (e) => { emit(run, "error", `javac introuvable (${e.message}). Installe un JDK ou ajoute javac au PATH.`); resolve(1); });
      jc.on("close", resolve);
    });
    if (code !== 0) return null;
    classRoot = out;
  }
  if (!classRoot) {
    emit(run, "error", `Impossible de trouver ScenarioBase.class ni ScenarioBase.java sous ${root}. Verifie javaCwd dans server/config.json.`);
    return null;
  }
  const cpList = [classRoot, ...deps];
  javaSetup = { cp: cpList.join(path.delimiter) };
  emit(run, "info", `Classe trouvee : ${classRoot}`);
  return javaSetup;
}

function finish(run, name) {
  const topo = path.join(resDir(), `topologie_${name}.json`);
  try { run.result = JSON.parse(fs.readFileSync(topo, "utf8")); }
  catch (e) { emit(run, "error", `topologie introuvable : ${topo}`); }
  run.done = true;
  emit(run, "done", run.result || null);
  for (const res of run.listeners) res.end();
}

function abort(run, msg) {
  if (msg) emit(run, "error", msg);
  run.done = true;
  emit(run, "done", null);
  run.listeners.forEach((r) => r.end());
}

app.post("/api/run", (req, res) => {
  const modes = (req.body.modes || []).map(String).filter((m) => VALID.has(m));
  const name = `demo_${++counter}_${modes.join("+") || "base"}`;
  const id = String(counter);
  const run = { id, name, modes, lines: [], listeners: new Set(), done: false, result: null };
  runs.set(id, run);
  res.json({ id, name });

  setTimeout(async () => {
    const warn = nettoyerCsv();
    if (warn) emit(run, "stderr", warn);
    else emit(run, "info", "resultats.csv supprime (il sera recree avec l'en-tete a jour)");
    if (MOCK) { emit(run, "cmd", `java projet.fogsec.ScenarioBase ${name} ${modes.join(",")}`); return mock(run, name, modes); }

    const setup = await resolveJava(run);
    if (!setup) return abort(run);
    const args = [String(cfg.nbServices), String(cfg.nbPatientsParService), String(cfg.ecgIntervalMs), String(cfg.calculDonnees), name, modes.join(",")];
    emit(run, "cmd", `java -cp <classpath> ${cfg.mainClass} ${args.map((a) => a || '""').join(" ")}`);
    const child = spawn(cfg.javaBin, ["-cp", setup.cp, cfg.mainClass, ...args], { cwd: cfg.javaCwd });
    const pump = (type) => (chunk) => chunk.toString().split(/\r?\n/).filter(Boolean).forEach((l) => emit(run, type, l));
    child.stdout.on("data", pump("stdout"));
    child.stderr.on("data", pump("stderr"));
    child.on("error", (e) => abort(run, `lancement impossible : ${e.message}`));
    child.on("close", () => setTimeout(() => finish(run, name), 300));
  }, 150);
});

app.get("/api/stream/:id", (req, res) => {
  const run = runs.get(req.params.id);
  if (!run) return res.sendStatus(404);
  res.set({ "Content-Type": "text/event-stream", "Cache-Control": "no-cache", Connection: "keep-alive" });
  res.flushHeaders();
  for (const ev of run.lines) res.write(`data: ${JSON.stringify(ev)}\n\n`);
  if (run.done) return res.end();
  run.listeners.add(res);
  req.on("close", () => run.listeners.delete(res));
});

app.get("/api/info", (_req, res) => res.json({ mock: MOCK, nbServices: cfg.nbServices, nbPatients: cfg.nbPatientsParService }));
app.post("/api/reset", (_req, res) => res.json({ error: nettoyerCsv() }));

// ---- Mode repetition : PAS de vraie simulation, valeurs illustratives (badge visible dans l'UI) ----
// Defense qui "neutralise" chaque attaque (au moins une des listees suffit)
const DEF_DE = {
  ddos: ["detection"], compromis: ["isolement"], spoofing: ["auth"], lien: ["secours"], epuisement: ["limitation"],
  ddos_bas: ["seuil_agrege"], low_slow: ["seuil_long"], sat_cloud: ["archivage_local"],
  mitm: ["aesgcm", "chiffrement", "tls"], ecoute: ["tls", "aesgcm", "chiffrement"],
  falsification_ecg: ["hmac"], falsification: ["hmac"], rejeu: ["nonce"],
  byzantine: ["validation", "gestion_confiance"], propagation: ["segmentation", "isolement"],
  sybil: ["identite_unique", "certificats"], acces: ["rbac"], rafale: ["seuil_adaptatif"],
};

function mock(run, name, modes) {
  const has = (m) => modes.includes(m);
  const prot = (a) => has(a) && DEF_DE[a].some(has);          // attaque presente ET defendue
  const S = cfg.nbServices, P = cfg.nbPatientsParService;
  const iso = has("isolement"), seg = has("segmentation");
  const compromisActif = has("compromis") || has("propagation");
  const flood0 = prot("ddos") || prot("ddos_bas") || prot("low_slow") || prot("sybil");
  const dev = [
    { nom: "cloud", niveau: 0, mips: 44800, parent: null, latence_lien_ms: 0, energie_J: 0, modules: has("archivage_local") ? [] : ["stockage_dossier"], tuples_recus: 0, tuples_bloques: 0, tuples_perdus: 0 },
    { nom: "hopital", niveau: 1, mips: 20000, parent: "cloud", latence_lien_ms: 100, energie_J: 0, modules: has("confiance") || has("archivage_local") ? ["analyse_ecg"] : [], tuples_recus: 0, tuples_bloques: prot("acces") ? 485 : 0, tuples_perdus: has("propagation") && !iso ? 700 : 0, compromis: has("propagation") && !iso },
  ];
  const sens = [];
  for (let s = 0; s < S; s++) {
    const derniere = s === S - 1;
    const bloque = flood0 && s === 0 ? 480 : 0;
    const touche = (compromisActif && derniere) || (has("propagation") && !iso && !seg);
    const perdu = touche && !(has("compromis") && iso && derniere) ? 900 : 0;
    dev.push({ nom: `service-${s}`, niveau: 2, mips: 10000, parent: "hopital", latence_lien_ms: 4, energie_J: 0, modules: has("confiance") || has("archivage_local") ? [] : ["collecte", "analyse_ecg"], tuples_recus: 1200, tuples_bloques: bloque, tuples_perdus: perdu, compromis: touche && perdu > 0, byzantin: has("byzantine") && derniere });
    for (let p = 0; p < P; p++) {
      const parent = compromisActif && iso && derniere && S > 1 ? "service-0" : `service-${s}`;
      const bl = (has("limitation") && has("epuisement") && s === 0 && p === 0) || (prot("rejeu") && s === 0 && p === 0) ? 300 : 0;
      dev.push({ nom: `wearable-${s}-${p}`, niveau: 3, mips: 1000, parent, latence_lien_ms: s === 0 && has("lien") ? (has("secours") ? 10 : 50) : 2, energie_J: 0, modules: [], tuples_recus: 300, tuples_bloques: bl, tuples_perdus: 0 });
    }
    const add = (n, type, appareil, ms, prefix) => { if (s === 0) for (let a = 0; a < n; a++) sens.push({ nom: `${prefix}-${a}`, type: type.replace("{i}", a), appareil, intervalle_ms: ms, malveillant: true }); };
    if (has("ddos")) add(5, "FLOOD", "service-0", 1, "attaquant");
    if (has("ddos_bas")) add(5, "FLOOD_{i}", "service-0", 4, "attaquant-bas");
    if (has("low_slow")) add(5, "FLOOD_LS", "service-0", 18, "lowslow");
    if (has("sybil")) add(5, "SYBIL", "service-0", 5, "sybil");
  }
  if (has("spoofing")) for (let a = 0; a < 5; a++) sens.push({ nom: `faux-${a}`, type: has("auth") ? "ECG_FAUX" : "ECG", appareil: `wearable-0-${a % P}`, intervalle_ms: 5, malveillant: true });
  if (has("epuisement")) for (let a = 0; a < 5; a++) sens.push({ nom: `epuiseur-${a}`, type: "FLOODW", appareil: "wearable-0-0", intervalle_ms: 2, malveillant: true });
  if (has("rejeu")) for (let a = 0; a < 5; a++) sens.push({ nom: `rejeu-${a}`, type: "REJEU", appareil: "wearable-0-0", intervalle_ms: 10, malveillant: true });
  if (has("sat_cloud")) for (let a = 0; a < 5; a++) sens.push({ nom: `flood-cloud-${a}`, type: "FLOODC", appareil: "hopital", intervalle_ms: 1, malveillant: true });
  if (has("acces")) for (let a = 0; a < 5; a++) sens.push({ nom: `intrus-${a}`, type: "ACCES", appareil: "hopital", intervalle_ms: 20, malveillant: true });

  const att = modes.filter((m) => ATTAQUES.includes(m)).length;
  const nbProt = modes.filter((m) => ATTAQUES.includes(m) && prot(m)).length;
  const lat = 27 + (att - nbProt) * 90 + nbProt * 6;
  const enc = has("chiffrement") || has("aesgcm") || has("tls");
  const nbCompromis = has("propagation") ? (iso ? 1 : seg ? 2 : S + 1) : has("compromis") ? 1 : 0;
  const mesures = {
    latence_ms: lat,
    energie_J: 1000 + att * (nbProt ? 40 : 300),
    cout_cloud: 12,
    usage_reseau: 0.4,
    tuples_bloques: dev.reduce((a, d) => a + d.tuples_bloques, 0),
    tuples_perdus: dev.reduce((a, d) => a + d.tuples_perdus, 0),
    tuples_inspectes: 0, tuples_retardes: 0,
    noeuds_compromis: nbCompromis,
    donnees_lisibles: has("mitm") && !enc ? 4906 : 0,
    paquets_ecoutes: has("ecoute") && !enc ? 17405 : 0,
    alertes_fausses: has("falsification") && !has("hmac") ? 1400 : 0,
    alertes_manquees: has("falsification") && !has("hmac") ? 1400 : 0,
    falsifications_detectees: (has("falsification") || has("falsification_ecg")) && has("hmac") ? 2800 : 0,
    ecg_corrompus: has("falsification_ecg") && !has("hmac") ? 190 : 0,
    rejeux_detectes: has("rejeu") && has("nonce") ? 970 : 0,
    rejeux_acceptes: has("rejeu") && !has("nonce") ? 970 : 0,
    resultats_faux: has("byzantine") && !has("validation") ? (has("gestion_confiance") ? 15 : 4200) : 0,
    byzantins_detectes: has("byzantine") && has("validation") ? 4243 : 0,
    noeuds_exclus: has("byzantine") && has("gestion_confiance") ? 5 : 0,
    sybil_acceptes: has("sybil") && !prot("sybil") ? 4600 : 0,
    sybil_bloques: prot("sybil") ? 1945 : 0,
    acces_accordes: has("acces") && !has("rbac") ? 485 : 0,
    acces_refuses: has("acces") && has("rbac") ? 485 : 0,
    latence_archivage_ms: has("sat_cloud") && !has("archivage_local") ? 1850 : 0.01,
    fpr: has("rafale") ? (has("seuil_adaptatif") ? 0 : 0.31) : 0,
  };
  const topo = { scenario: name, modes, mesures, appareils: dev, capteurs: sens };
  fs.mkdirSync(resDir(), { recursive: true });
  fs.writeFileSync(path.join(resDir(), `topologie_${name}.json`), JSON.stringify(topo));
  const lines = ["[MOCK] valeurs illustratives, pas de simulation reelle", `Scenario : ${name}  modes = [${modes.join(", ")}]`, "Simulation en cours...",
    "===== MESURES [" + name + "] =====", `Latence moyenne de la boucle (ms) : ${lat}`, "[MOCK] fin"];
  let i = 0;
  const tick = setInterval(() => { if (i < lines.length) emit(run, "stdout", lines[i++]); else { clearInterval(tick); finish(run, name); } }, 350);
}

app.listen(cfg.port, () => console.log(`FogSec backend sur http://localhost:${cfg.port} ${MOCK ? "(MODE MOCK)" : ""}`));
