import React, { useEffect, useMemo, useRef, useState } from "react";
import { motion, AnimatePresence } from "framer-motion";
import { ShieldCheck, ShieldAlert, Play, RotateCcw, Columns2, Activity, Zap, Terminal, GitCompare, Check, Network } from "lucide-react";
import { ATTAQUES, EXTRAS, GROUPES, METRIQUES } from "./attacks.js";
import { buildTopo } from "./topo.js";
import Scene from "./Scene.jsx";
import ArchitectureView from "./ArchitectureView.jsx";

const PHASES = ["Attaque", "Impact", "Défense", "Résultat"];
const COMMUNES = ["latence_ms", "energie_J", "tuples_bloques", "tuples_perdus"];
const uniq = (a) => [...new Set(a)];

function runScenario(modes, label, log) {
  return fetch("/api/run", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ modes }) })
      .then((r) => r.json())
      .then(({ id }) => new Promise((resolve) => {
        const es = new EventSource(`/api/stream/${id}`);
        es.onmessage = (m) => {
          const ev = JSON.parse(m.data);
          if (ev.type === "done") { es.close(); resolve(ev.data); }
          else log({ kind: ev.type, text: ev.data, label });
        };
        es.onerror = () => { es.close(); log({ kind: "error", text: "connexion au backend perdue (le serveur tourne-t-il ?)", label }); resolve(null); };
      }));
}

function useCount(target, ms = 700) {
  const [v, setV] = useState(target ?? 0);
  const prev = useRef(target ?? 0);
  useEffect(() => {
    if (target == null) return;
    const from = prev.current, t0 = performance.now();
    let raf;
    const step = (t) => {
      const k = Math.min(1, (t - t0) / ms);
      setV(from + (target - from) * (1 - Math.pow(1 - k, 3)));
      if (k < 1) raf = requestAnimationFrame(step); else prev.current = target;
    };
    raf = requestAnimationFrame(step);
    return () => cancelAnimationFrame(raf);
  }, [target]);
  return target == null ? null : v;
}

export default function App() {
  const [page, setPage] = useState("sim"); // "sim" | "archi"

  const [selected, setSelected] = useState(["ddos"]);
  const [extras, setExtras] = useState([]);
  const [choix, setChoix] = useState({});            // defense choisie pour les attaques qui en proposent plusieurs
  const [lines, setLines] = useState([]);
  const [busy, setBusy] = useState(false);
  const [phase, setPhase] = useState(-1);
  const [base, setBase] = useState(null);
  const [sans, setSans] = useState(null);
  const [avec, setAvec] = useState(null);
  const [view, setView] = useState("split");
  const [focus, setFocus] = useState("ddos");
  const [info, setInfo] = useState({ mock: false, nbServices: 2, nbPatients: 5 });
  const termRef = useRef(null);

  useEffect(() => { fetch("/api/info").then((r) => r.json()).then(setInfo).catch(() => {}); }, []);
  useEffect(() => { if (termRef.current) termRef.current.scrollTop = termRef.current.scrollHeight; }, [lines]);
  useEffect(() => { if (!selected.includes(focus)) setFocus(selected[0] || "ddos"); }, [selected]);

  const log = (l) => setLines((p) => [...p, l]);
  const toggle = (set, v) => set((p) => (p.includes(v) ? p.filter((x) => x !== v) : [...p, v]));
  const toggleAttaque = (k) => {
    toggle(setSelected, k);
    setSans(null); setAvec(null); setPhase(-1);   // les anciens resultats ne correspondent plus a la selection
  };
  const nS = info.nbServices, nP = info.nbPatients;

  // modes envoyes a Java
  const modesSans = useMemo(() => uniq(selected.flatMap((k) => [k, ...(ATTAQUES[k].inclus || [])])), [selected]);
  const defModes = useMemo(() => uniq([...selected.map((k) => choix[k] || ATTAQUES[k].defense), ...extras]), [selected, choix, extras]);
  const modesAvec = useMemo(() => uniq([...modesSans, ...defModes]), [modesSans, defModes]);

  const prevSans = useMemo(() => buildTopo(modesSans, nS, nP), [modesSans, nS, nP]);
  const prevAvec = useMemo(() => buildTopo(modesAvec, nS, nP), [modesAvec, nS, nP]);
  const sansTopo = sans || prevSans, avecTopo = avec || prevAvec;

  // tuiles supplementaires : metriques specifiques des attaques selectionnees
  const extraKeys = useMemo(
      () => uniq(selected.flatMap((k) => ATTAQUES[k].mesures || [])).filter((k) => !COMMUNES.includes(k) && METRIQUES[k]),
      [selected]
  );

  async function lancer(mode) {
    if (busy || !selected.length) return;
    setBusy(true);
    try {
      if (!base) {
        log({ kind: "sep", text: "RÉFÉRENCE (infrastructure saine)" });
        setBase(await runScenario([], "REF", log));
      }
      if (mode !== "avec") {
        setPhase(0); setView(mode === "sans" ? "sans" : "split"); setAvec(null);
        log({ kind: "sep", text: `SANS PROTECTION — ${modesSans.join(", ")}` });
        setSans(await runScenario(modesSans, "SANS", log));
        setPhase(1);
      }
      if (mode !== "sans") {
        setPhase(2); setView(mode === "avec" ? "avec" : "split");
        log({ kind: "sep", text: `AVEC PROTECTION — ${defModes.join(", ")}` });
        setAvec(await runScenario(modesAvec, "AVEC", log));
        setPhase(3);
      }
    } finally { setBusy(false); }
  }
  const reset = () => { setSans(null); setAvec(null); setPhase(-1); setLines([]); fetch("/api/reset", { method: "POST" }); };

  const fa = ATTAQUES[focus] || ATTAQUES.ddos;
  const defNom = (k) => {
    const a = ATTAQUES[k];
    return a.options?.find((o) => o.mode === (choix[k] || a.defense))?.nom || a.defenseNom;
  };

  return (
      <div className="app">
        <header>
          <div className="brand"><div className="logo"><ShieldCheck size={20} /></div><div><h1>FogSec</h1><p>Sécurisation d'une infrastructure Fog · hôpital connecté</p></div></div>

          <div className="stepper">
            {PHASES.map((p, i) => <div key={p} className={"st " + (i === phase ? "cur" : i < phase ? "past" : "")}><i>{i < phase ? <Check size={12} /> : i + 1}</i>{p}</div>)}
          </div>

          {/* --- NOUVEAU : Onglets de navigation --- */}
          <div className="tabs">
            <button className={page === "sim" ? "on" : ""} onClick={() => setPage("sim")}>
              <Play size={14} /> Simulation
            </button>
            <button className={page === "archi" ? "on" : ""} onClick={() => setPage("archi")}>
              <Network size={14} /> Architecture
            </button>
          </div>

          {info.mock && <div className="mock">MODE RÉPÉTITION · valeurs illustratives</div>}
        </header>

        {/* --- NOUVEAU : Rendu conditionnel --- */}
        {page === "archi" ? (
            <ArchitectureView />
        ) : (
            <>
              <aside className="side">
                {GROUPES.map((g) => {
                  const items = Object.entries(ATTAQUES).filter(([, a]) => a.groupe === g);
                  if (!items.length) return null;
                  return (
                      <div key={g}>
                        <h2>{g}</h2>
                        <div className="cards">
                          {items.map(([k, a]) => {
                            const on = selected.includes(k);
                            return (
                                <div key={k} className="cw">
                                  <motion.button whileTap={{ scale: 0.97 }} className={"acard " + (on ? "on" : "")} onClick={() => toggleAttaque(k)} disabled={busy}>
                                    <span className="ico">{a.icone}</span>
                                    <span className="txt"><b>{a.nom}</b><small>{a.resume}</small><em><ShieldCheck size={11} /> {defNom(k)}</em></span>
                                  </motion.button>
                                  {on && a.options && (
                                      <div className="opts">
                                        {a.options.map((o) => (
                                            <button key={o.mode} disabled={busy}
                                                    className={(choix[k] || a.defense) === o.mode ? "on" : ""}
                                                    onClick={() => { setChoix((c) => ({ ...c, [k]: o.mode })); setAvec(null); }}>
                                              {o.nom}
                                            </button>
                                        ))}
                                      </div>
                                  )}
                                </div>
                            );
                          })}
                        </div>
                      </div>
                  );
                })}
                <h2>Défenses globales</h2>
                {Object.entries(EXTRAS).map(([k, e]) => (
                    <button key={k} className={"sw " + (extras.includes(k) ? "on" : "")} onClick={() => toggle(setExtras, k)} disabled={busy}>
                      <span className="knob" /><span><b>{e.nom}</b><small>{e.info}</small></span>
                    </button>
                ))}
                <div className="actions">
                  <button className="btn danger" disabled={busy || !selected.length} onClick={() => lancer("sans")}><ShieldAlert size={16} /> Sans protection</button>
                  <button className="btn ok" disabled={busy || !selected.length} onClick={() => lancer("avec")}><ShieldCheck size={16} /> Avec protection</button>
                  <button className="btn main" disabled={busy || !selected.length} onClick={() => lancer("both")}><GitCompare size={16} /> Comparer les deux</button>
                  <button className="btn ghost" disabled={busy} onClick={reset}><RotateCcw size={14} /> Réinitialiser</button>
                </div>
                {busy && <div className="running"><Activity size={14} /> Simulation en cours…</div>}
              </aside>

              <main>
                <section className="stage">
                  <div className="stagebar">
                    <div className="seg">
                      {[["split", "Côte à côte", <Columns2 size={14} key="s" />], ["sans", "Sans protection", <ShieldAlert size={14} key="a" />], ["avec", "Avec protection", <ShieldCheck size={14} key="b" />]].map(([k, l, ic]) =>
                          <button key={k} className={view === k ? "on " + k : ""} onClick={() => setView(k)}>{ic} {l}</button>)}
                    </div>
                    <div className="legend"><i className="d ok" />sain<i className="d warn" />lien dégradé<i className="d bad" />touché<i className="d def" />protégé<i className="d atk" />attaque</div>
                  </div>
                  <div className={"scenes " + view}>
                    {view !== "avec" && <SceneCard title="SANS PROTECTION" cls="sans" topo={sansTopo} done={!!sans} />}
                    {view !== "sans" && <SceneCard title="AVEC PROTECTION" cls="avec" topo={avecTopo} done={!!avec} />}
                  </div>
                </section>

                <div className="kpiwrap">
                  <section className="kpis">
                    <Kpi label="Latence boucle ECG → alarme" unit="ms" k="latence_ms" base={base} sans={sans} avec={avec} />
                    <Kpi label="Énergie totale" unit="J" k="energie_J" base={base} sans={sans} avec={avec} />
                    <Kpi label="Tuples bloqués" unit="" k="tuples_bloques" int base={base} sans={sans} avec={avec} />
                    <Kpi label="Tuples perdus" unit="" k="tuples_perdus" int base={base} sans={sans} avec={avec} />
                  </section>
                  {extraKeys.length > 0 && (
                      <section className="kpis extra">
                        {extraKeys.map((k) => (
                            <Kpi key={k} k={k} label={METRIQUES[k].label} unit={METRIQUES[k].unit} fmt={METRIQUES[k].fmt} int={METRIQUES[k].fmt === "int"} base={base} sans={sans} avec={avec} />
                        ))}
                      </section>
                  )}
                </div>

                <section className="detail">
                  <div className="dhead">
                    <h2>Détail technique</h2>
                    <div className="chips">{selected.map((k) => <button key={k} className={focus === k ? "on" : ""} onClick={() => setFocus(k)}>{ATTAQUES[k].icone} {ATTAQUES[k].nom}</button>)}</div>
                  </div>
                  <AnimatePresence mode="wait">
                    <motion.div key={focus + (choix[focus] || "")} className="phases" initial={{ opacity: 0, y: 6 }} animate={{ opacity: 1, y: 0 }} exit={{ opacity: 0 }}>
                      {fa.phases.map((p, i) => (
                          <div key={i} className={"ph " + (i === phase ? "cur" : "") + (i < 2 ? " red" : " grn")}>
                            <span className="n">{i + 1} · {PHASES[i]}</span>
                            <b>{p.titre}</b><p>{p.texte}</p>{p.code && <code>{p.code}</code>}
                          </div>
                      ))}
                    </motion.div>
                  </AnimatePresence>
                </section>
              </main>

              <aside className="term">
                <div className="termbar"><span className="dots"><i /><i /><i /></span><Terminal size={13} /> backend · iFogSim</div>
                <div className="termbody" ref={termRef}>
                  {lines.length === 0 && <div className="dim">$ en attente d'une simulation…</div>}
                  {lines.map((l, i) => l.kind === "sep"
                      ? <div key={i} className="sep">▌ {l.text}</div>
                      : <div key={i} className={"ln k-" + l.kind}>{l.label && <span className={"ttag " + l.label}>{l.label}</span>}{l.kind === "cmd" && <span className="prompt">$ </span>}{l.text}</div>)}
                </div>
              </aside>
            </>
        )}
      </div>
  );
}

function SceneCard({ title, cls, topo, done }) {
  return (
      <div className={"scenecard " + cls}>
        <div className="scenehead"><span className="pill">{title}</span><span className="state">{done ? "résultat réel de la simulation" : "aperçu"}</span></div>
        <Scene topo={topo} side={cls} />
      </div>
  );
}

function Kpi({ label, unit, k, base, sans, avec, int, fmt }) {
  const vs = sans?.mesures?.[k], va = avec?.mesures?.[k], vb = base?.mesures?.[k];
  const s = useCount(vs), a = useCount(va);
  const f = (x) => {
    if (x == null) return "—";
    if (fmt === "pct") return (x * 100).toFixed(1) + " %";
    if (int) return Math.round(x).toLocaleString("fr-FR");
    return Math.abs(x) >= 100 ? Math.round(x).toLocaleString("fr-FR") : x.toFixed(1);
  };
  const delta = (v) => (v != null && vb != null && vb > 0 ? Math.round(((v - vb) / vb) * 100) : null);
  const ds = delta(vs), da = delta(va);
  return (
      <div className="kpi">
        <span className="kl">{label}</span>
        <div className="kv">
          <div className="sv"><small>sans</small><b>{f(s)}</b>{ds != null && <u className="d r">{ds > 0 ? "+" : ""}{ds}%</u>}</div>
          <div className="av"><small>avec</small><b>{f(a)}</b>{da != null && <u className="d g">{da > 0 ? "+" : ""}{da}%</u>}</div>
        </div>
        {vb != null && <span className="ref">référence : {f(vb)} {unit}</span>}
      </div>
  );
}