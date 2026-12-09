import React, { useMemo, useState } from "react";

const W = 860, H = 420;
const ROW = [46, 146, 252, 360];
const ZONES = ["CLOUD", "HÔPITAL", "SERVICES", "WEARABLES"];
const C = { ok: "#34d399", warn: "#fbbf24", bad: "#fb4b5c", def: "#4f9dff", atk: "#ff3b52", pkt: "#7dd3fc" };

function layout(topo) {
  const dev = topo.appareils || [];
  const kids = {};
  dev.forEach((d) => (kids[d.parent || "root"] ||= []).push(d));
  const leaves = (d) => ((kids[d.nom] || []).length ? kids[d.nom].reduce((s, k) => s + leaves(k), 0) : 1);
  const pos = {};
  const X0 = 120, X1 = W - 92;
  const place = (name, x0, x1) => {
    const ch = kids[name] || [];
    const tot = ch.reduce((s, k) => s + leaves(k), 0) || 1;
    let cur = x0;
    ch.forEach((k) => {
      const w = ((x1 - x0) * leaves(k)) / tot;
      pos[k.nom] = { x: cur + w / 2, y: ROW[k.niveau] };
      place(k.nom, cur, cur + w);
      cur += w;
    });
  };
  const root = (kids.root || [])[0];
  if (root) { pos[root.nom] = { x: (X0 + X1) / 2, y: ROW[0] }; place(root.nom, X0, X1); }
  return pos;
}

const lerp = (a, b, t) => ({ x: a.x + (b.x - a.x) * t, y: a.y + (b.y - a.y) * t });
const P = (a, b) => `M${a.x.toFixed(1)},${a.y.toFixed(1)} L${b.x.toFixed(1)},${b.y.toFixed(1)}`;

function Packet({ a, b, dur, color, delay = 0, r = 3, fade = false, glow = false }) {
  return (
    <circle r={r} fill={color} filter={glow ? "url(#glow)" : undefined}>
      <animateMotion dur={`${dur}s`} begin={`${delay}s`} repeatCount="indefinite" path={P(a, b)} />
      {fade && <animate attributeName="opacity" values="1;1;0" keyTimes="0;0.7;1" dur={`${dur}s`} begin={`${delay}s`} repeatCount="indefinite" />}
    </circle>
  );
}

export default function Scene({ topo, side }) {
  const [hover, setHover] = useState(null);
  const pos = useMemo(() => layout(topo), [topo]);
  const dev = topo.appareils || [];
  const byName = Object.fromEntries(dev.map((d) => [d.nom, d]));
  const atk = (topo.capteurs || []).filter((c) => c.malveillant);
  const atkPos = {};
  const gap = Math.min(26, 270 / Math.max(1, atk.length));
  atk.forEach((c, i) => { atkPos[c.nom] = { x: 34, y: 120 + i * gap }; });

  const hitHosts = {};
  atk.forEach((c) => {
    const host = byName[c.appareil];
    const blocked = c.type === "ECG_FAUX" || (host && host.tuples_bloques > 0);
    (hitHosts[c.appareil] ||= { blocked: false, n: 0, type: c.type });
    hitHosts[c.appareil].n++;
    if (blocked) hitHosts[c.appareil].blocked = true;
  });

  return (
    <div className={"scene " + side}>
      <svg viewBox={`0 0 ${W} ${H}`} onMouseLeave={() => setHover(null)}>
        <defs>
          <filter id="glow" x="-50%" y="-50%" width="200%" height="200%"><feGaussianBlur stdDeviation="3" result="b" /><feMerge><feMergeNode in="b" /><feMergeNode in="SourceGraphic" /></feMerge></filter>
          <linearGradient id="zoneA" x1="0" x2="1"><stop offset="0" stopColor="#ffffff" stopOpacity="0.05" /><stop offset="1" stopColor="#ffffff" stopOpacity="0" /></linearGradient>
        </defs>

        {ZONES.map((z, i) => (
          <g key={z}>
            <rect x="0" y={ROW[i] - 40} width={W} height="80" fill="url(#zoneA)" opacity={i % 2 ? 0.6 : 1} />
            <text x={W - 8} y={ROW[i] + 4} className="zone" textAnchor="end">{z}</text>
          </g>
        ))}
        {atk.length > 0 && <text x="8" y="100" className="zone atkzone">ATTAQUANT</text>}

        {/* liens legitimes */}
        {dev.map((d) => {
          const a = pos[d.nom], b = d.parent && pos[d.parent];
          if (!a || !b) return null;
          const parent = byName[d.parent];
          const slow = d.latence_lien_ms > 10 && d.niveau === 3;
          const lossy = parent && parent.tuples_perdus > 0;
          const col = slow ? C.warn : lossy ? C.bad : C.pkt;
          const dur = slow ? 3.2 : d.niveau === 1 ? 2.4 : d.niveau === 2 ? 1.6 : 1.2;
          const n = d.niveau === 3 ? 1 : 2;
          return (
            <g key={"e" + d.nom}>
              <path d={P(a, b)} className={"link " + (slow ? "slow" : lossy ? "lossy" : "")} />
              {Array.from({ length: n }).map((_, i) => (
                <Packet key={i} a={a} b={lossy ? lerp(a, b, 0.6) : b} dur={dur} delay={(i * dur) / n + (a.x % 7) * 0.07} color={col} fade={lossy} />
              ))}
            </g>
          );
        })}

        {/* vecteurs d'attaque */}
        {atk.map((c, ci) => {
          const a = atkPos[c.nom], hp = pos[c.appareil], host = byName[c.appareil];
          if (!a || !hp) return null;
          const blocked = c.type === "ECG_FAUX" || (host && host.tuples_bloques > 0);
          const end = blocked ? lerp(a, hp, 0.86) : hp;
          const fast = c.type === "FLOOD" ? 0.7 : c.type === "FLOODW" ? 0.9 : 1.3;
          const fake = c.type === "ECG" || c.type === "ECG_FAUX";
          return (
            <g key={c.nom}>
              <path d={P(a, hp)} className={"link atk " + (blocked ? "stopped" : "")} />
              {[0, 1, 2].map((i) => <Packet key={i} a={a} b={end} dur={fast} delay={i * (fast / 3) + ci * 0.05} color={fake ? "#f0abfc" : C.atk} r={3.2} fade={blocked} glow />)}
              <g transform={`translate(${a.x},${a.y})`} onMouseEnter={() => setHover({ kind: "atk", c })}>
                <polygon points="0,-11 10,7 -10,7" fill={C.atk} stroke="#fff" strokeWidth="1" filter="url(#glow)" />
                <text y="19" className="lbl sm">{c.type}</text>
              </g>
            </g>
          );
        })}

        {/* noeuds */}
        {dev.map((d) => {
          const p = pos[d.nom]; if (!p) return null;
          const hit = hitHosts[d.nom];
          const comp = d.tuples_perdus > 0;
          const blocked = d.tuples_bloques > 0 || (hit && hit.blocked);
          const saturated = hit && !hit.blocked && (hit.type === "FLOOD" || hit.type === "FLOODW");
          const warn = d.latence_lien_ms > 10 && d.niveau === 3;
          const col = comp || saturated ? C.bad : blocked ? C.def : warn ? C.warn : C.ok;
          return (
            <g key={d.nom} transform={`translate(${p.x},${p.y})`} className="node" onMouseEnter={() => setHover({ kind: "dev", d })}>
              {(comp || saturated) && <circle r={d.niveau === 3 ? 20 : 34} fill="none" stroke={C.bad} strokeWidth="2"><animate attributeName="r" values={d.niveau === 3 ? "14;26" : "26;44"} dur="1.1s" repeatCount="indefinite" /><animate attributeName="opacity" values="0.9;0" dur="1.1s" repeatCount="indefinite" /></circle>}
              {blocked && <circle r={d.niveau === 3 ? 18 : 32} fill="none" stroke={C.def} strokeWidth="2.5" strokeDasharray="6 4" filter="url(#glow)"><animateTransform attributeName="transform" type="rotate" from="0" to="360" dur="6s" repeatCount="indefinite" /></circle>}
              <Shape d={d} col={col} />
              {d.niveau < 3 && <text y={d.niveau === 0 ? 36 : 32} className="lbl">{d.nom}</text>}
              {d.niveau === 2 && d.modules?.length > 0 && <text y="44" className="lbl sm">{d.modules.join(" · ")}</text>}
              {d.niveau === 1 && d.modules?.length > 0 && <text y="44" className="lbl sm">{d.modules.join(" · ")}</text>}
              {comp && <text y="4" className="mark">✕</text>}
              {blocked && d.niveau < 3 && <text y="-26" className="tag def">🛡 BLOQUÉ</text>}
              {saturated && d.niveau < 3 && <text y="-26" className="tag bad">SATURÉ</text>}
              {comp && <text y="-26" className="tag bad">COMPROMIS</text>}
              {d.niveau === 3 && hit && hit.type === "FLOODW" && <Battery drained={!hit.blocked} />}
              {d.niveau === 3 && hit && hit.type === "ECG_FAUX" && <text y="-16" className="tag def">🔒</text>}
              {d.niveau === 3 && warn && <text y="24" className="tag warn">{d.latence_lien_ms}ms</text>}
            </g>
          );
        })}
      </svg>

      {hover && <Info h={hover} />}
    </div>
  );
}

function Shape({ d, col }) {
  if (d.niveau === 0) return <path d="M-34,12 a14,14 0 0 1 6,-26 a20,20 0 0 1 38,-4 a16,16 0 0 1 20,16 a11,11 0 0 1 -2,14 z" fill={col} fillOpacity="0.18" stroke={col} strokeWidth="2.2" />;
  if (d.niveau === 1) return <g><rect x="-48" y="-18" width="96" height="36" rx="9" fill={col} fillOpacity="0.16" stroke={col} strokeWidth="2.2" /><path d="M-6,-9v18M-15,0h18" stroke={col} strokeWidth="3.2" strokeLinecap="round" transform="translate(21 0)" /><rect x="-38" y="-8" width="22" height="16" rx="2" fill="none" stroke={col} strokeWidth="1.6" /></g>;
  if (d.niveau === 2) return <g><rect x="-40" y="-15" width="80" height="30" rx="7" fill={col} fillOpacity="0.16" stroke={col} strokeWidth="2.2" /><circle cx="-26" cy="-4" r="2.4" fill={col} /><circle cx="-26" cy="5" r="2.4" fill={col} /><path d="M-14,-4h36M-14,5h26" stroke={col} strokeWidth="2" strokeLinecap="round" /></g>;
  return <g><circle r="11" fill={col} fillOpacity="0.2" stroke={col} strokeWidth="2.2" /><path d="M-6,1 l3,0 l2,-5 l3,9 l2,-4 l3,0" fill="none" stroke={col} strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" /></g>;
}

function Battery({ drained }) {
  return (
    <g transform="translate(-9,-30)">
      <rect width="18" height="8" rx="2" fill="none" stroke={drained ? C.bad : C.ok} strokeWidth="1.4" />
      <rect x="1.5" y="1.5" height="5" rx="1" fill={drained ? C.bad : C.ok}>
        {drained ? <animate attributeName="width" values="15;2;15" dur="2.4s" repeatCount="indefinite" /> : <set attributeName="width" to="15" />}
      </rect>
    </g>
  );
}

function Info({ h }) {
  if (h.kind === "atk") {
    const c = h.c;
    return <div className="info"><b>⚠ {c.nom}</b><span>type de tuple : {c.type}</span><span>cible : {c.appareil}</span><span>1 tuple toutes les {c.intervalle_ms} ms</span></div>;
  }
  const d = h.d;
  const lvl = ["Cloud", "Hôpital (fog)", "Passerelle", "Wearable"][d.niveau];
  return (
    <div className="info">
      <b>{d.nom}</b><em>{lvl}</em>
      <span>{d.mips} MIPS · lien vers parent {d.latence_lien_ms} ms</span>
      {d.modules?.length > 0 && <span>modules : {d.modules.join(", ")}</span>}
      {d.tuples_recus > 0 && <span>reçus {d.tuples_recus} · bloqués {d.tuples_bloques} · perdus {d.tuples_perdus}</span>}
    </div>
  );
}
