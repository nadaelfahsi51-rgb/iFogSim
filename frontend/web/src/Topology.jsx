import React, { useMemo } from "react";

// Dessine la topologie réelle exportée par ScenarioBase (topologie_<scenario>.json)
export default function Topology({ data }) {
  const { nodes, edges, W, H } = useMemo(() => layout(data), [data]);
  return (
    <svg viewBox={`0 0 ${W} ${H}`} className="topo">
      {edges.map((e, i) => <line key={i} x1={e.a.x} y1={e.a.y} x2={e.b.x} y2={e.b.y} className={"edge " + (e.bad ? "bad" : e.slow ? "slow" : "")} />)}
      {nodes.map((n) => (
        <g key={n.id} transform={`translate(${n.x},${n.y})`}>
          {n.attacker ? <polygon points="0,-11 10,8 -10,8" className="atk" /> : <circle r={n.r} className={"node " + n.cls} />}
          <text y={n.attacker ? 22 : n.r + 13} className="lbl">{n.label}</text>
          {n.badge && <text y={4} className="badge">{n.badge}</text>}
        </g>
      ))}
      <g transform={`translate(12,${H - 14})`} className="legend">
        <circle r="5" className="node ok" /><text x="10" y="4">sain</text>
        <circle cx="60" r="5" className="node warn" /><text x="70" y="4">dégradé</text>
        <circle cx="140" r="5" className="node bad" /><text x="150" y="4">perte / saturé</text>
        <circle cx="250" r="5" className="node def" /><text x="260" y="4">bloque des attaques</text>
        <polygon points="400,-6 407,6 393,6" className="atk" /><text x="414" y="4">capteur malveillant</text>
      </g>
    </svg>
  );
}

function layout(data) {
  const W = 860, H = 440;
  const dev = data.appareils || [];
  const byParent = {};
  dev.forEach((d) => { (byParent[d.parent || "root"] ||= []).push(d); });
  const pos = {};
  const place = (name, x0, x1, y) => {
    const kids = byParent[name] || [];
    const total = kids.reduce((s, k) => s + Math.max(1, leaves(k)), 0);
    let cur = x0;
    kids.forEach((k) => {
      const w = ((x1 - x0) * Math.max(1, leaves(k))) / total;
      pos[k.nom] = { x: cur + w / 2, y };
      place(k.nom, cur, cur + w, y + 105);
      cur += w;
    });
  };
  const leaves = (d) => {
    const kids = byParent[d.nom] || [];
    return kids.length ? kids.reduce((s, k) => s + leaves(k), 0) : 1;
  };
  const root = (byParent.root || [])[0];
  if (root) { pos[root.nom] = { x: W / 2, y: 40 }; place(root.nom, 20, W - 20, 145); }

  const atkOn = {};
  (data.capteurs || []).filter((c) => c.malveillant).forEach((c) => { (atkOn[c.appareil] ||= []).push(c); });

  const nodes = [], edges = [];
  dev.forEach((d) => {
    const p = pos[d.nom]; if (!p) return;
    const att = atkOn[d.nom]?.length || 0;
    let cls = "ok";
    if (d.tuples_perdus > 0) cls = "bad";
    else if (att > 0 && d.tuples_bloques === 0) cls = "bad";
    else if (d.tuples_bloques > 0) cls = "def";
    else if (d.latence_lien_ms > 10 && d.niveau === 3) cls = "warn";
    const lvl = d.niveau;
    nodes.push({ id: d.nom, x: p.x, y: p.y, r: lvl === 3 ? 7 : lvl === 2 ? 15 : 20, cls, label: lvl === 3 ? "" : d.nom,
      badge: d.tuples_bloques > 0 ? "🛡" + d.tuples_bloques : d.tuples_perdus > 0 ? "✕" + d.tuples_perdus : "" });
    const par = d.parent && pos[d.parent];
    if (par) edges.push({ a: par, b: p, slow: d.latence_lien_ms > 10 && lvl === 3, bad: d.tuples_perdus > 0 });
    (atkOn[d.nom] || []).forEach((c, i) => {
      const ax = p.x + (i - (att - 1) / 2) * 26, ay = p.y + (lvl === 3 ? 60 : 62);
      nodes.push({ id: c.nom, x: ax, y: ay, attacker: true, label: "" });
      edges.push({ a: p, b: { x: ax, y: ay - 11 }, bad: true });
    });
  });
  return { nodes, edges, W, H };
}
