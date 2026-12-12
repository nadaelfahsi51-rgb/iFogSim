import { useEffect, useRef, useState } from 'react'
import { ATTACKS, CATS, LABELS, SEC_KEYS, UP, M, STEP_TITLES, replay } from './data'

const sleep = (ms) => new Promise((r) => setTimeout(r, ms))
const keyOf = (a, di) => { const A = ATTACKS[a]; return di >= 0 ? `${A.mode},${A.defenses[di].modes}` : A.mode }
const num = (v) => typeof v === 'number' && !Number.isNaN(v)
const NUM = '(-?[\\d.]+(?:E[+-]?\\d+)?)'

const POS = { cloud: { x: 450, y: 45 }, hop: { x: 450, y: 135 }, s0: { x: 240, y: 235 }, s1: { x: 660, y: 235 } }
for (let i = 0; i < 5; i++) { POS[`w0_${i}`] = { x: 100 + i * 70, y: 350 }; POS[`w1_${i}`] = { x: 520 + i * 70, y: 350 } }
const LINKS = [['cloud', 'hop'], ['hop', 's0'], ['hop', 's1'],
  ...[0, 1, 2, 3, 4].map((i) => ['s0', `w0_${i}`]), ...[0, 1, 2, 3, 4].map((i) => ['s1', `w1_${i}`])]

const linkMatch = (a, b, [x, p]) => (a === x || b === x) && (p === '*' || a.startsWith(p) || b.startsWith(p))

function attackers(A) {
  const v = A.viz
  if (!v) return []
  const five = [0, 1, 2, 3, 4]
  if (v.kind === 'left') return five.map((i) => ({ x: 45, y: 185 + i * 20, to: v.to }))
  if (v.kind === 'below') return A.nodes.map((id) => ({ x: POS[id].x, y: 428, to: id }))
  if (v.kind === 'cluster') return five.map((i) => ({ x: 30 + i * 24, y: 432, to: v.to }))
  if (v.kind === 'hop') return five.map((i) => ({ x: 815, y: 92 + i * 18, to: v.to }))
  return []
}
function nodeState(id, A, D, vis) {
  if (vis < 2 || !A.nodes.includes(id)) return 'ok'
  if (vis === 2 || !D || D.weak) return 'bad'
  return D.states?.[id] ?? 'safe'
}
function linkState([a, b], A, D, vis) {
  if (vis < 2 || !A.links.some((sp) => linkMatch(a, b, sp))) return 'ok'
  if (vis === 2 || !D || D.weak || D.linksBad) return 'bad'
  return D.offLinks ? 'off' : 'safe'
}

function Topology({ A, D, vis, running }) {
  const flow = running ? 'flow' : ''
  const att = attackers(A)
  const st = (id) => nodeState(id, A, D, vis)
  const isSecours = D?.modes === 'secours'

  return (
      <svg viewBox="0 0 900 470" width="100%">
        {LINKS.map(([a, b]) => {
          const s = linkState([a, b], A, D, vis)
          const isAttackedLink = A.links.some(sp => linkMatch(a, b, sp))
          const finalClass = isSecours && isAttackedLink && vis >= 2 ? 'l-off' : `l-${s}`

          return <line key={a + b} x1={POS[a].x} y1={POS[a].y} x2={POS[b].x} y2={POS[b].y} strokeWidth="2" className={`${finalClass} ${finalClass === 'l-off' ? '' : flow}`} />
        })}

        {vis >= 2 && isSecours && [0, 1, 2, 3, 4].map((i) => (
            <line
                key={`backup-${i}`}
                x1={POS.s0.x} y1={POS.s0.y + 15}
                x2={POS[`w0_${i}`].x} y2={POS[`w0_${i}`].y}
                strokeWidth="3"
                strokeDasharray="8 6"
                className={`l-backup ${flow}`}
            />
        ))}

        {vis === 3 && D?.reroute && [0, 1, 2, 3, 4].map((i) => (
            <line key={i} x1={POS.s0.x} y1={POS.s0.y} x2={POS[`w1_${i}`].x} y2={POS[`w1_${i}`].y} strokeWidth="2" strokeDasharray="4 5" className={`l-safe ${flow}`} />))}

        {att.map((p, i) => {
          if (vis < 1) return null
          const blocked = vis === 3 && D && !D.weak
          return (<g key={i} className={blocked ? '' : 'pulse'}>
            <line x1={p.x} y1={p.y} x2={POS[p.to].x} y2={POS[p.to].y} strokeWidth="1.5" className={blocked ? 'l-off' : `l-bad ${flow}`} />
            <rect x={p.x - 8} y={p.y - 8} width="16" height="16" rx="3" className={blocked ? 'n-off' : 'n-bad'} strokeWidth="1.5" />
            <text x={p.x} y={p.y + 4}>{blocked ? '✕' : '☠'}</text></g>)
        })}

        <ellipse cx={POS.cloud.x} cy={POS.cloud.y} rx="70" ry="24" className={`n-${st('cloud')}`} strokeWidth="2" />
        <text x={POS.cloud.x} y={POS.cloud.y + 4}>Cloud · dossiers</text>
        <rect x={POS.hop.x - 80} y={POS.hop.y - 18} width="160" height="36" rx="8" className={`n-${st('hop')}`} strokeWidth="2" />
        <text x={POS.hop.x} y={POS.hop.y + 4}>Serveur hôpital · 20 000 MIPS</text>

        {['s0', 's1'].map((id, i) => (
            <g key={id}>
              <rect x={POS[id].x - 75} y={POS[id].y - 18} width="150" height="36" rx="8" className={`n-${st(id)}`} strokeWidth="2" />
              <text x={POS[id].x} y={POS[id].y - 2}>service-{i} · analyse_ecg</text>
              <text x={POS[id].x} y={POS[id].y + 11} style={{ fill: 'var(--mut)', fontSize: 10 }}>{st(id) === 'safe' ? '🛡 protégé' : st(id) === 'off' ? 'isolé' : '10 000 MIPS'}</text>
            </g>))}

        {[0, 1].flatMap((s) => [0, 1, 2, 3, 4].map((i) => {
          const id = `w${s}_${i}`
          return (<g key={id}><circle cx={POS[id].x} cy={POS[id].y} r="15" className={`n-${st(id)}`} strokeWidth="2" />
            <text x={POS[id].x} y={POS[id].y + 4}>♥</text>
            <text x={POS[id].x} y={POS[id].y + 30} style={{ fill: 'var(--mut)', fontSize: 9 }}>{s}-{i}</text></g>)
        }))}
      </svg>
  )
}

function Terminal({ lines }) {
  const ref = useRef(null)
  useEffect(() => { if (ref.current) ref.current.scrollTop = ref.current.scrollHeight }, [lines])
  return (
      <div className="term" ref={ref}>
        {lines.map((l, i) => (<div key={i} className={l.startsWith('$') ? 'cmd' : /MESURES|Latence|Tuples|Energie|Usage|Cout|^[a-z_]+\s+: /.test(l) ? 'res' : ''}>{l}</div>))}
        {!lines.length && <div style={{ color: 'var(--mut)' }}>En attente d'une simulation...</div>}
      </div>
  )
}

const fmt = (v, d = 0) => (!num(v) ? '—' : Number(v).toLocaleString('fr-FR', { maximumFractionDigits: d }))
const NAV = [['simulation', 'Simulation'], ['resultats', 'Résultats'], ['architecture', 'Architecture']]
const Ico = ({ d }) => (<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round"><path d={d} /></svg>)
const I = { bell: 'M18 8a6 6 0 10-12 0c0 7-3 9-3 9h18s-3-2-3-9M13.7 21a2 2 0 01-3.4 0', search: 'M11 19a8 8 0 100-16 8 8 0 000 16zM21 21l-4.3-4.3', play: 'M6 4l14 8-14 8z', swap: 'M7 4L3 8l4 4M3 8h14M17 20l4-4-4-4M21 16H7', shield: 'M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z' }
const DEC = new Set(['latence', 'latence_archivage_ms', 'cout_cloud'])
const BASE_ROWS = ['latence', 'perdus', 'bloques', 'retardes', 'energie', 'reseau']
const cell = (f, m) => { const v = m?.[f]; if (!num(v)) return '—'; return f === 'fpr' ? `${fmt(v * 100, 1)} %` : fmt(v, DEC.has(f) ? 1 : 0) }

function Bars({ items, max, unit = '', d = 1, wide }) {
  return (<div className={`bars ${wide ? 'wide' : ''}`}>{items.map((i) => (
      <div key={i.label} className="brow"><span title={i.label}>{i.label}</span>
        <div className="btrack"><div className={`bfill ${i.tone || ''}`} style={{ width: `${Math.max(1.5, Math.min(100, (i.value / (max || 1)) * 100))}%` }} /></div>
        <b>{fmt(i.value, d)}{unit}</b></div>))}</div>)
}
function Kpi({ label, value, unit, delta, tone, pct }) {
  return (<div className="card kpi"><div className="lab">{label}</div>
    <div className="num">{value}<small>{unit}</small></div>
    <div className={`delta ${tone || ''}`}>{delta}</div>
    <div className="track"><div className={`fill ${tone === 'down' ? 'warn' : ''}`} style={{ width: `${Math.max(0, Math.min(100, pct || 0))}%` }} /></div></div>)
}

export default function App() {
  const [page, setPage] = useState('simulation')
  const [q, setQ] = useState('')
  const [atk, setAtk] = useState('ddos')
  const [di, setDi] = useState(-1)
  const [step, setStep] = useState(0)
  const [pos, setPos] = useState(0)
  const [running, setRunning] = useState(false)
  const [lines, setLines] = useState([])
  const [live, setLive] = useState({})
  const [warn, setWarn] = useState('')
  const [backend, setBackend] = useState(false)
  const [forceReplay, setForceReplay] = useState(false)
  const useLive = backend && !forceReplay
  const cur = useRef({})

  useEffect(() => {
    fetch('/api/info')
        .then((r) => r.json())
        .then((j) => setBackend(!j.mock))
        .catch(() => setBackend(false))
  }, [])

  const results = { ...M, ...live }

  const push = (line, key, quiet) => {
    if (!quiet) setLines((l) => [...l, line])
    const p = cur.current[key]
    if (!p) return
    const set = (k, v) => { p.m[k] = v; if (!p.invalid) setLive((s) => ({ ...s, [key]: { ...M[key], ...p.m } })) }
    let m
    if ((m = line.match(/^Scenario : .*modes = \[(.*)\]/))) {
      const norm = (s) => s.split(',').map((x) => x.trim()).filter(Boolean).sort().join(',')
      if (norm(m[1]) !== norm(key)) {
        p.invalid = true
        setWarn(`Le backend a reçu « ${norm(m[1]) || 'aucun mode'} » au lieu de « ${norm(key)} »`)
      }
      return
    }
    if ((m = line.match(new RegExp(`Latence moyenne de la boucle \\(ms\\)\\s*: ${NUM}`)))) { if (+m[1] >= 0) set('latence', +(+m[1]).toFixed(2)); return }
    if ((m = line.match(new RegExp(`Energie totale \\(J\\)\\s*: ${NUM}`)))) { set('energie', Math.round(+m[1])); return }
    if ((m = line.match(new RegExp(`^Cout cloud\\s*: ${NUM}`)))) { set('cout_cloud', +m[1]); return }
    if ((m = line.match(new RegExp(`Usage reseau\\s*: ${NUM}`)))) { set('reseau', Math.round(+m[1])); return }
    if ((m = line.match(/bloques \/ perdus \/ retardes : (\d+) \/ (\d+) \/ (\d+)/))) {
      p.m.bloques = +m[1]; p.m.perdus = +m[2]; set('retardes', +m[3]); return
    }
    if ((m = line.match(new RegExp(`^([a-z_]+)\\s*: ${NUM}$`))) && m[1] in LABELS) { if (+m[2] >= 0) set(m[1], +m[2]) }
  }

  const feed = (key, quiet = false) => {
    cur.current[key] = { m: {}, invalid: false, done: false }
    if (useLive) {
      return new Promise((resolve) => {
        fetch("/api/run", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ modes: key.split(',') })
        })
            .then(res => res.json())
            .then(data => {
              const es = new EventSource(`/api/stream/${data.id}`)
              es.onmessage = (e) => push(JSON.parse(e.data), key, quiet)
              const end = () => { es.close(); if (cur.current[key]) cur.current[key].done = true; resolve() }
              es.addEventListener('done', end)
              es.onerror = end
            })
            .catch(() => resolve())
      })
    }
    return (async () => { for (const l of replay(key)) { push(l, key, quiet); await sleep(220) } cur.current[key].done = true })()
  }

  async function runOne(a, d) {
    const key = keyOf(a, d)
    setAtk(a); setDi(d); setRunning(true); setLines([]); setPos(0); setWarn('')
    if (useLive && !cur.current['']?.done) { setLines(['Mesure de la base de référence...']); await feed('', true); setLines([]) }
    const feeding = feed(key)
    const seq = d >= 0 ? [0, 1, 3] : [0, 1, 2]
    for (let i = 0; i < seq.length; i++) { setStep(seq[i]); setPos(i + 1); await sleep(3200) }
    await feeding
    setRunning(false)
  }
  async function compare() { await runOne(atk, -1); await sleep(600); await runOne(atk, di >= 0 ? di : 0) }
  const pickAttack = (k) => { setAtk(k); setDi((d) => (d >= 0 ? 0 : -1)); setStep(0); setPos(0); setLines([]); setWarn('') }
  const pickDefense = (i) => { setDi(i); setStep(0); setPos(0) }

  const A = ATTACKS[atk]
  const prot = di >= 0
  const dIdx = prot ? di : 0
  const Dsel = A.defenses[dIdx]
  const detail = [A.contexte, A.attaque, A.effet, Dsel.text][step]
  const skipped = (i) => (prot ? i === 2 : i === 3)
  const base = results[''], sans = results[keyOf(atk, -1)], avec = results[keyOf(atk, dIdx)], now = results[keyOf(atk, di)]
  const nd = 'non mesuré'

  const dl = num(now?.latence) && num(base?.latence) ? now.latence - base.latence : null
  const impact = now ? (now.perdus || 0) + (now.retardes || 0) + (now.bloques || 0) : undefined
  const dE = num(now?.energie) && num(base?.energie) ? ((now.energie - base.energie) / base.energie) * 100 : null
  const dR = num(now?.reseau) && num(base?.reseau) ? ((now.reseau - base.reseau) / base.reseau) * 100 : null
  const K = A.key
  const kv = (m) => (K && num(m?.[K.f]) ? m[K.f] * (K.mult || 1) : undefined)
  const kTone = !K || kv(now) === undefined ? '' : prot ? (kv(sans) === undefined ? '' : kv(now) <= kv(sans) ? 'up' : 'down') : kv(now) > 0 ? 'down' : ''
  const B = A.bar || { f: 'latence', label: 'Latence boucle', unit: ' ms', d: 1 }
  const bv = (m) => (num(m?.[B.f]) ? m[B.f] * (B.mult || 1) : 0)
  const bvals = [bv(base), bv(sans), bv(avec)]
  const rows = [...BASE_ROWS, ...A.focus]
  const b0 = (f) => base?.[f] ?? 0
  const isHl = (f) => f !== 'energie' && f !== 'reseau' && !UP.has(f) && num(sans?.[f]) && sans[f] > 0 && sans[f] > b0(f) * 1.15
  const isGood = (f) => f !== 'energie' && f !== 'reseau' && num(avec?.[f]) && num(sans?.[f]) && (UP.has(f) ? avec[f] > sans[f] : avec[f] < sans[f])
  const secText = (m) => SEC_KEYS.filter((k) => num(m[k]) && m[k] > 0).map((k) => `${LABELS[k]} ${k === 'fpr' ? fmt(m[k] * 100, 1) + ' %' : fmt(m[k])}`).join(' · ') || '—'
  const latRows = Object.entries(results).filter(([, m]) => num(m.latence))
  const latMax = Math.max(1, ...latRows.map(([, m]) => m.latence))
  const lab = (k) => (k ? k.replace(/,/g, ' + ') : 'base')

  return (
      <>
        <header className="nav">
          <div className="brand"><span className="logo"><Ico d={I.shield} /></span>FogSec<em>Lab</em></div>
          <nav>{NAV.map(([k, l]) => (<button key={k} className={page === k ? 'act' : ''} onClick={() => setPage(k)}>{l}</button>))}</nav>
          <div className="tools">
            <label className="search"><Ico d={I.search} /><input placeholder="Rechercher un scénario" value={q} onChange={(e) => { setQ(e.target.value); setPage('resultats') }} /></label>
            <span className={`icon ${useLive ? 'live' : 'rep'}`} title={useLive ? 'Backend Java connecté' : 'Mode replay (résultats mesurés)'}><Ico d={I.bell} /><i /></span>
            <span className="avatar" title="Équipe IRSI">FS</span>
          </div>
        </header>

        <main className="page" key={page}>
          {page === 'simulation' && (<>
            <section className="welcome">
              <div><span className="eyebrow">Centre de simulation</span>
                <h1>Sécurisation d'un hôpital connecté en Fog Computing</h1>
                <p>Rejouez chaque attaque sur l'infrastructure iFogSim, avec ou sans protection, et suivez en parallèle ce que le backend exécute réellement.</p></div>
              <div className="chips"><span><b>10</b> patients</span><span><b>2</b> passerelles</span><span><b>{Object.keys(ATTACKS).length}</b> attaques</span><span><b>{Object.keys(results).length}</b> scénarios mesurés</span></div>
            </section>

            <section className={`kpis ${K ? 'k5' : ''}`}>
              <Kpi label="Latence boucle ECG → alarme" value={fmt(now?.latence, 1)} unit=" ms"
                   delta={!now ? nd : dl === null ? '—' : dl === 0 ? 'référence' : `${dl > 0 ? '+' : ''}${fmt(dl, 1)} ms vs base`}
                   tone={dl === null || dl === 0 ? '' : dl < 8 ? 'up' : 'down'} pct={((now?.latence || 0) / 300) * 100} />
              <Kpi label="Tuples impactés" value={fmt(impact)} unit=""
                   delta={now ? `${fmt(now.perdus || 0)} perdus · ${fmt(now.bloques || 0)} bloqués · ${fmt(now.retardes || 0)} retardés` : nd}
                   tone={!now ? '' : (now.perdus || 0) + (now.retardes || 0) === 0 ? 'up' : 'down'} pct={((impact || 0) / 10500) * 100} />
              {K && <Kpi label={K.label} value={fmt(kv(now), K.d)} unit={K.unit}
                         delta={!now ? nd : prot ? `sans protection : ${fmt(kv(sans), K.d)}${K.unit}` : `avec protection : ${fmt(kv(avec), K.d)}${K.unit}`}
                         tone={kTone} pct={(((kv(now) || 0) / Math.max(1e-9, kv(sans) || 0, kv(avec) || 0, kv(now) || 0))) * 100} />}
              <Kpi label="Énergie totale" value={fmt((now?.energie ?? NaN) / 1e6, 2)} unit=" MJ"
                   delta={dE === null ? (now ? '—' : nd) : `${dE >= 0 ? '+' : ''}${fmt(dE, 1)} % vs base`}
                   tone={dE === null ? '' : dE < 1 ? 'up' : 'down'} pct={((now?.energie || 0) / 5.2e6) * 100} />
              <Kpi label="Usage réseau" value={fmt(now?.reseau)} unit=""
                   delta={dR === null ? (now ? '—' : nd) : `${dR >= 0 ? '+' : ''}${fmt(dR, 0)} % vs base`}
                   tone={dR === null ? '' : now.reseau < base.reseau * 1.5 ? 'up' : 'down'} pct={((now?.reseau || 0) / 45000) * 100} />
            </section>

            <section className="grid">
              <div className="card g-topo">
                <div className="head"><h2>Infrastructure · {A.label}</h2>
                  <div className="seg">{Object.entries(CATS).map(([c, l]) => (<button key={c} className={A.cat === c ? 'on' : ''} disabled={running} onClick={() => pickAttack(Object.keys(ATTACKS).find((k) => ATTACKS[k].cat === c))}>{l}</button>))}</div></div>
                <div className="seg wrap">{Object.entries(ATTACKS).filter(([, v]) => v.cat === A.cat).map(([k, v]) => (<button key={k} className={atk === k ? 'on' : ''} disabled={running} onClick={() => pickAttack(k)}>{v.label}</button>))}</div>
                <div className="seg wrap defs"><button className={!prot ? 'on' : ''} disabled={running} onClick={() => pickDefense(-1)}>Sans protection</button>
                  {A.defenses.map((d, i) => (<button key={d.modes} className={di === i ? 'on' : ''} disabled={running} onClick={() => pickDefense(i)}><Ico d={I.shield} /> {d.label}</button>))}</div>
                <div className="bar">
                  <button className="go" disabled={running} onClick={() => runOne(atk, di)}><Ico d={I.play} />Lancer</button>
                  <button disabled={running} onClick={compare}><Ico d={I.swap} />Avant / Après</button>
                  <span className={`tag ${useLive ? 'live' : 'rep'}`}>{useLive ? 'LIVE · Java réel' : 'REPLAY · mesures réelles'}</span>
                  {backend && <label className="tag"><input type="checkbox" checked={forceReplay} onChange={(e) => setForceReplay(e.target.checked)} /> forcer replay</label>}
                </div>
                {warn && <div className="alert">⚠ {warn}</div>}
                {!useLive && !now && !running && <div className="alert">Scénario « {lab(keyOf(atk, di))} » non mesuré en replay : seuls les 11 scénarios du CSV sont rejouables. Démarre le backend (<code>npm run demo</code>) pour le lancer en direct.</div>}
                <Topology A={A} D={prot ? Dsel : undefined} vis={step} running={running} />
                <div className="track thin"><div className="fill" style={{ width: `${(pos / 3) * 100}%` }} /></div>
              </div>
              <div className="card g-term"><h2>Terminal backend · ScenarioBase</h2><Terminal lines={lines} /></div>
              <div className="card g-steps"><h2>Étapes techniques</h2>
                <div className="steps">{STEP_TITLES.map((t, i) => (<div key={t} className={`step ${step === i ? 'act' : ''} ${skipped(i) ? 'skip' : ''}`} onClick={() => !running && !skipped(i) && setStep(i)}><span>0{i + 1}</span>{t}</div>))}</div>
                <p className="detail">{detail}</p></div>
              <div className="card g-cmp"><h2>Comparaison · {A.label} · {B.label}</h2>
                <Bars max={Math.max(...bvals)} unit={B.unit} d={B.d} items={[{ label: 'Base', value: bvals[0] }, { label: 'Sans protection', value: bvals[1], tone: 'bad' }, { label: 'Avec protection', value: bvals[2], tone: 'good' }]} />
                <table><thead><tr><th></th><th>Base</th><th>Sans</th><th>Avec</th></tr></thead>
                  <tbody>{rows.map((f) => (<tr key={f}><td>{LABELS[f]}</td><td>{cell(f, base)}</td><td className={isHl(f) ? 'hl' : ''}>{cell(f, sans)}</td><td className={isGood(f) ? 'good' : ''}>{cell(f, avec)}</td></tr>))}</tbody></table>
                <p className="note">Colonne « Avec » : défense sélectionnée ({Dsel.label}).</p></div>
            </section>
          </>)}

          {page === 'resultats' && (<>
            <section className="welcome"><div><span className="eyebrow">Résultats</span><h1>Mesures de tous les scénarios</h1><p>Configuration 2 passerelles · 5 patients par passerelle · un ECG toutes les 20 ms. Les scénarios lancés en live s'ajoutent à ceux du CSV.</p></div></section>
            <section className="grid">
              <div className="card g-table"><h2>Tableau complet</h2>
                <table><thead><tr><th>Scénario</th><th>Latence</th><th>Perdus</th><th>Bloqués</th><th>Retardés</th><th>Énergie (MJ)</th><th>Sécurité</th></tr></thead>
                  <tbody>{Object.entries(results).filter(([k]) => (k || 'base').includes(q.toLowerCase())).map(([k, m]) => (<tr key={k}><td>{lab(k)}</td><td>{num(m.latence) ? `${fmt(m.latence, 1)} ms` : '—'}</td><td>{fmt(m.perdus)}</td><td>{fmt(m.bloques)}</td><td>{fmt(m.retardes)}</td><td>{fmt(m.energie / 1e6, 2)}</td><td className="sec">{secText(m)}</td></tr>))}</tbody></table></div>
              <div className="card g-chart"><h2>Latence par scénario</h2>
                <Bars wide max={latMax} unit=" ms" items={latRows.map(([k, m]) => ({ label: lab(k), value: m.latence, tone: k.includes(',') ? 'good' : k ? 'bad' : '' }))} />
                <p className="note">Vert : avec protection · rouge : attaque seule. Les attaques de confidentialité, d'intégrité et de résilience ne se lisent pas sur la latence mais sur leurs mesures de sécurité (colonne « Sécurité »).</p></div>
            </section></>)}

          {page === 'architecture' && (<>
            <section className="welcome"><div><span className="eyebrow">Architecture</span><h1>De la simulation à la démonstration</h1><p>Le frontend pilote un serveur Node qui lance ScenarioBase (iFogSim) et diffuse sa sortie en direct.</p></div></section>
            <section className="grid">
              <div className="card g-a1"><h2>Infrastructure simulée</h2>
                <div className="layers">{[['Cloud', 'dossiers patients · 44 800 MIPS', 'lien hôpital 100 ms'], ['Serveur hôpital', '20 000 MIPS', 'lien passerelle 4 ms'], ['Passerelles ×2', 'analyse_ecg · 10 000 MIPS', 'lien wearable 2 ms'], ['Wearables ×10', 'collecte · 1 000 MIPS', 'capteur ECG toutes les 20 ms']].map(([a, b, c]) => (<div key={a} className="layer"><b>{a}</b><span>{b}</span><em>{c}</em></div>))}</div></div>
              <div className="card g-a2"><h2>Attaques et défenses (modes ScenarioBase)</h2>
                <table><thead><tr><th>Catégorie</th><th>Attaque</th><th>Défenses</th></tr></thead><tbody>{Object.values(ATTACKS).map((a) => (<tr key={a.mode}><td>{CATS[a.cat]}</td><td>{a.label} <code>{a.mode}</code></td><td>{a.defenses.map((d) => d.label).join(' · ')}</td></tr>))}</tbody></table></div>
              <div className="card g-a3"><h2>Hypothèses du modèle</h2>
                <ul className="list cols">
                  <li>Chiffrement AES-GCM : +30 % de calcul, +20 % d'octets par tuple. TLS/DTLS : +15 % de calcul, +15 % d'octets.</li>
                  <li>Authentification, HMAC, certificats : +15 % de calcul, +10 % d'octets ; un tuple usurpé est rejeté après 200 MI de vérification.</li>
                  <li>Nonce +5 %, identité unique +5 %, RBAC +3 %, validation croisée +25 % de calcul sur analyse_ecg.</li>
                  <li>Détection : fenêtre de 200 ms, seuil de 60 tuples par source (×5 pour collecte), 2 MI par inspection. Seuil agrégé : marge ×1,5. Seuil adaptatif : marge ×2,5. Fenêtre longue : 1 000 ms, seuil de 120.</li>
                  <li>Saturation : un nœud recevant plus de 2× son trafic légitime (fenêtre de 100 ms) retarde ses tuples, jusqu'à 2 000 ms. iFogSim ne modélise pas de file d'attente, ce modèle est ajouté.</li>
                  <li>Nœud compromis : perte de 50 % des tuples ; propagation après 500 ms. Falsification : 10 % des alertes, 5 % des ECG. Nœud byzantin : 30 % de résultats faux, exclusion après 3 erreurs.</li>
                  <li>La détection d'un nœud compromis est supposée, pas simulée.</li>
                </ul></div>
            </section></>)}
        </main>
      </>
  )
}