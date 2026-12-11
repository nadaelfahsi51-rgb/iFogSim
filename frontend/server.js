// Backend de démo : lance ScenarioBase (iFogSim) et diffuse sa sortie en direct vers le navigateur (SSE).
import http from 'node:http'
import fs from 'node:fs'
import path from 'node:path'
import { spawn } from 'node:child_process'

const cfg = JSON.parse(fs.readFileSync(new URL('./config.json', import.meta.url), 'utf8'))
const resultats = path.join(cfg.cwd, 'resultats')

// Nettoyage automatique à chaque démarrage : plus de mélange d'anciens CSV
if (cfg.resetOnStart && fs.existsSync(resultats)) {
  fs.rmSync(resultats, { recursive: true, force: true })
  console.log('[reset] dossier resultats supprimé')
}

function javaArgs(modes) {
  const base = cfg.argfile && fs.existsSync(cfg.argfile) ? ['@' + cfg.argfile] : ['-cp', cfg.classpath]
  return [...base, 'projet.fogsec.ScenarioBase', ...cfg.args, 'auto', modes]
}

http.createServer((req, res) => {
  const url = new URL(req.url, 'http://localhost')
  if (url.pathname === '/api/health') {
    res.writeHead(200, { 'Content-Type': 'application/json' })
    return res.end(JSON.stringify({ ok: fs.existsSync(cfg.cwd) }))
  }
  if (url.pathname === '/api/run') {
    const modes = (url.searchParams.get('modes') || '').replace(/[^a-z,]/g, '')
    res.writeHead(200, { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache', Connection: 'keep-alive' })
    const send = (line) => res.write(`data: ${JSON.stringify(line)}\n\n`)
    const args = javaArgs(modes)
    send(`$ java ${args.join(' ')}`)
    const p = spawn(cfg.java, args, { cwd: cfg.cwd })
    const pipe = (s) => s.on('data', (d) => d.toString().split(/\r?\n/).filter(Boolean).forEach(send))
    pipe(p.stdout); pipe(p.stderr)
    p.on('close', (code) => { res.write(`event: done\ndata: ${code}\n\n`); res.end() })
    req.on('close', () => p.kill())
    return
  }
  res.writeHead(404); res.end()
}).listen(cfg.port, () => console.log(`[api] http://localhost:${cfg.port}  (cwd: ${cfg.cwd})`))
