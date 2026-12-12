import http from 'node:http'
import fs from 'node:fs'
import path from 'node:path'
import { spawn } from 'node:child_process'

// Lecture de la configuration (config.json)
let cfg;
try {
  cfg = JSON.parse(fs.readFileSync(new URL('./config.json', import.meta.url), 'utf8'));
} catch (e) {
  console.error("ERREUR: Impossible de lire config.json. Vérifiez qu'il existe et qu'il est valide.");
  process.exit(1);
}

const resultats = path.join(cfg.cwd, 'resultats')
let currentId = 0
const runs = new Map()

http.createServer((req, res) => {
  const url = new URL(req.url, 'http://localhost')
  
  // 1. Route pour vérifier que le backend est en ligne
  if (url.pathname === '/api/info') {
    res.writeHead(200, { 'Content-Type': 'application/json' })
    // mock: false indique au frontend d'utiliser le mode LIVE (Java)
    return res.end(JSON.stringify({ mock: false, nbServices: 2, nbPatients: 5 }))
  }

  // 2. Route pour lancer la simulation
  if (url.pathname === '/api/run' && req.method === 'POST') {
    let body = ''
    req.on('data', chunk => body += chunk)
    req.on('end', () => {
      try {
        const data = JSON.parse(body || '{}')
        const modes = (data.modes || []).join(',') // ex: "mitm,dtls"
        
        const id = ++currentId
        const run = { id, listeners: new Set(), lines: [], done: false }
        runs.set(id, run)

        // On répond immédiatement au frontend avec l'ID de la simulation
        res.writeHead(200, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ id, name: 'demo_' + id }))

        // Préparation des arguments pour Java
        const args = ['-cp', cfg.classpath, 'projet.fogsec.ScenarioBase', ...cfg.args, 'auto', modes]
        console.log(`\n[api] Lancement de Java : java ${args.join(' ')}`)
        console.log(`[api] Dossier d'exécution : ${cfg.cwd}\n`)

        // Lancement du processus Java
        const p = spawn(cfg.java, args, { cwd: cfg.cwd })
        
        const send = (line) => {
          run.lines.push(line)
          for (const r of run.listeners) r.write(`data: ${JSON.stringify(line)}\n\n`)
        }

        // Capture de la sortie standard et des erreurs
        p.stdout.on('data', d => d.toString().split(/\r?\n/).filter(Boolean).forEach(send))
        p.stderr.on('data', d => d.toString().split(/\r?\n/).filter(Boolean).forEach(send))
        
        p.on('close', (code) => {
          run.done = true
          for (const r of run.listeners) r.write(`event: done\ndata: ${code}\n\n`)
          for (const r of run.listeners) r.end()
        })

        p.on('error', (err) => {
          const errMsg = `ERREUR LANCEMENT JAVA : ${err.message}`
          send(errMsg)
          for (const r of run.listeners) r.write(`event: done\ndata: 1\n\n`)
          for (const r of run.listeners) r.end()
        })

      } catch (e) {
        res.writeHead(500, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ error: e.message }))
      }
    })
    return
  }

  // 3. Route pour lire les résultats en direct (SSE)
  if (url.pathname.startsWith('/api/stream/')) {
    const id = parseInt(url.pathname.split('/').pop())
    const run = runs.get(id)
    
    res.writeHead(200, { 
      'Content-Type': 'text/event-stream', 
      'Cache-Control': 'no-cache', 
      Connection: 'keep-alive' 
    })
    
    if (run) {
      // Si des lignes ont déjà été générées avant la connexion, on les envoie
      run.lines.forEach(line => res.write(`data: ${JSON.stringify(line)}\n\n`))
      run.listeners.add(res)
      req.on('close', () => run.listeners.delete(res))
    } else {
      res.end()
    }
    return
  }

  // Route par défaut (404)
  res.writeHead(404)
  res.end()
}).listen(cfg.port, () => {
  console.log(`[api] Serveur FogSec démarré sur http://localhost:${cfg.port}`)
  console.log(`[api] Dossier backend (cwd) : ${cfg.cwd}`)
})