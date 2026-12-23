// Entry point of the probe container: waits for every Emulate service port, runs each `services/<name>.js` probe
// module (auto-discovered, one file per Emulate service), and prints one JSON document on stdout:
//   { "emulate": "0.15.0", "clients": { "<pkg>": "<version>" }, "records": [{ service, call, result }] }
// Logs go to stderr. Runs only inside the unprivileged probe container started by `../run.mts`.
import { createServer } from 'node:http'
import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { setTimeout as sleep } from 'node:timers/promises'
import { describe, differs, emulateUrl, probed, RECEIVER_PORT } from './lib.js'

const HERE = import.meta.dirname
const READY_TIMEOUT_MS = 60_000
const READY_POLL_MS = 250

/**
 * Webhook receiver: every request any service delivers to `http://probe:8080/<path>`, in arrival order. A path ending
 * in `/fail-once` answers its first request 500 (a failed delivery the sender should retry), then 200.
 */
const deliveries = []
const failedOnce = new Set()
const receiver = createServer((req, res) => {
  const chunks = []
  req.on('data', c => chunks.push(c))
  req.on('end', () => {
    deliveries.push({
      path: req.url,
      method: req.method,
      headers: req.headers,
      body: Buffer.concat(chunks).toString(),
    })
    const fail = req.url.endsWith('/fail-once') && !failedOnce.has(req.url)
    if (fail) failedOnce.add(req.url)
    res.writeHead(fail ? 500 : 200, { 'content-type': 'application/json' }).end('{}')
  })
})
await new Promise(resolve => receiver.listen(RECEIVER_PORT, '0.0.0.0', resolve))

/**
 * Wait for the deliveries on `path` to reach `count` (webhooks are dispatched asynchronously).
 * @param {string} path @param {number} [timeoutMs]
 */
async function waitForDelivery(path, timeoutMs = 5_000) {
  const deadline = Date.now() + timeoutMs
  while (Date.now() < deadline) {
    const hit = deliveries.find(d => d.path === path)
    if (hit) return hit
    await sleep(READY_POLL_MS)
  }
  return null
}

const seed = JSON.parse(readFileSync(join(HERE, 'seed.json'), 'utf8'))
const seeded = Object.keys(seed).filter(k => k !== 'tokens')
// PROBE_SERVICES (comma list) narrows the run to the services behind the Kovo compatibility layer (`--through-layer`).
const selected = (process.env.PROBE_SERVICES ?? '').split(',').filter(Boolean)
for (const s of selected)
  if (!seeded.includes(s)) throw new Error(`PROBE_SERVICES names ${s}, which the seed lacks`)
const services = selected.length > 0 ? selected : seeded

async function waitReady(port) {
  const deadline = Date.now() + READY_TIMEOUT_MS
  for (;;) {
    try {
      await fetch(`${emulateUrl(port)}/`, { signal: AbortSignal.timeout(2_000) })
      return
    } catch (err) {
      if (Date.now() > deadline)
        throw new Error(`Emulate port ${port} not ready: ${err?.cause?.code ?? err}`)
      await sleep(READY_POLL_MS)
    }
  }
}
await Promise.all(services.map(s => waitReady(seed[s].port)))

const pkg = JSON.parse(readFileSync(join(HERE, 'package.json'), 'utf8'))
const records = []
const modules = readdirSync(join(HERE, 'services'))
  .filter(f => f.endsWith('.js'))
  .sort()
for (const file of modules) {
  const mod = await import(join(HERE, 'services', file))
  if (!services.includes(mod.service)) continue
  console.error(`[probe] ${mod.service}`)
  const before = probed.length
  try {
    records.push(
      ...(await mod.run({
        seed: seed[mod.service],
        tokens: seed.tokens,
        waitForDelivery,
        deliveries,
      })),
    )
  } catch (err) {
    // A probe module threw outside `probe()`: keep the rows it already recorded (an `unsafe` row must never vanish),
    // then record the throw as a visible result row, never drop the service.
    records.push(...probed.slice(before))
    records.push({
      service: mod.service,
      call: 'probe module setup',
      result: differs(`setup threw ${describe(err)}`, 'unknown'),
    })
  }
}
const covered = new Set(records.map(r => r.service))
for (const s of services)
  if (!covered.has(s)) throw new Error(`no probe module for Emulate service ${s}`)

process.stdout.write(
  `${JSON.stringify({ emulate: pkg.dependencies.emulate, clients: pkg.dependencies, records })}\n`,
)
receiver.close()
process.exit(0)
