#!/usr/bin/env node
// The Kovo compatibility layer: runs in the lab's Emulate container in place of `emulate` and takes the same `start`
// arguments (`--host`, `--seed`, `--service`). It starts Emulate as a child bound to loopback on internal ports, then
// listens on each service's seed port itself, so app URLs such as `http://emulate:4001` do not change. Every request
// passes the service's fixes (`services/<name>.mjs`) and goes to Emulate on loopback, never to any other host. When
// Kovo mounts a TLS file (KOVO_COMPAT_TLS, transparent mode), the layer also serves the faked vendor host names over
// HTTPS (`https-front.mjs`), routed by SNI to the same per-service proxies. Each seed port also answers the container's
// healthcheck, `GET /_kovo/health` (`proxy.mjs`), without a credential or a log line.
//
// Usage: node layer.mjs start --host 0.0.0.0 --seed /cfg/emulate.config.json --service github,stripe
import { spawn } from 'node:child_process'
import { mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import net from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { FAKE_TLS_ENV, readFrontConfig, serviceHosts, startHttpsFront } from './https-front.mjs'
import { accepts, createProxy } from './proxy.mjs'

/**
 * @typedef {import('./proxy.mjs').Fix} Fix
 * @typedef {{ kind: 'start', host: string, seedPath: string, services: string[] } | { kind: 'usage', message: string }}
 *   StartArgs
 * @typedef {{ service: string, publicPort: number, internalPort: number }} PortMapping
 * @typedef {{ code: number | null, signal: NodeJS.Signals | null }} ChildExit
 * @typedef {{ ports: PortMapping[], exited: Promise<ChildExit>, stop: () => Promise<void> }} RunningLayer
 */

/** Pause between checks that Emulate's internal port accepts connections. */
const PORT_POLL_PAUSE_MS = 100
/** A service name is also a file name under services/: lower-case letters, digits and dashes only. */
const SERVICE_NAME = /^[a-z][a-z0-9-]*$/
/** The one top-level seed key that is not a service (Emulate's named tokens). */
const SEED_TOKENS_KEY = 'tokens'
/** Starts the log line of a failure caused by what the lab file gave this container (`emulateFault` in the CLI's
 * `lab-emulate-layer.mjs` reads it). Any other failure is Kovo's own. */
const LAB_FILE_FAULT = 'kovo-compat lab-file-fault: '

/** The seed, the arguments, the environment or the mounts the lab file gave are wrong. */
class LabFileFault extends Error {}

/**
 * Run a step that reads what the lab file gave. An `Error` it throws on purpose, or one whose code is in `codes`, is the
 * lab file's; a crash (`TypeError`, ...) stays Kovo's.
 * @template T @param {() => T | Promise<T>} step @param {string[]} [codes] @returns {Promise<T>}
 */
async function readingLabFile(step, codes = []) {
  try {
    return await step()
  } catch (error) {
    const deliberate = Object.getPrototypeOf(error) === Error.prototype && error.code === undefined
    throw deliberate || codes.includes(error?.code) ? new LabFileFault(error.message, { cause: error }) : error
  }
}

/**
 * Parse Emulate's `start` arguments. Flags the layer does not understand are refused rather than dropped.
 * @param {string[]} argv
 * @returns {StartArgs}
 */
export function parseStartArgs(argv) {
  const args = argv[0] === 'start' ? argv.slice(1) : argv
  /** @type {Record<string, string>} */
  const values = {}
  const names = { '--host': 'host', '--seed': 'seed', '--service': 'service', '-s': 'service' }
  for (let i = 0; i < args.length; i++) {
    const arg = args[i]
    const eq = arg.indexOf('=')
    const flag = eq > 0 && arg.startsWith('--') ? arg.slice(0, eq) : arg
    const key = names[flag]
    if (key === undefined) return { kind: 'usage', message: `unknown argument ${JSON.stringify(arg)}` }
    const value = eq > 0 && arg.startsWith('--') ? arg.slice(eq + 1) : args[++i]
    if (value === undefined || value === '') return { kind: 'usage', message: `${flag} needs a value` }
    values[key] = value
  }
  if (values.seed === undefined) return { kind: 'usage', message: '--seed <file> is required' }
  const services = (values.service ?? '').split(',').map(s => s.trim()).filter(Boolean)
  if (services.length === 0) return { kind: 'usage', message: '--service <names> is required' }
  return { kind: 'start', host: values.host ?? '127.0.0.1', seedPath: values.seed, services }
}

/**
 * One service's module, `services/<name>.mjs`. A service without a file is refused: the layer never runs a service
 * whose credentials it cannot gate. Each module exports `fixes` (its translation fixes) and `emulateSeed` (the seed
 * entry Emulate reads, from the one the layer reads).
 * @param {string} name
 */
async function serviceModule(name) {
  if (!SERVICE_NAME.test(name) || name === SEED_TOKENS_KEY) throw new Error(`${JSON.stringify(name)} is not a service name`)
  let mod
  try {
    mod = await import(new URL(`./services/${name}.mjs`, import.meta.url).href)
  } catch (error) {
    if (error?.code !== 'ERR_MODULE_NOT_FOUND') throw error
    throw new Error(`the Kovo compatibility layer has no services/${name}.mjs, so it cannot run Emulate's ${name}`)
  }
  if (mod.service !== name || typeof mod.fixes !== 'function' || typeof mod.emulateSeed !== 'function')
    throw new Error(`services/${name}.mjs does not export service, fixes and emulateSeed`)
  return mod
}

/**
 * Load each service's fixes.
 * @param {string[]} services @param {Record<string, any>} seed
 * @param {{ env: Record<string, string | undefined>, log: (line: string) => void, fronted: readonly string[] }} host
 *   the layer's environment (a seed may name a secret by variable), its log, and the vendor host names its HTTPS front
 *   serves (transparent mode; none otherwise), so a service can hand out links a browser in the lab opens
 * @returns {Promise<Map<string, readonly Fix[]>>}
 */
export async function loadFixes(services, seed, host) {
  const out = new Map()
  for (const name of services) {
    const mod = await serviceModule(name)
    const { env, log, fronted } = host
    out.set(name, mod.fixes({ seed: seed[name] ?? {}, tokens: seed[SEED_TOKENS_KEY], env, log, fronted }))
  }
  return out
}

/**
 * The seed entry Emulate reads for each service (a service may keep part of its seed to itself, such as the webhooks
 * the layer delivers).
 * @param {string[]} services @param {Record<string, any>} seed
 * @returns {Promise<Map<string, Record<string, any>>>}
 */
export async function emulateSeeds(services, seed) {
  const out = new Map()
  for (const name of services) out.set(name, (await serviceModule(name)).emulateSeed(seed[name] ?? {}))
  return out
}

/** A free loopback port. @returns {Promise<number>} */
function freePort() {
  return new Promise((resolve, reject) => {
    const server = net.createServer()
    server.on('error', reject)
    server.listen(0, '127.0.0.1', () => {
      const { port } = /** @type {import('node:net').AddressInfo} */ (server.address())
      server.close(() => resolve(port))
    })
  })
}

/**
 * Whether Emulate starts here without the lab's seed: then the seed is why it exited, else this image is. Each service
 * starts alone, on loopback, and is stopped as soon as it listens.
 * @param {string[]} emulateCommand @param {string[]} services
 */
async function startsWithoutSeed([command, ...prefix], services) {
  for (const service of services) {
    const port = await freePort()
    const args = [...prefix, 'start', '--host', '127.0.0.1', '--port', String(port), '--service', service]
    const child = spawn(command, args, { stdio: 'ignore' })
    let done = false
    const ended = new Promise(resolve => {
      child.once('exit', resolve)
      child.once('error', resolve)
    }).then(() => {
      done = true
    })
    while (!done && !(await accepts(port))) await new Promise(resolve => setTimeout(resolve, PORT_POLL_PAUSE_MS))
    if (done) return false
    child.kill('SIGTERM')
    await ended
  }
  return true
}

/** @param {import('node:http').Server} server @param {number} port @param {string} host */
function listen(server, port, host) {
  return new Promise((resolve, reject) => {
    server.once('error', reject)
    server.listen(port, host, () => {
      server.off('error', reject)
      resolve(undefined)
    })
  })
}

/** @param {import('node:http').Server} server */
function closeServer(server) {
  return new Promise(resolve => {
    server.close(() => resolve(undefined))
    server.closeAllConnections()
  })
}

/**
 * Start Emulate on internal loopback ports and a proxy on each service's public seed port.
 * @param {{ argv: string[], emulateCommand: string[], tlsFile: string | null, log: (line: string) => void }} opts
 *   `emulateCommand`: how to run Emulate (`['emulate']` in the lab image); `tlsFile`: the HTTPS front's TLS file, null
 *   when the lab fakes no vendor host
 * @returns {Promise<RunningLayer>}
 */
export async function startLayer({ argv, emulateCommand, tlsFile, log }) {
  const args = parseStartArgs(argv)
  if (args.kind === 'usage') throw new LabFileFault(`usage: layer.mjs start --host <addr> --seed <file> --service <names>: ${args.message}`)
  let seed
  try {
    seed = JSON.parse(readFileSync(args.seedPath, 'utf8'))
  } catch (error) {
    throw new LabFileFault(`cannot read the seed ${args.seedPath}: ${error.message}`, { cause: error })
  }
  if (seed === null || typeof seed !== 'object' || Array.isArray(seed))
    throw new LabFileFault(`${args.seedPath} is not a JSON object`)
  const front = tlsFile === null ? null : readFrontConfig(tlsFile)
  // A service's code that does not load is Kovo's fault, never the seed's.
  for (const service of args.services) await serviceModule(service)
  const host = { env: process.env, log, fronted: front?.hosts ?? [] }
  const fixes = await readingLabFile(() => loadFixes(args.services, seed, host))
  const ownSeeds = await readingLabFile(() => emulateSeeds(args.services, seed))

  /** @type {PortMapping[]} */
  const ports = []
  for (const service of args.services) {
    const publicPort = seed[service]?.port
    if (!(Number.isInteger(publicPort) && publicPort > 0 && publicPort < 65536))
      throw new LabFileFault(`the seed gives ${service} no pinned port`)
    ports.push({ service, publicPort, internalPort: await freePort() })
  }
  // Emulate reads its ports from the seed, so it gets a copy with each service's internal port and each service's own
  // part of its entry (`emulateSeed`). `baseUrl` keeps the public URL, which is what the app and the links Emulate
  // writes must use.
  const derived = { ...seed }
  for (const { service, internalPort } of ports) derived[service] = { ...ownSeeds.get(service), port: internalPort }
  // A `read_only` service without a `/tmp` tmpfs has nowhere to write.
  const dir = await readingLabFile(() => mkdtempSync(join(tmpdir(), 'kovo-compat-')), ['EROFS', 'EACCES'])
  const derivedPath = join(dir, 'emulate.config.json')
  writeFileSync(derivedPath, JSON.stringify(derived), { mode: 0o600 })

  const [command, ...prefix] = emulateCommand
  const child = spawn(
    command,
    [...prefix, 'start', '--host', '127.0.0.1', '--seed', derivedPath, '--service', args.services.join(',')],
    { stdio: ['ignore', 'inherit', 'inherit'] },
  )
  /** @type {Promise<ChildExit>} */
  const exited = new Promise(resolve => {
    child.once('exit', (code, signal) => resolve({ code, signal }))
    child.once('error', error => {
      log(`kovo-compat emulate=failed-to-start ${error.message}`)
      resolve({ code: 1, signal: null })
    })
  })
  let childDone = false
  void exited.then(() => {
    childDone = true
  })

  /** @type {import('node:http').Server[]} */
  const servers = []
  /** @type {import('./https-front.mjs').HttpsFront[]} */
  const fronts = []
  const stop = async () => {
    await Promise.all([...servers.map(closeServer), ...fronts.map(front => front.close())])
    if (!childDone) child.kill('SIGTERM')
    await exited
    rmSync(dir, { recursive: true, force: true })
  }
  try {
    // Open the public ports only once Emulate answers on the internal ones, so a client sees the same "not up yet"
    // (connection refused) it would see from Emulate alone.
    for (const { internalPort } of ports) {
      while (!(await accepts(internalPort))) {
        if (childDone) {
          const why = `Emulate exited before it listened on its internal port ${internalPort}`
          if (await startsWithoutSeed(emulateCommand, args.services))
            throw new LabFileFault(`${why}, and it starts without the seed: the seed holds something Emulate cannot read`)
          throw new Error(why)
        }
        await new Promise(resolve => setTimeout(resolve, PORT_POLL_PAUSE_MS))
      }
    }
    for (const { service, publicPort, internalPort } of ports) {
      const server = createProxy({ service, upstreamPort: internalPort, fixes: fixes.get(service) ?? [], log })
      servers.push(server)
      // A seed port two services share, or one this user may not open.
      await readingLabFile(() => listen(server, publicPort, args.host), ['EADDRINUSE', 'EACCES'])
      log(`kovo-compat service=${service} listening=${args.host}:${publicPort} emulate=127.0.0.1:${internalPort}`)
    }
    if (front !== null) {
      const proxies = new Map(ports.map(({ service }, i) => [service, servers[i]]))
      const owners = await serviceHosts(args.services, seed)
      const seedPorts = ports.map(p => p.publicPort)
      fronts.push(await startHttpsFront({ config: front, proxies, owners, seedPorts, host: args.host, log }))
    }
  } catch (error) {
    await stop()
    throw error
  }
  return { ports, exited, stop }
}

/** Run the layer as the container's main process: exit with Emulate, and stop cleanly on SIGTERM / SIGINT. */
async function main() {
  const log = line => process.stderr.write(`${line}\n`)
  let layer
  try {
    const tlsFile = process.env[FAKE_TLS_ENV] ?? null
    layer = await startLayer({ argv: process.argv.slice(2), emulateCommand: ['emulate'], tlsFile, log })
  } catch (error) {
    const start = error instanceof LabFileFault ? LAB_FILE_FAULT : 'kovo-compat failed: '
    log(`${start}${error instanceof Error ? error.message : String(error)}`)
    process.exit(1)
  }
  let stopping = false
  const shutdown = async () => {
    if (stopping) return
    stopping = true
    await layer.stop()
    process.exit(0)
  }
  process.on('SIGTERM', shutdown)
  process.on('SIGINT', shutdown)
  const { code, signal } = await layer.exited
  if (stopping) return
  log(`kovo-compat emulate exited (code=${code} signal=${signal}); stopping`)
  await layer.stop()
  process.exit(code === null || code === 0 ? 1 : code)
}

if (process.argv[1] !== undefined && import.meta.url === pathToFileURL(realpathSync(process.argv[1])).href) await main()
