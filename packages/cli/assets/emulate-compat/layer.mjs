#!/usr/bin/env node
// The Kovo compatibility layer: runs in the lab's Emulate container in place of `emulate` and takes the same `start`
// arguments (`--host`, `--seed`, `--service`). It starts Emulate as a child bound to loopback on internal ports (on new
// ones when something else took them first), then listens on each service's seed port itself, so app URLs such as `http://emulate:4001` do not change. Every request
// passes the service's fixes (`services/<name>.mjs`) and goes to Emulate on loopback, never to any other host. When
// Kovo mounts a TLS file (KOVO_COMPAT_TLS, transparent mode), the layer also serves the faked vendor host names over
// HTTPS (`https-front.mjs`), routed by SNI to the same per-service proxies. Each seed port also answers the container's
// healthcheck, `GET /_kovo/health` (`proxy.mjs`), without a credential or a log line.
//
// Usage: node layer.mjs start --host 0.0.0.0 --seed /cfg/emulate.config.json --service github,stripe
import { spawn } from 'node:child_process'
import { randomInt } from 'node:crypto'
import { mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import net from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { STATE_DIR_ENV, openKeeper } from './keep/keeper.mjs'
import { FAKE_TLS_ENV, readFrontConfig, serviceHosts, startHttpsFront } from './https-front.mjs'
import { accepts, createProxy } from './proxy.mjs'

/**
 * @typedef {import('./proxy.mjs').Fix} Fix
 * @typedef {import('./keep/keeper.mjs').Keeper} Keeper
 * @typedef {{ kind: 'start', host: string, seedPath: string, services: string[] } | { kind: 'usage', message: string }}
 *   StartArgs
 * @typedef {{ service: string, publicPort: number, internalPort: number }} PortMapping
 * @typedef {{ code: number | null, signal: NodeJS.Signals | null }} ChildExit
 * @typedef {{ ports: PortMapping[], exited: Promise<ChildExit>, stop: () => Promise<void> }} RunningLayer
 * @typedef {{ exited: Promise<ChildExit>, stop: () => Promise<void> }} RunningEmulate
 * @typedef {{ kind: 'ready', emulate: RunningEmulate } | { kind: 'port_taken', detail: string } | { kind: 'exited' }}
 *   EmulateStart
 */

/** How many times Emulate starts, on new internal ports each time, before the layer gives up on finding free ones. */
const PORT_ATTEMPTS = 5
/** Internal ports come from here where the system's ephemeral ports lie above it: neither an outgoing connection nor
 * another program's `listen(0)` gets one of these. (The repo's tests claim their own fixed ports above it.) */
const INTERNAL_PORTS = { from: 10_000, to: 20_000 }
/** Linux: the lowest and highest port given to outgoing connections. */
const EPHEMERAL_RANGE_FILE = '/proc/sys/net/ipv4/ip_local_port_range'
/** Pause between checks that a trial Emulate listens. */
const PORT_POLL_PAUSE_MS = 100
/** The IPC message Emulate sends its parent once it listens on every port and serves. */
const EMULATE_READY = 'emulate:ready'
/** Loaded into Emulate when the lab keeps its stand-ins' data. */
const EMULATE_STATE_MODULE = new URL('./keep/emulate-state.mjs', import.meta.url).href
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

/**
 * How to pick a port to try: at random below the system's ephemeral range, else (no Linux, or a range that starts
 * lower) whatever the system gives.
 * @returns {() => number}
 */
function portPicker() {
  if (process.platform !== 'linux') return () => 0
  const lowest = Number.parseInt(readFileSync(EPHEMERAL_RANGE_FILE, 'utf8'), 10)
  return lowest >= INTERNAL_PORTS.to ? () => randomInt(INTERNAL_PORTS.from, INTERNAL_PORTS.to) : () => 0
}

/**
 * Different loopback ports, free now and none of them in `reserved` (the ports the layer itself opens later). Another
 * process may still take one before Emulate listens on it: use them through `onFreePorts`.
 * @param {number} count @param {readonly number[]} reserved @returns {Promise<number[]>}
 */
async function freePorts(count, reserved) {
  const pick = portPicker()
  const servers = []
  const out = []
  try {
    while (out.length < count) {
      const server = net.createServer()
      const candidate = pick()
      try {
        await listen(server, candidate, '127.0.0.1')
      } catch (error) {
        // For port 0 this code means that the system has no port left at all.
        if (error?.code === 'EADDRINUSE' && candidate !== 0) continue
        throw error
      }
      servers.push(server)
      const { port } = /** @type {import('node:net').AddressInfo} */ (server.address())
      if (!reserved.includes(port)) out.push(port)
    }
  } finally {
    await Promise.all(servers.map(s => new Promise(resolve => s.close(resolve))))
  }
  return out
}

/**
 * Start Emulate on free internal ports, and again on new ones when something took a port before Emulate could.
 * @param {{ count: number, reserved: readonly number[], log: (line: string) => void }} opts
 * @param {(ports: number[]) => Promise<EmulateStart>} start
 * @returns {Promise<{ ports: number[], started: Exclude<EmulateStart, { kind: 'port_taken' }> }>}
 */
async function onFreePorts({ count, reserved, log }, start) {
  for (let attempt = 1; ; attempt++) {
    const ports = await freePorts(count, reserved)
    const started = await start(ports)
    if (started.kind !== 'port_taken') return { ports, started }
    if (attempt === PORT_ATTEMPTS)
      throw new Error(`Emulate found an internal port taken ${PORT_ATTEMPTS} times in a row: ${started.detail}`)
    log(`kovo-compat emulate=port-taken ${JSON.stringify(started.detail)}; starting it again on new internal ports`)
  }
}

/**
 * Run Emulate until it serves or exits. For the lab, only its own message says that it serves: another process may be
 * the one that answers on a port. A trial asks only whether Emulate runs here at all, so it ends once `port` answers. The
 * same IPC channel stops Emulate when the layer dies without stopping it.
 * @param {string[]} emulateCommand @param {string[]} args
 * @param {{ kind: 'lab', log: (line: string) => void, keeper: Keeper | null } | { kind: 'trial', port: number }} run
 *   `keeper`: saves and restores what Emulate holds; null when nothing is kept
 * @returns {Promise<EmulateStart>}
 */
async function startEmulate([command, ...prefix], args, run) {
  const quiet = run.kind === 'trial'
  const keeper = run.kind === 'lab' ? run.keeper : null
  const child = spawn(command, [...prefix, 'start', ...args], {
    stdio: ['ignore', quiet ? 'ignore' : 'inherit', 'pipe', 'ipc'],
    // A saved state is bytes, which JSON messages cannot carry.
    serialization: 'advanced',
    env:
      keeper === null
        ? process.env
        : { ...process.env, NODE_OPTIONS: `${process.env.NODE_OPTIONS ?? ''} --import=${EMULATE_STATE_MODULE}`.trim() },
  })
  const channel = keeper?.channel()
  // A message to an Emulate that just stopped fails; its `close` event settles whoever waits for the answer.
  if (channel !== undefined) child.on('message', message => channel.answer(message, answer => child.send(answer, () => {})))
  let starting = true
  let stderr = ''
  child.stderr.setEncoding('utf8').on('data', text => {
    if (starting) stderr += text
    if (!quiet) process.stderr.write(text)
  })
  let done = false
  /** Settles on `close`, not `exit`, so everything Emulate wrote is read by then. @type {Promise<ChildExit>} */
  const exited = new Promise(resolve => {
    child.once('close', (code, signal) => resolve({ code, signal }))
    child.on('error', error => {
      if (child.pid !== undefined) return
      if (run.kind === 'lab') run.log(`kovo-compat emulate=failed-to-start ${error.message}`)
      resolve({ code: 1, signal: null })
    })
  }).then(exit => {
    done = true
    channel?.closed()
    return exit
  })
  const ready = log =>
    new Promise(resolve => {
      child.on('message', message => {
        if (message?.type !== EMULATE_READY) return
        if (typeof message.text === 'string') log(message.text)
        resolve(true)
      })
    })
  const listens = async port => {
    while (!done && !(await accepts(port))) await new Promise(resolve => setTimeout(resolve, PORT_POLL_PAUSE_MS))
    return !done
  }
  const serves = await Promise.race([run.kind === 'lab' ? ready(run.log) : listens(run.port), exited.then(() => false)])
  starting = false
  if (serves) {
    const stop = async () => {
      if (!done) child.kill('SIGTERM')
      await exited
    }
    return { kind: 'ready', emulate: { exited, stop } }
  }
  const taken = stderr.split('\n').find(line => line.includes('EADDRINUSE'))
  return taken === undefined ? { kind: 'exited' } : { kind: 'port_taken', detail: taken.trim() }
}

/**
 * Whether Emulate starts here without the lab's seed: then the seed is why it exited, else this image is. Each service
 * starts alone, on loopback, and is stopped as soon as it listens.
 * @param {string[]} emulateCommand @param {string[]} services @param {(line: string) => void} log
 */
async function startsWithoutSeed(emulateCommand, services, log) {
  for (const service of services) {
    const { started } = await onFreePorts({ count: 1, reserved: [], log }, ([port]) =>
      startEmulate(emulateCommand, ['--host', '127.0.0.1', '--port', String(port), '--service', service], { kind: 'trial', port }),
    )
    if (started.kind === 'exited') return false
    await started.emulate.stop()
  }
  return true
}

/** @param {import('node:net').Server} server @param {number} port @param {string} host */
function listen(server, port, host) {
  return new Promise((resolve, reject) => {
    server.once('error', reject)
    server.listen(port, host, () => {
      server.off('error', reject)
      resolve(undefined)
    })
  })
}

/**
 * Listen on a service's seed port. The lab file fixed it, so a port the layer cannot have is the lab file's to change.
 * @param {import('node:http').Server} server @param {{ service: string, port: number, host: string }} at
 */
async function listenOnSeedPort(server, { service, port, host }) {
  try {
    await listen(server, port, host)
  } catch (error) {
    const why = { EADDRINUSE: 'is already in use', EACCES: 'may not be opened by this user' }[error?.code]
    if (why === undefined) throw error
    const message = `port ${port}, which the seed gives ${service}, ${why} (${error.message}); give ${service} another port`
    throw new LabFileFault(message, { cause: error })
  }
}

/** @param {import('node:http').Server} server */
function closeServer(server) {
  return new Promise(resolve => {
    server.close(() => resolve(undefined))
    server.closeAllConnections()
  })
}

/**
 * The keeper of the stand-ins' data; null when the lab gives no folder for it, or one the layer cannot use: the lab then
 * runs as before, and `kovo` tells after a restart that the data is gone.
 * @param {{ dir: string | null, services: string[], seed: Record<string, any>, log: (line: string) => void,
 *   renew: (service: string) => Promise<readonly Fix[]> }} opts
 */
async function keeperOf({ dir, ...opts }) {
  if (dir === null) return null
  try {
    return await openKeeper({ dir, ...opts })
  } catch (error) {
    opts.log(`kovo-compat data=not-kept: ${error instanceof Error ? error.message : String(error)}`)
    return null
  }
}

/**
 * Start Emulate on internal loopback ports and a proxy on each service's public seed port.
 * @param {{ argv: string[], emulateCommand: string[], tlsFile: string | null, log: (line: string) => void,
 *   stateDir?: string | null }} opts `stateDir`: where the stand-ins' data stays while the lab is stopped (none: not kept);
 *   `emulateCommand`: how to run Emulate (`['emulate']` in the lab image); `tlsFile`: the HTTPS front's TLS file, null
 *   when the lab fakes no vendor host
 * @returns {Promise<RunningLayer>}
 */
export async function startLayer({ argv, emulateCommand, tlsFile, log, stateDir = null }) {
  const args = parseStartArgs(argv)
  if (args.kind === 'usage') throw new LabFileFault(`usage: layer.mjs start --host <addr> --seed <file> --service <names>: ${args.message}`)
  let seed
  try {
    // Windows PowerShell saves UTF-8 with a byte-order mark.
    seed = JSON.parse(readFileSync(args.seedPath, 'utf8').replace(/^\uFEFF/, ''))
  } catch (error) {
    throw new LabFileFault(`cannot read the seed ${args.seedPath}: ${error.message}`, { cause: error })
  }
  if (seed === null || typeof seed !== 'object' || Array.isArray(seed))
    throw new LabFileFault(`${args.seedPath} is not a JSON object`)
  const front = tlsFile === null ? null : readFrontConfig(tlsFile)
  // A service's code that does not load is Kovo's fault, never the seed's.
  for (const service of args.services) await serviceModule(service)
  const host = { env: process.env, log, fronted: front?.hosts ?? [] }
  let fixes = await readingLabFile(() => loadFixes(args.services, seed, host))
  const ownSeeds = await readingLabFile(() => emulateSeeds(args.services, seed))

  /** @type {Map<number, string>} */
  const seedPorts = new Map()
  for (const service of args.services) {
    const port = seed[service]?.port
    if (!(Number.isInteger(port) && port > 0 && port < 65536)) throw new LabFileFault(`the seed gives ${service} no pinned port`)
    const other = seedPorts.get(port)
    if (other !== undefined) throw new LabFileFault(`the seed gives ${other} and ${service} the same port ${port}`)
    seedPorts.set(port, service)
  }
  // A `read_only` service without a `/tmp` tmpfs has nowhere to write.
  const dir = await readingLabFile(() => mkdtempSync(join(tmpdir(), 'kovo-compat-')), ['EROFS', 'EACCES'])
  const derivedPath = join(dir, 'emulate.config.json')
  /** @type {import('node:http').Server[]} */
  const servers = []
  /** @type {import('./https-front.mjs').HttpsFront[]} */
  const fronts = []
  /** @type {RunningEmulate | null} */
  let emulate = null
  const renew = async service => (await loadFixes([service], seed, host)).get(service) ?? []
  const keeper = await keeperOf({ dir: stateDir, services: args.services, seed, log, renew })
  const stop = async () => {
    await Promise.all([...servers.map(closeServer), ...fronts.map(front => front.close())])
    await keeper?.finish()
    await emulate?.stop()
    rmSync(dir, { recursive: true, force: true })
  }
  try {
    const reserved = [...seedPorts.keys(), ...(front === null ? [] : [front.port])]
    const { ports: internalPorts, started } = await onFreePorts({ count: args.services.length, reserved, log }, internal => {
      // Emulate reads its ports from the seed, so it gets a copy with each service's internal port and each service's
      // own part of its entry (`emulateSeed`). `baseUrl` keeps the public URL, which is what the app and the links
      // Emulate writes must use.
      const derived = { ...seed }
      for (const [i, service] of args.services.entries()) derived[service] = { ...ownSeeds.get(service), port: internal[i] }
      writeFileSync(derivedPath, JSON.stringify(derived), { mode: 0o600 })
      const emulateArgs = ['--host', '127.0.0.1', '--seed', derivedPath, '--service', args.services.join(',')]
      return startEmulate(emulateCommand, emulateArgs, { kind: 'lab', log, keeper })
    })
    if (started.kind === 'exited') {
      const why = `Emulate exited before it listened on its internal port ${internalPorts.join(', ')}`
      if (await startsWithoutSeed(emulateCommand, args.services, log))
        throw new LabFileFault(`${why}, and it starts without the seed: the seed holds something Emulate cannot read`)
      throw new Error(why)
    }
    emulate = started.emulate
    if (keeper !== null) fixes = await keeper.begin()
    /** @type {PortMapping[]} */
    const ports = args.services.map((service, i) => ({ service, publicPort: seed[service].port, internalPort: internalPorts[i] }))
    // Open the public ports only once Emulate serves, so a client sees the same "not up yet" (connection refused) it
    // would see from Emulate alone.
    for (const { service, publicPort, internalPort } of ports) {
      const server = createProxy({ service, upstreamPort: internalPort, fixes: fixes.get(service) ?? [], log })
      servers.push(server)
      await listenOnSeedPort(server, { service, port: publicPort, host: args.host })
      log(`kovo-compat service=${service} listening=${args.host}:${publicPort} emulate=127.0.0.1:${internalPort}`)
    }
    if (front !== null) {
      const proxies = new Map(ports.map(({ service }, i) => [service, servers[i]]))
      const owners = await serviceHosts(args.services, seed)
      const taken = [...seedPorts.keys()]
      fronts.push(await startHttpsFront({ config: front, proxies, owners, seedPorts: taken, host: args.host, log }))
    }
    keeper?.resume()
    return { ports, exited: emulate.exited, stop }
  } catch (error) {
    await stop()
    throw error
  }
}

/** Run the layer as the container's main process: exit with Emulate, and stop cleanly on SIGTERM / SIGINT. */
async function main() {
  const log = line => process.stderr.write(`${line}\n`)
  let layer
  try {
    const tlsFile = process.env[FAKE_TLS_ENV] ?? null
    const stateDir = process.env[STATE_DIR_ENV] ?? null
    layer = await startLayer({ argv: process.argv.slice(2), emulateCommand: ['emulate'], tlsFile, log, stateDir })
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
