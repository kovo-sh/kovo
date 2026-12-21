// A lab reaches only hosts someone allowed (no deny list). Allowed without listing: the lab's own services, Kovo's fakes
// (the `kovo-ext` sidecar names and Emulate, which is a lab service), and package registries while images build. Real
// outside hosts must be listed in `.kovo/lab.json` `externalServices`. Anything else is blocked and reported by name.
//
//   runtime  every lab network is `internal: true` (no route out). Kovo adds its egress gate (`assets/lab-egress/`,
//            a pinned Node image) on those networks plus one ordinary network: the gate is the only way out and
//            forwards an HTTP proxy request only to an allowed host. App services get the usual proxy variables. An
//            app that ignores them cannot connect at all, and its host name is not recorded (no DNS sidecar: compose
//            `dns` needs a fixed IP). Ports the lab publishes move to the gate, which relays them to the service,
//            because Docker maps no port for a container that is only on internal networks.
//   build    BuildKit runs build steps on the engine's default network and cannot be put on a lab network, so a build
//            gate (same script) runs on the default bridge and every build gets the predefined proxy build args.
//            Build tools that honour proxy variables reach registries and listed hosts only; a build step that ignores
//            them still has a direct route out and is neither blocked nor recorded.
//
// Blocks never fail a boot: the boot result lists them (`blockedHosts`) and the agent decides.
import { readFileSync } from 'node:fs'
import { labDnsNames, locateLine } from './lab-compose-policy.mjs'
import { containerNetworks, lastLine, LAB_PROBE_PAUSE_MS } from './lab-network.mjs'

/**
 * @typedef {import('./lab-network.mjs').LabEngine} LabEngine
 * @typedef {import('./lab-network.mjs').RunResult} RunResult
 * @typedef {import('./lab-compose-policy.mjs').LabViolation} LabViolation
 * @typedef {import('./lab-repo-config.mjs').ExternalService} ExternalService
 * @typedef {'build' | 'runtime'} EgressPhase
 * @typedef {{ host: string, phase: EgressPhase, count: number }} BlockedHost
 * @typedef {{ code: 'egress_log_unread', message: string }} EgressWarning the gate ran but Kovo could not read which
 *   hosts it blocked, so `blockedHosts` may be incomplete
 * @typedef {{ blockedHosts: BlockedHost[], warnings: EgressWarning[] }} EgressReport
 * @typedef {{ kind: 'started', id: string, buildArgs: string[] } | { kind: 'failed', reason: string }} BuildGate
 * @typedef {{ kind: 'sealed' } | { kind: 'open', reason: string }} NetworkSeal
 * @typedef {(args: string[], options?: object) => Promise<RunResult>} LabCompose compose bound to the lab project
 */

/** Compose service and network Kovo adds to every lab; a lab file may not use either name. */
const EGRESS_SERVICE = 'kovo-egress'
const EGRESS_OUT_NETWORK = 'kovo-egress-out'
/** The gate's proxy port inside its container, and the first port its relays listen on. */
const GATE_PORT = 3128
const RELAY_BASE_PORT = 20000
/** Emulate's own pinned base image (`lab-emulate-layer.mjs`), by multi-arch index digest. */
const GATE_IMAGE = 'node:22-bookworm-slim@sha256:c88745c2d38bc82ba20d2bdfdb18423b1d2b8968dbcfc6dbae140044ed14b31e'
const GATE_SOURCE = readFileSync(new URL('../assets/lab-egress/gate.mjs', import.meta.url), 'utf8')
const GATE_CONFIG_ENV = 'KOVO_EGRESS_GATE'
/** Network aliases of Kovo's own fakes on a lab network (`kovo-ext` sidecar: sign-in, mail, out-of-band relay). */
const KOVO_FAKE_NAMES = Object.freeze(['kovo-ext', 'mock-idp', 'mock-smtp', 'oob-relay'])
/** Loopback names an app reaches without any proxy. */
const LOOPBACK_NAMES = Object.freeze(['localhost', '127.0.0.1', '::1'])
/** Published lab ports stay on loopback (`lab-compose-policy.mjs` refuses any other bind). */
const LOOPBACK_BIND = '127.0.0.1'
/**
 * Package registries a build may reach without listing them: the default registry of each common package manager
 * and the OS package mirrors of the common base images. A build that needs another host lists it in
 * `.kovo/lab.json`, which then allows it at runtime too.
 */
const BUILD_REGISTRY_HOSTS = Object.freeze([
  'registry.npmjs.org',
  'registry.yarnpkg.com',
  'repo.yarnpkg.com',
  'pypi.org',
  'files.pythonhosted.org',
  'proxy.golang.org',
  'sum.golang.org',
  'index.crates.io',
  'static.crates.io',
  'rubygems.org',
  'index.rubygems.org',
  'repo.packagist.org',
  'repo.maven.apache.org',
  'repo1.maven.org',
  'plugins.gradle.org',
  'services.gradle.org',
  'api.nuget.org',
  'deb.debian.org',
  'security.debian.org',
  'archive.ubuntu.com',
  'security.ubuntu.com',
  'ports.ubuntu.com',
  'dl-cdn.alpinelinux.org',
])
const PROXY_VARS = Object.freeze(['HTTP_PROXY', 'HTTPS_PROXY', 'http_proxy', 'https_proxy'])
const NO_PROXY_VARS = Object.freeze(['NO_PROXY', 'no_proxy'])
/** Placeholder for compose's `!reset` tag, which JSON cannot spell. */
const RESET = '\u0000kovo-reset'
/** The gate's health check: its proxy port accepts a connection. */
const GATE_HEALTH =
  "process.getBuiltinModule('node:net').connect(" +
  GATE_PORT +
  ",'127.0.0.1').on('connect',()=>process.exit(0)).on('error',()=>process.exit(1))"

const list = v => (Array.isArray(v) ? v : [])
const services = model => (model?.services && typeof model.services === 'object' ? model.services : {})
/** A compose value Kovo writes: `$` doubled so interpolation keeps it literal. @param {string} s */
const literal = s => s.replaceAll('$', '$$$$')
const sortedUnique = names => [...new Set(names)].sort()

/**
 * The lab's own host names (every compose name, `container_name`, `hostname` and network alias) plus Kovo's fakes.
 * @param {any} model normalized compose model @returns {string[]}
 */
function labInternalHosts(model) {
  const names = Object.entries(services(model)).flatMap(([name, svc]) => labDnsNames(name, svc ?? {}).map(n => n.dns))
  return sortedUnique([...names, ...KOVO_FAKE_NAMES].map(n => n.toLowerCase().replace(/\.+$/, '')))
}

/**
 * Lab file problems the egress gate adds: a service or network may not take the gate's names.
 * @param {any} model @param {string} text the original compose file (line pointers only) @returns {LabViolation[]}
 */
export function egressViolations(model, text) {
  /** @type {LabViolation[]} */
  const out = []
  if (Object.hasOwn(services(model), EGRESS_SERVICE)) {
    out.push({
      service: EGRESS_SERVICE,
      path: `services.${EGRESS_SERVICE}`,
      problem: `uses the service name ${EGRESS_SERVICE}, which Kovo gives its egress gate`,
      fix: 'Rename the service.',
      line: locateLine(text, ['services', EGRESS_SERVICE], [EGRESS_SERVICE]),
    })
  }
  if (Object.hasOwn(model?.networks ?? {}, EGRESS_OUT_NETWORK)) {
    out.push({
      service: null,
      path: `networks.${EGRESS_OUT_NETWORK}`,
      problem: `uses the network name ${EGRESS_OUT_NETWORK}, which Kovo gives its egress gate`,
      fix: 'Rename the network.',
      line: locateLine(text, ['networks'], [EGRESS_OUT_NETWORK]),
    })
  }
  return out
}

/** Every host the gate forwards to in a phase. @param {EgressPhase} phase @param {ExternalService[]} external */
function gateAllow(phase, external, internal) {
  const base = phase === 'build' ? BUILD_REGISTRY_HOSTS : internal
  return sortedUnique([...base, ...external.map(s => s.host)])
}

/**
 * The `compose up` override: the entry aliases (`lab-entry.mjs`) plus the egress gate. Every lab network becomes
 * internal, every app service gets the proxy variables and waits for the gate, and every published TCP port moves to
 * the gate, which relays it. Returned as YAML (JSON plus `!reset`), fed on stdin like the alias override.
 * @param {string} aliases `aliasesOverride` JSON @param {any} model normalized compose model
 * @param {ExternalService[]} externalServices @returns {string}
 */
export function egressOverride(aliases, model, externalServices) {
  const parsed = JSON.parse(aliases)
  /** @type {Record<string, any>} */
  const out = parsed.services ?? {}
  const internal = labInternalHosts(model)
  const proxy = `http://${EGRESS_SERVICE}:${GATE_PORT}`
  const noProxy = sortedUnique([...LOOPBACK_NAMES, ...internal]).join(',')
  const environment = {
    ...Object.fromEntries(PROXY_VARS.map(v => [v, proxy])),
    ...Object.fromEntries(NO_PROXY_VARS.map(v => [v, noProxy])),
    // Node's built-in http, https and fetch honour the proxy variables only with this set (Node 22.21+, 24.5+).
    NODE_USE_ENV_PROXY: '1',
  }
  /** @type {{ listen: number, host: string, port: number }[]} */
  const relays = []
  /** @type {object[]} */
  const ports = []
  for (const name of Object.keys(services(model)).sort()) {
    const svc = services(model)[name] ?? {}
    const own = (out[name] ??= {})
    own.environment = environment
    own.depends_on = { [EGRESS_SERVICE]: { condition: 'service_healthy' } }
    if (list(svc.ports).length === 0) continue
    own.ports = RESET
    for (const port of list(svc.ports)) {
      const target = Number(port?.target)
      if ((port?.protocol ?? 'tcp') !== 'tcp' || !Number.isInteger(target)) continue
      const listen = RELAY_BASE_PORT + relays.length
      relays.push({ listen, host: name, port: target })
      const published = port?.published ? { published: String(port.published) } : {}
      ports.push({ target: listen, host_ip: LOOPBACK_BIND, protocol: 'tcp', ...published })
    }
  }
  const labNetworks = Object.keys(model?.networks ?? {}).sort()
  const config = { phase: 'runtime', port: GATE_PORT, allow: gateAllow('runtime', externalServices, internal), relays }
  out[EGRESS_SERVICE] = {
    image: GATE_IMAGE,
    user: 'node',
    read_only: true,
    cap_drop: ['ALL'],
    security_opt: ['no-new-privileges:true'],
    entrypoint: ['node', '--input-type=module', '-e', literal(GATE_SOURCE)],
    environment: { [GATE_CONFIG_ENV]: literal(JSON.stringify(config)) },
    networks: {
      ...Object.fromEntries(labNetworks.map(key => [key, {}])),
      [EGRESS_OUT_NETWORK]: {},
    },
    ports,
    healthcheck: { test: ['CMD', 'node', '-e', GATE_HEALTH], interval: '1s', timeout: '2s', start_period: '60s' },
  }
  const networks = { ...Object.fromEntries(labNetworks.map(key => [key, { internal: true }])), [EGRESS_OUT_NETWORK]: {} }
  return JSON.stringify({ ...parsed, services: out, networks }).replaceAll(JSON.stringify(RESET), '!reset []')
}

/**
 * Fail closed when a lab network still has a route out after `compose up` (e.g. it was created by a boot before the
 * gate, and compose kept it): the gate would not be the only way out.
 * @param {LabEngine} engine @param {any} model @returns {Promise<NetworkSeal>}
 */
export async function checkLabNetworksSealed(engine, model) {
  const names = Object.values(model?.networks ?? {})
    .map(n => n?.name)
    .filter(n => typeof n === 'string')
    .sort()
  if (names.length === 0) return { kind: 'sealed' }
  const res = await engine.docker(['network', 'inspect', '--format', '{{.Name}} {{.Internal}}', ...names])
  const retry = 'Run `kovo lab down --json`, then `kovo lab boot --json`, so Kovo recreates them without a route out.'
  if (res.code !== 0)
    return { kind: 'open', reason: `Kovo could not check that the lab networks have no route out: ${lastLine(res)}. ${retry}` }
  const internal = new Map(res.stdout.split('\n').filter(Boolean).map(l => [l.split(' ')[0], l.split(' ')[1] === 'true']))
  const open = names.filter(n => internal.get(n) !== true)
  if (open.length === 0) return { kind: 'sealed' }
  return { kind: 'open', reason: `The lab network(s) ${open.join(', ')} still have a direct route out of the lab. ${retry}` }
}

const buildGateName = project => `${project}-${EGRESS_SERVICE}-build`

/**
 * Start the build gate on the engine's default bridge (where BuildKit runs build steps) and wait until it listens.
 * `buildArgs` are the `compose build` flags pointing the predefined proxy build args at it.
 * @param {{ now: () => number, sleep: (ms: number) => Promise<void> }} ctx @param {LabEngine} engine
 * @param {{ project: string, externalServices: ExternalService[], deadline: number }} where
 * @returns {Promise<BuildGate>}
 */
export async function startBuildGate(ctx, engine, { project, externalServices, deadline }) {
  const name = buildGateName(project)
  const config = { phase: 'build', port: GATE_PORT, allow: gateAllow('build', externalServices, []), relays: [] }
  await engine.docker(['rm', '-f', name])
  const started = await engine.docker([
    'run', '-d', '--name', name, '--network', 'bridge', '--user', 'node', '--read-only', '--cap-drop', 'ALL',
    '--security-opt', 'no-new-privileges', '-e', `${GATE_CONFIG_ENV}=${JSON.stringify(config)}`,
    '--entrypoint', 'node', GATE_IMAGE, '--input-type=module', '-e', GATE_SOURCE,
  ])
  const id = started.stdout.trim()
  if (started.code !== 0 || id === '')
    return { kind: 'failed', reason: `Kovo could not start its build egress gate: ${lastLine(started)}` }
  for (let attempt = 0; ; attempt++) {
    const logs = await engine.docker(['logs', id])
    if (gateEvents(logs.stdout).some(e => e.kovoEgress === 'listening')) break
    const running = await engine.docker(['inspect', '--format', '{{.State.Running}}', id])
    if (running.stdout.trim() !== 'true' || (attempt > 0 && deadline - ctx.now() <= 0)) {
      await engine.docker(['rm', '-f', id])
      return { kind: 'failed', reason: `Kovo's build egress gate did not start: ${lastLine(logs)}` }
    }
    await ctx.sleep(LAB_PROBE_PAUSE_MS)
  }
  const ip = (await containerNetworks(engine, id))?.bridge?.IPAddress
  if (typeof ip !== 'string' || ip === '') {
    await engine.docker(['rm', '-f', id])
    return { kind: 'failed', reason: "Kovo could not read its build egress gate's address on the default bridge." }
  }
  const proxy = `http://${ip}:${GATE_PORT}`
  const vars = [
    ...PROXY_VARS.map(v => `${v}=${proxy}`),
    ...NO_PROXY_VARS.map(v => `${v}=${LOOPBACK_NAMES.join(',')}`),
    // Node's built-in http, https and fetch honour the proxy variables only with this set (Node 22.21+, 24.5+).
    'NODE_USE_ENV_PROXY=1',
  ]
  return { kind: 'started', id, buildArgs: vars.flatMap(v => ['--build-arg', v]) }
}

/**
 * Read what the build gate blocked, then remove it.
 * @param {LabEngine} engine @param {Extract<BuildGate, { kind: 'started' }>} gate @returns {Promise<EgressReport>}
 */
export async function stopBuildGate(engine, gate) {
  const logs = await engine.docker(['logs', gate.id])
  await engine.docker(['rm', '-f', gate.id])
  return egressReport(logs, 'build')
}

/**
 * What the runtime gate has blocked since it started (`compose logs` of the gate service). The gate service exists
 * only in the `compose up` override, so the read passes that same override on stdin: without it compose knows no
 * `kovo-egress` service.
 * @param {LabCompose} lab @param {string} override the `egressOverride` text `compose up` ran with
 * @returns {Promise<EgressReport>}
 */
export async function runtimeEgressReport(lab, override) {
  const logs = await lab(['-f', '-', 'logs', '--no-color', '--no-log-prefix', EGRESS_SERVICE], {
    input: Buffer.from(override),
  })
  return egressReport(logs, 'runtime')
}

/** @param {RunResult} logs @param {EgressPhase} phase @returns {EgressReport} */
function egressReport(logs, phase) {
  if (logs.code !== 0) {
    const message =
      `Kovo could not read which hosts its ${phase} egress gate blocked (${lastLine(logs)}), ` +
      'so blockedHosts may be incomplete.'
    return { blockedHosts: [], warnings: [{ code: 'egress_log_unread', message }] }
  }
  return { blockedHosts: countBlocked(gateEvents(logs.stdout), phase), warnings: [] }
}

/** The gate's JSON event lines in its stdout. @param {string} stdout @returns {any[]} */
function gateEvents(stdout) {
  const out = []
  for (const line of String(stdout).split('\n')) {
    const at = line.indexOf('{"kovoEgress"')
    if (at === -1) continue
    try {
      out.push(JSON.parse(line.slice(at)))
    } catch {
      // A line cut by the engine's log rotation is not an event.
    }
  }
  return out
}

/** @param {any[]} events @param {EgressPhase} phase @returns {BlockedHost[]} */
function countBlocked(events, phase) {
  const counts = new Map()
  for (const e of events)
    if (e.kovoEgress === 'blocked' && e.phase === phase && typeof e.host === 'string' && e.host !== '')
      counts.set(e.host, (counts.get(e.host) ?? 0) + 1)
  return [...counts].sort(([a], [b]) => a.localeCompare(b)).map(([host, count]) => ({ host, phase, count }))
}

/** Several reports as one. @param {EgressReport[]} reports @returns {EgressReport} */
export function mergeEgressReports(reports) {
  return { blockedHosts: reports.flatMap(r => r.blockedHosts), warnings: reports.flatMap(r => r.warnings) }
}

