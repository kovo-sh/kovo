// A lab reaches only hosts someone allowed (no deny list). Allowed without listing: the lab's own services, Kovo's fakes
// (the `kovo-ext` sidecar names and Emulate, which is a lab service), and package registries while images build. Real
// outside hosts must be listed in `.kovo/lab.json` `externalServices`. Anything else is blocked and reported by name.
//
//   runtime  every lab network is `internal: true` (no route out) on a fixed /24 (`lab-dns.mjs`). Kovo adds its egress
//            gate (`assets/lab-egress/`, a pinned Node image) on those networks at a fixed address plus one ordinary
//            network: the gate is the only way out. It has two entrances. App services get the usual proxy variables
//            and the gate forwards a proxy request only to an allowed host. App services also get compose `dns:` set
//            to the gate: Docker's resolver still answers lab names and asks the gate for the rest, the gate resolves
//            an allowed outside name to itself and forwards the connection by TLS SNI (443) or Host header (80), and
//            answers NXDOMAIN, recorded, for every other name. So an SDK with its own HTTP agent can use a listed host,
//            and its blocked lookups are reported. Ports the lab publishes move to the gate, which relays them to the
//            service, because Docker maps no port for a container that is only on internal networks.
//   build    images build with a buildx builder (docker-container driver, `lab-build.mjs`) on a sealed build network,
//            where a build gate (same script) is the only way out: its name lookups and its proxy settings go through
//            that gate, which allows package registries and listed hosts only.
//
//   fakes    transparent mode: for a vendor the lab fakes (`lab-vendors.mjs`), the gate resolves the vendor's API host
//            names to itself and sends their TLS (by SNI, or a proxy CONNECT to 443) to the Emulate sidecar's HTTPS
//            front, which serves a lab-CA certificate for the name (`lab-ca.mjs`). App services trust the lab CA: it is
//            mounted read-only (compose `configs`, copied into the container, so no host path has to be shared with the
//            engine) and named by NODE_EXTRA_CA_CERTS, plus SSL_CERT_FILE / REQUESTS_CA_BUNDLE / CURL_CA_BUNDLE on a
//            bundle of public roots and the lab CA (those variables replace the system store, so listed real hosts keep
//            working). The app keeps calling https://api.stripe.com; nothing of a faked host leaves the lab.
//
// Kovo's own server and scan browser keep their normal name lookups and never trust the lab CA: only lab services get
// the gate as `dns:` and the CA.
// Blocks never fail a boot: the boot result lists them (`blockedHosts`) and the agent decides.
import { readFileSync } from 'node:fs'
import { labDnsNames, locateLine } from './lab-compose-policy.mjs'
import { lastLine, LAB_PROBE_PAUSE_MS } from './lab-network.mjs'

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
 * @typedef {import('./lab-dns.mjs').LabNet} LabNet
 * @typedef {{ kind: 'started', id: string, proxy: string, buildArgs: string[] } | { kind: 'failed', reason: string }}
 *   BuildGate `proxy`: the gate's proxy URL on the build network
 * @typedef {{ kind: 'sealed' } | { kind: 'open', reason: string }} NetworkSeal
 * @typedef {import('./lab-ca.mjs').TransparentPlan} TransparentPlan
 * @typedef {(args: string[], options?: object) => Promise<RunResult>} LabCompose compose bound to the lab project
 */

/** Compose service and network Kovo adds to every lab; a lab file may not use either name. */
const EGRESS_SERVICE = 'kovo-egress'
const EGRESS_OUT_NETWORK = 'kovo-egress-out'
/** The gate's proxy port inside its container, and the first port its relays listen on. */
const GATE_PORT = 3128
const RELAY_BASE_PORT = 20000
/** The gate's name server and forwarders: the standard DNS, HTTPS and HTTP ports, forwarded to the same port. */
const GATE_DNS_PORT = 53
const GATE_FORWARDS = Object.freeze({ tls: { port: 443, upstreamPort: 443 }, http: { port: 80, upstreamPort: 80 } })
/**
 * Transparent mode inside the containers: where the lab CA, the trust bundle and a sidecar's TLS file are mounted, the
 * variable naming that TLS file for the compatibility layer (`assets/emulate-compat/https-front.mjs`), and the port of
 * the layer's HTTPS front (a high port: the sidecar runs as a non-root user).
 */
const LAB_CA_PATH = '/etc/kovo/lab-ca.pem'
const LAB_CA_BUNDLE_PATH = '/etc/kovo/ca-bundle.pem'
const FAKE_TLS_PATH = '/etc/kovo/fake-tls.json'
const FAKE_TLS_ENV = 'KOVO_COMPAT_TLS'
const FAKE_TLS_PORT = 9443
const CA_ENV = Object.freeze({
  NODE_EXTRA_CA_CERTS: LAB_CA_PATH,
  SSL_CERT_FILE: LAB_CA_BUNDLE_PATH,
  REQUESTS_CA_BUNDLE: LAB_CA_BUNDLE_PATH,
  CURL_CA_BUNDLE: LAB_CA_BUNDLE_PATH,
})
const CA_CONFIG = 'kovo-lab-ca'
const CA_BUNDLE_CONFIG = 'kovo-lab-ca-bundle'
const fakeTlsConfig = composeService => `kovo-fake-tls-${composeService}`
/** Lets the gate (non-root, no capabilities) listen on ports below 1024 inside its own network namespace. */
const LOW_PORTS_SYSCTL = 'net.ipv4.ip_unprivileged_port_start'
/** Emulate's own pinned base image (`lab-emulate-layer.mjs`), by multi-arch index digest. */
export const GATE_IMAGE = 'node:22-bookworm-slim@sha256:c88745c2d38bc82ba20d2bdfdb18423b1d2b8968dbcfc6dbae140044ed14b31e'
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
  // Base images: the builder pulls them through the gate too (Docker Hub and GitHub's registry; list any other).
  'registry-1.docker.io',
  'auth.docker.io',
  'production.cloudflare.docker.com',
  'ghcr.io',
  'pkg-containers.githubusercontent.com',
])
const PROXY_VARS = Object.freeze(['HTTP_PROXY', 'HTTPS_PROXY', 'http_proxy', 'https_proxy'])
const NO_PROXY_VARS = Object.freeze(['NO_PROXY', 'no_proxy'])
/** Placeholders for compose's `!reset` and `!override` tags, which JSON cannot spell. */
const RESET = '\u0000kovo-reset'
const OVERRIDE = '\u0000kovo-override:'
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
  for (const [key, net] of Object.entries(model?.networks ?? {})) {
    if (net?.ipam === undefined || net?.ipam === null) continue
    out.push({
      service: null,
      path: `networks.${key}.ipam`,
      problem: 'sets its own subnet (`ipam`), but Kovo gives every lab network a fixed subnet for its egress gate',
      fix: 'Remove `ipam`.',
      line: locateLine(text, ['networks'], ['ipam']),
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

/**
 * The gate's config (`GateConfig` in `assets/lab-egress/gate.mjs`) for a phase: it forwards to `allow` and its name
 * servers on `addresses` resolve the outside names (registries while building, listed hosts) to the gate.
 * @param {EgressPhase} phase @param {ExternalService[]} external @param {string[]} internal lab names (runtime)
 * @param {string[]} addresses the gate's fixed addresses @param {{ listen: number, host: string, port: number }[]} relays
 * @param {{ name: string, host: string, port: number }[]} fakes faked vendor hosts and their sidecar's HTTPS front: they
 *   resolve to the gate and are never forwarded to the real host
 */
function gateConfig(phase, external, internal, addresses, relays, fakes) {
  const faked = new Set(fakes.map(f => f.name))
  const outside = sortedUnique([...(phase === 'build' ? BUILD_REGISTRY_HOSTS : []), ...external.map(s => s.host)])
  return {
    phase,
    port: GATE_PORT,
    allow: sortedUnique([...outside, ...internal]).filter(h => !faked.has(h)),
    resolve: sortedUnique([...outside, ...faked]),
    dns: addresses.map(address => ({ address, port: GATE_DNS_PORT })),
    ...GATE_FORWARDS,
    relays,
    fakes,
  }
}

/** Placeholder for compose's `!override` tag on a service's `dns` list. @param {string} servers JSON array */
const dnsOverride = servers => `${OVERRIDE}${servers}`

/**
 * The `compose up` override: the entry aliases (`lab-entry.mjs`) plus the egress gate. Every lab network becomes
 * internal on its fixed subnet, every app service gets the proxy variables and the gate as its name server and waits
 * for the gate, and every published TCP port moves to the gate, which relays it. Returned as YAML (JSON plus `!reset`
 * and `!override`), fed on stdin like the alias override.
 * @param {string} aliases `aliasesOverride` JSON @param {any} model normalized compose model
 * @param {ExternalService[]} externalServices @param {Record<string, LabNet>} nets per lab network key
 *   (`planLabSubnets`) @param {TransparentPlan} transparent faked vendor hosts, the lab CA and the sidecars' leaves
 *   (`planTransparentMode`) @returns {string}
 */
export function egressOverride(aliases, model, externalServices, nets, transparent) {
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
    ...(transparent.kind === 'on' ? CA_ENV : {}),
  }
  const trustMounts =
    transparent.kind === 'on'
      ? [
          { source: CA_CONFIG, target: LAB_CA_PATH },
          { source: CA_BUNDLE_CONFIG, target: LAB_CA_BUNDLE_PATH },
        ]
      : []
  const leaves = transparent.kind === 'on' ? transparent.leaves : []
  const labNetworks = Object.keys(model?.networks ?? {}).sort()
  const missing = labNetworks.filter(key => !Object.hasOwn(nets, key))
  if (missing.length > 0) throw new Error(`no fixed subnet planned for lab network(s) ${missing.join(', ')}`)
  /** @type {{ listen: number, host: string, port: number }[]} */
  const relays = []
  /** @type {object[]} */
  const ports = []
  /** @type {Set<string>} every `dns` list (JSON) a service got */
  const dnsLists = new Set()
  for (const name of Object.keys(services(model)).sort()) {
    const svc = services(model)[name] ?? {}
    const own = (out[name] ??= {})
    own.environment = environment
    if (trustMounts.length > 0) own.configs = trustMounts
    if (leaves.some(l => l.composeService === name)) {
      own.environment = { ...environment, [FAKE_TLS_ENV]: FAKE_TLS_PATH }
      own.configs = [...trustMounts, { source: fakeTlsConfig(name), target: FAKE_TLS_PATH }]
    }
    own.depends_on = { [EGRESS_SERVICE]: { condition: 'service_healthy' } }
    // A service sharing another's network namespace (`network_mode: service:x`) takes that service's name server.
    const joined = Object.keys(svc.networks ?? {}).filter(key => Object.hasOwn(nets, key)).sort()
    if (svc.network_mode === undefined && joined.length > 0) {
      const servers = JSON.stringify(joined.map(key => nets[key].gate))
      dnsLists.add(servers)
      own.dns = dnsOverride(servers)
    }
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
  const addresses = labNetworks.map(key => nets[key].gate)
  const fakes = (transparent.kind === 'on' ? transparent.routes : []).map(r => ({
    name: r.host,
    host: r.composeService,
    port: FAKE_TLS_PORT,
  }))
  const config = gateConfig('runtime', externalServices, internal, addresses, relays, fakes)
  out[EGRESS_SERVICE] = {
    image: GATE_IMAGE,
    user: 'node',
    read_only: true,
    cap_drop: ['ALL'],
    security_opt: ['no-new-privileges:true'],
    sysctls: { [LOW_PORTS_SYSCTL]: '0' },
    entrypoint: ['node', '--input-type=module', '-e', literal(GATE_SOURCE)],
    environment: { [GATE_CONFIG_ENV]: literal(JSON.stringify(config)) },
    networks: {
      ...Object.fromEntries(labNetworks.map(key => [key, { ipv4_address: nets[key].gate }])),
      [EGRESS_OUT_NETWORK]: {},
    },
    ports,
    healthcheck: { test: ['CMD', 'node', '-e', GATE_HEALTH], interval: '1s', timeout: '2s', start_period: '60s' },
  }
  const ipam = net => ({ config: [{ subnet: net.subnet, ip_range: net.ipRange, gateway: net.gateway }] })
  const networks = {
    ...Object.fromEntries(labNetworks.map(key => [key, { internal: true, ipam: ipam(nets[key]) }])),
    [EGRESS_OUT_NETWORK]: {},
  }
  // Compose copies `content` configs into each container (no bind mount, so this works with a VM engine too).
  const configs =
    transparent.kind === 'on'
      ? {
          configs: {
            [CA_CONFIG]: { content: literal(transparent.caPem) },
            [CA_BUNDLE_CONFIG]: { content: literal(transparent.bundlePem) },
            ...Object.fromEntries(
              leaves.map(l => {
                const tls = { port: FAKE_TLS_PORT, hosts: l.hosts, cert: l.cert, key: l.key }
                return [fakeTlsConfig(l.composeService), { content: literal(JSON.stringify(tls)) }]
              }),
            ),
          },
        }
      : {}
  const doc = { ...parsed, services: out, networks, ...configs }
  const text = JSON.stringify(doc).replaceAll(JSON.stringify(RESET), '!reset []')
  // Each `dns` placeholder becomes `!override [...]`: the gate replaces any `dns` the lab file set.
  let yaml = text
  for (const servers of dnsLists) yaml = yaml.replaceAll(JSON.stringify(dnsOverride(servers)), `!override ${servers}`)
  return yaml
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
/** Label on Kovo's build gate container: the lab project it serves (`lab-build.mjs` removes it with the lab). */
export const BUILD_LABEL = 'sh.kovo.lab-build'

/**
 * Start the build gate on the sealed build network at its fixed address, give it a route out on the engine's default
 * bridge, and wait until it listens. `proxy` is its proxy URL on the build network; `buildArgs` are the `compose build`
 * flags pointing the predefined proxy build args at it (the builder's name lookups go to the gate as well).
 * @param {{ now: () => number, sleep: (ms: number) => Promise<void> }} ctx @param {LabEngine} engine
 * @param {{ project: string, externalServices: ExternalService[], network: string, net: LabNet, deadline: number }}
 *   where `network`: the build network's name, on `net`
 * @returns {Promise<BuildGate>}
 */
export async function startBuildGate(ctx, engine, { project, externalServices, network, net, deadline }) {
  const name = buildGateName(project)
  // Builds never reach the fakes: Emulate is not running while images build, so a faked host is blocked and reported.
  const config = gateConfig('build', externalServices, [], [net.gate], [], [])
  await engine.docker(['rm', '-f', name])
  const started = await engine.docker([
    'run', '-d', '--name', name, '--label', `${BUILD_LABEL}=${project}`, '--network', network, '--ip', net.gate,
    '--user', 'node', '--read-only', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges',
    '--sysctl', `${LOW_PORTS_SYSCTL}=0`, '-e', `${GATE_CONFIG_ENV}=${JSON.stringify(config)}`,
    '--entrypoint', 'node', GATE_IMAGE, '--input-type=module', '-e', GATE_SOURCE,
  ])
  const id = started.stdout.trim()
  if (started.code !== 0 || id === '')
    return { kind: 'failed', reason: `Kovo could not start its build egress gate: ${lastLine(started)}` }
  const out = await engine.docker(['network', 'connect', 'bridge', id])
  if (out.code !== 0) {
    await engine.docker(['rm', '-f', id])
    return { kind: 'failed', reason: `Kovo could not give its build egress gate a route out: ${lastLine(out)}` }
  }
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
  const proxy = `http://${net.gate}:${GATE_PORT}`
  const vars = [
    ...PROXY_VARS.map(v => `${v}=${proxy}`),
    ...NO_PROXY_VARS.map(v => `${v}=${LOOPBACK_NAMES.join(',')}`),
    // Node's built-in http, https and fetch honour the proxy variables only with this set (Node 22.21+, 24.5+).
    'NODE_USE_ENV_PROXY=1',
  ]
  return { kind: 'started', id, proxy, buildArgs: vars.flatMap(v => ['--build-arg', v]) }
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

