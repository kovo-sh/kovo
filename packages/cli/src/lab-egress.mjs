// A lab reaches only hosts someone allowed (no deny list). Allowed without listing: the lab's own services, Kovo's fakes
// (the `kovo-ext` names and Emulate, which is a lab service), and package registries while images build. Real
// outside hosts must be listed in `.kovo/lab.json` `externalServices` (build and runtime) or `buildHosts` (build only).
// Anything else is blocked and reported by name. Base images never pass the build gate: the engine pulls them first,
// on its normal network (`lab-base-images.mjs`).
//
//   runtime  every lab network is `internal: true` (no route out) on a fixed /24 (`lab-dns.mjs`). Kovo adds its egress
//            gate (`assets/lab-egress/`, a pinned Node image) on those networks at a fixed address plus one ordinary
//            network: the gate is the only way out. App services get compose `dns:` set to the gate: Docker's resolver
//            still answers lab names and asks the gate for the rest, the gate resolves an allowed outside name to
//            itself and forwards the connection by TLS SNI (443) or Host header (80), and answers NXDOMAIN, recorded,
//            for every other name. So any client can use a listed host, and its blocked lookups are reported. App
//            services get no proxy variables (null ones, which compose removes, so none of the engine client leaks in): clients
//            such as BusyBox `wget` ignore NO_PROXY and would send a healthcheck of 127.0.0.1 to the gate. The gate's
//            proxy entrance serves Kovo's own browsers and the image builds. Ports the lab publishes move to the gate,
//            which relays them to the service, because Docker maps no port for a container that is only on internal
//            networks. The computer has no address on a lab network, and Kovo proves that before the app starts
//            (`lab-host-wall.mjs`).
//            Node as PID 1 ignores the stop signal, so Kovo's own containers run under the engine's init (`init: true`).
//   build    images build with a buildx builder (docker-container driver, `lab-build.mjs`) on a sealed build network,
//            where a build gate (same script) is the only way out: its name lookups and its proxy settings go through
//            that gate, which allows package registries, `buildHosts` and listed hosts only. A lab with no `buildHosts`
//            yet gets one learning build that may reach any public host (`lab-build-hosts.mjs`).
//
//   fakes    transparent mode: for a vendor the lab fakes (`lab-vendors.mjs`), the gate resolves the vendor's API host
//            names to itself and sends their TLS (by SNI, or a proxy CONNECT to 443) to the Emulate sidecar's HTTPS
//            front, which serves a lab-CA certificate for the name (`lab-ca.mjs`). App services trust the lab CA: it is
//            mounted read-only at /etc/kovo and named by NODE_EXTRA_CA_CERTS, plus REQUESTS_CA_BUNDLE / CURL_CA_BUNDLE on
//            a bundle of public roots and the lab CA, and SSL_CERT_DIR on the same bundle as a certificate directory
//            (`lab-ca-dir.mjs`; those variables can replace the system store, so listed real hosts keep working). Never a
//            `<NAME>_FILE` variable: apps read those as Docker secrets. The app keeps calling https://api.stripe.com; nothing
//            of a faked host
//            leaves the lab.
//            delivery: compose copies `configs` into a container through the engine API (no host path has to be shared
//            with the engine, which a VM engine may not do), but refuses to copy into a `read_only: true` service. So a
//            one-shot `kovo-trust` service (writable, no network) gets the configs and copies them into Kovo-owned named
//            volumes, and each app service mounts its volume read-only at /etc/kovo once that service completed. Only an
//            Emulate sidecar's own volume holds its leaf key.
//
// Only lab services get the gate as `dns:` and the CA mounted. Kovo's own browsers reach the faked vendor hosts through
// the same gate (a proxy CONNECT from the lab network the Kovo container joined) and trust the lab CA only for those
// names in that lab's browser contexts (`lab-vendor-routes.mjs`); every other name keeps Kovo's normal lookups.
// Blocks never fail a boot: the boot result lists them (`blockedHosts`, one entry per host) and the agent decides.
import { readFileSync } from 'node:fs'
import { certDirNames } from './lab-ca-dir.mjs'
import { startOwn } from './lab-engine.mjs'
import { LAB_EXT_ALIASES, LAB_EXT_SERVICE } from './lab-ext.mjs'
import { LAB_EXT_VOLUME } from './lab-ext-state.mjs'
import { standInVolumeNames } from './lab-stand-in-data.mjs'
import { isPublicDnsShape, labDnsNames, labNetworkModeAllowed, locateLine } from './lab-compose-policy.mjs'
import { closeToHost, lastLine, LAB_PROBE_PAUSE_MS } from './lab-network.mjs'
import { isHostName } from './lab-repo-config.mjs'
import { GATE_IMAGE } from './node-image.mjs'

/**
 * @typedef {import('./lab-network.mjs').LabEngine} LabEngine
 * @typedef {import('./lab-network.mjs').RunResult} RunResult
 * @typedef {import('./lab-compose-policy.mjs').LabViolation} LabViolation
 * @typedef {import('./lab-repo-config.mjs').ExternalService} ExternalService
 * @typedef {'build' | 'runtime'} EgressPhase
 * @typedef {'proxy' | 'dns' | 'tls' | 'http'} GateEntrance how the blocked request reached the gate (`GateEntrance` in
 *   `assets/lab-egress/gate.mjs`): a proxy request, a name lookup, TLS by SNI or plain HTTP by Host header
 * @typedef {{ host: string, phase: EgressPhase, via: GateEntrance }} BlockedAttempt one refusal the gate recorded
 * @typedef {{ host: string, container: string }} Asker a container of the running lab that asked for a refused host
 *   (`<container>.<network>`, as Docker names it)
 * @typedef {{ host: string, count: number, phases: EgressPhase[], via: GateEntrance[], by?: string[] }} BlockedHost every refusal of
 *   one host: how many, in which phases and at which entrances; `by`: the services of the failed lab that asked for it while it
 *   ran, absent when the gate cannot tell
 * @typedef {{ kind: 'none' } | { kind: 'build_hosts_blocked', hosts: string[], hint: string }
 *   | { kind: 'vendor_blocked', hosts: string[], hint: string }} BuildBlockDiagnosis `build_hosts_blocked`: a failed
 *   build's gate blocked hosts `.kovo/lab.json` `buildHosts` can open; `vendor_blocked`: it blocked a faked vendor host
 *   (`hosts`), a build-time vendor call the lab's build must avoid
 * @typedef {{ host: string, vendor: string, label: string }} FakedHost a host of a vendor the lab fakes
 * @typedef {{ code: 'egress_log_unread' | 'build_redirect_followed', message: string }} EgressWarning
 *   `egress_log_unread`: the gate ran but Kovo could not read which hosts it blocked, so `blockedHosts` may be incomplete;
 *   `build_redirect_followed`: the build gate let a build follow a plain HTTP redirect from an allowed host to another one
 * @typedef {{ attempts: BlockedAttempt[], askers: Asker[], warnings: EgressWarning[] }} EgressReport `attempts` in the order the
 *   gate recorded them
 * @typedef {EgressReport & { reached: import('./lab-build-hosts.mjs').ReachedHosts }} BuildEgressReport
 * @typedef {import('./lab-build-hosts.mjs').BuildReach} BuildReach
 * @typedef {import('./lab-dns.mjs').LabNet} LabNet
 * @typedef {{ kind: 'started', name: string, proxy: string, allow: string[], buildArgs: string[] }
 *   | { kind: 'failed', reason: string }} BuildGate `name`: its container; `proxy`: the gate's proxy URL on the build network;
 *   `allow`: the hosts it lets out by name
 * @typedef {import('./lab-ca.mjs').TransparentPlan} TransparentPlan
 * @typedef {import('./lab-network.mjs').RunOptions & { model?: { services: Record<string, any> } }} LabComposeOptions `model`: the lab
 *   file as compose reads it, to learn which container Docker refused
 * @typedef {RunResult & { refused: import('./lab-boot-diagnostics.mjs').Refusal }} LabComposeResult
 * @typedef {(args: string[], options?: LabComposeOptions) => Promise<LabComposeResult>} LabCompose compose bound to the lab project
 */

/** Compose service and network Kovo adds to every lab; a lab file may not use either name. */
export const EGRESS_SERVICE = 'kovo-egress'
const EGRESS_OUT_NETWORK = 'kovo-egress-out'
/** The gate's proxy port inside its container, and the first port its relays listen on. */
export const GATE_PORT = 3128
const RELAY_BASE_PORT = 20000
/** The gate's name server and forwarders: the standard DNS, HTTPS and HTTP ports, forwarded to the same port. */
const GATE_DNS_PORT = 53
const GATE_FORWARDS = Object.freeze({ tls: { port: 443, upstreamPort: 443 }, http: { port: 80, upstreamPort: 80 } })
/**
 * Transparent mode inside the containers: where the lab CA, the trust bundle and a sidecar's TLS file are mounted, the
 * variable naming that TLS file for the compatibility layer (`assets/emulate-compat/https-front.mjs`), and the port of
 * the layer's HTTPS front (a high port: the sidecar runs as a non-root user).
 */
const TRUST_DIR = '/etc/kovo'
const CA_FILE = 'lab-ca.pem'
const CA_BUNDLE_FILE = 'ca-bundle.pem'
const CA_CERT_DIR = 'certs'
const FAKE_TLS_FILE = 'fake-tls.json'
const LAB_CA_PATH = `${TRUST_DIR}/${CA_FILE}`
const LAB_CA_BUNDLE_PATH = `${TRUST_DIR}/${CA_BUNDLE_FILE}`
const FAKE_TLS_PATH = `${TRUST_DIR}/${FAKE_TLS_FILE}`
const FAKE_TLS_ENV = 'KOVO_COMPAT_TLS'
export const FAKE_TLS_PORT = 9443
const CA_ENV = Object.freeze({
  NODE_EXTRA_CA_CERTS: LAB_CA_PATH,
  SSL_CERT_DIR: `${TRUST_DIR}/${CA_CERT_DIR}`,
  REQUESTS_CA_BUNDLE: LAB_CA_BUNDLE_PATH,
  CURL_CA_BUNDLE: LAB_CA_BUNDLE_PATH,
})
const CA_CONFIG = 'kovo-lab-ca'
const CA_BUNDLE_CONFIG = 'kovo-lab-ca-bundle'
const fakeTlsConfig = composeService => `kovo-fake-tls-${composeService}`
/**
 * The one-shot service that copies the trust files into the named volumes, where it reads them (`configs` targets)
 * and writes them (one volume per mount), the variable listing its copies, and each volume: one shared by the app
 * services, one per Emulate sidecar (that also holds the sidecar's TLS file).
 */
export const TRUST_SERVICE = 'kovo-trust'
const TRUST_IN = '/kovo/in'
const TRUST_OUT = '/kovo/out'
const TRUST_COPY_ENV = 'KOVO_TRUST_COPY'
/** The bundle to split into certificate directories: `{ from, names, dirs }`, one name per certificate in bundle order. */
const TRUST_SPLIT_ENV = 'KOVO_TRUST_SPLIT'
/** @param {string | null} sidecar */
const trustVolume = sidecar => (sidecar === null ? TRUST_SERVICE : `${TRUST_SERVICE}-${sidecar}`)
/** Copies each [from, to] pair and splits the bundle (replacing what an earlier boot left, which is read-only). No dollar sign. */
const TRUST_COPY_SCRIPT = [
  "const fs = process.getBuiltinModule('node:fs')",
  'for (const [from, to] of JSON.parse(process.env.' + TRUST_COPY_ENV + ')) {',
  '  fs.rmSync(to, { force: true })',
  '  fs.copyFileSync(from, to)',
  '  fs.chmodSync(to, 0o444)',
  '}',
  'const { from, names, dirs } = JSON.parse(process.env.' + TRUST_SPLIT_ENV + ')',
  "const end = '-----END CERTIFICATE-----'",
  "const certs = fs.readFileSync(from, 'utf8').split(end).slice(0, -1)",
  "if (certs.length !== names.length) throw new Error('the trust bundle has ' + certs.length + ' certificates, not ' + names.length)",
  'for (const dir of dirs) {',
  '  fs.rmSync(dir, { recursive: true, force: true })',
  '  fs.mkdirSync(dir)',
  "  certs.forEach((cert, i) => fs.writeFileSync(dir + '/' + names[i], cert.trim() + '\\n' + end + '\\n', { mode: 0o444 }))",
  '}',
].join('\n')
/** Lets the gate (non-root, no capabilities) listen on ports below 1024 inside its own network namespace. */
const LOW_PORTS_SYSCTL = 'net.ipv4.ip_unprivileged_port_start'
export { GATE_IMAGE }
const GATE_SOURCE = readFileSync(new URL('../assets/lab-egress/gate.mjs', import.meta.url), 'utf8')
const GATE_CONFIG_ENV = 'KOVO_EGRESS_GATE'
/** Loopback names a build step reaches without any proxy. */
const LOOPBACK_NAMES = Object.freeze(['localhost', '127.0.0.1', '::1'])
/** Published lab ports stay on loopback (`lab-compose-policy.mjs` refuses any other bind). */
const LOOPBACK_BIND = '127.0.0.1'
/**
 * Package registries a build may reach without listing them: the default registry of each common package manager
 * and the OS package mirrors of the common base images. A build that needs another host lists it in `.kovo/lab.json`
 * `buildHosts` (build only) or `externalServices` (runtime too). Base images are not pulled through here: the engine
 * pulls them before the build (`lab-base-images.mjs`).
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
  'cdn.alpinelinux.org',
  // Where those registries serve the files their index points at (documented download and CDN hosts).
  'plugins-artifacts.gradle.org',
  'downloads.gradle.org',
  'globalcdn.nuget.org',
  // proxy.golang.org redirects module downloads here over HTTPS, which the gate's redirect rule cannot read.
  'storage.googleapis.com',
  // BuildKit itself pulls the Dockerfile frontend a `# syntax=` line names (docker/dockerfile, on Docker Hub), which no
  // named build context can replace. Docker Hub serves image layers from its CDN hosts, not from the registry host.
  'registry-1.docker.io',
  'auth.docker.io',
  'production.cloudflare.docker.com',
  'production.cloudfront.docker.com',
  'docker-images-prod.6aa30f8b08e16409b46e0173d6de2f56.r2.cloudflarestorage.com',
])
/** Every entrance the gate records a block at. */
const GATE_ENTRANCES = Object.freeze(['proxy', 'dns', 'tls', 'http'])
const PROXY_VARS = Object.freeze(['HTTP_PROXY', 'HTTPS_PROXY', 'http_proxy', 'https_proxy'])
const NO_PROXY_VARS = Object.freeze(['NO_PROXY', 'no_proxy'])
/**
 * Null in every running service's override, which compose removes from the container: merely left out, compose
 * would copy the proxy settings of the engine client's config in.
 */
const RUNTIME_PROXY_VARS = Object.freeze([...PROXY_VARS, 'ALL_PROXY', 'all_proxy'])
/** Placeholders for compose's `!reset` and `!override` tags, which JSON cannot spell. */
const RESET = '\u0000kovo-reset'
const OVERRIDE = '\u0000kovo-override:'
/** The names of the lab's own Supabase stack and its volumes (`lab-supabase.mjs`). */
const SUPABASE_NAMES = /^(kovo-)?supabase(-.*)?$/i
/** The gate's health check: its proxy port accepts a connection. */
const GATE_HEALTH =
  "process.getBuiltinModule('node:net').connect(" +
  GATE_PORT +
  ",'127.0.0.1').on('connect',()=>process.exit(0)).on('error',()=>process.exit(1))"

const list = v => (Array.isArray(v) ? v : [])
const services = model => (model?.services && typeof model.services === 'object' ? model.services : {})
/** A compose value Kovo writes: `$` doubled so interpolation keeps it literal. @param {string} s */
const literal = s => s.replaceAll('$', '$$$$')
export { literal as composeLiteral }
const sortedUnique = names => [...new Set(names)].sort()

/**
 * The lab's own host names (every compose name, `container_name`, `hostname` and network alias) plus Kovo's fakes.
 * @param {any} model normalized compose model @returns {string[]}
 */
function labInternalHosts(model) {
  const names = Object.entries(services(model)).flatMap(([name, svc]) => labDnsNames(name, svc ?? {}).map(n => n.dns))
  return sortedUnique([...names, ...LAB_EXT_ALIASES].map(n => n.toLowerCase().replace(/\.+$/, '')))
}

/**
 * Lab file problems the egress gate adds: a service or network may not take the gate's names.
 * @param {any} model @param {string} text the original compose file (line pointers only) @returns {LabViolation[]}
 */
export function egressViolations(model, text) {
  /** @type {LabViolation[]} */
  const out = []
  for (const [name, what] of [
    [EGRESS_SERVICE, 'its egress gate'],
    [TRUST_SERVICE, 'the service that hands lab services its CA'],
  ]) {
    if (!Object.hasOwn(services(model), name)) continue
    out.push({
      service: name,
      path: `services.${name}`,
      problem: `uses the service name ${name}, which Kovo gives ${what}`,
      fix: 'Rename the service.',
      line: locateLine(text, ['services', name], [name]),
    })
  }
  for (const [name, svc] of Object.entries(services(model))) {
    const taken = labDnsNames(name, svc ?? {}).find(n => LAB_EXT_ALIASES.includes(n.dns.toLowerCase()))
    if (taken === undefined) continue
    out.push({
      service: name,
      path: `services.${name}`,
      problem: `answers as ${taken.dns}, a name of the mail catcher and sign-in provider Kovo runs in every lab`,
      fix: "Remove the service if it fakes mail or sign-in (the lab already has Kovo's own), or rename it.",
      line: locateLine(text, ['services', name], [taken.dns]),
    })
  }
  for (const [name, svc] of Object.entries(services(model))) {
    const taken = labDnsNames(name, svc ?? {}).find(n => SUPABASE_NAMES.test(n.dns))
    if (taken === undefined) continue
    out.push({
      service: name,
      path: `services.${name}`,
      problem: `answers as ${taken.dns}, a name Kovo gives the Supabase stack it runs`,
      fix: 'Remove the service and turn on `supabase` in .kovo/lab.json if the app needs Supabase, or rename it.',
      line: locateLine(text, ['services', name], [taken.dns]),
    })
  }
  for (const key of Object.keys(model?.volumes ?? {}).filter(k => SUPABASE_NAMES.test(k)))
    out.push({
      service: null,
      path: `volumes.${key}`,
      problem: `uses the volume name ${key}, which Kovo gives the Supabase stack it runs`,
      fix: 'Rename the volume.',
      line: locateLine(text, ['volumes'], [key]),
    })
  if (Object.hasOwn(model?.volumes ?? {}, LAB_EXT_VOLUME))
    out.push({
      service: null,
      path: `volumes.${LAB_EXT_VOLUME}`,
      problem: `uses the volume name ${LAB_EXT_VOLUME}, which Kovo gives the records of its mail catcher and sign-in provider`,
      fix: 'Rename the volume.',
      line: locateLine(text, ['volumes'], [LAB_EXT_VOLUME]),
    })
  for (const key of standInVolumeNames(model))
    out.push({
      service: null,
      path: `volumes.${key}`,
      problem: `uses the volume name ${key}, which Kovo gives the data of its stand-ins for outside services`,
      fix: 'Rename the volume.',
      line: locateLine(text, ['volumes'], [key]),
    })
  for (const key of Object.keys(model?.volumes ?? {}).filter(k => k === TRUST_SERVICE || k.startsWith(`${TRUST_SERVICE}-`)))
    out.push({
      service: null,
      path: `volumes.${key}`,
      problem: `uses the volume name ${key}, which Kovo gives the lab CA it mounts into lab services`,
      fix: 'Rename the volume.',
      line: locateLine(text, ['volumes'], [key]),
    })
  for (const [key, net] of Object.entries(model?.networks ?? {})) {
    // Compose normalizes every network with an empty `ipam: {}`; only a subnet the file sets (`ipam.config`) clashes.
    if (list(net?.ipam?.config).length === 0) continue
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
 * @param {{ kind: 'build', reach: BuildReach, fakedHosts: string[] } | { kind: 'runtime' }} phase `reach`: what only the
 *   build may reach; `fakedHosts`: hosts neither a redirect nor a learning build opens
 * @param {ExternalService[]} external @param {string[]} internal lab names (runtime)
 * @param {string[]} addresses the gate's fixed addresses @param {{ listen: number, host: string, port: number }[]} relays
 * @param {{ name: string, host: string, port: number }[]} fakes faked vendor hosts and their sidecar's HTTPS front: they
 *   resolve to the gate and are never forwarded to the real host
 */
function gateConfig(phase, external, internal, addresses, relays, fakes) {
  const faked = new Set(fakes.map(f => f.name))
  const buildOnly = phase.kind === 'build' ? [...BUILD_REGISTRY_HOSTS, ...phase.reach.hosts] : []
  const outside = sortedUnique([...buildOnly, ...external.map(s => s.host)])
  return {
    phase: phase.kind,
    port: GATE_PORT,
    allow: sortedUnique([...outside, ...internal]).filter(h => !faked.has(h)),
    resolve: sortedUnique([...outside, ...faked]),
    dns: addresses.map(address => ({ address, port: GATE_DNS_PORT })),
    ...GATE_FORWARDS,
    relays,
    fakes,
    beyond: phase.kind === 'build' ? beyondAllowed(phase.reach, phase.fakedHosts) : { kind: 'refuse' },
  }
}

/** What a build gate opens beyond its allow list (`GateBeyond`). @param {BuildReach} reach @param {string[]} except */
function beyondAllowed(reach, except) {
  switch (reach.kind) {
    case 'locked':
      return { kind: 'follow', except }
    case 'learn':
      return { kind: 'learn', except, hostAddresses: reach.hostAddresses }
    default:
      throw new Error(`unexpected build reach ${JSON.stringify(reach)}`)
  }
}

/**
 * What every gate container is, in either phase, as a compose service. Compose reads it on stdin: the program and a config with
 * many hosts are longer than a command line may be on Windows (`windows-command-line.mjs`).
 * @param {ReturnType<typeof gateConfig>} config
 */
const gateContainer = config => ({
  image: GATE_IMAGE,
  init: true,
  user: 'node',
  read_only: true,
  cap_drop: ['ALL'],
  security_opt: ['no-new-privileges:true'],
  sysctls: { [LOW_PORTS_SYSCTL]: '0' },
  entrypoint: ['node', '--input-type=module', '-e', literal(GATE_SOURCE)],
  environment: { [GATE_CONFIG_ENV]: literal(JSON.stringify(config)) },
})

/** Placeholder for compose's `!override` tag on a service's `dns` list. @param {string} servers JSON array */
const dnsOverride = servers => `${OVERRIDE}${servers}`

/**
 * The `compose up` override: the entry aliases (`lab-entry.mjs`) plus the egress gate. Every lab network becomes
 * internal on its fixed subnet, every app service gets the gate as its name server (and no proxy) and waits for the
 * gate, and every published TCP port moves to the gate, which relays it. Returned as YAML (JSON plus `!reset`
 * and `!override`), fed on stdin like the alias override.
 * @param {string} aliases `aliasesOverride` JSON @param {any} model normalized compose model
 * @param {ExternalService[]} externalServices @param {Record<string, LabNet>} nets per lab network key
 *   (`planLabSubnets`) @param {TransparentPlan} transparent faked vendor hosts, the lab CA and the sidecars' leaves
 *   (`planTransparentMode`) @returns {string}
 *
 * `kovo-ext`, which Kovo added to `aliases` (`withLabExt`), joins every lab network under its names and gets its
 * certificate when it serves faked hosts; it has no proxy, no name server of Kovo's and no published port. The lab's
 * Supabase services (`withLabSupabase`) are in `model` too, so they get what every app service gets.
 */
export function egressOverride(aliases, model, externalServices, nets, transparent) {
  const parsed = JSON.parse(aliases)
  /** @type {Record<string, any>} */
  const out = parsed.services ?? {}
  const internal = labInternalHosts(model)
  const leaves = transparent.kind === 'on' ? transparent.leaves : []
  const labNetworks = Object.keys(model?.networks ?? {}).sort()
  const missing = labNetworks.filter(key => !Object.hasOwn(nets, key))
  if (missing.length > 0) throw new Error(`no fixed subnet planned for lab network(s) ${missing.join(', ')}`)
  // `labComposeViolations` refuses these first; the gate is the only way out, so never write an override around one.
  const bypass = Object.keys(services(model)).filter(name => !labNetworkModeAllowed(services(model), services(model)[name]?.network_mode))
  if (bypass.length > 0) throw new Error(`lab service(s) ${bypass.sort().join(', ')} use a network_mode outside the sealed lab networks`)
  /** @type {{ listen: number, host: string, port: number }[]} */
  const relays = []
  /** @type {object[]} */
  const ports = []
  for (const name of Object.keys(services(model)).sort()) {
    const svc = services(model)[name] ?? {}
    const own = (out[name] ??= {})
    // A proxy the lab file itself sets is the app's own business.
    const unset = RUNTIME_PROXY_VARS.filter(v => !Object.hasOwn(svc.environment ?? {}, v))
    own.environment = { ...own.environment, ...Object.fromEntries(unset.map(v => [v, null])), ...(transparent.kind === 'on' ? CA_ENV : {}) }
    own.depends_on = { ...own.depends_on, [EGRESS_SERVICE]: { condition: 'service_healthy' } }
    if (transparent.kind === 'on') mountTrust(own, name, leaves)
    // A service sharing another's network namespace (`network_mode: service:x`) takes that service's name server.
    const joined = Object.keys(svc.networks ?? {}).filter(key => Object.hasOwn(nets, key)).sort()
    if (svc.network_mode === undefined && joined.length > 0) {
      own.dns = dnsOverride(JSON.stringify(joined.map(key => nets[key].gate)))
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
  const ext = out[LAB_EXT_SERVICE]
  if (ext !== undefined) {
    ext.networks = Object.fromEntries(labNetworks.map(key => [key, { aliases: [...LAB_EXT_ALIASES] }]))
    if (leaves.some(l => l.composeService === LAB_EXT_SERVICE)) mountTrust(ext, LAB_EXT_SERVICE, leaves)
  }
  const addresses = labNetworks.map(key => nets[key].gate)
  const fakes = (transparent.kind === 'on' ? transparent.routes : []).map(r => ({
    name: r.host,
    host: r.composeService,
    port: FAKE_TLS_PORT,
  }))
  const config = gateConfig({ kind: 'runtime' }, externalServices, internal, addresses, relays, fakes)
  out[EGRESS_SERVICE] = {
    ...gateContainer(config),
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
  const trust = transparent.kind === 'on' ? trustDelivery(transparent, out) : { volumes: {} }
  const volumes = { ...parsed.volumes, ...trust.volumes }
  const doc = { ...parsed, services: out, networks, ...trust, ...(Object.keys(volumes).length === 0 ? {} : { volumes }) }
  closeToHost(doc)
  return overrideYaml(doc)
}

/** JSON plus `!reset` and `!override`: each `dns` list replaces any `dns` the lab file set. @param {any} doc */
function overrideYaml(doc) {
  let yaml = JSON.stringify(doc).replaceAll(JSON.stringify(RESET), '!reset []')
  for (const { dns } of Object.values(doc.services))
    if (typeof dns === 'string') yaml = yaml.replaceAll(JSON.stringify(dns), `!override ${dns.slice(OVERRIDE.length)}`)
  return yaml
}

/** A JSON string, or one of the two tags outside any string. */
const OVERRIDE_TOKENS = /"(?:[^"\\]|\\.)*"|!reset \[\]|!override (\[[^\]]*\])/g

/** What an override as an earlier boot recorded it holds ({@link egressOverride}). @param {string} recorded @returns {any} */
export const readOverride = recorded =>
  JSON.parse(
    recorded.replace(OVERRIDE_TOKENS, (token, servers) =>
      token.startsWith('"') ? token : JSON.stringify(servers === undefined ? RESET : dnsOverride(servers)),
    ),
  )

/**
 * An override as an earlier boot recorded it ({@link egressOverride}), with what closes a lab to the computer today, and with an init
 * for the gate: an older Kovo ran it without one, and then each stop of the lab waited until Docker killed it.
 * @param {string} recorded @param {(services: Record<string, any>) => void} revise changes its services in place first
 * @returns {string}
 */
export function currentOverride(recorded, revise = () => {}) {
  const doc = readOverride(recorded)
  revise(doc.services)
  if (doc.services[EGRESS_SERVICE] !== undefined) doc.services[EGRESS_SERVICE].init = true
  closeToHost(doc)
  return overrideYaml(doc)
}

/**
 * Mount the lab CA into one service, and its own TLS file too when it serves faked hosts (it has a leaf).
 * @param {any} own the service in the override @param {string} name @param {import('./lab-ca.mjs').FakeLeaf[]} leaves
 */
function mountTrust(own, name, leaves) {
  const serves = leaves.some(l => l.composeService === name)
  if (serves) own.environment = { ...own.environment, [FAKE_TLS_ENV]: FAKE_TLS_PATH }
  // A read-only bind of a volume works in a `read_only: true` service, where compose cannot copy `configs`.
  const trust = { type: 'volume', source: trustVolume(serves ? name : null), target: TRUST_DIR, read_only: true }
  own.volumes = [...(own.volumes ?? []), trust]
  own.depends_on = { ...own.depends_on, [TRUST_SERVICE]: { condition: 'service_completed_successfully' } }
}

/**
 * Transparent mode's trust files: compose copies the `content` configs into the one-shot `kovo-trust` service (through
 * the engine API, so no host path is shared with a VM engine), which copies them into the named volumes the app
 * services mount read-only. Adds that service to `out`; returns the top-level `configs` and `volumes`.
 * @param {Extract<TransparentPlan, { kind: 'on' }>} transparent @param {Record<string, any>} out override services
 */
function trustDelivery(transparent, out) {
  const shared = [
    { config: CA_CONFIG, file: CA_FILE, content: transparent.caPem },
    { config: CA_BUNDLE_CONFIG, file: CA_BUNDLE_FILE, content: transparent.bundlePem },
  ]
  const files = [
    { volume: trustVolume(null), entries: shared },
    ...transparent.leaves.map(l => {
      const tls = JSON.stringify({ port: FAKE_TLS_PORT, hosts: l.hosts, cert: l.cert, key: l.key })
      const own = { config: fakeTlsConfig(l.composeService), file: FAKE_TLS_FILE, content: tls }
      return { volume: trustVolume(l.composeService), entries: [...shared, own] }
    }),
  ]
  const configs = new Map(files.flatMap(v => v.entries).map(e => [e.config, e]))
  const source = config => `${TRUST_IN}/${config}`
  const copies = files.flatMap(v => v.entries.map(e => [source(e.config), `${TRUST_OUT}/${v.volume}/${e.file}`]))
  const split = {
    from: source(CA_BUNDLE_CONFIG),
    names: certDirNames(transparent.bundlePem),
    dirs: files.map(v => `${TRUST_OUT}/${v.volume}/${CA_CERT_DIR}`),
  }
  out[TRUST_SERVICE] = {
    image: GATE_IMAGE,
    init: true,
    network_mode: 'none',
    cap_drop: ['ALL'],
    security_opt: ['no-new-privileges:true'],
    configs: [...configs.keys()].map(config => ({ source: config, target: source(config) })),
    volumes: files.map(v => ({ type: 'volume', source: v.volume, target: `${TRUST_OUT}/${v.volume}` })),
    entrypoint: ['node', '-e', literal(TRUST_COPY_SCRIPT)],
    environment: { [TRUST_COPY_ENV]: literal(JSON.stringify(copies)), [TRUST_SPLIT_ENV]: literal(JSON.stringify(split)) },
  }
  return {
    configs: Object.fromEntries([...configs.values()].map(e => [e.config, { content: literal(e.content) }])),
    volumes: Object.fromEntries(files.map(v => [v.volume, {}])),
  }
}

/** The build gate's container name, which is also its name on the build network. */
export const buildGateName = project => `${project}-${EGRESS_SERVICE}-build`
/** Label on Kovo's build gate container: the lab project it serves (`lab-build.mjs` removes it with the lab). */
export const BUILD_LABEL = 'sh.kovo.lab-build'
/** The gate's own compose project. In the lab's, whatever lists the lab's containers by project would find the gate too. */
const buildGateProject = project => `kovo-gate-${project}`

/**
 * Start the build gate on the sealed build network at its fixed address, give it a route out on the engine's default
 * bridge, and wait until it listens. `proxy` is its proxy URL on the build network; `buildArgs` are the `compose build`
 * flags pointing the predefined proxy build args at it (the builder's name lookups go to the gate as well).
 * @param {{ now: () => number, sleep: (ms: number) => Promise<void> }} ctx @param {LabEngine} engine
 * @param {{ project: string, externalServices: ExternalService[], reach: BuildReach, fakedHosts: string[],
 *   network: string, net: LabNet, deadline: number }} where `network`: the build network's name, on `net`;
 *   `reach`: what only the build may reach; `fakedHosts`: every host of a vendor the lab fakes (`fakedVendorHosts`)
 * @returns {Promise<BuildGate>}
 */
export async function startBuildGate(ctx, engine, { project, externalServices, reach, fakedHosts, network, net, deadline }) {
  const name = buildGateName(project)
  // Builds never reach the fakes: Emulate is not running while images build, so a faked host is never allowed out
  // (even if listed) and every call to it is blocked and reported.
  const outside = externalServices.filter(s => !fakedHosts.includes(s.host))
  const open = { ...reach, hosts: reach.hosts.filter(h => !fakedHosts.includes(h)) }
  const phase = { kind: /** @type {const} */ ('build'), reach: open, fakedHosts }
  const config = gateConfig(phase, outside, [], [net.gate], [], [])
  await engine.docker(['rm', '-f', name])
  const service = {
    ...gateContainer(config),
    container_name: name,
    labels: { [BUILD_LABEL]: project },
    networks: { build: { ipv4_address: net.gate } },
  }
  const file = { services: { [name]: service }, networks: { build: { external: true, name: network } } }
  const started = await startOwn(engine, buildGateProject(project), file)
  if (started.code !== 0) {
    await engine.docker(['rm', '-f', name])
    return { kind: 'failed', reason: `Kovo could not start its build egress gate: ${lastLine(started)}` }
  }
  const out = await engine.docker(['network', 'connect', 'bridge', name])
  if (out.code !== 0) {
    await engine.docker(['rm', '-f', name])
    return { kind: 'failed', reason: `Kovo could not give its build egress gate a route out: ${lastLine(out)}` }
  }
  for (let attempt = 0; ; attempt++) {
    const logs = await engine.docker(['logs', name])
    if (gateEvents(logs.stdout).some(e => e.kovoEgress === 'listening')) break
    const running = await engine.docker(['inspect', '--format', '{{.State.Running}}', name])
    if (running.stdout.trim() !== 'true' || (attempt > 0 && deadline - ctx.now() <= 0)) {
      await engine.docker(['rm', '-f', name])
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
  return { kind: 'started', name, proxy, allow: config.allow, buildArgs: vars.flatMap(v => ['--build-arg', v]) }
}

/**
 * Read what the build gate blocked and which hosts a learning build reached, then remove it.
 * @param {LabEngine} engine @param {Extract<BuildGate, { kind: 'started' }>} gate @returns {Promise<BuildEgressReport>}
 */
export async function stopBuildGate(engine, gate) {
  const logs = await engine.docker(['logs', gate.name])
  await engine.docker(['rm', '-f', gate.name])
  const reached = gateEvents(logs.stdout).filter(e => e.kovoEgress === 'reached' && typeof e.host === 'string')
  const hosts = sortedUnique(reached.map(e => e.host))
  return { ...egressReport(logs, 'build'), reached: logs.code === 0 ? { kind: 'read', hosts } : { kind: 'unread' } }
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
    return { attempts: [], askers: [], warnings: [{ code: 'egress_log_unread', message }] }
  }
  const events = gateEvents(logs.stdout)
  const asked = events.filter(e => e.kovoEgress === 'asked' && typeof e.host === 'string' && typeof e.by === 'string')
  const askers = asked.map(e => ({ host: e.host, container: e.by }))
  return { attempts: blockedAttempts(events, phase), askers, warnings: followedRedirects(events) }
}

/** The redirects the build gate let through, as one warning (none: no warning). @param {any[]} events @returns {EgressWarning[]} */
function followedRedirects(events) {
  const hops = sortedUnique(events.filter(e => e.kovoEgress === 'redirected').map(e => `${e.from} to ${e.host}`))
  if (hops.length === 0) return []
  const message =
    `While images built, Kovo let the build follow a redirect from an allowed host to another one: ${hops.join(', ')}. ` +
    'Only that request was allowed, and the running lab cannot reach those hosts. Nothing to do.'
  return [{ code: 'build_redirect_followed', message }]
}

/** The gate's JSON event lines in its stdout. @param {string} stdout @returns {any[]} */
export function gateEvents(stdout) {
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

/** The gate's refusals in a phase, in log order. @param {any[]} events @param {EgressPhase} phase @returns {BlockedAttempt[]} */
function blockedAttempts(events, phase) {
  return events
    .filter(e => e.kovoEgress === 'blocked' && e.phase === phase && typeof e.host === 'string' && e.host !== '')
    .filter(e => GATE_ENTRANCES.includes(e.via))
    .map(e => ({ host: e.host, phase, via: e.via }))
}

/**
 * Blocked hosts, one entry per host. After a failed boot they come by their last attempt, latest first; after a ready boot, by name.
 * @param {BlockedAttempt[]} attempts in the order the gates recorded them (`mergeEgressReports`: build, then runtime)
 * @param {'ready' | 'failed'} outcome @returns {BlockedHost[]}
 */
export function groupBlockedHosts(attempts, outcome) {
  /** @type {Map<string, BlockedHost & { last: number }>} */
  const byHost = new Map()
  attempts.forEach((a, last) => {
    const seen = byHost.get(a.host) ?? { host: a.host, count: 0, phases: [], via: [], last }
    byHost.set(a.host, {
      ...seen,
      count: seen.count + 1,
      phases: sortedUnique([...seen.phases, a.phase]),
      via: sortedUnique([...seen.via, a.via]),
      last,
    })
  })
  const order = outcome === 'failed' ? (a, b) => b.last - a.last : (a, b) => a.host.localeCompare(b.host)
  return [...byHost.values()].sort(order).map(({ last, ...host }) => host)
}

/**
 * The blocked hosts with the services that asked for each while the lab ran.
 * @param {BlockedHost[]} hosts @param {Asker[]} askers
 * @param {{ service: string, name: string }[]} containers of the lab, as `compose ps` lists them @returns {BlockedHost[]}
 */
export function withAskers(hosts, askers, containers) {
  return hosts.map(blocked => {
    const asked = askers.filter(a => a.host === blocked.host).map(a => a.container)
    // Docker allows a dot in the name of a container and in the one of a network.
    const by = containers.filter(c => asked.some(name => name === c.name || name.startsWith(`${c.name}.`))).map(c => c.service)
    return by.length === 0 ? blocked : { ...blocked, by: sortedUnique(by) }
  })
}

/**
 * What the blocked hosts mean for this boot, in one paragraph for the agent; null when none were blocked. No host gets special
 * treatment. One may be why the boot failed when what failed asked for it: the build, or a container that is down.
 * @param {BlockedHost[]} hosts as {@link groupBlockedHosts} ordered them
 * @param {{ kind: 'ready' } | { kind: 'failed', stage: string, down: string[] }} outcome `down`: the services that are not healthy
 * @returns {string | null}
 */
export function blockedHostsSummary(hosts, outcome) {
  if (hosts.length === 0) return null
  const names = (/** @type {BlockedHost[]} */ some) => some.map(h => h.host).join(', ')
  const listing =
    'If the lab needs one, list it in .kovo/lab.json (`buildHosts` for a host only an image build downloads from, ' +
    '`externalServices` for one the running app calls), then retry `kovo lab boot --json`.'
  if (outcome.kind === 'ready')
    return `Kovo's egress gate blocked ${names(hosts)} without stopping the boot: the lab is ready. ${listing} Otherwise nothing to do.`
  if (outcome.stage === 'build')
    return (
      `The boot failed at its build stage, and Kovo's egress gate had blocked ${names(hosts)} (latest attempt ` +
      `first). One of them may be why: check the logs for a failed download or call to it. ${listing}`
    )
  const askedBy = (/** @type {BlockedHost} */ host) => (host.by ?? []).filter(service => outcome.down.includes(service))
  const suspects = hosts.filter(host => askedBy(host).length > 0)
  const others = hosts.filter(host => !suspects.includes(host))
  const rest = others.length === 0
    ? ''
    : `Kovo's egress gate also blocked ${names(others)}, but no container that failed is known to have asked for ` +
      `${others.length === 1 ? 'it' : 'them'}: look for the cause elsewhere first. `
  if (suspects.length === 0) return `${rest.replace(' also', '')}${listing}`
  return (
    `The boot failed at its ${outcome.stage} stage, and Kovo's egress gate had blocked ${names(suspects)} (latest attempt first), ` +
    `which ${sortedUnique(suspects.flatMap(askedBy)).join(' and ')} asked for. ${suspects.length === 1 ? 'It' : 'One of them'} may be ` +
    `why if the log shows a failed download or call to it; if the log ends with another error, fix that one. ${rest}${listing}`
  )
}

/**
 * Whether a blocked name is a host `buildHosts` can open: a public host name. A lab service or another private name is
 * not reachable from any build, and `_service._proto.<host>` is a lookup for a host's service record, not a host.
 * @param {string} name
 */
const canListForBuild = name => isHostName(name) && isPublicDnsShape(name) && !name.startsWith('_')

/**
 * Why a build failed, from what its gate blocked. No host gets special treatment: any blocked public host is a build
 * network block, fixed by the exact `buildHosts` value in the hint, never by editing the lab file. A block on a faked
 * vendor host is a build-time vendor call, which the install guide says how to avoid; it leads, with the other blocked
 * hosts and their `buildHosts` value beside it.
 * @param {EgressReport} report the build gate's (`stopLabBuild`)
 * @param {{ service: string, log: string, faked: FakedHost[], buildHosts: string[] }} build `service`: the one that
 *   failed; `log`: its build output; `faked`: every host of a vendor the lab fakes (`fakedVendorHosts`); `buildHosts`:
 *   what `.kovo/lab.json` lists already
 * @returns {BuildBlockDiagnosis}
 */
export function diagnoseBuildBlocks(report, { service, log, faked, buildHosts }) {
  const blocked = sortedUnique(report.attempts.filter(b => b.phase === 'build').map(b => b.host))
  const vendorHosts = blocked.filter(h => faked.some(f => f.host === h))
  const hosts = blocked.filter(h => !vendorHosts.includes(h) && canListForBuild(h))
  const listing =
    `set \`"buildHosts": ${JSON.stringify(sortedUnique([...buildHosts, ...hosts]))}\` in .kovo/lab.json (keep its other ` +
    'keys)'
  if (vendorHosts.length > 0) {
    const labels = sortedUnique(faked.filter(f => vendorHosts.includes(f.host)).map(f => f.label))
    const hint =
      `Building ${service} failed after Kovo's build egress gate blocked ${vendorHosts.join(', ')}: the build calls ` +
      `${labels.join(', ')}, which the lab fakes, and the fakes do not run while images build. Avoid that build-time ` +
      'vendor call as the install guide\'s "Faked vendor hosts (transparent mode)" section says (the build-time vendor ' +
      `calls part).${hosts.length === 0 ? '' : ` The gate also blocked ${hosts.join(', ')}: ${listing}.`}` +
      ' Then retry `kovo lab boot --json`.'
    return { kind: 'vendor_blocked', hosts: vendorHosts, hint }
  }
  if (hosts.length === 0) return { kind: 'none' }
  const named = hosts.filter(h => log.includes(h))
  const hint =
    `Building ${service} failed after Kovo's build egress gate blocked ${hosts.join(', ')}` +
    `${named.length === 0 ? '' : ` (the build log names ${named.join(', ')})`}. Image builds reach only the common ` +
    `package registries and the hosts .kovo/lab.json lists: ${listing}, then retry \`kovo lab boot --json\`. If the log ` +
    'tail shows an error that is not a failed download or call, fix that instead.'
  return { kind: 'build_hosts_blocked', hosts, hint }
}

/** Several reports as one, attempts kept in report order. @param {EgressReport[]} reports @returns {EgressReport} */
export function mergeEgressReports(reports) {
  return {
    attempts: reports.flatMap(r => r.attempts),
    askers: reports.flatMap(r => r.askers),
    warnings: reports.flatMap(r => r.warnings),
  }
}

