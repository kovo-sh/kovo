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
//            (`lab-ca-dir.mjs`; those variables can replace the system store, so listed real hosts keep working), and
//            PHP_INI_SCAN_DIR on a folder whose one setting names the bundle to PHP's curl extension. Never a
//            `<NAME>_FILE` variable: apps read those as Docker secrets. The app keeps calling https://api.stripe.com; nothing
//            of a faked host leaves the lab. A port beside 443 that the host's service answers (`ports` of its entry) is the
//            gate's too, on the lab networks alone, and leads to that service and nowhere else.
//            delivery: compose copies `configs` into a container through the engine API (no host path has to be shared
//            with the engine, which a VM engine may not do), but refuses to copy into a `read_only: true` service. So a
//            one-shot `kovo-trust` service (writable, no network) gets the configs and copies them into Kovo-owned named
//            volumes, and each app service mounts its volume read-only at /etc/kovo once that service completed. Only an
//            Emulate sidecar's own volume holds its leaf key.
//
// Only lab services get the gate as `dns:` and the CA mounted. Kovo's own browsers reach the faked vendor hosts through
// the same gate (a proxy CONNECT from the lab network the Kovo container joined) and trust the lab CA only for those
// names in that lab's browser contexts (`lab-vendor-routes.mjs`); every other name keeps Kovo's normal lookups.
// The parts: what a gate is and its config (`lab-egress-gate.mjs`), the gate of the image builds
// (`lab-egress-build-gate.mjs`), what the gates blocked (`lab-egress-report.mjs`), and here the lab file's rules, the
// override of `compose up` with the runtime gate, and the delivery of the lab CA.
// Blocks never fail a boot: the boot result lists them (`blockedHosts`, one entry per host) and the agent decides.
import { certDirNames } from './lab-ca-dir.mjs'
import {
  EGRESS_SERVICE,
  GATE_PORT,
  gateConfig,
  gateContainer,
  literal,
  PROXY_VARS,
  sortedUnique,
} from './lab-egress-gate.mjs'
import { HELPER_HEALTH_TIMING, LAB_EXT_ALIASES, LAB_EXT_SERVICE } from './lab-ext.mjs'
import { LAB_EXT_VOLUME } from './lab-ext-state.mjs'
import { signInContainers, signInVolumes } from './lab-sign-in-services.mjs'
import { standInVolumeNames } from './lab-stand-in-data.mjs'
import { labDnsNames, labNetworkModeAllowed, locateLine } from './lab-compose-policy.mjs'
import { closeToHost } from './lab-network.mjs'
import { GATE_IMAGE } from './node-image.mjs'

export { BUILD_LABEL, buildGateName, startBuildGate, stopBuildGate } from './lab-egress-build-gate.mjs'
export {
  blockedHostsSummary,
  diagnoseBuildBlocks,
  gateEvents,
  groupBlockedHosts,
  mergeEgressReports,
  runtimeEgressReport,
  withAskers,
} from './lab-egress-report.mjs'
export { EGRESS_SERVICE, GATE_IMAGE, GATE_PORT, literal as composeLiteral }

/**
 * @typedef {import('./lab-compose-policy.mjs').LabViolation} LabViolation
 * @typedef {import('./lab-repo-config.mjs').ExternalService} ExternalService
 * @typedef {import('./lab-egress-report.mjs').EgressPhase} EgressPhase
 * @typedef {import('./lab-egress-report.mjs').GateEntrance} GateEntrance
 * @typedef {import('./lab-egress-report.mjs').BlockedAttempt} BlockedAttempt
 * @typedef {import('./lab-egress-report.mjs').Asker} Asker
 * @typedef {import('./lab-egress-report.mjs').BlockedHost} BlockedHost
 * @typedef {import('./lab-egress-report.mjs').BuildBlockDiagnosis} BuildBlockDiagnosis
 * @typedef {import('./lab-egress-report.mjs').FakedHost} FakedHost
 * @typedef {import('./lab-egress-report.mjs').EgressWarning} EgressWarning
 * @typedef {import('./lab-egress-report.mjs').EgressReport} EgressReport
 * @typedef {import('./lab-egress-report.mjs').LabComposeOptions} LabComposeOptions
 * @typedef {import('./lab-egress-report.mjs').LabComposeResult} LabComposeResult
 * @typedef {import('./lab-egress-report.mjs').LabCompose} LabCompose
 * @typedef {import('./lab-egress-build-gate.mjs').BuildEgressReport} BuildEgressReport
 * @typedef {import('./lab-egress-build-gate.mjs').BuildGate} BuildGate
 * @typedef {import('./lab-dns.mjs').LabNet} LabNet
 * @typedef {import('./lab-ca.mjs').TransparentPlan} TransparentPlan
 */

/** Network Kovo adds to every lab; a lab file may not use its name. */
const EGRESS_OUT_NETWORK = 'kovo-egress-out'
/** The first port the gate's relays listen on. */
const RELAY_BASE_PORT = 20000
/**
 * Transparent mode inside the containers: where the lab CA, the trust bundle and a sidecar's TLS file are mounted, the
 * variable naming that TLS file for the compatibility layer (`assets/emulate-compat/https-front.mjs`), and the port of
 * the layer's HTTPS front (a high port: the sidecar runs as a non-root user).
 */
export const TRUST_DIR = '/etc/kovo'
const CA_FILE = 'lab-ca.pem'
const CA_BUNDLE_FILE = 'ca-bundle.pem'
const CA_CERT_DIR = 'certs'
const PHP_INI_DIR = 'php'
const FAKE_TLS_FILE = 'fake-tls.json'
export const LAB_CA_PATH = `${TRUST_DIR}/${CA_FILE}`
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
/** gRPC reads none of those: in Python it brings its own list of certificates. This names another one, for the Node library too. */
const GRPC_CA_VARIABLE = 'GRPC_DEFAULT_SSL_ROOTS_FILE_PATH'
/**
 * PHP's curl extension reads none of those either, only its setting `curl.cainfo`. This lists the folders PHP reads settings from, split
 * by colons; an empty name is the folder PHP was built with. PHP's own streams read SSL_CERT_DIR.
 */
const PHP_INI_VARIABLE = 'PHP_INI_SCAN_DIR'
const PHP_INI = `curl.cainfo = ${LAB_CA_BUNDLE_PATH}\n`
/**
 * The certificates of a service. The lab file may name its own for gRPC, and folders of its own for PHP: Kovo's comes behind them. An
 * empty value there means no folder at all, so then Kovo's is the only one. @param {any} svc of the compose model
 */
function caEnv(svc) {
  const own = svc.environment ?? {}
  const grpc = Object.hasOwn(own, GRPC_CA_VARIABLE) ? {} : { [GRPC_CA_VARIABLE]: LAB_CA_BUNDLE_PATH }
  const folders = own[PHP_INI_VARIABLE] === '' ? [] : [own[PHP_INI_VARIABLE] ?? '']
  return { ...CA_ENV, ...grpc, [PHP_INI_VARIABLE]: [...folders, `${TRUST_DIR}/${PHP_INI_DIR}`].join(':') }
}
const CA_CONFIG = 'kovo-lab-ca'
const CA_BUNDLE_CONFIG = 'kovo-lab-ca-bundle'
const PHP_INI_CONFIG = 'kovo-lab-php-ini'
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
  "  fs.mkdirSync(to.slice(0, to.lastIndexOf('/')), { recursive: true })",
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
/** Published lab ports stay on loopback (`lab-compose-policy.mjs` refuses any other bind). */
const LOOPBACK_BIND = '127.0.0.1'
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
  for (const { name: taken, what, turnOn } of signInContainers())
    for (const [name, svc] of Object.entries(services(model))) {
      if (!labDnsNames(name, svc ?? {}).some(n => n.dns.toLowerCase() === taken)) continue
      out.push({
        service: name,
        path: `services.${name}`,
        problem: `answers as ${taken}, a name Kovo gives ${what}`,
        fix: `Remove the service and turn on ${turnOn}, or rename it.`,
        line: locateLine(text, ['services', name], [taken]),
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
  for (const { name: key, what } of [
    { name: LAB_EXT_VOLUME, what: 'the records of its mail catcher and sign-in provider' },
    ...signInVolumes(),
  ]) {
    if (!Object.hasOwn(model?.volumes ?? {}, key)) continue
    out.push({
      service: null,
      path: `volumes.${key}`,
      problem: `uses the volume name ${key}, which Kovo gives ${what}`,
      fix: 'Rename the volume.',
      line: locateLine(text, ['volumes'], [key]),
    })
  }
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
 * `kovo-ext` (`withLabExt`) and what else Kovo added to `aliases` to answer for faked hosts (`withSignInServices`) join every lab network
 * under their names and get their certificates when they serve such hosts; they have no proxy, no name server of Kovo's and no published
 * port. Google's emulator behind `kovo-firestore` answers for none and joins none.
 * The lab's Supabase services (`withLabSupabase`) are in `model` too, so they get what every app service gets.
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
  /** @type {{ listen: number, address: string | null, host: string, port: number }[]} */
  const relays = []
  /** @type {object[]} */
  const ports = []
  for (const name of Object.keys(services(model)).sort()) {
    const svc = services(model)[name] ?? {}
    const own = (out[name] ??= {})
    // A proxy the lab file itself sets is the app's own business.
    const unset = RUNTIME_PROXY_VARS.filter(v => !Object.hasOwn(svc.environment ?? {}, v))
    const trusts = transparent.kind === 'on' ? caEnv(svc) : {}
    own.environment = { ...own.environment, ...Object.fromEntries(unset.map(v => [v, null])), ...trusts }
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
      relays.push({ listen, address: null, host: name, port: target })
      const published = port?.published ? { published: String(port.published) } : {}
      ports.push({ target: listen, host_ip: LOOPBACK_BIND, protocol: 'tcp', ...published })
    }
  }
  const added = leaves.map(l => l.composeService).filter(name => name !== LAB_EXT_SERVICE && !Object.hasOwn(services(model), name))
  const onNetworks = [{ name: LAB_EXT_SERVICE, aliases: LAB_EXT_ALIASES }, ...added.map(name => ({ name, aliases: [] }))]
  for (const { name, aliases } of onNetworks) {
    const own = out[name]
    if (own === undefined) continue
    const named = own.networks ?? {}
    own.networks = Object.fromEntries(labNetworks.map(key => [key, { aliases: [...aliases, ...(named[key]?.aliases ?? [])] }]))
    if (leaves.some(l => l.composeService === name)) mountTrust(own, name, leaves)
  }
  const addresses = labNetworks.map(key => nets[key].gate)
  // A faked host resolves to the gate, so what its service answers beside HTTPS has to be there too: for the lab's containers alone, so
  // not on the ordinary network, where this computer has an address.
  for (const { name, ports } of signInContainers().filter(({ name }) => added.includes(name)))
    for (const port of ports) relays.push(...addresses.map(address => ({ listen: port, address, host: name, port })))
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
    healthcheck: { test: ['CMD', 'node', '-e', GATE_HEALTH], ...HELPER_HEALTH_TIMING },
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
 * for the gate: an older Kovo ran it without one, and then each stop of the lab waited until Docker killed it. And with today's timing of
 * the health checks, which an older Kovo ran every second for as long as the lab ran; only Kovo's own services have one in an override.
 * @param {string} recorded @param {(services: Record<string, any>) => void} revise changes its services in place first
 * @returns {string}
 */
export function currentOverride(recorded, revise = () => {}) {
  const doc = readOverride(recorded)
  revise(doc.services)
  if (doc.services[EGRESS_SERVICE] !== undefined) doc.services[EGRESS_SERVICE].init = true
  for (const service of Object.values(doc.services))
    if (service.healthcheck !== undefined) service.healthcheck = { test: service.healthcheck.test, ...HELPER_HEALTH_TIMING }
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
    { config: PHP_INI_CONFIG, file: `${PHP_INI_DIR}/kovo.ini`, content: PHP_INI },
  ]
  const files = [
    { volume: trustVolume(null), entries: shared },
    ...transparent.leaves.map(l => {
      const tls = JSON.stringify({ port: FAKE_TLS_PORT, hosts: l.hosts, cert: l.cert, key: l.key })
      const own = { config: fakeTlsConfig(l.composeService), file: FAKE_TLS_FILE, content: tls }
      const more = l.files.map(({ path, content }) => ({ config: `${l.composeService}-${path.replaceAll('/', '-')}`, file: path, content }))
      return { volume: trustVolume(l.composeService), entries: [...shared, own, ...more] }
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
