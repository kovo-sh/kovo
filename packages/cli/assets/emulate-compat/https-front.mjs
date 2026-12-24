// HTTPS front of the Kovo compatibility layer (transparent mode). When the lab fakes a vendor, the app keeps calling the
// vendor's real API host (`https://api.stripe.com`): the lab's egress gate sends that TLS connection here, this front
// terminates it with the lab-CA leaf certificate Kovo issued for the faked host names, and hands the decrypted HTTP to
// the proxy of the service that fakes the name the client asked for (TLS SNI), so the request gets the same fixes as one
// sent to the service's seed port. A connection naming no faked host (or no host at all) is closed: the front never
// serves anything but the vendors it fakes.
//
// Kovo mounts the TLS file read-only into the sidecar and names it in KOVO_COMPAT_TLS (`lab-egress.mjs`):
//   { "port": 9443, "hosts": ["api.stripe.com"], "cert": "<PEM>", "key": "<PEM>" }
// Which service fakes which host is data in each service file (`services/<name>.mjs` `vendor.hosts`, and
// `vendor.seedHosts` for host names that depend on the lab's seed, such as an S3 bucket's).
import { readFileSync } from 'node:fs'
import tls from 'node:tls'

/**
 * @typedef {{ port: number, hosts: string[], cert: string, key: string }} FrontConfig
 * @typedef {{ server: tls.Server, routes: Map<string, string>, close: () => Promise<void> }} HttpsFront `routes`: host
 *   name to the service that fakes it
 */

export const FAKE_TLS_ENV = 'KOVO_COMPAT_TLS'

/** A host name as compared here: lowercase, no trailing dot. @param {string} raw */
const hostName = raw => String(raw).toLowerCase().replace(/\.+$/, '')

/**
 * Read and check the TLS file Kovo mounted.
 * @param {string} path @returns {FrontConfig}
 */
export function readFrontConfig(path) {
  const config = JSON.parse(readFileSync(path, 'utf8'))
  const { port, hosts, cert, key } = config ?? {}
  if (!(Number.isInteger(port) && port > 0 && port < 65536)) throw new Error(`${path} gives no valid port`)
  if (!Array.isArray(hosts) || hosts.length === 0 || !hosts.every(h => typeof h === 'string' && h !== ''))
    throw new Error(`${path} lists no host names`)
  if (typeof cert !== 'string' || typeof key !== 'string') throw new Error(`${path} has no certificate and key`)
  return { port, hosts: hosts.map(hostName), cert, key }
}

/**
 * The vendor host names each running service fakes, from the service files and the seed.
 * @param {string[]} services @param {Record<string, any>} seed the whole seed @returns {Promise<Map<string, string>>} host name to service
 */
export async function serviceHosts(services, seed) {
  /** @type {Map<string, string>} */
  const out = new Map()
  for (const service of services) {
    const mod = await import(new URL(`./services/${service}.mjs`, import.meta.url).href)
    const { hosts, seedHosts } = mod.vendor ?? {}
    if (!Array.isArray(hosts) || typeof seedHosts !== 'function')
      throw new Error(`services/${service}.mjs lists no vendor.hosts and vendor.seedHosts`)
    for (const host of [...hosts, ...seedHosts(seed[service] ?? {})]) out.set(hostName(host), service)
  }
  return out
}

/**
 * Start the HTTPS front: every host in the TLS file must be faked by a running service, and the port must not be a
 * service's seed port.
 * @param {{ config: FrontConfig, proxies: Map<string, import('node:http').Server>, owners: Map<string, string>,
 *   seedPorts: number[], host: string, log: (line: string) => void }} opts `proxies`: each running service's proxy;
 *   `owners`: `serviceHosts` of the running services
 * @returns {Promise<HttpsFront>}
 */
export async function startHttpsFront({ config, proxies, owners, seedPorts, host, log }) {
  if (seedPorts.includes(config.port))
    throw new Error(`the HTTPS front port ${config.port} is also a seed port; give that service another port`)
  /** @type {Map<string, string>} */
  const routes = new Map()
  for (const name of config.hosts) {
    const service = owners.get(name)
    if (service === undefined || !proxies.has(service))
      throw new Error(`no running service fakes ${name}, so the HTTPS front cannot serve it`)
    routes.set(name, service)
  }
  const server = tls.createServer({ cert: config.cert, key: config.key, ALPNProtocols: ['http/1.1'] })
  server.on('secureConnection', socket => {
    const name = typeof socket.servername === 'string' ? hostName(socket.servername) : ''
    const service = routes.get(name)
    const proxy = service === undefined ? undefined : proxies.get(service)
    if (proxy === undefined) {
      log(`kovo-compat https=refused sni=${JSON.stringify(name)}`)
      socket.destroy()
      return
    }
    proxy.emit('connection', socket)
  })
  server.on('tlsClientError', (_error, socket) => socket.destroy())
  await new Promise((resolve, reject) => {
    server.once('error', reject)
    server.listen(config.port, host, () => {
      server.off('error', reject)
      resolve(undefined)
    })
  })
  for (const [name, service] of routes) log(`kovo-compat https=${host}:${config.port} host=${name} service=${service}`)
  return { server, routes, close: () => new Promise(resolve => server.close(() => resolve(undefined))) }
}
