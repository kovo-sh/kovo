// Kovo's lab egress gate: the only way out of a lab. The lab networks are internal (no route out); this gate sits on
// them and on one ordinary network, and forwards an HTTP proxy request (absolute-form or CONNECT) only when its host is
// on the allow list Kovo wrote into its config: the lab's own service names and Kovo's fakes, the real hosts listed in
// `.kovo/lab.json` `externalServices`, and package registries while images build. Every other host is refused with 403
// and recorded as one JSON line on stdout ({"kovoEgress":"blocked","phase":...,"host":...}), which `kovo lab boot`
// reads back. Ports the lab publishes are relayed by the gate too: a service only on internal networks gets no port
// mapping, so the gate publishes the port and pipes each connection to the service.
//
// Zero dependencies; Kovo runs it as `node --input-type=module -e <this file>` from a pinned Node image with the config
// in the KOVO_EGRESS_GATE environment variable (JSON). The file never contains a dollar sign: compose would read one
// as a variable reference.
import http from 'node:http'
import net from 'node:net'

/**
 * @typedef {{ listen: number, host: string, port: number }} GateRelay pipe TCP on `listen` to `host:port`
 * @typedef {{ phase: 'build' | 'runtime', port: number, allow: string[], relays: GateRelay[] }} GateConfig `allow`
 *   holds lowercase host names without a trailing dot
 * @typedef {{ proxy: http.Server, relays: net.Server[], close: () => Promise<void> }} Gate
 */

export const GATE_CONFIG_ENV = 'KOVO_EGRESS_GATE'
/** Request headers meant for the proxy itself, never forwarded. */
const PROXY_ONLY_HEADERS = ['proxy-connection', 'proxy-authorization']

/** A host as the allow list holds it: lowercase, no IPv6 brackets, no trailing dot. @param {string} raw */
export function gateHost(raw) {
  let host = String(raw).toLowerCase()
  if (host.startsWith('[') && host.endsWith(']')) host = host.slice(1, -1)
  while (host.endsWith('.')) host = host.slice(0, -1)
  return host
}

/** @param {GateConfig} config @param {string} host */
export const gateAllows = (config, host) => config.allow.includes(gateHost(host))

/**
 * Host and port of a CONNECT request target (`host:port`), null when it is not one. The port is split off by hand: a
 * URL parser drops a scheme's default port (`host:80` would come back with no port at all).
 * @param {string | undefined} target
 */
function connectTarget(target) {
  const text = String(target ?? '')
  const colon = text.lastIndexOf(':')
  const rawHost = text.slice(0, colon)
  const rawPort = text.slice(colon + 1)
  const port = Number(rawPort)
  const digits = rawPort.length > 0 && [...rawPort].every(c => c >= '0' && c <= '9')
  if (colon <= 0 || !digits || !Number.isInteger(port) || port < 1 || port > 65535) return null
  // Only a bracketed IPv6 literal may hold a colon; `host:80:443` is not a target.
  if (rawHost.includes(':') && !(rawHost.startsWith('[') && rawHost.endsWith(']'))) return null
  try {
    const url = new URL('http://' + rawHost)
    const bare = url.pathname === '/' && url.search === '' && url.hash === '' && url.username === '' && url.port === ''
    return bare && url.hostname !== '' ? { host: gateHost(url.hostname), port } : null
  } catch {
    return null
  }
}

/**
 * Start the proxy on `config.port` and every relay, all on every interface of the gate container.
 * @param {GateConfig} config @param {(line: string) => void} log
 * @returns {Promise<Gate>}
 */
export async function startGate(config, log) {
  const blocked = host => log(JSON.stringify({ kovoEgress: 'blocked', phase: config.phase, host }))
  const why =
    config.phase === 'build'
      ? 'is not a package registry or a host listed in .kovo/lab.json externalServices'
      : 'is not a lab service or a host listed in .kovo/lab.json externalServices'
  const refusal = host => 'Kovo blocked ' + host + ': it ' + why + '.\n'
  const proxy = http.createServer((req, res) => {
    let target = null
    try {
      target = new URL(String(req.url))
    } catch {
      target = null
    }
    if (target === null || target.protocol !== 'http:') {
      res.writeHead(400, { 'content-type': 'text/plain' })
      res.end('Kovo egress gate: send proxy requests (absolute-form http:// or CONNECT).\n')
      return
    }
    const host = gateHost(target.hostname)
    if (!gateAllows(config, host)) {
      blocked(host)
      res.writeHead(403, { 'content-type': 'text/plain' })
      res.end(refusal(host))
      return
    }
    const headers = { ...req.headers }
    for (const name of PROXY_ONLY_HEADERS) delete headers[name]
    const upstream = http.request({
      host,
      port: Number(target.port || 80),
      method: req.method,
      path: target.pathname + target.search,
      headers,
    })
    upstream.on('response', answer => {
      res.writeHead(answer.statusCode ?? 502, answer.headers)
      answer.pipe(res)
    })
    upstream.on('error', error => {
      if (!res.headersSent) res.writeHead(502, { 'content-type': 'text/plain' })
      res.end('Kovo egress gate could not reach ' + host + ': ' + (error.code ?? error.message) + '\n')
    })
    req.pipe(upstream)
  })
  proxy.on('connect', (req, socket, head) => {
    const target = connectTarget(req.url)
    socket.on('error', () => socket.destroy())
    if (target === null) {
      socket.end('HTTP/1.1 400 Bad Request\r\nconnection: close\r\n\r\n')
      return
    }
    if (!gateAllows(config, target.host)) {
      blocked(target.host)
      socket.end('HTTP/1.1 403 Forbidden\r\nconnection: close\r\ncontent-type: text/plain\r\n\r\n' + refusal(target.host))
      return
    }
    const upstream = net.connect(target.port, target.host)
    upstream.on('connect', () => {
      socket.write('HTTP/1.1 200 Connection Established\r\n\r\n')
      if (head.length > 0) upstream.write(head)
      upstream.pipe(socket).pipe(upstream)
    })
    upstream.on('error', () => {
      if (socket.writable) socket.end('HTTP/1.1 502 Bad Gateway\r\nconnection: close\r\n\r\n')
      socket.destroy()
    })
    socket.on('close', () => upstream.destroy())
  })
  const relays = config.relays.map(relay =>
    net.createServer(client => {
      const upstream = net.connect(relay.port, relay.host)
      client.on('error', () => upstream.destroy())
      upstream.on('error', () => client.destroy())
      client.pipe(upstream).pipe(client)
    }),
  )
  const listen = (server, port) =>
    new Promise((resolve, reject) => {
      server.once('error', reject)
      server.listen(port, () => resolve(undefined))
    })
  await listen(proxy, config.port)
  for (const [i, server] of relays.entries()) await listen(server, config.relays[i].listen)
  log(JSON.stringify({ kovoEgress: 'listening', phase: config.phase }))
  const closeOne = server => new Promise(resolve => server.close(() => resolve(undefined)))
  return {
    proxy,
    relays,
    close: async () => {
      proxy.closeAllConnections()
      await Promise.all([proxy, ...relays].map(closeOne))
    },
  }
}

const raw = process.env[GATE_CONFIG_ENV]
if (raw !== undefined) await startGate(JSON.parse(raw), line => process.stdout.write(line + '\n'))
