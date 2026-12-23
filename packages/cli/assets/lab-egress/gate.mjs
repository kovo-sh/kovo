// Kovo's lab egress gate: the only way out of a lab. The lab networks are internal (no route out); this gate sits on
// them and on one ordinary network, and lets traffic out only to hosts on the allow list Kovo wrote into its config:
// the lab's own service names and Kovo's fakes, the real hosts listed in `.kovo/lab.json` `externalServices`, and
// package registries while images build. One gate, two entrances:
//
//   proxy  an HTTP proxy (absolute-form or CONNECT) for tools that honour the proxy variables
//   dns    the lab's name server (compose `dns:` points app services at the gate's fixed address; Docker's own resolver
//          still answers lab service names and asks the gate for every other name). An allowed outside name resolves to
//          the gate itself; any other name gets NXDOMAIN. The gate then forwards a TLS connection by its SNI name (443)
//          and plain HTTP by its Host header (80) to the real host, without terminating TLS. This catches SDKs with
//          their own HTTP agent, which ignore the proxy variables.
//
// A faked vendor host (`fakes`: the lab picked Kovo's fake for that vendor) resolves to the gate as well, but its TLS
// connections, by SNI on 443 or by a proxy CONNECT to port 443, go to the Emulate sidecar's HTTPS front instead of the
// real host: the sidecar presents a lab-CA certificate for the vendor name, which the lab's app services trust. Nothing
// of a faked host ever leaves the lab.
//
// Every refusal is recorded as one JSON line on stdout ({"kovoEgress":"blocked","phase":...,"host":...,"via":...}),
// which `kovo lab boot` reads back. Ports the lab publishes are relayed by the gate too: a service only on internal
// networks gets no port mapping, so the gate publishes the port and pipes each connection to the service.
//
// Zero dependencies; Kovo runs it as `node --input-type=module -e <this file>` from a pinned Node image with the config
// in the KOVO_EGRESS_GATE environment variable (JSON). The file never contains a dollar sign: compose would read one
// as a variable reference.
import dgram from 'node:dgram'
import http from 'node:http'
import net from 'node:net'

/**
 * @typedef {{ listen: number, host: string, port: number }} GateRelay pipe TCP on `listen` to `host:port`
 * @typedef {{ address: string, port: number }} GateDns a name server on `address` (UDP and TCP), answering allowed
 *   names with that same address
 * @typedef {{ port: number, upstreamPort: number }} GateForward listen on `port`, forward to the named host's
 *   `upstreamPort`
 * @typedef {{ name: string, host: string, port: number }} GateFake TLS for the vendor host `name` goes to `host:port`
 *   (the Emulate sidecar's HTTPS front on the lab network)
 * @typedef {'proxy' | 'dns' | 'tls' | 'http'} GateEntrance
 * @typedef {{ phase: 'build' | 'runtime', port: number, allow: string[], resolve: string[], dns: GateDns[],
 *   tls: GateForward | null, http: GateForward | null, relays: GateRelay[], fakes: GateFake[] }} GateConfig `allow`:
 *   every host the gate forwards to as itself; `fakes`: faked vendor hosts (also in `resolve`, never in `allow`);
 *   `resolve`: the outside names its DNS answers (a lab name that reaches the gate gets NXDOMAIN, unrecorded: Docker's
 *   resolver answers lab names where the lab file lets them be reached). All hold lowercase host names without a
 *   trailing dot
 * @typedef {{ proxy: http.Server, relays: net.Server[], httpForward: http.Server | null, tlsForward: net.Server | null,
 *   dns: { udp: dgram.Socket, tcp: net.Server }[], close: () => Promise<void> }} Gate `dns`: per name server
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

/** Where TLS for a faked vendor host goes, null for any other host. @param {GateConfig} config @param {string} host */
export const gateFake = (config, host) => config.fakes.find(f => f.name === gateHost(host)) ?? null

const DNS_TYPE_A = 1
const DNS_TYPE_PTR = 12
const DNS_CLASS_IN = 1
const DNS_RCODE = { ok: 0, formErr: 1, nxDomain: 3, notImp: 4, refused: 5 }
/** Seconds a resolver may keep an answer: allowed names always resolve to the gate. */
const DNS_TTL = 60

/**
 * The single question of a DNS query: lowercase name without a trailing dot, type, class, and where it ends. Null when
 * the message is not one well-formed question (compression pointers never appear in a query's question).
 * @param {Buffer} msg @returns {{ name: string, type: number, cls: number, end: number } | null}
 */
function dnsQuestion(msg) {
  if (msg.length < 12 || msg.readUInt16BE(4) !== 1) return null
  const labels = []
  let at = 12
  for (;;) {
    if (at >= msg.length) return null
    const len = msg[at]
    if (len === 0) break
    if (len > 63 || at + 1 + len > msg.length) return null
    const label = msg.subarray(at + 1, at + 1 + len).toString('latin1')
    if (label.includes('.')) return null
    labels.push(label)
    at += 1 + len
  }
  at += 1
  if (at + 4 > msg.length) return null
  return { name: gateHost(labels.join('.')), type: msg.readUInt16BE(at), cls: msg.readUInt16BE(at + 2), end: at + 4 }
}

/**
 * The reply to a DNS query: same id, opcode and recursion flag, the question echoed, and one A record for `address`
 * when it is not null.
 * @param {Buffer} query @param {number} end where the question ends (0: no question echoed) @param {number} rcode
 * @param {string | null} address
 */
function dnsReply(query, end, rcode, address) {
  const header = Buffer.alloc(12)
  header.writeUInt16BE(query.readUInt16BE(0), 0)
  header[2] = 0x80 | (query[2] & 0x78) | 0x04 | (query[2] & 0x01)
  header[3] = 0x80 | rcode
  header.writeUInt16BE(end > 0 ? 1 : 0, 4)
  header.writeUInt16BE(address === null ? 0 : 1, 6)
  const parts = [header, query.subarray(12, end)]
  if (address !== null) {
    const record = Buffer.alloc(16)
    record.writeUInt16BE(0xc00c, 0)
    record.writeUInt16BE(DNS_TYPE_A, 2)
    record.writeUInt16BE(DNS_CLASS_IN, 4)
    record.writeUInt32BE(DNS_TTL, 6)
    record.writeUInt16BE(4, 10)
    address.split('.').forEach((octet, i) => (record[12 + i] = Number(octet)))
    parts.push(record)
  }
  return Buffer.concat(parts)
}

/**
 * Answer one DNS query on the name server at `address`: an allowed outside name resolves to the gate (A) or to nothing
 * (other types), a lab name gets NXDOMAIN unrecorded, every other name gets NXDOMAIN and is recorded as blocked.
 * Reverse lookups are not host lookups and are never recorded. Null when the message is too short to answer.
 * @param {GateConfig} config @param {string} address @param {Buffer} query @param {(host: string) => void} blocked
 * @returns {Buffer | null}
 */
function answerDns(config, address, query, blocked) {
  if (query.length < 12 || (query[2] & 0x80) !== 0) return null
  const q = dnsQuestion(query)
  if (q === null) return dnsReply(query, 0, DNS_RCODE.formErr, null)
  if ((query[2] & 0x78) !== 0) return dnsReply(query, q.end, DNS_RCODE.notImp, null)
  if (q.cls !== DNS_CLASS_IN) return dnsReply(query, q.end, DNS_RCODE.refused, null)
  if (config.resolve.includes(q.name))
    return dnsReply(query, q.end, DNS_RCODE.ok, q.type === DNS_TYPE_A ? address : null)
  if (q.type !== DNS_TYPE_PTR && !config.allow.includes(q.name) && q.name !== '') blocked(q.name)
  return dnsReply(query, q.end, DNS_RCODE.nxDomain, null)
}

/**
 * The SNI host name of a TLS ClientHello at the start of `bytes`, which may span several TLS records: `more` until
 * the whole ClientHello arrived, `none` when the bytes are not a ClientHello carrying a host name.
 * @param {Buffer} bytes @returns {{ kind: 'more' } | { kind: 'none' } | { kind: 'name', host: string }}
 */
function clientHelloName(bytes) {
  const fragments = []
  let at = 0
  let have = 0
  let need = -1
  while (need === -1 || have < need) {
    if (at + 5 > bytes.length) return { kind: 'more' }
    if (bytes[at] !== 22) return { kind: 'none' }
    const len = bytes.readUInt16BE(at + 3)
    if (at + 5 + len > bytes.length) return { kind: 'more' }
    fragments.push(bytes.subarray(at + 5, at + 5 + len))
    have += len
    at += 5 + len
    if (need === -1 && have >= 4) {
      const head = Buffer.concat(fragments)
      if (head[0] !== 1) return { kind: 'none' }
      need = 4 + head.readUIntBE(1, 3)
    }
  }
  const hello = Buffer.concat(fragments).subarray(4, need)
  let p = 2 + 32
  const skip = width => {
    if (p + width > hello.length) return false
    p += width + hello.readUIntBE(p, width)
    return p <= hello.length
  }
  if (!skip(1) || !skip(2) || !skip(1) || p + 2 > hello.length) return { kind: 'none' }
  const extEnd = Math.min(hello.length, p + 2 + hello.readUInt16BE(p))
  p += 2
  while (p + 4 <= extEnd) {
    const type = hello.readUInt16BE(p)
    const len = hello.readUInt16BE(p + 2)
    const body = hello.subarray(p + 4, Math.min(extEnd, p + 4 + len))
    p += 4 + len
    if (type !== 0) continue
    let q = 2
    while (q + 3 <= body.length) {
      const nameLen = body.readUInt16BE(q + 1)
      if (body[q] === 0 && q + 3 + nameLen <= body.length) {
        const host = gateHost(body.subarray(q + 3, q + 3 + nameLen).toString('latin1'))
        return host === '' ? { kind: 'none' } : { kind: 'name', host }
      }
      q += 3 + nameLen
    }
    return { kind: 'none' }
  }
  return { kind: 'none' }
}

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
 * Start the proxy on `config.port`, the name servers, the TLS and HTTP forwarders and every relay, all on the gate
 * container's interfaces (each name server only on its own address).
 * @param {GateConfig} config @param {(line: string) => void} log
 * @returns {Promise<Gate>}
 */
export async function startGate(config, log) {
  /** @param {string} host @param {GateEntrance} via */
  const blocked = (host, via) => log(JSON.stringify({ kovoEgress: 'blocked', phase: config.phase, host, via }))
  const why =
    config.phase === 'build'
      ? 'is not a package registry or a host listed in .kovo/lab.json buildHosts or externalServices'
      : 'is not a lab service or a host listed in .kovo/lab.json externalServices'
  const refusal = host => 'Kovo blocked ' + host + ': it ' + why + '.\n'

  /**
   * Forward one HTTP request to `target` (port `port`) when its host is allowed.
   * @param {http.IncomingMessage} req @param {http.ServerResponse} res @param {URL} target @param {number} port
   * @param {GateEntrance} via
   */
  const forwardHttp = (req, res, target, port, via) => {
    const host = gateHost(target.hostname)
    if (!gateAllows(config, host)) {
      blocked(host, via)
      res.writeHead(403, { 'content-type': 'text/plain' })
      res.end(refusal(host))
      return
    }
    const headers = { ...req.headers }
    for (const name of PROXY_ONLY_HEADERS) delete headers[name]
    const upstream = http.request({ host, port, method: req.method, path: target.pathname + target.search, headers })
    upstream.on('response', answer => {
      res.writeHead(answer.statusCode ?? 502, answer.headers)
      answer.pipe(res)
    })
    upstream.on('error', error => {
      if (!res.headersSent) res.writeHead(502, { 'content-type': 'text/plain' })
      res.end('Kovo egress gate could not reach ' + host + ': ' + (error.code ?? error.message) + '\n')
    })
    req.pipe(upstream)
  }
  const badRequest = (res, text) => {
    res.writeHead(400, { 'content-type': 'text/plain' })
    res.end(text)
  }

  const proxy = http.createServer((req, res) => {
    let target = null
    try {
      target = new URL(String(req.url))
    } catch {
      target = null
    }
    if (target === null || target.protocol !== 'http:')
      return badRequest(res, 'Kovo egress gate: send proxy requests (absolute-form http:// or CONNECT).\n')
    forwardHttp(req, res, target, Number(target.port || 80), 'proxy')
  })
  proxy.on('connect', (req, socket, head) => {
    const target = connectTarget(req.url)
    socket.on('error', () => socket.destroy())
    if (target === null) {
      socket.end('HTTP/1.1 400 Bad Request\r\nconnection: close\r\n\r\n')
      return
    }
    const fake = config.tls !== null && target.port === config.tls.upstreamPort ? gateFake(config, target.host) : null
    if (fake === null && !gateAllows(config, target.host)) {
      blocked(target.host, 'proxy')
      socket.end('HTTP/1.1 403 Forbidden\r\nconnection: close\r\ncontent-type: text/plain\r\n\r\n' + refusal(target.host))
      return
    }
    const upstream = fake === null ? net.connect(target.port, target.host) : net.connect(fake.port, fake.host)
    upstream.on('connect', () => {
      socket.write('HTTP/1.1 200 Connection Established\r\n\r\n')
      if (head.length > 0) upstream.write(head)
      upstream.pipe(socket).pipe(upstream)
    })
    upstream.on('error', () => {
      if (socket.writable) socket.end('HTTP/1.1 502 Bad Gateway\r\nconnection: close\r\n\r\n')
      socket.destroy()
    })
    // Once the upstream is gone, pipe() stops reading the client: keep reading so its end closes the socket.
    upstream.on('close', () => socket.resume())
    socket.on('close', () => upstream.destroy())
  })

  // Plain HTTP to an allowed name the gate's DNS answered: origin-form requests, judged and forwarded by Host header.
  const httpForward =
    config.http === null
      ? null
      : http.createServer((req, res) => {
          let target = null
          try {
            target = String(req.url).startsWith('/') ? new URL('http://' + String(req.headers.host ?? '') + req.url) : null
          } catch {
            target = null
          }
          if (target === null || target.hostname === '') return badRequest(res, 'Kovo egress gate: no Host header.\n')
          forwardHttp(req, res, target, config.http.upstreamPort, 'http')
        })

  // TLS to an allowed name: read the ClientHello, judge its SNI name, then pipe the untouched bytes to the real host
  // (a faked vendor host: to its Emulate sidecar's HTTPS front).
  const tlsForward =
    config.tls === null
      ? null
      : net.createServer(client => {
          const upstreamPort = config.tls.upstreamPort
          let seen = Buffer.alloc(0)
          client.on('error', () => client.destroy())
          const onData = chunk => {
            seen = Buffer.concat([seen, chunk])
            const hello = clientHelloName(seen)
            if (hello.kind === 'more') return
            client.off('data', onData)
            client.pause()
            if (hello.kind === 'none') return client.destroy()
            const fake = gateFake(config, hello.host)
            if (fake === null && !gateAllows(config, hello.host)) {
              blocked(hello.host, 'tls')
              return client.destroy()
            }
            const upstream = fake === null ? net.connect(upstreamPort, hello.host) : net.connect(fake.port, fake.host)
            upstream.on('connect', () => {
              upstream.write(seen)
              client.pipe(upstream).pipe(client)
            })
            upstream.on('error', () => client.destroy())
            upstream.on('close', () => client.resume())
            client.on('close', () => upstream.destroy())
          }
          client.on('data', onData)
        })

  /** @type {dgram.Socket[]} */
  const udp = []
  /** @type {net.Server[]} */
  const tcpDns = []
  for (const server of config.dns) {
    const reply = query => answerDns(config, server.address, query, host => blocked(host, 'dns'))
    const socket = dgram.createSocket('udp4')
    socket.on('message', (query, from) => {
      const answer = reply(query)
      if (answer !== null) socket.send(answer, from.port, from.address)
    })
    udp.push(socket)
    tcpDns.push(
      net.createServer(conn => {
        let pending = Buffer.alloc(0)
        conn.on('error', () => conn.destroy())
        conn.on('data', chunk => {
          pending = Buffer.concat([pending, chunk])
          while (pending.length >= 2 && pending.length >= 2 + pending.readUInt16BE(0)) {
            const query = pending.subarray(2, 2 + pending.readUInt16BE(0))
            pending = pending.subarray(2 + query.length)
            const answer = reply(query)
            if (answer === null) return conn.destroy()
            const framed = Buffer.alloc(2 + answer.length)
            framed.writeUInt16BE(answer.length, 0)
            answer.copy(framed, 2)
            conn.write(framed)
          }
        })
      }),
    )
  }

  const relays = config.relays.map(relay =>
    net.createServer(client => {
      const upstream = net.connect(relay.port, relay.host)
      client.on('error', () => upstream.destroy())
      upstream.on('error', () => client.destroy())
      client.pipe(upstream).pipe(client)
    }),
  )
  const listen = (server, port, host) =>
    new Promise((resolve, reject) => {
      server.once('error', reject)
      server.listen(port, host, () => resolve(undefined))
    })
  const bind = (socket, port, address) =>
    new Promise((resolve, reject) => {
      socket.once('error', reject)
      socket.bind(port, address, () => resolve(undefined))
    })
  await listen(proxy, config.port, undefined)
  if (httpForward !== null) await listen(httpForward, config.http.port, undefined)
  if (tlsForward !== null) await listen(tlsForward, config.tls.port, undefined)
  for (const [i, server] of config.dns.entries()) {
    await bind(udp[i], server.port, server.address)
    await listen(tcpDns[i], server.port, server.address)
  }
  for (const [i, server] of relays.entries()) await listen(server, config.relays[i].listen, undefined)
  log(JSON.stringify({ kovoEgress: 'listening', phase: config.phase }))
  const closeOne = server => new Promise(resolve => server.close(() => resolve(undefined)))
  const servers = [proxy, httpForward, tlsForward, ...tcpDns, ...relays].filter(s => s !== null)
  return {
    proxy,
    relays,
    httpForward,
    tlsForward,
    dns: udp.map((socket, i) => ({ udp: socket, tcp: tcpDns[i] })),
    close: async () => {
      proxy.closeAllConnections()
      httpForward?.closeAllConnections()
      await Promise.all([...servers.map(closeOne), ...udp.map(closeOne)])
    },
  }
}

const raw = process.env[GATE_CONFIG_ENV]
if (raw !== undefined) await startGate(JSON.parse(raw), line => process.stdout.write(line + '\n'))
