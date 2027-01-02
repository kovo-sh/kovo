// Kovo's lab egress gate: the only way out of a lab. The lab networks are internal (no route out); this gate sits on
// them and on one ordinary network, and lets traffic out only to hosts on the allow list Kovo wrote into its config:
// the lab's own service names and Kovo's fakes, the real hosts listed in `.kovo/lab.json` `externalServices`, and
// package registries while images build. One gate, two entrances:
//
//   proxy  an HTTP proxy (absolute-form or CONNECT) for Kovo's own browsers and for build steps; the running lab's
//          services get no proxy variables, so their loopback and lab traffic never comes here
//   dns    the lab's name server (compose `dns:` points app services at the gate's fixed address; Docker's own resolver
//          still answers lab service names and asks the gate for every other name). An allowed outside name resolves to
//          the gate itself; any other name gets NXDOMAIN. The gate then forwards a TLS connection by its SNI name (443)
//          and plain HTTP by its Host header (80) to the real host, without terminating TLS. This catches SDKs with
//          their own HTTP agent as well as every other client.
//
// A faked vendor host (`fakes`: the lab picked Kovo's fake for that vendor) resolves to the gate as well, but its TLS
// connections, by SNI on 443 or by a proxy CONNECT to port 443, go to the Emulate sidecar's HTTPS front instead of the
// real host: the sidecar presents a lab-CA certificate for the vendor name, which the lab's app services trust. Nothing
// of a faked host ever leaves the lab.
//
// While images build, a redirect opens one more request: when an allowed host answers a plain HTTP request with a redirect
// to a host that is not allowed, the gate lets the build follow it once (that URL, or one TLS connection to that host and
// port), and so on along the chain. Each one is recorded ({"kovoEgress":"redirected",...}). It never opens a faked vendor
// host or a private address, and a redirect inside TLS is invisible to the gate, so it opens nothing.
//
// The one learning build of a lab (`beyond` `learn`, `lab-build-hosts.mjs`) may reach any public host: the gate resolves a
// name that is not on the allow list and opens it only when every address is public and none is the host's own, so private,
// loopback, link-local and metadata addresses, the host and other labs stay closed whatever name points at them. It dials
// the address it judged. Each host a connection was made to is recorded ({"kovoEgress":"reached",...}); a lookup alone is not.
// The running lab's gate refuses to start in this mode.
//
// Every refusal of an outside host is recorded as one JSON line on stdout ({"kovoEgress":"blocked","phase":...,"host":...,"via":...}),
// which `kovo lab boot` reads back. A loopback or same-lab address is no outside host, so refusing one records nothing.
// In the running lab a second line names the container that asked, once Docker's own name server said whose address it is
// ({"kovoEgress":"asked","host":...,"by":...}): a container that ended has no address any more, so nobody can tell later.
// While images build, the gate also records every few seconds whether data still arrives
// ({"kovoEgress":"traffic",...}), so a download that stopped can be told from a step that computes.
// Ports the lab publishes are relayed by the gate too: a service only on internal
// networks gets no port mapping, so the gate publishes the port and pipes each connection to the service. A relay on the gate's
// address on a lab network opens a port of a faked host to the lab's containers alone: a protocol whose first bytes name no host
// (Postgres) cannot be led by its name, so all of that port goes to the one service.
//
// Zero dependencies; Kovo runs it as `node --input-type=module -e <this file>` from a pinned Node image with the config
// in the KOVO_EGRESS_GATE environment variable (JSON). The file never contains a dollar sign: compose would read one
// as a variable reference.
import dgram from 'node:dgram'
import { lookup, reverse } from 'node:dns/promises'
import http from 'node:http'
import net from 'node:net'
import { pipeline } from 'node:stream'

/**
 * @typedef {{ listen: number, address: string | null, host: string, port: number }} GateRelay pipe TCP on `listen` to
 *   `host:port`; `address`: the one address of the gate it listens on, null for every one
 * @typedef {{ address: string, port: number }} GateDns a name server on `address` (UDP and TCP), answering allowed
 *   names with that same address
 * @typedef {{ port: number, upstreamPort: number }} GateForward listen on `port`, forward to the named host's
 *   `upstreamPort`
 * @typedef {{ name: string, host: string, port: number }} GateFake TLS for the vendor host `name` goes to `host:port`
 *   (the Emulate sidecar's HTTPS front on the lab network)
 * @typedef {{ kind: 'refuse' } | { kind: 'follow', except: string[] }
 *   | { kind: 'learn', except: string[], hostAddresses: string[] }} GateBeyond what opens beyond `allow`: nothing; the target
 *   of a redirect from an allowed host, for one request; or, in a learning build, any public host. `except`: hosts neither
 *   opens (the faked vendor hosts); `hostAddresses`: the host's own addresses, never dialed even when public
 * @typedef {{ from: string, host: string, port: number, path: string | null }} RedirectGrant one request a redirect of
 *   `from` opened; `path` is the exact path and query of a plain HTTP target, null for an HTTPS one
 * @typedef {'proxy' | 'dns' | 'tls' | 'http'} GateEntrance
 * @typedef {'public' | 'refused' | 'missing' | 'unresolved'} LearnVerdict a name asked of the name server: a learning build
 *   may reach it, it may not (always outside a learning build), no such name, or its lookup failed (the client may retry)
 * @typedef {{ phase: 'build' | 'runtime', port: number, allow: string[], resolve: string[], dns: GateDns[],
 *   tls: GateForward | null, http: GateForward | null, relays: GateRelay[], fakes: GateFake[],
 *   beyond: GateBeyond }} GateConfig `allow`:
 *   every host the gate forwards to as itself; `fakes`: faked vendor hosts (also in `resolve`, never in `allow`);
 *   `resolve`: the outside names its DNS answers (a lab name that reaches the gate gets NXDOMAIN, unrecorded: Docker's
 *   resolver answers lab names where the lab file lets them be reached). All hold lowercase host names without a
 *   trailing dot
 * @typedef {{ kovoEgress: 'traffic', phase: 'build', n: number, open: number, hosts: string[], openMs: number | null,
 *   receivedMs: number | null }} GateTraffic what the outside sent so far: `n` counts these reports; `open` connections to
 *   `hosts` (names only), the oldest for `openMs`; the last byte came `receivedMs` ago on any connection, a closed one
 *   included (null: none ever came)
 * @typedef {{ now: () => number, every: (ms: number, tick: () => void) => () => void }} GateClock `every` runs `tick` every
 *   `ms` until the returned stop is called
 * @typedef {{ proxy: http.Server, relays: net.Server[], httpForward: http.Server | null, tlsForward: net.Server | null,
 *   dns: { udp: dgram.Socket, tcp: net.Server }[], close: () => Promise<void> }} Gate `dns`: per name server
 */

export const GATE_CONFIG_ENV = 'KOVO_EGRESS_GATE'
/** How often a build gate records its traffic. */
const TRAFFIC_REPORT_MS = 10_000
/** @type {GateClock} */
const REAL_CLOCK = {
  now: () => performance.now(),
  every: (ms, tick) => {
    const timer = setInterval(tick, ms)
    return () => clearInterval(timer)
  },
}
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

/**
 * Whether a refused host is inside the lab: a loopback name or address, or an address on one of the gate's own networks
 * (each a /24 holding the gate's name server, `lab-dns.mjs`). No allow list opens one: a client reaches it directly.
 * @param {GateConfig} config @param {string} host
 */
export function insideLab(config, host) {
  if (host === 'localhost' || host.endsWith('.localhost')) return true
  const family = net.isIP(host)
  if (family === 0) return false
  const inside = new net.BlockList()
  inside.addSubnet('127.0.0.0', 8, 'ipv4')
  inside.addAddress('0.0.0.0', 'ipv4')
  for (const address of ['::', '::1']) inside.addAddress(address, 'ipv6')
  for (const { address } of config.dns) inside.addSubnet(address, 24, 'ipv4')
  return inside.check(host, family === 6 ? 'ipv6' : 'ipv4')
}

const REDIRECT_STATUSES = [301, 302, 303, 307, 308]
/** Addresses that are not on the public internet (IANA special-purpose ranges): a redirect never opens one. */
const NOT_PUBLIC = new net.BlockList()
for (const [range, bits] of [
  ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16], ['172.16.0.0', 12],
  ['192.0.0.0', 24], ['192.0.2.0', 24], ['192.168.0.0', 16], ['198.18.0.0', 15], ['198.51.100.0', 24],
  ['203.0.113.0', 24], ['224.0.0.0', 3],
])
  NOT_PUBLIC.addSubnet(range, bits, 'ipv4')
/** Azure's metadata and DNS service: a public address every Azure VM reaches as its own platform's. */
NOT_PUBLIC.addAddress('168.63.129.16', 'ipv4')
/** Public IPv6 is 2000::/3, without the documentation range and the ranges that embed an IPv4 address. */
const PUBLIC_V6 = new net.BlockList()
PUBLIC_V6.addSubnet('2000::', 3, 'ipv6')
for (const [range, bits] of [['2001::', 23], ['2001:db8::', 32], ['2002::', 16]]) NOT_PUBLIC.addSubnet(range, bits, 'ipv6')

/**
 * The address to dial for a host no allow list holds, null when any of its addresses is not public (the engine's host,
 * its networks, cloud metadata) or is one of `closed`. The caller dials this address, never the name again.
 * @param {string} host @param {string[]} closed @returns {Promise<string | null>}
 */
export async function publicAddress(host, closed) {
  const found = await lookup(host, { all: true, order: 'ipv4first' })
  const isPublic = ({ address, family }) =>
    family === 6 ? PUBLIC_V6.check(address, 'ipv6') && !NOT_PUBLIC.check(address, 'ipv6') : !NOT_PUBLIC.check(address, 'ipv4')
  return found.length > 0 && found.every(a => isPublic(a) && !closed.includes(a.address)) ? found[0].address : null
}

/**
 * The names Docker's name server has for an address on one of the gate's networks (`<container>.<network>`), none when it has none.
 * @param {string} address @returns {Promise<string[]>}
 */
const containerNames = address => reverse(address).catch(() => [])

const DNS_TYPE_A = 1
const DNS_TYPE_PTR = 12
const DNS_CLASS_IN = 1
const DNS_RCODE = { ok: 0, formErr: 1, servFail: 2, nxDomain: 3, notImp: 4, refused: 5 }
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
 * @param {GateConfig} config @param {string} address @param {Buffer} query @param {(host: string) => boolean} opened
 *   whether a redirect opened the name @param {(host: string) => Promise<LearnVerdict>} learn
 * @param {(host: string) => void} blocked
 * @returns {Promise<Buffer | null>}
 */
async function answerDns(config, address, query, opened, learn, blocked) {
  if (query.length < 12 || (query[2] & 0x80) !== 0) return null
  const q = dnsQuestion(query)
  if (q === null) return dnsReply(query, 0, DNS_RCODE.formErr, null)
  if ((query[2] & 0x78) !== 0) return dnsReply(query, q.end, DNS_RCODE.notImp, null)
  if (q.cls !== DNS_CLASS_IN) return dnsReply(query, q.end, DNS_RCODE.refused, null)
  const here = () => dnsReply(query, q.end, DNS_RCODE.ok, q.type === DNS_TYPE_A ? address : null)
  if (config.resolve.includes(q.name) || opened(q.name)) return here()
  if (q.type !== DNS_TYPE_PTR && !config.allow.includes(q.name) && q.name !== '') {
    const verdict = await learn(q.name)
    if (verdict === 'public') return here()
    if (verdict === 'unresolved') return dnsReply(query, q.end, DNS_RCODE.servFail, null)
    if (verdict === 'refused') blocked(q.name)
  }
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
 * container's interfaces (each name server, and each relay that names one, only on its own address).
 * @param {GateConfig} config @param {(line: string) => void} log
 * @param {(host: string, closed: string[]) => Promise<string | null>} [resolvePublic] {@link publicAddress}; tests name
 *   loopback upstreams
 * @param {GateClock} [clock]
 * @param {(address: string) => Promise<string[]>} [namesOf] {@link containerNames}
 * @returns {Promise<Gate>}
 */
export async function startGate(config, log, resolvePublic = publicAddress, clock = REAL_CLOCK, namesOf = containerNames) {
  const { beyond } = config
  const learning = beyond.kind === 'learn'
  if (learning && config.phase !== 'build') throw new Error('only an image build may learn hosts')
  /** @param {string} host @param {GateEntrance} via @param {string | undefined} client the address that asked */
  const blocked = (host, via, client) => {
    if (insideLab(config, host)) return
    log(JSON.stringify({ kovoEgress: 'blocked', phase: config.phase, host, via }))
    const address = String(client).replace('::ffff:', '')
    if (config.phase !== 'runtime' || !net.isIPv4(address) || address.startsWith('127.')) return
    namesOf(address).then(([by]) => {
      if (by !== undefined) log(JSON.stringify({ kovoEgress: 'asked', host, by }))
    })
  }
  /** A connection the gate made, which only a learning build records. @param {string} host @param {GateEntrance} via */
  const reached = (host, via) => {
    if (learning) log(JSON.stringify({ kovoEgress: 'reached', phase: config.phase, host, via }))
  }
  /** @type {Set<{ host: string, since: number }>} the connections out, those not established yet included */
  const connections = new Set()
  /** @type {number | null} */
  let receivedAt = null
  const received = () => {
    receivedAt = clock.now()
  }
  /** Count a connection to `host` as open until the returned function is called. @param {string} host */
  const connecting = host => {
    const connection = { host, since: clock.now() }
    connections.add(connection)
    return () => connections.delete(connection)
  }
  let reports = 0
  const reportTraffic = () => {
    const now = clock.now()
    const open = [...connections]
    /** @type {GateTraffic} */
    const traffic = {
      kovoEgress: 'traffic',
      phase: 'build',
      n: ++reports,
      open: open.length,
      hosts: [...new Set(open.map(c => c.host))].sort(),
      openMs: open.length === 0 ? null : Math.round(now - Math.min(...open.map(c => c.since))),
      receivedMs: receivedAt === null ? null : Math.round(now - receivedAt),
    }
    log(JSON.stringify(traffic))
  }
  const why = learning
    ? 'is not a public host, or is a vendor host the lab fakes'
    : config.phase === 'build'
      ? 'is not a package registry or a host listed in .kovo/lab.json buildHosts or externalServices'
      : 'is not a lab service or a host listed in .kovo/lab.json externalServices'
  const refusal = host =>
    insideLab(config, host)
      ? 'Kovo does not proxy ' + host + ': it is inside the lab, so connect to it without the proxy.\n'
      : 'Kovo blocked ' + host + ': it ' + why + '.\n'

  /** @type {RedirectGrant[]} requests a redirect opened and nothing has made yet */
  const grants = []
  /**
   * Open the target of a redirect an allowed host just answered `asked` with.
   * @param {URL} asked @param {http.IncomingMessage} answer
   */
  const openRedirect = (asked, answer) => {
    const { location } = answer.headers
    if (beyond.kind !== 'follow' || location === undefined || !REDIRECT_STATUSES.includes(answer.statusCode ?? 0)) return
    if (!URL.canParse(location, asked.href)) return
    const to = new URL(location, asked.href)
    const host = gateHost(to.hostname)
    const secure = to.protocol === 'https:'
    if ((!secure && to.protocol !== 'http:') || gateAllows(config, host) || beyond.except.includes(host)) return
    const port = Number(to.port || (secure ? 443 : 80))
    grants.push({ from: gateHost(asked.hostname), host, port, path: secure ? null : to.pathname + to.search })
  }
  /** Whether a waiting grant names a host this gate's own forwarders can serve. @param {string} host */
  const opened = host =>
    grants.some(g => g.host === host && g.port === (g.path === null ? config.tls : config.http)?.upstreamPort)
  /** The public address a learning build may dial for a host, null when it may not. @param {string} host */
  const learnAddress = async host =>
    beyond.kind === 'learn' && !beyond.except.includes(host) ? resolvePublic(host, beyond.hostAddresses) : null
  /** @param {string} host @returns {Promise<LearnVerdict>} */
  const learnName = async host => {
    try {
      return (await learnAddress(host)) === null ? 'refused' : 'public'
    } catch (error) {
      return error.code === 'ENOTFOUND' ? 'missing' : 'unresolved'
    }
  }
  /**
   * The address to dial for one request, or null when it is refused (recorded): the host itself when it is allowed, else
   * the public address of a host this learning build may reach, or of one a redirect opened for exactly this request,
   * which uses that grant up.
   * @param {string} host @param {number} port @param {string | null} path null for a TLS connection
   * @param {GateEntrance} via @param {string | undefined} client the address that asked
   */
  const dialAddress = async (host, port, path, via, client) => {
    if (gateAllows(config, host)) return host
    if (learning) {
      const learned = await learnAddress(host)
      if (learned === null) blocked(host, via, client)
      return learned
    }
    const at = grants.findIndex(g => g.host === host && g.port === port && g.path === path)
    const grant = at === -1 ? null : grants.splice(at, 1)[0]
    const address = grant === null ? null : await resolvePublic(host, [])
    if (grant === null || address === null) blocked(host, via, client)
    else log(JSON.stringify({ kovoEgress: 'redirected', phase: config.phase, from: grant.from, host, via }))
    return address
  }

  /**
   * Forward one HTTP request to `target` (port `port`) when its host is allowed.
   * @param {http.IncomingMessage} req @param {http.ServerResponse} res @param {URL} target @param {number} port
   * @param {GateEntrance} via
   */
  const forwardHttp = async (req, res, target, port, via) => {
    const host = gateHost(target.hostname)
    const unreachable = error => {
      if (!res.headersSent) res.writeHead(502, { 'content-type': 'text/plain' })
      res.end('Kovo egress gate could not reach ' + host + ': ' + (error.code ?? error.message) + '\n')
    }
    let address
    try {
      address = await dialAddress(host, port, target.pathname + target.search, via, req.socket.remoteAddress)
    } catch (error) {
      return unreachable(error)
    }
    // The client left during the lookup, and its answer's `close` with it: nothing would end what is counted from here on.
    if (res.destroyed) return
    if (address === null) {
      res.writeHead(403, { 'content-type': 'text/plain' })
      res.end(refusal(host))
      return
    }
    const headers = { ...req.headers }
    for (const name of PROXY_ONLY_HEADERS) delete headers[name]
    // Open until the client has its answer or left: the socket itself may be kept for a next request.
    res.on('close', connecting(host))
    const upstream = http.request({ host: address, port, method: req.method, path: target.pathname + target.search, headers })
    upstream.on('response', answer => {
      reached(host, via)
      received()
      answer.on('data', received)
      openRedirect(target, answer)
      res.writeHead(answer.statusCode ?? 502, answer.headers)
      // An answer cut off half way has to cut the client off too: pipe() would leave it waiting for the rest forever.
      // pipeline() destroys the other side when either one fails, so its callback has nothing left to do.
      pipeline(answer, res, () => {})
    })
    upstream.on('error', unreachable)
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
  proxy.on('connect', async (req, socket, head) => {
    const target = connectTarget(req.url)
    socket.on('error', () => socket.destroy())
    if (target === null) {
      socket.end('HTTP/1.1 400 Bad Request\r\nconnection: close\r\n\r\n')
      return
    }
    const fake = config.tls !== null && target.port === config.tls.upstreamPort ? gateFake(config, target.host) : null
    const badGateway = () => {
      if (socket.writable) socket.end('HTTP/1.1 502 Bad Gateway\r\nconnection: close\r\n\r\n')
      socket.destroy()
    }
    // An HTTP server keeps a socket whose client ended its side. Before the tunnel stands, one that sent nothing for it is gone.
    const left = () => socket.destroy()
    if (head.length === 0) socket.on('end', left)
    let address
    try {
      address = fake === null ? await dialAddress(target.host, target.port, null, 'proxy', req.socket.remoteAddress) : fake.host
    } catch {
      return badGateway()
    }
    if (address === null) {
      socket.end('HTTP/1.1 403 Forbidden\r\nconnection: close\r\ncontent-type: text/plain\r\n\r\n' + refusal(target.host))
      return
    }
    if (socket.destroyed) return
    const upstream = net.connect(fake === null ? target.port : fake.port, address)
    upstream.on('close', connecting(target.host))
    upstream.on('connect', () => {
      socket.off('end', left)
      upstream.on('data', received)
      if (fake === null) reached(target.host, 'proxy')
      socket.write('HTTP/1.1 200 Connection Established\r\n\r\n')
      if (head.length > 0) upstream.write(head)
      upstream.pipe(socket).pipe(upstream)
    })
    upstream.on('error', badGateway)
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
          const onData = async chunk => {
            seen = Buffer.concat([seen, chunk])
            const hello = clientHelloName(seen)
            if (hello.kind === 'more') return
            client.off('data', onData)
            client.pause()
            if (hello.kind === 'none') return client.destroy()
            const fake = gateFake(config, hello.host)
            let address
            try {
              address = fake === null ? await dialAddress(hello.host, upstreamPort, null, 'tls', client.remoteAddress) : fake.host
            } catch {
              address = null // no such host: nothing to connect to
            }
            if (address === null) return client.destroy()
            if (client.destroyed) return
            const upstream = net.connect(fake === null ? upstreamPort : fake.port, address)
            upstream.on('close', connecting(hello.host))
            upstream.on('connect', () => {
              upstream.on('data', received)
              if (fake === null) reached(hello.host, 'tls')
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
  let closing = false
  for (const server of config.dns) {
    const reply = (query, client) =>
      answerDns(config, server.address, query, opened, learnName, host => blocked(host, 'dns', client))
    const socket = dgram.createSocket('udp4')
    socket.on('message', async (query, from) => {
      const answer = await reply(query, from.address)
      if (answer !== null && !closing) socket.send(answer, from.port, from.address)
    })
    udp.push(socket)
    tcpDns.push(
      net.createServer(conn => {
        let pending = Buffer.alloc(0)
        // One answer at a time, in the order the queries came.
        let answered = Promise.resolve()
        const answerNext = async query => {
          const answer = await reply(query, conn.remoteAddress)
          if (answer === null) conn.destroy()
          if (answer === null || !conn.writable) return
          const framed = Buffer.alloc(2 + answer.length)
          framed.writeUInt16BE(answer.length, 0)
          answer.copy(framed, 2)
          conn.write(framed)
        }
        conn.on('error', () => conn.destroy())
        conn.on('data', chunk => {
          pending = Buffer.concat([pending, chunk])
          while (pending.length >= 2 && pending.length >= 2 + pending.readUInt16BE(0)) {
            const query = pending.subarray(2, 2 + pending.readUInt16BE(0))
            pending = pending.subarray(2 + query.length)
            answered = answered.then(() => answerNext(query))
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
      // Once one side is gone, pipe() stops reading the other: keep reading so its end closes the socket.
      client.on('close', () => upstream.resume())
      upstream.on('close', () => client.resume())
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
  for (const [i, server] of relays.entries()) await listen(server, config.relays[i].listen, config.relays[i].address ?? undefined)
  log(JSON.stringify({ kovoEgress: 'listening', phase: config.phase }))
  const stopReports = config.phase === 'build' ? clock.every(TRAFFIC_REPORT_MS, reportTraffic) : () => {}
  const closeOne = server => new Promise(resolve => server.close(() => resolve(undefined)))
  const servers = [proxy, httpForward, tlsForward, ...tcpDns, ...relays].filter(s => s !== null)
  return {
    proxy,
    relays,
    httpForward,
    tlsForward,
    dns: udp.map((socket, i) => ({ udp: socket, tcp: tcpDns[i] })),
    close: async () => {
      closing = true
      stopReports()
      proxy.closeAllConnections()
      httpForward?.closeAllConnections()
      await Promise.all([...servers.map(closeOne), ...udp.map(closeOne)])
    },
  }
}

const raw = process.env[GATE_CONFIG_ENV]
if (raw !== undefined) await startGate(JSON.parse(raw), line => process.stdout.write(line + '\n'))
