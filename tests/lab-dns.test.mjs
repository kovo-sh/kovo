/**
 * Lab name lookups go through Kovo's egress gate (`packages/cli/assets/lab-egress/gate.mjs`): its name server answers
 * an allowed outside name with the gate's own address and every other name with NXDOMAIN (recorded as blocked), and it
 * forwards TLS by SNI and plain HTTP by Host header to the real host without terminating TLS. Each lab network gets a
 * fixed /24 (`packages/cli/src/lab-dns.mjs`) so compose `dns:` can point at the gate. The gate runs for real on
 * 127.0.0.1 (DNS over UDP and TCP, no Docker); subnet planning runs against a fake engine and temp dirs.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import dgram from 'node:dgram'
import { promises as dnsPromises } from 'node:dns'
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import http from 'node:http'
import net from 'node:net'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import tls from 'node:tls'
import { pathToFileURL } from 'node:url'
import { listenDisposable } from './helpers/disposable.ts'
import { ENGINE_ROUTES } from './helpers/lab-egress-engine.ts'

const CLI = join(resolve(import.meta.dirname, '..'), 'packages', 'cli')
const gate = await import(pathToFileURL(join(CLI, 'assets', 'lab-egress', 'gate.mjs')).href)
const labDns = await import(pathToFileURL(join(CLI, 'src', 'lab-dns.mjs')).href)

/** Start the real gate on loopback; every log line is kept. */
async function realGate(t, config) {
  const lines = []
  const started = await gate.startGate(
    {
      phase: 'runtime',
      port: 0,
      allow: [],
      resolve: [],
      dns: [],
      tls: null,
      http: null,
      relays: [],
      fakes: [],
      beyond: { kind: 'refuse' },
      ...config,
    },
    line => lines.push(JSON.parse(line)),
  )
  t.after(() => started.close())
  return { started, lines, blocked: () => lines.filter(l => l.kovoEgress === 'blocked') }
}

/** A DNS query for `name` (type `type`, class IN) with id 0x1234 and recursion desired. */
function dnsQuery(name, type = 1) {
  const labels = name.split('.').filter(Boolean)
  const qname = Buffer.concat([
    ...labels.map(l => Buffer.concat([Buffer.from([l.length]), Buffer.from(l)])),
    Buffer.from([0]),
  ])
  const header = Buffer.from([0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0])
  const tail = Buffer.alloc(4)
  tail.writeUInt16BE(type, 0)
  tail.writeUInt16BE(1, 2)
  return Buffer.concat([header, qname, tail])
}

/** rcode, flags and the A addresses of a DNS reply. */
function readReply(msg) {
  const answers = msg.readUInt16BE(6)
  const addresses = []
  if (answers > 0) {
    // Our replies carry one A record after the echoed question: pointer, type, class, ttl, rdlength, 4 bytes.
    const rdata = msg.subarray(msg.length - 4)
    addresses.push([...rdata].join('.'))
  }
  return {
    id: msg.readUInt16BE(0),
    qr: (msg[2] & 0x80) !== 0,
    rd: (msg[2] & 0x01) !== 0,
    rcode: msg[3] & 0x0f,
    addresses,
  }
}

function udpAsk(port, query) {
  return new Promise((done, fail) => {
    const socket = dgram.createSocket('udp4')
    socket.once('message', msg => {
      socket.close()
      done(readReply(msg))
    })
    socket.once('error', fail)
    socket.send(query, port, '127.0.0.1')
  })
}

/** Several queries in one TCP write (length-prefixed), each reply read back in order. */
function tcpAsk(port, queries) {
  return new Promise((done, fail) => {
    const socket = net.connect(port, '127.0.0.1', () =>
      socket.write(
        Buffer.concat(
          queries.map(q => {
            const len = Buffer.alloc(2)
            len.writeUInt16BE(q.length, 0)
            return Buffer.concat([len, q])
          }),
        ),
      ),
    )
    let seen = Buffer.alloc(0)
    socket.on('data', chunk => {
      seen = Buffer.concat([seen, chunk])
      const replies = []
      let at = 0
      while (at + 2 <= seen.length && at + 2 + seen.readUInt16BE(at) <= seen.length) {
        replies.push(readReply(seen.subarray(at + 2, at + 2 + seen.readUInt16BE(at))))
        at += 2 + seen.readUInt16BE(at)
      }
      if (replies.length === queries.length) {
        socket.destroy()
        done(replies)
      }
    })
    socket.on('error', fail)
  })
}

const NXDOMAIN = 3

test('the gate answers an allowed outside name with its own address and every unlisted name with NXDOMAIN, recorded with its phase', async t => {
  const g = await realGate(t, {
    phase: 'runtime',
    allow: ['maps.example.com', 'db'],
    resolve: ['maps.example.com'],
    dns: [{ address: '127.0.0.1', port: 0 }],
  })
  const port = g.started.dns[0].udp.address().port

  const allowed = await udpAsk(port, dnsQuery('Maps.Example.COM.'))
  assert.deepEqual(allowed, { id: 0x1234, qr: true, rd: true, rcode: 0, addresses: ['127.0.0.1'] })
  // AAAA for an allowed name: no record (clients fall back to the A answer), and nothing recorded.
  assert.deepEqual((await udpAsk(port, dnsQuery('maps.example.com', 28))).addresses, [])
  assert.equal((await udpAsk(port, dnsQuery('maps.example.com', 28))).rcode, 0)

  assert.equal((await udpAsk(port, dnsQuery('api.stripe.com'))).rcode, NXDOMAIN)
  assert.equal((await udpAsk(port, dnsQuery('api.stripe.com', 28))).rcode, NXDOMAIN)
  // A lab name reaching the gate is not an outside host: NXDOMAIN, never reported as blocked. Nor is a reverse lookup.
  assert.equal((await udpAsk(port, dnsQuery('db'))).rcode, NXDOMAIN)
  assert.equal((await udpAsk(port, dnsQuery('4.3.2.1.in-addr.arpa', 12))).rcode, NXDOMAIN)

  // A real stub resolver (c-ares, as Node's dns.Resolver uses) gets the same answers.
  const resolver = new dnsPromises.Resolver()
  resolver.setServers([`127.0.0.1:${port}`])
  assert.deepEqual(await resolver.resolve4('maps.example.com'), ['127.0.0.1'])
  await assert.rejects(resolver.resolve4('telemetry.example.net'), { code: 'ENOTFOUND' })

  assert.deepEqual(
    g.blocked().map(l => [l.host, l.phase, l.via]),
    [
      ['api.stripe.com', 'runtime', 'dns'],
      ['api.stripe.com', 'runtime', 'dns'],
      ['telemetry.example.net', 'runtime', 'dns'],
    ],
  )
})

test('the gate answers DNS over TCP too, several length-prefixed queries on one connection, and refuses a malformed query', async t => {
  const g = await realGate(t, {
    phase: 'build',
    allow: ['registry.npmjs.org'],
    resolve: ['registry.npmjs.org'],
    dns: [{ address: '127.0.0.1', port: 0 }],
  })
  const port = g.started.dns[0].tcp.address().port
  const [registry, tracker] = await tcpAsk(port, [
    dnsQuery('registry.npmjs.org'),
    dnsQuery('cdn.tracker.example'),
  ])
  assert.deepEqual(registry.addresses, ['127.0.0.1'])
  assert.equal(registry.rcode, 0)
  assert.equal(tracker.rcode, NXDOMAIN)
  assert.deepEqual(g.blocked(), [
    { kovoEgress: 'blocked', phase: 'build', host: 'cdn.tracker.example', via: 'dns' },
  ])

  // Two questions in one query: FORMERR, nothing recorded.
  const twoQuestions = dnsQuery('registry.npmjs.org')
  twoQuestions.writeUInt16BE(2, 4)
  const udpPort = g.started.dns[0].udp.address().port
  assert.equal((await udpAsk(udpPort, twoQuestions)).rcode, 1)
  assert.equal(g.blocked().length, 1)
})

/** A raw TCP listener on 127.0.0.1, torn down with every open connection after the test. */
async function rawServer(t, onConnection) {
  const sockets = new Set()
  const server = net.createServer(socket => {
    sockets.add(socket)
    socket.on('close', () => sockets.delete(socket))
    socket.on('error', () => {})
    onConnection(socket)
  })
  server.closeAllConnections = () => sockets.forEach(socket => socket.destroy())
  t.after(() => {
    server.closeAllConnections()
    return new Promise(done => server.close(done))
  })
  await new Promise(done => server.listen(0, '127.0.0.1', done))
  return server.address().port
}

/** A TCP upstream on 127.0.0.1 that keeps every byte it receives and answers `upstream:` plus the byte count. */
async function rawUpstream(t) {
  const received = []
  const port = await rawServer(t, socket => {
    let bytes = Buffer.alloc(0)
    socket.on('data', chunk => {
      bytes = Buffer.concat([bytes, chunk])
      received.push(bytes)
      socket.end(`upstream:${bytes.length}`)
    })
  })
  return { port, last: () => received.at(-1) }
}

/** The exact ClientHello Node's TLS client sends for `servername` (captured, never answered). */
async function captureClientHello(t, servername) {
  let got
  const hello = new Promise(done => (got = done))
  const port = await rawServer(t, socket => socket.once('data', d => (socket.destroy(), got(d))))
  const client = tls.connect({ host: '127.0.0.1', port, servername, rejectUnauthorized: false })
  client.on('error', () => {})
  const bytes = await hello
  client.destroy()
  return bytes
}

/** Send `chunks` to the gate one write at a time; resolves with what came back once the gate closes. */
function sendRaw(port, chunks) {
  return new Promise((done, fail) => {
    const socket = net.connect(port, '127.0.0.1')
    let back = ''
    socket.on('data', d => (back += d))
    socket.on('close', () => done(back))
    socket.on('error', fail)
    socket.on('connect', async () => {
      for (const chunk of chunks) {
        socket.write(chunk)
        await new Promise(r => setTimeout(r, 5))
      }
    })
  })
}

/** The same ClientHello re-framed as two TLS records (a handshake message may span records). */
function splitRecords(hello, at) {
  const body = hello.subarray(5)
  const record = part => {
    const head = Buffer.from([22, hello[1], hello[2], 0, 0])
    head.writeUInt16BE(part.length, 3)
    return Buffer.concat([head, part])
  }
  return Buffer.concat([record(body.subarray(0, at)), record(body.subarray(at))])
}

test('the gate forwards TLS by its SNI name to the real host untouched (no TLS termination) and drops an unlisted SNI name, recorded', async t => {
  const up = await rawUpstream(t)
  const g = await realGate(t, { allow: ['localhost'], tls: { port: 0, upstreamPort: up.port } })
  const port = g.started.tlsForward.address().port

  const hello = await captureClientHello(t, 'localhost')
  // Split across TCP writes: the gate waits for the whole ClientHello, then sends every byte on unchanged.
  assert.equal(
    await sendRaw(port, [hello.subarray(0, 3), hello.subarray(3, 40), hello.subarray(40)]),
    `upstream:${hello.length}`,
  )
  assert.ok(up.last().equals(hello), 'the upstream got the ClientHello byte for byte')

  // A ClientHello spread over two TLS records still yields its SNI name.
  const twoRecords = splitRecords(hello, 30)
  assert.equal(await sendRaw(port, [twoRecords]), `upstream:${twoRecords.length}`)
  assert.ok(up.last().equals(twoRecords))

  assert.equal(await sendRaw(port, [await captureClientHello(t, 'api.stripe.com')]), '')
  // Not TLS at all: closed, nothing recorded.
  assert.equal(await sendRaw(port, [Buffer.from('GET / HTTP/1.1\r\nhost: localhost\r\n\r\n')]), '')
  assert.deepEqual(g.blocked(), [
    { kovoEgress: 'blocked', phase: 'runtime', host: 'api.stripe.com', via: 'tls' },
  ])
})

test('the gate forwards plain HTTP by its Host header and refuses an unlisted Host with 403, recorded', async t => {
  const upstream = await listenDisposable(
    t,
    (req, res) => res.end(`hello ${req.headers.host} ${req.url}`),
    {
      host: '127.0.0.1',
    },
  )
  const g = await realGate(t, {
    allow: ['localhost'],
    http: { port: 0, upstreamPort: upstream.port },
  })
  const port = g.started.httpForward.address().port
  const get = host =>
    new Promise((done, fail) =>
      http
        .get(
          { host: '127.0.0.1', port, path: '/pricing?x=1', headers: { host }, agent: false },
          res => {
            let body = ''
            res.on('data', c => (body += c))
            res.on('end', () => done({ status: res.statusCode, body }))
          },
        )
        .on('error', fail),
    )
  assert.deepEqual(await get('localhost'), { status: 200, body: 'hello localhost /pricing?x=1' })
  const refused = await get('api.stripe.com')
  assert.equal(refused.status, 403)
  assert.match(refused.body, /^Kovo blocked api\.stripe\.com/)
  assert.deepEqual(g.blocked(), [
    { kovoEgress: 'blocked', phase: 'runtime', host: 'api.stripe.com', via: 'http' },
  ])
})

/** A fake engine for subnet planning: `networks` are `docker network inspect` rows; records every call. */
function planEngine({
  networks = [],
  inspectFails = '',
  engineRoutes = ENGINE_ROUTES,
  routesFail = false,
} = {}) {
  const calls = []
  const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
  return {
    calls,
    engine: {
      kovoProject: 'kovo',
      compose: async () => assert.fail('no compose'),
      docker: async args => {
        calls.push(args)
        const cmd = args.join(' ')
        if (cmd === 'network ls --quiet') return ok(networks.map((_, i) => `n${i}\n`).join(''))
        if (args[0] === 'network' && args[1] === 'inspect')
          return {
            code: inspectFails === '' ? 0 : 1,
            stdout: networks.map(n => (n === null ? '' : `${JSON.stringify(n)}\n`)).join(''),
            stderr: inspectFails,
          }
        if (cmd.startsWith('image inspect ')) return ok('{"Id":"sha256:1"}\n')
        if (args.at(-1) === '/proc/net/route')
          return routesFail
            ? { code: 125, stdout: '', stderr: 'cannot join the host network\n' }
            : ok(engineRoutes)
        return assert.fail(`unexpected docker ${cmd}`)
      },
    },
  }
}

function home(t) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-lab-dns-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

const PROJECT = 'kovo-lab-shop-0123abcd'
const noHostRoutes = () => ({ kind: 'read', routes: [] })
const network = (name, project, subnet) => ({
  Name: name,
  Labels: { 'com.docker.compose.project': project },
  IPAM: { Config: [{ Subnet: subnet }] },
})
// `/proc/net/route` prints each address as a little-endian hex word: 10.107.0.0 is `00006B0A`.
const plan = (engine, kovoHome, hostRoutes = noHostRoutes) =>
  labDns.planLabSubnets(engine, {
    home: kovoHome,
    project: PROJECT,
    networks: ['internal', 'default'],
    hostRoutes,
  })

test('subnet plan: one fixed /24 per lab network plus the build network, deterministic, recorded and reused', async t => {
  const first = await plan(planEngine().engine, home(t))
  assert.equal(first.kind, 'planned')
  const { lab, build } = first.subnets
  assert.deepEqual(Object.keys(lab), ['default', 'internal'])
  const all = [lab.default, lab.internal, build]
  assert.equal(new Set(all.map(n => n.subnet)).size, 3, 'no two networks share a subnet')
  for (const n of all) {
    const prefix = n.subnet.replace(/\.0\/24$/, '')
    assert.match(n.subnet, /^10\.\d+\.\d+\.0\/24$/)
    assert.deepEqual(n, {
      subnet: n.subnet,
      ipRange: `${prefix}.0/25`,
      gateway: `${prefix}.1`,
      gate: `${prefix}.254`,
    })
  }
  // Same project, fresh home: the same picks (deterministic).
  assert.deepEqual((await plan(planEngine().engine, home(t))).subnets, first.subnets)

  const kovoHome = home(t)
  await plan(planEngine().engine, kovoHome)
  const record = JSON.parse(readFileSync(join(kovoHome, 'labs', `${PROJECT}.net.json`), 'utf8'))
  assert.deepEqual(record, {
    lab: { default: lab.default.subnet, internal: lab.internal.subnet },
    build: build.subnet,
  })
  // After boot the lab's own networks exist on those subnets (and the engine host routes them): still reused.
  const own = [
    network(`${PROJECT}_default`, PROJECT, lab.default.subnet),
    network(`${PROJECT}_internal`, PROJECT, lab.internal.subnet),
  ]
  const routeTo = subnet => {
    const [a, b, c] = subnet.split('.').map(Number)
    const le = Buffer.from([0, c, b, a]).toString('hex').toUpperCase()
    return `br-own\t${le}\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n`
  }
  const again = await plan(
    planEngine({ networks: own, engineRoutes: ENGINE_ROUTES + routeTo(lab.default.subnet) }).engine,
    kovoHome,
  )
  assert.deepEqual(again.subnets, first.subnets)
})

test('subnet plan: a pick that overlaps another Docker network or a route of the engine host or this machine moves to a free /24', async t => {
  const free = (await plan(planEngine().engine, home(t))).subnets
  const taken = free.lab.default.subnet
  const [a, b] = taken.split('.')

  // Another project's network sits on the default pick.
  const other = await plan(
    planEngine({ networks: [network('other_default', 'other', taken)] }).engine,
    home(t),
  )
  assert.equal(other.kind, 'planned')
  assert.notEqual(other.subnets.lab.default.subnet, taken)
  assert.equal(other.subnets.lab.internal.subnet, free.lab.internal.subnet, 'untouched picks stay')

  // A VPN route on this machine covers the whole /16 of the pick.
  const vpn = () =>
    'Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n' +
    `tun0\t${Buffer.from([0, 0, Number(b), 10])
      .toString('hex')
      .toUpperCase()}\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n`
  const routed = await plan(planEngine().engine, home(t), () => ({
    kind: 'read',
    routes: labDns.procRoutes(vpn()),
  }))
  assert.ok(
    !routed.subnets.lab.default.subnet.startsWith(`${a}.${b}.`),
    routed.subnets.lab.default.subnet,
  )

  // The same route on the engine's host (read with a host-network container).
  const { engine, calls } = planEngine({ engineRoutes: vpn() })
  const engineRouted = await plan(engine, home(t))
  assert.ok(!engineRouted.subnets.lab.default.subnet.startsWith(`${a}.${b}.`))
  assert.ok(
    calls.some(
      c => c.includes('--network') && c.includes('host') && c.at(-1) === '/proc/net/route',
    ),
  )

  // A recorded pick that became taken is replaced, and the record follows.
  const kovoHome = home(t)
  await plan(planEngine().engine, kovoHome)
  const moved = await plan(
    planEngine({ networks: [network('vpn-bridge', 'other', taken)] }).engine,
    kovoHome,
  )
  assert.notEqual(moved.subnets.lab.default.subnet, taken)
  const record = JSON.parse(readFileSync(join(kovoHome, 'labs', `${PROJECT}.net.json`), 'utf8'))
  assert.equal(record.lab.default, moved.subnets.lab.default.subnet)
})

test('subnet plan: fails closed when Kovo cannot read the engine host routes', async t => {
  const result = await plan(planEngine({ routesFail: true }).engine, home(t))
  assert.equal(result.kind, 'failed')
  assert.match(
    result.reason,
    /could not read the engine host's routes: `docker run` failed \(exit 125\): cannot join the host network/,
  )
})

test('subnet plan: a network that goes while Kovo reads the list is no failure, and any other error is one', async t => {
  const free = (await plan(planEngine().engine, home(t))).subnets.lab.default.subnet
  const [a, b] = free.split('.')
  const left = network('other_default', 'other', `${a}.${b}.0.0/16`)
  const gone = 'Error response from daemon: network n1 not found\n'
  const result = await plan(
    planEngine({ networks: [left, null], inspectFails: gone }).engine,
    home(t),
  )
  assert.equal(result.kind, 'planned', result.reason)
  assert.notEqual(result.subnets.lab.default.subnet, free, 'the network that is still there counts')

  const alone = planEngine({ networks: [null], inspectFails: gone.replace('n1', 'n0') })
  assert.equal((await plan(alone.engine, home(t))).kind, 'planned')

  for (const inspectFails of ['Cannot connect to the Docker daemon\n', `${gone}timeout\n`]) {
    const failed = await plan(planEngine({ networks: [left, null], inspectFails }).engine, home(t))
    assert.equal(failed.kind, 'failed')
    assert.match(failed.reason, /networks: .*(daemon|timeout).* retry `kovo lab boot --json`/)
  }
})

test("subnet plan: never picks WSL's DNS-tunnel /24 (10.255.255.0/24), which no route table lists", async t => {
  // Find a lab network key whose deterministic pick would start at 10.255.255.0/24, then show it moves off it.
  const target = (255 << 8) | 255
  let key = null
  for (let i = 0; key === null; i++) {
    const name = `net${i}`
    if (createHash('sha256').update(`${PROJECT}\0lab:${name}`).digest().readUInt16BE(0) === target)
      key = name
  }
  const result = await labDns.planLabSubnets(planEngine().engine, {
    home: home(t),
    project: PROJECT,
    networks: [key],
    hostRoutes: noHostRoutes,
  })
  assert.equal(result.kind, 'planned')
  assert.notEqual(result.subnets.lab[key].subnet, '10.255.255.0/24')
  assert.notEqual(result.subnets.build.subnet, '10.255.255.0/24')
})

test('windowsRoutes: reads Windows `route print -4` rows (active and persistent), skipping defaults and headers', () => {
  const text = [
    '===========================================================================',
    'IPv4 Route Table',
    '===========================================================================',
    'Active Routes:',
    'Network Destination        Netmask          Gateway       Interface  Metric',
    '          0.0.0.0          0.0.0.0      192.168.1.1    192.168.1.10     25',
    '        10.20.0.0      255.255.0.0         On-link       10.20.0.5     35',
    '       10.30.40.7  255.255.255.255         On-link       10.30.40.7    291',
    '        127.0.0.0        255.0.0.0         On-link         127.0.0.1    331',
    '===========================================================================',
    'Persistent Routes:',
    '  Network Address          Netmask  Gateway Address  Metric',
    '         10.50.0.0      255.255.0.0      192.168.1.1       1',
    '         10.60.0.0      255.0.255.0      192.168.1.1       1',
    '',
  ].join('\r\n')
  const dotted = n => [24, 16, 8, 0].map(s => (n >>> s) & 255).join('.')
  assert.deepEqual(
    labDns.windowsRoutes(text).map(r => `${dotted(r.base)}/${r.bits}`),
    ['10.20.0.0/16', '10.30.40.7/32', '127.0.0.0/8', '10.50.0.0/16'],
    'a non-contiguous netmask is not a route',
  )
})

test('subnet plan: a Windows-side route moves the pick, and an unreadable host route table fails closed', async t => {
  const free = (await plan(planEngine().engine, home(t))).subnets
  const [a, b] = free.lab.default.subnet.split('.')
  const windows = `        ${a}.${b}.0.0      255.255.0.0         On-link     ${a}.${b}.0.9     35\r\n`
  const routed = await plan(planEngine().engine, home(t), () => ({
    kind: 'read',
    routes: labDns.windowsRoutes(windows),
  }))
  assert.equal(routed.kind, 'planned')
  assert.ok(
    !routed.subnets.lab.default.subnet.startsWith(`${a}.${b}.`),
    routed.subnets.lab.default.subnet,
  )

  const kovoHome = home(t)
  const failed = await plan(planEngine().engine, kovoHome, () => ({
    kind: 'failed',
    reason: "Kovo could not read this machine's routes (route print -4): spawn route.exe ENOENT",
  }))
  assert.equal(failed.kind, 'failed')
  assert.match(
    failed.reason,
    /route print -4\): spawn route\.exe ENOENT\. Then retry `kovo lab boot --json`\./,
  )
  assert.equal(
    existsSync(join(kovoHome, 'labs', `${PROJECT}.net.json`)),
    false,
    'nothing is recorded',
  )
})
