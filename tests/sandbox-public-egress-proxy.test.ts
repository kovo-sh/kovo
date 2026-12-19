import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { connect, type Socket } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { duplexPair, type Duplex } from 'node:stream'
import { describe, it, type TestContext } from 'node:test'
import {
  startPublicEgressProxy,
  type PublicEgressEvent,
  type PublicEgressHostPolicy,
  type PublicEgressListen,
  type PublicEgressProxy,
} from '../src/server/runtime/sandbox/public-egress-proxy.ts'
import { listenDisposable } from './helpers/disposable.ts'

const PUBLIC_V4 = '93.184.215.14'
const PUBLIC_V6 = '2606:2800:21f:cb07:6820:80da:af6b:8b2c'

interface Harness {
  readonly proxy: PublicEgressProxy
  readonly events: PublicEgressEvent[]
  readonly dials: { address: string; port: number }[]
  readonly upstreamPort: number
}

/** Loopback upstream that echoes what it received; every dial lands on it, recording the pinned address. */
async function harness(
  t: TestContext,
  opts: {
    readonly dns: Record<string, string[]>
    readonly localAddresses?: readonly string[]
    readonly hostPolicy?: PublicEgressHostPolicy
    readonly listen?: PublicEgressListen
    readonly dialPort?: number
    readonly resolveHost?: (hostname: string) => Promise<string[]>
  },
): Promise<Harness> {
  const upstream = await listenDisposable(t, (req, res) => {
    const body = `upstream path=${req.url} host=${req.headers.host} proxyauth=${req.headers['proxy-authorization'] ?? '-'}`
    res.writeHead(200, { 'Content-Length': Buffer.byteLength(body), Connection: 'close' }).end(body)
  })
  const events: PublicEgressEvent[] = []
  const dials: { address: string; port: number }[] = []
  const proxy = await startPublicEgressProxy({
    listen: opts.listen ?? { kind: 'streams_only' },
    hostPolicy: opts.hostPolicy ?? { kind: 'any_public' },
    network: {
      kind: 'injected',
      resolveHost: opts.resolveHost ?? (async host => opts.dns[host] ?? []),
      dial: (address, port): Socket => {
        dials.push({ address, port })
        return connect({ host: '127.0.0.1', port: opts.dialPort ?? upstream.port })
      },
      localAddresses: () => opts.localAddresses ?? ['127.0.0.1', '::1'],
    },
    onEgress: event => events.push(event),
  })
  t.after(() => proxy.close())
  return { proxy, events, dials, upstreamPort: upstream.port }
}

/** Collect from `stream` until `done(text)` holds or the stream ends. */
function readUntil(stream: Duplex, done: (text: string) => boolean): Promise<string> {
  return new Promise((resolve, reject) => {
    let text = ''
    const finish = (): void => {
      stream.off('data', onData)
      resolve(text)
    }
    const onData = (chunk: Buffer): void => {
      text += chunk.toString('latin1')
      if (done(text)) finish()
    }
    stream.on('data', onData)
    stream.once('end', finish)
    stream.once('close', finish)
    stream.once('error', reject)
  })
}

/** Send raw proxy-protocol bytes over an `acceptStream` duplex (the stdio-mux `OPEN_EGRESS` framing). */
async function viaStream(
  h: Harness,
  raw: string,
  done: (text: string) => boolean,
): Promise<string> {
  const [proxySide, clientSide] = duplexPair()
  h.proxy.acceptStream(proxySide)
  const reply = readUntil(clientSide, done)
  clientSide.write(raw)
  const text = await reply
  clientSide.destroy()
  return text
}

const headComplete = (text: string): boolean => text.includes('\r\n\r\n')
const upstreamBody = (text: string): boolean =>
  /upstream path=\S+ host=\S+ proxyauth=\S+/.test(text)

function lastDenied(
  events: readonly PublicEgressEvent[],
): PublicEgressEvent & { counter: 'lab.build.egress_denied' } {
  const event = events.at(-1)
  assert.ok(
    event && event.counter === 'lab.build.egress_denied',
    `expected a denial, got ${JSON.stringify(event)}`,
  )
  return event
}

describe('public egress proxy: CONNECT admission', () => {
  it('tunnels a public host to the pinned validated IP and forwards pipelined head bytes', async t => {
    const h = await harness(t, { dns: { 'registry.example.com': [PUBLIC_V4] } })
    const text = await viaStream(
      h,
      'CONNECT registry.example.com:443 HTTP/1.1\r\nHost: registry.example.com:443\r\n\r\n' +
        'GET /tunnelled HTTP/1.1\r\nHost: registry.example.com\r\nConnection: close\r\n\r\n',
      upstreamBody,
    )
    assert.match(text, /^HTTP\/1\.1 200 Connection Established\r\n\r\n/)
    assert.match(text, /upstream path=\/tunnelled host=registry\.example\.com/)
    assert.deepEqual(h.dials, [{ address: PUBLIC_V4, port: 443 }])
    assert.deepEqual(h.events, [
      {
        counter: 'lab.build.egress_allowed',
        mode: 'connect',
        host: 'registry.example.com',
        port: 443,
        pinnedAddress: PUBLIC_V4,
      },
    ])
  })

  it('accepts a bracketed public IPv6 literal without consulting DNS', async t => {
    const h = await harness(t, { dns: {} })
    const text = await viaStream(h, `CONNECT [${PUBLIC_V6}]:443 HTTP/1.1\r\n\r\n`, headComplete)
    assert.match(text, /^HTTP\/1\.1 200 /)
    assert.deepEqual(h.dials, [{ address: PUBLIC_V6, port: 443 }])
  })

  const refusals: {
    name: string
    target: string
    dns?: string[]
    local?: string[]
    reason: string
    status: number
  }[] = [
    {
      name: 'loopback literal',
      target: '127.0.0.1:443',
      reason: 'non_public_address',
      status: 403,
    },
    {
      name: 'name resolving to loopback',
      target: 'loop.example.com:443',
      dns: ['127.0.0.2'],
      reason: 'non_public_address',
      status: 403,
    },
    { name: 'IMDS', target: '169.254.169.254:80', reason: 'non_public_address', status: 403 },
    {
      name: 'RFC1918 10/8',
      target: 'a.example.com:443',
      dns: ['10.1.2.3'],
      reason: 'non_public_address',
      status: 403,
    },
    {
      name: 'RFC1918 172.16/12',
      target: 'a.example.com:443',
      dns: ['172.16.0.9'],
      reason: 'non_public_address',
      status: 403,
    },
    {
      name: 'RFC1918 192.168/16',
      target: 'a.example.com:443',
      dns: ['192.168.1.1'],
      reason: 'non_public_address',
      status: 403,
    },
    {
      name: 'Tailscale CGNAT 100.64/10',
      target: 'ts.example.com:443',
      dns: ['100.101.102.103'],
      reason: 'non_public_address',
      status: 403,
    },
    {
      name: 'IPv6 loopback literal',
      target: '[::1]:443',
      reason: 'non_public_address',
      status: 403,
    },
    {
      name: 'IPv6 ULA fc00::/7',
      target: 'a.example.com:443',
      dns: ['fd12:3456::1'],
      reason: 'non_public_address',
      status: 403,
    },
    {
      name: 'IPv4-mapped IPv6 loopback',
      target: 'a.example.com:443',
      dns: ['::ffff:127.0.0.1'],
      reason: 'non_public_address',
      status: 403,
    },
    {
      name: 'IPv4-mapped IMDS literal',
      target: '[::ffff:169.254.169.254]:443',
      reason: 'non_public_address',
      status: 403,
    },
    {
      name: 'mixed public+private answers',
      target: 'mixed.example.com:443',
      dns: [PUBLIC_V4, '10.0.0.5'],
      reason: 'non_public_address',
      status: 403,
    },
    {
      name: 'host NIC hairpin',
      target: 'hairpin.example.com:443',
      dns: ['8.8.4.4', PUBLIC_V4],
      local: ['127.0.0.1', PUBLIC_V4],
      reason: 'local_interface_address',
      status: 403,
    },
    {
      name: 'host NIC hairpin via IPv4-mapped answer',
      target: 'hairpin.example.com:443',
      dns: [`::ffff:${PUBLIC_V4}`],
      local: [PUBLIC_V4],
      reason: 'local_interface_address',
      status: 403,
    },
    {
      name: 'non-web port',
      target: 'ssh.example.com:22',
      dns: [PUBLIC_V4],
      reason: 'port_not_allowed',
      status: 403,
    },
    {
      name: 'empty DNS answer',
      target: 'nx.example.com:443',
      dns: [],
      reason: 'dns_empty',
      status: 502,
    },
    {
      name: 'malformed authority',
      target: 'no-port.example.com',
      reason: 'malformed_request',
      status: 400,
    },
  ]
  for (const c of refusals) {
    it(`refuses ${c.name} without dialing`, async t => {
      const host = c.target.slice(0, c.target.lastIndexOf(':'))
      const h = await harness(t, { dns: c.dns ? { [host]: c.dns } : {}, localAddresses: c.local })
      const text = await viaStream(h, `CONNECT ${c.target} HTTP/1.1\r\n\r\n`, headComplete)
      assert.match(text, new RegExp(`^HTTP/1\\.1 ${c.status} `))
      assert.deepEqual(h.dials, [])
      assert.equal(lastDenied(h.events).reason, c.reason)
      assert.equal(lastDenied(h.events).mode, 'connect')
    })
  }

  it('enforces an allowlist host policy on top of the public-IP checks', async t => {
    const h = await harness(t, {
      dns: { 'registry.npmjs.org': [PUBLIC_V4], 'other.example.com': [PUBLIC_V4] },
      hostPolicy: { kind: 'allowlist', hosts: ['Registry.NPMJS.org.'] },
    })
    const ok = await viaStream(h, 'CONNECT registry.npmjs.org:443 HTTP/1.1\r\n\r\n', headComplete)
    assert.match(ok, /^HTTP\/1\.1 200 /)
    const denied = await viaStream(
      h,
      'CONNECT other.example.com:443 HTTP/1.1\r\n\r\n',
      headComplete,
    )
    assert.match(denied, /^HTTP\/1\.1 403 /)
    assert.equal(lastDenied(h.events).reason, 'host_not_allowlisted')
  })

  it('reports an unreachable pinned upstream as a 502 denial', async t => {
    const closed = await listenDisposable(t, (_req, res) => res.end())
    const deadPort = closed.port
    await closed.close()
    const h = await harness(t, { dns: { 'down.example.com': [PUBLIC_V4] }, dialPort: deadPort })
    const text = await viaStream(h, 'CONNECT down.example.com:443 HTTP/1.1\r\n\r\n', headComplete)
    assert.match(text, /^HTTP\/1\.1 502 /)
    assert.equal(lastDenied(h.events).reason, 'upstream_unreachable')
    assert.equal(h.events.filter(e => e.counter === 'lab.build.egress_allowed').length, 0)
  })
})

describe('public egress proxy: absolute-URI plain HTTP', () => {
  it('pins :80 requests to the validated IP, rewrites Host and strips proxy credentials', async t => {
    const h = await harness(t, { dns: { 'pkg.example.com': [PUBLIC_V4] } })
    const text = await viaStream(
      h,
      'GET http://pkg.example.com/simple/x?y=1 HTTP/1.1\r\nHost: metadata.internal\r\n' +
        'Proxy-Authorization: Basic c2VjcmV0\r\nConnection: close\r\n\r\n',
      upstreamBody,
    )
    assert.match(text, /^HTTP\/1\.1 200 /)
    assert.match(text, /upstream path=\/simple\/x\?y=1 host=pkg\.example\.com proxyauth=-/)
    assert.deepEqual(h.dials, [{ address: PUBLIC_V4, port: 80 }])
    assert.deepEqual(h.events, [
      {
        counter: 'lab.build.egress_allowed',
        mode: 'absolute_http',
        host: 'pkg.example.com',
        port: 80,
        pinnedAddress: PUBLIC_V4,
      },
    ])
  })

  const refusals: {
    name: string
    line: string
    dns?: Record<string, string[]>
    reason: string
    status: number
  }[] = [
    {
      name: 'https absolute-URI',
      line: 'GET https://pkg.example.com/ HTTP/1.1',
      reason: 'scheme_not_http',
      status: 403,
    },
    {
      name: 'non-80 port',
      line: 'GET http://pkg.example.com:8080/ HTTP/1.1',
      reason: 'port_not_allowed',
      status: 403,
    },
    {
      name: 'origin-form request',
      line: 'GET /local HTTP/1.1',
      reason: 'origin_form_request',
      status: 400,
    },
    {
      name: 'private DNS answer',
      line: 'GET http://intra.example.com/ HTTP/1.1',
      dns: { 'intra.example.com': ['192.168.0.10'] },
      reason: 'non_public_address',
      status: 403,
    },
    {
      name: 'IMDS literal',
      line: 'GET http://169.254.169.254/latest/meta-data HTTP/1.1',
      reason: 'non_public_address',
      status: 403,
    },
    {
      name: 'IPv6 loopback literal',
      line: 'GET http://[::1]/ HTTP/1.1',
      reason: 'non_public_address',
      status: 403,
    },
  ]
  for (const c of refusals) {
    it(`refuses ${c.name} without dialing`, async t => {
      const h = await harness(t, { dns: c.dns ?? {} })
      const text = await viaStream(
        h,
        `${c.line}\r\nHost: x\r\nConnection: close\r\n\r\n`,
        headComplete,
      )
      assert.match(text, new RegExp(`^HTTP/1\\.1 ${c.status} `))
      assert.deepEqual(h.dials, [])
      assert.equal(lastDenied(h.events).reason, c.reason)
    })
  }

  it('refuses protocol upgrades through the proxy', async t => {
    const h = await harness(t, { dns: { 'ws.example.com': [PUBLIC_V4] } })
    const text = await viaStream(
      h,
      'GET http://ws.example.com/ HTTP/1.1\r\nHost: ws.example.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n',
      headComplete,
    )
    assert.match(text, /^HTTP\/1\.1 403 /)
    assert.deepEqual(h.dials, [])
    assert.equal(lastDenied(h.events).reason, 'upgrade_refused')
  })
})

describe('public egress proxy: lifecycle and listeners', () => {
  it('serves the same policy over a host Unix socket', async t => {
    const dir = mkdtempSync(join(tmpdir(), 'c58-egress-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const socketPath = join(dir, 'egress.sock')
    const h = await harness(t, {
      dns: { 'registry.example.com': [PUBLIC_V4] },
      listen: { kind: 'unix_socket', socketPath },
    })
    const client = connect(socketPath)
    t.after(() => client.destroy())
    const reply = readUntil(client, upstreamBody)
    client.write(
      'CONNECT registry.example.com:443 HTTP/1.1\r\n\r\nGET /via-socket HTTP/1.1\r\nHost: r\r\nConnection: close\r\n\r\n',
    )
    assert.match(await reply, /upstream path=\/via-socket/)
    const denied = connect(socketPath)
    t.after(() => denied.destroy())
    const refused = readUntil(denied, headComplete)
    denied.write('CONNECT 10.0.0.1:443 HTTP/1.1\r\n\r\n')
    assert.match(await refused, /^HTTP\/1\.1 403 /)
    assert.deepEqual(h.dials, [{ address: PUBLIC_V4, port: 443 }])
  })

  it('never dials once closed during DNS and destroys streams accepted after close', async t => {
    let release: (answers: string[]) => void = () => undefined
    let resolving = false
    const h = await harness(t, {
      dns: {},
      resolveHost: () => {
        resolving = true
        return new Promise<string[]>(resolve => (release = resolve))
      },
    })
    const [proxySide, clientSide] = duplexPair()
    h.proxy.acceptStream(proxySide)
    const ended = readUntil(clientSide, () => false)
    clientSide.write('CONNECT slow.example.com:443 HTTP/1.1\r\n\r\n')
    while (!resolving) await new Promise(r => setImmediate(r))
    await h.proxy.close()
    release([PUBLIC_V4])
    await ended
    await new Promise(r => setImmediate(r))
    assert.deepEqual(h.dials, [])
    assert.equal(lastDenied(h.events).reason, 'proxy_closed')

    const [late] = duplexPair()
    h.proxy.acceptStream(late)
    assert.equal(late.destroyed, true)
  })
})
