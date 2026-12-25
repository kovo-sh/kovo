/**
 * Fork-bound loopback proxy over real sockets: each lab fork's proxy serves only that fork, for the life of the proxy;
 * CONNECT is judged at the port it dials and an idle tunnel outlives the dial timeout; one redirect step follows
 * RFC 9110 §15.4 / WHATWG Fetch.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer, request, type IncomingHttpHeaders } from 'node:http'
import { connect, createServer as createTcpServer } from 'node:net'
import type { AddressInfo, Server, Socket } from 'node:net'
import { describe, test, type TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import {
  createLoopbackProxy,
  egressFetch,
  type EgressPolicy,
  type LoopbackProxyPolicy,
} from '../src/server/boundary/egress/gateway.ts'
import type { EgressLoopbackProxy } from '../src/server/boundary/egress/gateway-types.ts'
import { nextRedirectHop } from '../src/server/boundary/egress/redirect-transition.ts'
import {
  forkDialContextOf,
  forkVirtualUpstreamsOf,
  parseConnectAuthority,
} from '../src/server/boundary/egress/wire-target.ts'
import { admitAnyForward } from './helpers/admit-any-forward.ts'

type Denial = Parameters<NonNullable<EgressPolicy['onDenied']>>[0]
interface Seen {
  readonly line: string
  readonly headers: IncomingHttpHeaders
  readonly body: string
}

async function listen(t: TestContext, server: Server): Promise<number> {
  const sockets = new Set<Socket>()
  server.on('connection', (s: Socket) => {
    sockets.add(s)
    s.on('close', () => sockets.delete(s))
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => {
    for (const s of sockets) s.destroy()
    server.close()
  })
  return (server.address() as AddressInfo).port
}

/** One copy of an app: answers its own name, or `redirect` when the path has one. */
async function startCopy(
  t: TestContext,
  name: string,
  redirect: Readonly<Record<string, { status: number; location: string }>> = {},
): Promise<{ origin: string; port: number; seen: Seen[] }> {
  const seen: Seen[] = []
  const server = createServer(async (req, res) => {
    let body = ''
    for await (const chunk of req) body += String(chunk)
    seen.push({ line: `${req.method} ${req.url}`, headers: req.headers, body })
    const to = redirect[req.url ?? '']
    if (to) res.writeHead(to.status, { location: to.location }).end()
    else res.end(name)
  })
  const port = await listen(t, server)
  return { origin: `http://127.0.0.1:${port}`, port, seen }
}

async function openProxy(
  t: TestContext,
  policy: Partial<LoopbackProxyPolicy>,
): Promise<{ proxy: EgressLoopbackProxy; denied: Denial[] }> {
  const denied: Denial[] = []
  const proxy = await createLoopbackProxy({
    admitForward: admitAnyForward,
    onDenied: event => denied.push(event),
    ...policy,
  })
  t.after(() => proxy.close())
  return { proxy, denied }
}

function routesOf(forkId: string, loopbackOrigin: string, canonicalOrigin: string) {
  const fork = forkDialContextOf({ forkId, loopbackOrigin, canonicalOrigin })
  assert.ok(fork)
  return forkVirtualUpstreamsOf(fork)
}

async function get(
  proxy: EgressLoopbackProxy,
  url: string,
  authorization = proxy.authorizationHeader,
): Promise<{ status: number; body: string; code: string | undefined }> {
  const req = request({
    host: '127.0.0.1',
    port: proxy.port,
    path: url,
    headers: { host: new URL(url).host, 'proxy-authorization': authorization },
    agent: false,
  }).end()
  const [res] = await once(req, 'response')
  let body = ''
  for await (const chunk of res) body += String(chunk)
  return { status: res.statusCode, body, code: res.headers['x-kovo-egress-denied'] }
}

async function tunnel(
  proxy: EgressLoopbackProxy,
  authority: string,
  extraHeaders = '',
): Promise<{ socket: Socket; head: string }> {
  const socket = connect({ host: '127.0.0.1', port: proxy.port })
  socket.on('error', () => undefined)
  socket.write(
    `CONNECT ${authority} HTTP/1.1\r\n${extraHeaders}Host: ${authority}\r\n` +
      `Proxy-Authorization: ${proxy.authorizationHeader}\r\n\r\n`,
  )
  const [head] = await once(socket, 'data')
  return { socket, head: String(head) }
}

/** A policy that would dial anything on loopback, so only the fork's routes can refuse. */
const OPEN = { allowLocalLab: true, allowHttp: true, allowOrigin: () => true } as const

describe('fork-bound loopback proxy', () => {
  test('two forks of one canonical origin are served apart, and the live target gets nothing', async t => {
    const live = await startCopy(t, 'live')
    const forks = await Promise.all([startCopy(t, 'fork-1'), startCopy(t, 'fork-2')])
    const proxies = await Promise.all(
      forks.map((f, i) =>
        openProxy(t, {
          ...OPEN,
          virtualUpstreams: routesOf(`fork-${i + 1}`, f.origin, live.origin),
        }),
      ),
    )
    const answers = await Promise.all(proxies.map(p => get(p.proxy, `${live.origin}/a?b=1`)))
    assert.deepEqual(
      answers.map(a => a.body),
      ['fork-1', 'fork-2'],
    )
    for (const f of forks) {
      assert.deepEqual(
        f.seen.map(s => s.line),
        ['GET /a?b=1'],
      )
      assert.equal(f.seen[0]!.headers.host, new URL(live.origin).host, 'canonical Host is kept')
      assert.equal(f.seen[0]!.headers['proxy-authorization'], undefined)
    }
    assert.equal(live.seen.length, 0)
  })

  test('every other destination is refused under an otherwise open policy; an unbound proxy dials it', async t => {
    const [live, fork, other] = await Promise.all([
      startCopy(t, 'live'),
      startCopy(t, 'fork'),
      startCopy(t, 'other'),
    ])
    const { proxy, denied } = await openProxy(t, {
      ...OPEN,
      virtualUpstreams: routesOf('fork-1', fork.origin, live.origin),
    })
    // A sibling port of the canonical host, the forwarder's own address, and two other names.
    const refusals = [
      [other.origin, 'virtual_upstream_port_mismatch'],
      [fork.origin, 'virtual_upstream_port_mismatch'],
      [`http://localhost:${other.port}`, 'fork_origin_not_served'],
      ['http://app-b.test', 'fork_origin_not_served'],
    ] as const
    for (const [origin, code] of refusals) {
      const answer = await get(proxy, `${origin}/`)
      assert.deepEqual([answer.status, answer.code], [403, code], origin)
    }
    const refused = await tunnel(proxy, `localhost:${other.port}`)
    assert.match(refused.head, /^HTTP\/1\.1 403 [^]*fork_origin_not_served/)
    // The forwarder speaks plain HTTP: no tunnel reaches the fork, and none falls through to the live target.
    const own = await tunnel(proxy, `127.0.0.1:${live.port}`)
    assert.match(own.head, /^HTTP\/1\.1 403 /)
    assert.equal(denied.length, 6)
    assert.deepEqual([live.seen, fork.seen, other.seen], [[], [], []])

    const unbound = await openProxy(t, OPEN)
    assert.equal((await get(unbound.proxy, `${other.origin}/`)).body, 'other')
  })

  test('context bindings inherit the fork, and no patch or binding can leave it', async t => {
    const [live, fork] = await Promise.all([startCopy(t, 'live'), startCopy(t, 'fork')])
    const routes = routesOf('fork-1', fork.origin, live.origin)
    const { proxy } = await openProxy(t, { ...OPEN, virtualUpstreams: routes })
    const open = { ...OPEN, admitForward: admitAnyForward }
    const binding = proxy.registerContextPolicy(open)
    const read = async () => (await get(proxy, `${live.origin}/`, binding.authorizationHeader)).body
    assert.equal(await read(), 'fork')
    binding.updatePolicy({ virtualUpstreams: undefined, timeoutMs: 5_000 })
    assert.equal(await read(), 'fork')
    proxy.updatePolicy({ virtualUpstreams: undefined })
    assert.equal((await get(proxy, `${live.origin}/`)).body, 'fork')
    const elsewhere = { virtualUpstreams: new Map() }
    assert.throws(() => proxy.updatePolicy(elsewhere), /confined to lab fork fork-1/)
    assert.throws(() => binding.updatePolicy(elsewhere), /confined to lab fork fork-1/)
    assert.throws(() => proxy.registerContextPolicy({ ...open, ...elsewhere }), /confined/)
    assert.equal(live.seen.length, 0)
  })

  test('only a literal loopback forwarder with a port is a fork dial', () => {
    const canonicalOrigin = 'http://app-a.test'
    const of = (loopbackOrigin: string) =>
      forkDialContextOf({ forkId: 'f', loopbackOrigin, canonicalOrigin })
    assert.equal(of('http://127.0.0.1:4100')?.physicalPort, 4100)
    for (const bad of [
      'http://127.0.0.1',
      'https://127.0.0.1:4100',
      'http://localhost:4100',
      'http://10.0.0.1:4100',
      'nope',
    ])
      assert.equal(of(bad), null, bad)
  })
})

describe('CONNECT through the loopback proxy', () => {
  test('an idle open tunnel outlives timeoutMs, and a reserved header name does not break it', async t => {
    const accepted: Socket[] = []
    const port = await listen(
      t,
      createTcpServer(s => accepted.push(s)),
    )
    const { proxy } = await openProxy(t, {
      timeoutMs: 250,
      allowLocalLab: true,
      allowOrigin: origin => origin.startsWith('https:'),
    })
    const { socket, head } = await tunnel(proxy, `127.0.0.1:${port}`, '__proto__: x\r\n')
    t.after(() => socket.destroy())
    assert.match(head, /^HTTP\/1\.1 200 /)
    await delay(900)
    assert.equal(socket.destroyed, false)
    accepted[0]!.write('late')
    const [late] = await once(socket, 'data')
    assert.equal(String(late), 'late')
  })

  test('a plaintext grant covers only its own port: http://host (80) never admits a tunnel to 443', async t => {
    const dialed: string[] = []
    const { proxy } = await openProxy(t, {
      allowedOrigins: ['http://127.0.0.1'],
      allowConnectPort: () => true,
      onAllow: event => dialed.push(event.url),
    })
    const { head } = await tunnel(proxy, '127.0.0.1:443')
    assert.match(head, /^HTTP\/1\.1 403 /)
    assert.deepEqual(dialed, [])
    // TP twin: the granted port itself passes the policy (whether anything listens on 80 is the machine's business).
    await tunnel(proxy, '127.0.0.1:80')
    assert.deepEqual(dialed, ['http://127.0.0.1/'])
  })

  test('an authority names one port under both schemes', () => {
    const origins = (raw: string) => {
      const target = parseConnectAuthority(raw)
      return target && [target.secureOrigin, target.plaintextOrigin]
    }
    assert.deepEqual(origins('a.test:443'), ['https://a.test', 'http://a.test:443'])
    assert.deepEqual(origins('a.test:80'), ['https://a.test:80', 'http://a.test'])
    assert.deepEqual(origins('[::1]:8443'), ['https://[::1]:8443', 'http://[::1]:8443'])
    for (const bad of ['a.test', 'a.test:0', 'a.test:65536', '[::1]', 'u@a.test:1', 'a<b:1'])
      assert.equal(origins(bad), null, bad)
  })
})

describe('redirect transition', () => {
  const from = {
    url: new URL('http://a.test/x#top'),
    headers: {
      Host: 'a.test',
      Authorization: 'Bearer t',
      'Content-Type': 'text/plain',
      'Content-Encoding': 'gzip',
      'X-Trace': '1',
    },
  }
  const step = (status: number, method: string, location: string | null = '/y') =>
    nextRedirectHop({ ...from, status, method, location })

  test('rewrites the method exactly where Fetch does', () => {
    const rows: [number, string, string][] = [
      [301, 'POST', 'GET'],
      [302, 'POST', 'GET'],
      [301, 'PUT', 'PUT'],
      [302, 'DELETE', 'DELETE'],
      [303, 'POST', 'GET'],
      [303, 'PUT', 'GET'],
      [303, 'HEAD', 'HEAD'],
      [302, 'HEAD', 'HEAD'],
      [307, 'POST', 'POST'],
      [308, 'PATCH', 'PATCH'],
    ]
    for (const [status, method, expected] of rows) {
      const next = step(status, method)
      assert.ok(next.kind === 'follow')
      assert.equal(next.method, expected, `${status} ${method}`)
      const dropped = method !== expected
      assert.equal(next.body, dropped ? 'drop' : 'resend')
      assert.equal('Content-Type' in next.headers, !dropped)
      assert.equal('Content-Encoding' in next.headers, !dropped)
      assert.equal('Host' in next.headers, false)
    }
  })

  test('keeps credentials same-origin only, inherits the fragment, and tells final from malformed', () => {
    const same = step(302, 'GET')
    assert.ok(same.kind === 'follow')
    assert.equal(same.url.href, 'http://a.test/y#top')
    assert.equal(same.headers.Authorization, 'Bearer t')
    const cross = step(302, 'GET', 'http://a.test:81/#own')
    assert.ok(cross.kind === 'follow')
    assert.equal(cross.url.hash, '#own')
    assert.deepEqual(Object.keys(cross.headers), ['Content-Type', 'Content-Encoding', 'X-Trace'])
    assert.equal(step(302, 'GET', null).kind, 'final')
    assert.equal(step(304, 'GET').kind, 'final')
    assert.equal(step(302, 'GET', 'http://[').kind, 'malformed_location')
  })

  test('egressFetch follows it on the wire, and still refuses a redirect to a metadata address', async t => {
    const app = await startCopy(t, 'app', {
      '/see-other': { status: 303, location: '/done' },
      '/repeat': { status: 307, location: '/done' },
      '/metadata': { status: 302, location: 'http://169.254.169.254/latest' },
    })
    const policy = { allowLocalLab: true, followRedirects: true }
    const send = (path: string, method: string, body?: string) =>
      egressFetch(`${app.origin}${path}`, { method, ...(body ? { body } : {}) }, policy)
    await send('/see-other', 'HEAD')
    await send('/see-other', 'PUT', 'p')
    await send('/repeat', 'POST', 'q')
    assert.deepEqual(
      app.seen.filter(s => s.line.endsWith('/done')).map(s => [s.line, s.body]),
      [
        ['HEAD /done', ''],
        ['GET /done', ''],
        ['POST /done', 'q'],
      ],
    )
    await assert.rejects(send('/metadata', 'GET'), { code: 'metadata_blocked' })
  })
})
