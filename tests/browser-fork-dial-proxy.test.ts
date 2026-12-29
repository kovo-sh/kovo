/**
 * G1: a loopback proxy whose `targetDial` is a lab fork sends every hop of the target, `ws://` sockets included, to that
 * fork alone, over real sockets. The hop keeps its canonical URL and `Host` and passes every check a live hop passes;
 * the live target sees no connection at all, and an unbound proxy beside it still reaches the live target.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { once } from 'node:events'
import { createServer, request } from 'node:http'
import { connect, type AddressInfo, type Socket } from 'node:net'
import { describe, test, type TestContext } from 'node:test'
import {
  createLoopbackProxy,
  type EgressPolicy,
  type LoopbackProxyPolicy,
} from '../src/server/boundary/egress/gateway.ts'
import type {
  EgressLoopbackProxy,
  LoopbackForwardHop,
} from '../src/server/boundary/egress/gateway-types.ts'
import {
  CANONICAL_TARGET_DIAL,
  createLoopbackTargetDial,
  type LoopbackTargetDial,
} from '../src/server/core/ports/universe-dial.ts'
import { exactOriginProxyPolicy } from '../src/server/boundary/egress/wire-target.ts'

type Denial = Parameters<NonNullable<EgressPolicy['onDenied']>>[0]
const WS_KEY = 'dGhlIHNhbXBsZSBub25jZQ=='

/** One copy of the app: answers its name, and upgrades any socket with its name as the first server frame. */
async function startCopy(t: TestContext, name: string) {
  const seen: { line: string; host: string | undefined }[] = []
  let connections = 0
  const server = createServer((req, res) => {
    seen.push({ line: `${req.method} ${req.url}`, host: req.headers.host })
    req.resume()
    res.end(name)
  })
  server.on('connection', () => (connections += 1))
  server.on('upgrade', (req, socket) => {
    seen.push({ line: `UPGRADE ${req.url}`, host: req.headers.host })
    t.after(() => socket.destroy())
    const accept = createHash('sha1')
      .update(`${req.headers['sec-websocket-key']}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`)
      .digest('base64')
    socket.write(
      'HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n' +
        `Sec-WebSocket-Accept: ${accept}\r\n\r\n`,
    )
    socket.write(Buffer.concat([Buffer.from([0x81, name.length]), Buffer.from(name)]))
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => {
    server.closeAllConnections()
    server.close()
  })
  const { port } = server.address() as AddressInfo
  const origin = `http://127.0.0.1:${port}`
  return { name, origin, port, seen, connections: () => connections }
}

function forkDial(forkId: string, fork: string, live: string): LoopbackTargetDial {
  const dial = createLoopbackTargetDial({
    forkId,
    loopbackOrigin: fork,
    canonicalOrigin: live,
    s0Epoch: null,
    templateId: null,
  })
  assert.ok(dial)
  return dial
}

/** The production exact-origin policy of `live`, dialed at `targetDial`, with every judged hop and denial recorded. */
async function openProxy(
  t: TestContext,
  live: string,
  over: Partial<LoopbackProxyPolicy> & { readonly targetDial: LoopbackTargetDial },
  refuse: (hop: LoopbackForwardHop) => boolean = () => false,
) {
  const judged: string[] = []
  const denied: Denial[] = []
  const proxy = await createLoopbackProxy({
    ...exactOriginProxyPolicy(new URL(live), async hop => {
      judged.push(`${hop.kind} ${hop.kind === 'ws_c2s_frame' ? hop.upgradeUrl : hop.url}`)
      if (refuse(hop)) throw new Error('refused by the judge')
    }),
    onDenied: event => denied.push(event),
    ...over,
  })
  t.after(() => proxy.close())
  return { proxy, judged, denied }
}

async function get(proxy: EgressLoopbackProxy, url: string) {
  const headers = { host: new URL(url).host, 'proxy-authorization': proxy.authorizationHeader }
  const req = request({ host: proxy.host, port: proxy.port, path: url, headers, agent: false })
  const answered = once(req, 'response').then(
    ([res]) => res,
    () => null,
  )
  req.end()
  const res = await answered
  if (res === null) return 'severed'
  let body = ''
  for await (const chunk of res) body += String(chunk)
  return res.statusCode === 200 ? body : `${res.statusCode} ${res.headers['x-kovo-egress-denied']}`
}

/** `CONNECT authority`, then `first` once established: everything the client received until `until` or the end. */
async function throughTunnel(
  t: TestContext,
  proxy: EgressLoopbackProxy,
  authority: string,
  first: string | Buffer,
  until: string,
): Promise<string> {
  const socket: Socket = connect({ host: proxy.host, port: proxy.port })
  t.after(() => socket.destroy())
  socket.on('error', () => undefined)
  socket.write(
    `CONNECT ${authority} HTTP/1.1\r\nHost: ${authority}\r\n` +
      `Proxy-Authorization: ${proxy.authorizationHeader}\r\n\r\n`,
  )
  return await new Promise(resolve => {
    let got = ''
    socket.on('data', chunk => {
      const established = got === '' && String(chunk).startsWith('HTTP/1.1 200 ')
      got += chunk.toString('latin1')
      if (established) socket.write(first)
      if (got.includes(until)) resolve(got)
    })
    socket.on('close', () => resolve(got))
  })
}

const upgradeOf = (authority: string): string =>
  `GET /ws HTTP/1.1\r\nHost: ${authority}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n` +
  `Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: ${WS_KEY}\r\n\r\n`

describe('a loopback proxy that dials a lab fork', () => {
  test('requests and sockets of two forks reach their own fork; the live target gets no connection', async t => {
    const [live, one, two] = await Promise.all(
      ['live', 'fork-1', 'fork-2'].map(n => startCopy(t, n)),
    )
    assert.ok(live && one && two)
    const authority = `127.0.0.1:${live.port}`
    await Promise.all(
      [one, two].map(async fork => {
        const targetDial = forkDial(fork.name, fork.origin, live.origin)
        const { proxy, judged } = await openProxy(t, live.origin, { targetDial })
        assert.equal(await get(proxy, `${live.origin}/a?b=1`), fork.name)
        const got = await throughTunnel(t, proxy, authority, upgradeOf(authority), fork.name)
        assert.match(got, /101 Switching Protocols/)
        assert.ok(got.endsWith(fork.name))
        // The judge and the fork both see the canonical target, never the forwarder.
        assert.deepEqual(judged, [`request ${live.origin}/a?b=1`, `ws_upgrade ${live.origin}/ws`])
        assert.deepEqual(fork.seen, [
          { line: 'GET /a?b=1', host: authority },
          { line: 'UPGRADE /ws', host: authority },
        ])
      }),
    )
    assert.equal(live.connections(), 0)

    // TP twin: the same policy on the canonical dial reaches the live target both ways, and no fork.
    const canonical = await openProxy(t, live.origin, { targetDial: CANONICAL_TARGET_DIAL })
    assert.equal(await get(canonical.proxy, `${live.origin}/`), 'live')
    const got = await throughTunnel(t, canonical.proxy, authority, upgradeOf(authority), 'live')
    assert.ok(got.endsWith('live'))
    assert.deepEqual([one.seen.length, two.seen.length], [2, 2])
  })

  test('the judge refuses a fork hop as it does a live one, before the fork sees a byte', async t => {
    const [live, fork] = await Promise.all([startCopy(t, 'live'), startCopy(t, 'fork')])
    const targetDial = forkDial('f', fork.origin, live.origin)
    const { proxy, judged } = await openProxy(t, live.origin, { targetDial }, () => true)
    const authority = `127.0.0.1:${live.port}`
    assert.equal(await get(proxy, `${live.origin}/x`), 'severed')
    const got = await throughTunnel(t, proxy, authority, upgradeOf(authority), '101')
    assert.doesNotMatch(got, /101/)
    assert.equal(judged.length, 2)
    assert.deepEqual([live.connections(), fork.seen], [0, []])
  })

  test('the policy still judges the canonical URL: a fork dial grants nothing by itself', async t => {
    const [live, fork] = await Promise.all([startCopy(t, 'live'), startCopy(t, 'fork')])
    const targetDial = forkDial('f', fork.origin, live.origin)
    const { proxy } = await openProxy(t, live.origin, { targetDial, allowOrigin: () => false })
    const authority = `127.0.0.1:${live.port}`
    assert.match(await get(proxy, `${live.origin}/`), /^403 /)
    assert.match(
      await throughTunnel(t, proxy, authority, upgradeOf(authority), '101'),
      /^HTTP\/1\.1 403 /,
    )
    assert.deepEqual([live.connections(), fork.connections()], [0, 0])
  })

  test('the forwarder, loopback aliases and TLS are refused; a host-owned upstream is served', async t => {
    const [live, fork, other, host] = await Promise.all(
      ['live', 'fork', 'other', 'host'].map(n => startCopy(t, n)),
    )
    assert.ok(live && fork && other && host)
    const { proxy, denied } = await openProxy(t, live.origin, {
      targetDial: forkDial('f', fork.origin, live.origin),
      // Everything else the policy could refuse is open, so the dial alone decides.
      ...{ allowOrigin: () => true, allowLocalLabOrigin: () => true, allowConnectPort: () => true },
      virtualUpstreams: new Map([
        [
          'http://kovo-xs-a.invalid:80',
          { host: '127.0.0.1', port: host.port, allowConnect: false },
        ],
        // An entry on the served origin never shadows the fork.
        [
          `http://127.0.0.1:${live.port}`,
          { host: '127.0.0.1', port: other.port, allowConnect: false },
        ],
      ]),
    })
    assert.equal(await get(proxy, 'http://kovo-xs-a.invalid/'), 'host')
    assert.equal(await get(proxy, `${live.origin}/`), 'fork')
    const refusals = [
      [`127.0.0.1:${fork.port}`, 'fork_physical_origin_forbidden'],
      [`localhost:${live.port}`, 'fork_off_target_origin'],
      [`[::1]:${live.port}`, 'fork_off_target_origin'],
    ] as const
    for (const [authority, code] of refusals) {
      assert.equal(await get(proxy, `http://${authority}/`), `403 ${code}`)
      const tunnel = await throughTunnel(t, proxy, authority, upgradeOf(authority), '101')
      assert.match(tunnel, new RegExp(`^HTTP/1\\.1 403 [^]*${code}`))
    }
    assert.equal(denied.length, 2 * refusals.length)
    const served = fork.seen.length
    // A TLS record on the target's own tunnel: the forwarder never reads it.
    const hello = Buffer.from([0x16, 0x03, 0x01, 0x00, 0x05, 1, 2, 3, 4, 5, 13, 10, 13, 10])
    await throughTunnel(t, proxy, `127.0.0.1:${live.port}`, hello, 'never sent')
    assert.match(denied.at(-1)!.reason, /not one WebSocket upgrade/)
    assert.equal(fork.seen.length, served)
    assert.deepEqual([live.connections(), other.connections()], [0, 0])
  })
})

describe('createLoopbackTargetDial', () => {
  test('takes a loopback target and its own forwarder of the same scheme, and nothing else', () => {
    const good = {
      forkId: 'f',
      loopbackOrigin: 'http://127.0.0.1:4200',
      canonicalOrigin: 'http://127.0.0.1:4100',
      s0Epoch: null,
      templateId: null,
    }
    assert.deepEqual(createLoopbackTargetDial(good), {
      ...{ kind: 'fork_forwarder', forkId: 'f', canonicalOrigin: good.canonicalOrigin },
      ...{ forwarderOrigin: good.loopbackOrigin, scheme: 'http' },
      ...{ physicalHost: '127.0.0.1', physicalPort: 4200 },
    })
    const v6 = { ...good, canonicalOrigin: 'http://[::1]:4100' }
    assert.ok(createLoopbackTargetDial(v6))
    // Each fork as the lab router publishes it: its target's scheme and host name, on the address it is bound on.
    for (const scheme of ['http', 'https'])
      for (const [host, bind] of [
        ['127.0.0.1', '127.0.0.1'],
        ['localhost', '127.0.0.1'],
        ['[::1]', '::1'],
      ]) {
        const [loopbackOrigin, canonicalOrigin] = [4200, 4100].map(p => `${scheme}://${host}:${p}`)
        const dial = createLoopbackTargetDial({
          ...{
            forkId: 'f',
            loopbackOrigin: loopbackOrigin!,
            canonicalOrigin: canonicalOrigin!,
            s0Epoch: null,
            templateId: null,
          },
        })
        assert.equal(dial?.forwarderOrigin, loopbackOrigin)
        assert.deepEqual([dial?.physicalHost, dial?.physicalPort], [bind, 4200])
      }
    // A target on its scheme's default port has an origin without one; its forwarder still names its own.
    const unsaidPort = createLoopbackTargetDial({ ...good, canonicalOrigin: 'http://127.0.0.1' })
    assert.deepEqual(
      [unsaidPort?.canonicalOrigin, unsaidPort?.physicalPort],
      ['http://127.0.0.1', 4200],
    )
    for (const bad of [
      { forkId: ' ' },
      { loopbackOrigin: good.canonicalOrigin },
      { loopbackOrigin: 'http://127.0.0.1' },
      { loopbackOrigin: 'https://127.0.0.1:4200' },
      { loopbackOrigin: 'http://localhost:4200' },
      { loopbackOrigin: 'http://10.0.0.1:4200' },
      { loopbackOrigin: 'nope' },
      { canonicalOrigin: 'https://127.0.0.1:4100' },
      { canonicalOrigin: 'http://localhost:4200' },
      { canonicalOrigin: 'http://app-a.test:4100' },
    ])
      assert.equal(createLoopbackTargetDial({ ...good, ...bad }), null, JSON.stringify(bad))
  })
})
