/**
 * Sealed egress of the gateway and the scoped browser over real loopback servers, a real proxy and a real Chromium: what
 * a page, an iframe, a Dedicated Worker or another site's page sends on a WebSocket is judged before the target sees it.
 * "0 live bytes" is always read off the target server, never off the judge.
 */
import type { AuthBrowserContext } from '../../src/server/boundary/auth/auth-browser-driver.ts'
import assert from 'node:assert/strict'
import { RUN_SESSION_CALLER } from '../../src/server/core/ports/kovo-scan-runtime-http.ts'
import { createHash, randomBytes, X509Certificate } from 'node:crypto'
import { once } from 'node:events'
import { createServer } from 'node:http'
import { createServer as createTlsServer } from 'node:https'
import { connect, type AddressInfo, type Socket } from 'node:net'
import { duplexPair, type Duplex } from 'node:stream'
import { describe, test, type TestContext } from 'node:test'
import {
  buildPlaywrightChromiumLaunchOptions,
  loadPlaywrightChromium,
  newHardenedBrowserContext,
} from '../../src/server/boundary/browser/launch.ts'
import type {
  BrowserInteractiveAction,
  PlaywrightBrowserLike,
} from '../../src/server/boundary/browser/scoped-browser-types.ts'
import { ScopedBrowser } from '../../src/server/boundary/browser/scoped-browser.ts'
import {
  admitVisitHop,
  type BrowserRequestGuard,
  type BrowserWireGuardEvent,
} from '../../src/server/boundary/browser/wire-tap-request-guard.ts'
import { WsConnectPermits } from '../../src/server/boundary/browser/ws-connect-permits.ts'
import { CANONICAL_TARGET_DIAL } from '../../src/server/core/ports/universe-dial.ts'
import { createCrossSiteLoopbackProxy } from '../../src/server/boundary/browser/cross-site-proxy.ts'
import { noLabTarget } from '../helpers/admit-any-forward.ts'
import { openExactOriginProxy } from '../helpers/exact-origin-proxy.ts'
import { defaultEgressBoundary } from '../../src/server/boundary/egress/spi.ts'
import type { EgressLoopbackProxy } from '../../src/server/boundary/egress/gateway-types.ts'
import type { BrowserContext } from 'playwright-core'
import { installFormContextEgressGuards } from '../../src/server/boundary/auth/persona-auth-browser.ts'
import type { PersonaAuthStrategyDeps } from '../../src/server/boundary/auth/persona-auth-types.ts'
import type { ResolvedPersona } from '../../src/server/boundary/custody/vault.ts'
import {
  BrokerDenied,
  RequestBroker,
  type Grant,
} from '../../src/server/boundary/transport/broker.ts'
import { Execution } from '../../src/server/execution.ts'
import { LabRunner } from '../../src/server/lab-runner.ts'
import { sealGrantEgress, sealRunEgress } from '../../src/server/orchestration/run-egress-seal.ts'
import { authProxy, formPolicy } from '../helpers/auth-origin-policy-helpers.ts'
import { forkableAtS0, remoteForkUniverse } from '../helpers/forkable-at-s0.ts'
import { openLiveTestSession } from '../helpers/live-run-graph.ts'
import { withEnv } from '../helpers/with-env.ts'
import { makeStore, setupApprovedRun } from '../v4-tier-helpers.ts'
import { STATE_CHANGE_APPROVED } from '../../src/server/boundary/transport/request-admission.ts'
import { isReplaySafeReadMethod } from '../../src/server/core/http/method-semantics.ts'
import {
  assuredSubprotocolOf,
  isProvenReadOnlyClientMessage,
  selectedSubprotocolOf,
} from '../../src/server/protocol/ws-client-message-proof.ts'
import {
  relayConnectedTunnel,
  tunnelCargoOf,
  type TunnelCargoKind,
} from '../../src/server/boundary/egress/connect-tunnel-cargo.ts'
import {
  CANONICAL_LOGIN,
  roundSessionBrokerHandle,
} from '../../src/server/broker-session-isolation.ts'
import { gate6ProveRetestDeps } from '../../src/server/remediation/patch-workflow-gate6-prove.ts'
import type { PersistedProveArtifact } from '../../src/server/verify/coding-prove/prove-artifact.ts'
import { acceptWsUpgrade, onWsText, wsFrame } from '../helpers/quirk-kit/quirks-wire.ts'
import { trustedLoopbackCert } from '../helpers/loopback-tls-cert.ts'
import {
  GRAPHQL_PATH,
  GRAPHQL_SUBPROTOCOL,
  GRAPHQL_SUBSCRIPTION,
  HMR_PATH,
  LIVEVIEW_JOIN,
  LIVEVIEW_PATH,
  liveViewSubmit,
  startHmrApp,
  startLiveApp,
  startWorkerSocketApp,
  type LabScheme,
} from '../helpers/sealed-egress-lab.ts'
import { SealedRunBroker } from '../helpers/sealed-run-broker.ts'
import { placeRun } from '../helpers/place-run.ts'
import { SOURCE_REPO_DIR } from '../helpers/source-repo.ts'

const HTTP: LabScheme = { kind: 'http' }
const SUBMIT = liveViewSubmit('Renamed')
const LIVEVIEW_V2 = `${LIVEVIEW_PATH}?vsn=2.0.0`

/** The seal of a target that can fork, as a page guard: `refused` is what voids the round. */
function forkableSeal() {
  const refused: string[] = []
  const judge = async (what: string, admitted: boolean): Promise<void> => {
    if (admitted) return
    refused.push(what)
    throw new Error(`refused ${what}`)
  }
  const guard: BrowserRequestGuard = {
    kind: 'admitted',
    admit: ({ method, url }) =>
      judge(`${method} ${new URL(url).pathname}`, isReplaySafeReadMethod(method)),
    admitTunnel: url => judge(`tunnel ${url.host}`, false),
    admitClientMessage: message =>
      judge(`message ${message.payload}`, isProvenReadOnlyClientMessage(message)),
  }
  return { guard, refused }
}

const seal = (guard: BrowserRequestGuard) => {
  const permits = new WsConnectPermits()
  return {
    permits,
    admit: (hop: Parameters<typeof admitVisitHop>[2]) => admitVisitHop(guard, permits, hop),
  }
}

// ---- a raw client, so a hostile byte sequence no browser would send is covered too ---------------

interface FrameShape {
  readonly fin?: boolean
  readonly rsv?: number
  readonly masked?: boolean
}

function clientFrame(opcode: number, text: string, shape: FrameShape = {}): Buffer {
  const { fin = true, rsv = 0, masked = true } = shape
  const payload = Buffer.from(text)
  const mask = randomBytes(4)
  const length =
    payload.length < 126 ? [payload.length] : [126, payload.length >> 8, payload.length & 0xff]
  length[0]! |= masked ? 0x80 : 0
  const head = Buffer.from([(fin ? 0x80 : 0) | rsv | opcode, ...length])
  if (!masked) return Buffer.concat([head, payload])
  return Buffer.concat([head, mask, payload.map((byte, i) => byte ^ mask[i % 4]!)])
}

const upgradeRequest = (authority: string, path: string, ...lines: string[]): string =>
  [
    `GET ${path} HTTP/1.1`,
    `Host: ${authority}`,
    'Connection: Upgrade',
    'Upgrade: websocket',
    'Sec-WebSocket-Version: 13',
    `Sec-WebSocket-Key: ${randomBytes(16).toString('base64')}`,
    ...lines,
    '\r\n',
  ].join('\r\n')

async function rawTunnel(t: TestContext, proxy: EgressLoopbackProxy, authority: string) {
  const socket: Socket = connect(proxy.port, '127.0.0.1')
  t.after(() => socket.destroy())
  let seen = ''
  socket.on('data', chunk => (seen += chunk.toString('latin1')))
  socket.on('error', () => undefined) // a severed tunnel may reset
  const closed = once(socket, 'close')
  const until = async (text: string): Promise<void> => {
    while (!seen.includes(text))
      await Promise.race([once(socket, 'data'), closed.then(() => assert.fail(seen))])
  }
  socket.write(
    `CONNECT ${authority} HTTP/1.1\r\nHost: ${authority}\r\n` +
      `Proxy-Authorization: ${proxy.authorizationHeader}\r\n\r\n`,
  )
  return { socket, closed, until, seen: () => seen }
}

async function gatedLiveApp(t: TestContext) {
  const app = await startLiveApp(t, HTTP)
  const { guard, refused } = forkableSeal()
  const proxy = await openExactOriginProxy(new URL(app.origin), seal(guard).admit)
  t.after(() => proxy.close())
  const authority = new URL(app.origin).host
  const openAt = async (path: string, ...lines: string[]) => {
    const tunnel = await rawTunnel(t, proxy, authority)
    await tunnel.until('200 Connection Established')
    tunnel.socket.write(
      upgradeRequest(authority, path, `Cookie: ${app.users.bob.cookie}`, ...lines),
    )
    await tunnel.until('101 ')
    return tunnel
  }
  const open = (...lines: string[]) => openAt(LIVEVIEW_V2, ...lines)
  return { app, refused, proxy, authority, open, openAt }
}

describe('client message proof', () => {
  const socketOf = (path: string, negotiatedSubprotocol: string | null) => ({
    upgradeUrl: new URL(path, 'http://app-b.test'),
    negotiatedSubprotocol,
  })
  const GENERIC = socketOf('/socket', null)
  const PHOENIX = socketOf('/live/websocket?vsn=2.0.0', null)
  const GRAPHQL = socketOf('/graphql', GRAPHQL_SUBPROTOCOL)
  const LEGACY_GRAPHQL = socketOf('/graphql', 'graphql-ws')
  const proven = (value: unknown, socket: typeof GENERIC): boolean =>
    isProvenReadOnlyClientMessage({
      ...socket,
      opcode: 'text',
      payload: Buffer.from(typeof value === 'string' ? value : JSON.stringify(value)),
    })
  const operation = (query: string, rest: object = {}) => ({
    id: '1',
    type: 'subscribe',
    payload: { query, ...rest },
  })

  const phoenixReads = [
    LIVEVIEW_JOIN,
    ['4', '4', 'lv:phx-F1', 'phx_join', { url: 'http://app-b/', params: { _mounts: 0 } }],
    ['4', '9', 'lv:phx-F1', 'phx_leave', {}],
    [null, '5', 'phoenix', 'heartbeat', {}],
    ['1', '1', 'phoenix:live_reload', 'phx_join', {}],
  ]
  const graphqlReads = [
    { type: 'connection_init' },
    { type: 'connection_init', payload: { token: 'x' } },
    { type: 'complete', id: '1' },
    operation(GRAPHQL_SUBSCRIPTION),
    operation(GRAPHQL_SUBSCRIPTION, { extensions: {} }),
    operation('query A { me { id } } query B { me { id } }', { operationName: 'A' }),
  ]

  test('keepalive, LiveView mount and GraphQL reads are proven on the socket that speaks them', () => {
    for (const message of ['ping', { type: 'ping' }, { event: 'pong' }])
      for (const socket of [GENERIC, PHOENIX, GRAPHQL])
        assert.equal(proven(message, socket), true, JSON.stringify(message))
    for (const message of phoenixReads)
      assert.equal(proven(message, PHOENIX), true, JSON.stringify(message))
    for (const message of graphqlReads)
      for (const socket of [GRAPHQL, LEGACY_GRAPHQL])
        assert.equal(proven(message, socket), true, JSON.stringify(message))
  })

  test('the same message proves nothing on a socket that never said it speaks the protocol', () => {
    const stop = { type: 'stop', id: 'vm-7' }
    assert.equal(proven(stop, LEGACY_GRAPHQL), true)
    for (const message of [stop, ...graphqlReads])
      for (const socket of [GENERIC, PHOENIX, socketOf('/graphql', 'app.v1')])
        assert.equal(proven(message, socket), false, JSON.stringify(message))
    for (const message of phoenixReads)
      for (const socket of [
        GENERIC,
        GRAPHQL,
        socketOf('/live/websocket?vsn=1.0.0', null),
        socketOf('/live/websocket?vsn=2.0.0&vsn=1.0.0', null),
        socketOf('/live/websocket?vsn=2.0.0&vsn=2.0.0', null),
      ])
        assert.equal(proven(message, socket), false, JSON.stringify(message))
    assert.equal(proven({ type: 'connection_init', payload: 'promote' }, GRAPHQL), false)
  })

  test('a socket speaks the one subprotocol that was both offered and answered', () => {
    const offered = [GRAPHQL_SUBPROTOCOL, 'graphql-ws']
    const selected = { kind: 'selected', protocol: 'graphql-ws' }
    assert.deepEqual(selectedSubprotocolOf(offered, ['graphql-ws']), selected)
    assert.deepEqual(selectedSubprotocolOf(offered, []), { kind: 'none' })
    for (const answered of [['app.v1'], ['graphql-ws', GRAPHQL_SUBPROTOCOL]])
      assert.equal(selectedSubprotocolOf(offered, answered).kind, 'unoffered', String(answered))
    assert.equal(selectedSubprotocolOf([], ['graphql-ws']).kind, 'unoffered')
    assert.equal(assuredSubprotocolOf(offered), GRAPHQL_SUBPROTOCOL)
    assert.equal(assuredSubprotocolOf([]), null)
  })

  test('a message is never proven by naming no subject', () => {
    for (const message of [
      SUBMIT,
      '',
      'promote',
      '7',
      {},
      { op: 'promote' },
      { displayName: 'ping' },
      { type: 'ping', op: 'promote' },
      '{"type":"promote","type":"ping"}',
      [null, '1', 'room:7', 'phx_join', { role: 'admin' }],
      [null, '1', 'lv:1', 'promote', {}],
      [null, 'promote', 'lv:1', 'phx_join', {}],
      [null, '1', 'lv:1', 'phx_join', {}, 'extra'],
      [null, '1', 'lv:1', 'phx_leave', { value: 'x' }],
      operation('mutation { promote }'),
      operation('query A { me { id } } mutation B { promote }', { operationName: 'A' }),
      operation('query A { a } query B { b }'),
      operation('query {'),
      { id: '1', type: 'subscribe', payload: { extensions: { persistedQuery: { version: 1 } } } },
      operation(GRAPHQL_SUBSCRIPTION, { extensions: { persistedQuery: { sha256Hash: 'ab' } } }),
      operation(GRAPHQL_SUBSCRIPTION, { extensions: { persistedQuery: null } }),
      operation(GRAPHQL_SUBSCRIPTION, { extensions: 'persistedQuery' }),
      operation(GRAPHQL_SUBSCRIPTION, { extensions: { trace: true } }),
    ])
      for (const socket of [GENERIC, PHOENIX, GRAPHQL])
        assert.equal(proven(message, socket), false, JSON.stringify(message))
    const binary = { ...GENERIC, opcode: 'binary', payload: Buffer.from('ping') } as const
    assert.equal(isProvenReadOnlyClientMessage(binary), false)
  })
})

describe('plaintext tunnel gate', () => {
  test('a LiveView submit that names nobody never reaches the app; the join before it does', async t => {
    const { app, refused, open } = await gatedLiveApp(t)
    const tunnel = await open('Sec-WebSocket-Extensions: permessage-deflate')
    assert.doesNotMatch(tunnel.seen(), /sec-websocket-extensions/i)
    const join = clientFrame(1, LIVEVIEW_JOIN)
    const ping = clientFrame(9, 'hb')
    tunnel.socket.write(Buffer.concat([ping, join]))
    await tunnel.until('"status":"ok"')
    tunnel.socket.write(clientFrame(1, SUBMIT))
    await tunnel.closed
    assert.deepEqual(app.mutations, [])
    assert.deepEqual(app.upgrades[0]?.c2s, [LIVEVIEW_JOIN])
    assert.equal(app.upgrades[0]?.c2sBytes, join.length + ping.length)
    assert.deepEqual(refused, [`message ${SUBMIT}`])
  })

  test('a GraphQL or Phoenix message passes only where the handshake names its protocol', async t => {
    const { app, refused, openAt } = await gatedLiveApp(t)
    const bare = await openAt(LIVEVIEW_PATH)
    bare.socket.write(clientFrame(1, LIVEVIEW_JOIN))
    await bare.closed
    const stop = '{"type":"stop","id":"vm-7"}'
    const generic = await openAt(LIVEVIEW_V2, `Sec-WebSocket-Protocol: ${GRAPHQL_SUBPROTOCOL}`)
    generic.socket.write(clientFrame(1, stop)) // offered, and the server selected nothing
    await generic.closed
    assert.deepEqual(refused, [`message ${LIVEVIEW_JOIN}`, `message ${stop}`])
    assert.deepEqual(
      app.upgrades.map(u => u.c2sBytes),
      [0, 0],
    )
    const graphql = await openAt(GRAPHQL_PATH, `Sec-WebSocket-Protocol: ${GRAPHQL_SUBPROTOCOL}`)
    graphql.socket.write(clientFrame(1, '{"type":"connection_init"}'))
    await graphql.until('connection_ack')
    const payload = { query: GRAPHQL_SUBSCRIPTION }
    graphql.socket.write(clientFrame(1, JSON.stringify({ id: 'a', type: 'subscribe', payload })))
    await graphql.until('"ticks":1')
    assert.equal(refused.length, 2)
  })

  test('a ws:// tunnel stays gated when the https: twin is granted too; TLS bytes are judged as a tunnel', async t => {
    const app = await startLiveApp(t, HTTP)
    const { host: authority, origin } = new URL(app.origin)
    const { guard, refused } = forkableSeal()
    const twins = [origin, origin.replace('http:', 'https:')]
    for (const grant of [
      { allowLocalLab: true, allowOrigin: (o: string) => twins.includes(o) },
      { allowLoopbackOrigin: (o: string) => twins.includes(o) },
    ]) {
      const proxy = await defaultEgressBoundary.createLoopbackProxy({
        targetDial: CANONICAL_TARGET_DIAL,
        ...grant,
        labTargetOrigin: noLabTarget,
        allowConnectPort: () => true,
        admitForward: seal(guard).admit,
      })
      t.after(() => proxy.close())
      const tunnel = await rawTunnel(t, proxy, authority)
      await tunnel.until('200 Connection Established')
      const cookie = `Cookie: ${app.users.bob.cookie}`
      tunnel.socket.write(upgradeRequest(authority, LIVEVIEW_V2, cookie))
      await tunnel.until('101 ')
      tunnel.socket.write(clientFrame(1, LIVEVIEW_JOIN))
      await tunnel.until('"status":"ok"')
      tunnel.socket.write(clientFrame(1, SUBMIT))
      await tunnel.closed
      const tls = await rawTunnel(t, proxy, authority)
      await tls.until('200 Connection Established')
      tls.socket.write('\x16\x03\x01')
      await tls.closed
      assert.deepEqual(app.upgrades.at(-1)?.c2s, [LIVEVIEW_JOIN])
      assert.deepEqual(refused.splice(0), [`message ${SUBMIT}`, `tunnel ${authority}`])
    }
    assert.deepEqual(app.mutations, [])
  })

  test('fragments are judged as one message, around an interleaved control frame', async t => {
    const { app, refused, open } = await gatedLiveApp(t)
    const pieces = (text: string) => [
      clientFrame(1, text.slice(0, 9), { fin: false }),
      clientFrame(9, 'hb'),
      clientFrame(0, text.slice(9)),
    ]
    const tunnel = await open()
    // One byte at a time: no frame boundary ever lines up with a chunk.
    for (const byte of Buffer.concat(pieces(LIVEVIEW_JOIN)))
      tunnel.socket.write(Buffer.from([byte]))
    await tunnel.until('"status":"ok"')
    const before = app.upgrades[0]!.c2sBytes
    const [first, ping, last] = pieces(SUBMIT)
    tunnel.socket.write(Buffer.concat([first!, ping!, last!]))
    await tunnel.closed
    assert.deepEqual(app.mutations, [])
    assert.equal(app.upgrades[0]!.c2sBytes - before, ping!.length, 'no fragment of the submit left')
    assert.deepEqual(refused, [`message ${SUBMIT}`])
  })

  test('compressed, unmasked, reserved, oversized and out-of-order frames are refused unread', async t => {
    const { app, open } = await gatedLiveApp(t)
    const huge = Buffer.from([0x81, 0xff, 0, 0, 0, 1, 0, 0, 0, 0, 1, 2, 3, 4])
    for (const frame of [
      clientFrame(1, LIVEVIEW_JOIN, { rsv: 0x40 }),
      clientFrame(1, LIVEVIEW_JOIN, { masked: false }),
      clientFrame(3, LIVEVIEW_JOIN),
      clientFrame(0, LIVEVIEW_JOIN),
      clientFrame(9, 'hb', { fin: false }),
      huge,
    ]) {
      const tunnel = await open()
      tunnel.socket.write(frame)
      await tunnel.closed
      assert.equal(app.upgrades.at(-1)?.c2sBytes, 0)
    }
  })

  test('only one upgrade to the host the tunnel names leaves; a smuggled request does not', async t => {
    const received: string[] = []
    const target = createServer()
    target.on('connection', socket => socket.on('data', chunk => received.push(String(chunk))))
    target.listen(0, '127.0.0.1')
    await once(target, 'listening')
    t.after(() => (target.closeAllConnections(), target.close()))
    const authority = `127.0.0.1:${(target.address() as AddressInfo).port}`
    const { guard } = forkableSeal()
    const proxy = await openExactOriginProxy(new URL(`http://${authority}`), seal(guard).admit)
    t.after(() => proxy.close())
    const good = upgradeRequest(authority, '/live')
    for (const bytes of [
      `POST /api/users/2 HTTP/1.1\r\nHost: ${authority}\r\nContent-Length: 1\r\n\r\nx`,
      `GET /api/users/2 HTTP/1.1\r\nHost: ${authority}\r\n\r\n`,
      good.replace('GET ', 'POST '),
      good.replace('Upgrade: websocket', 'Upgrade: h2c'),
      good.replace('Version: 13', 'Version: 8'),
      good.replace(`Host: ${authority}`, 'Host: other.test'),
      good.replace('GET /live', 'GET http://other.test/live'),
      good.replace('\r\n\r\n', '\r\nContent-Length: 4\r\n\r\nbody'),
      '\x16\x03\x01 not http at all\r\n\r\n',
    ]) {
      const tunnel = await rawTunnel(t, proxy, authority)
      await tunnel.until('200 Connection Established')
      tunnel.socket.write(bytes)
      await tunnel.closed
    }
    assert.deepEqual(received, [])
  })

  test('bytes sent before the upgrade is accepted are held, and die with a refused upgrade', async t => {
    const received: string[] = []
    const answers = [
      'HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n',
      'HTTP/1.1 101 X\r\nSec-WebSocket-Accept: bad\r\n\r\n',
    ]
    const target = createServer()
    target.on('upgrade', (_req, socket, head) => {
      received.push(String(head))
      socket.on('data', chunk => received.push(String(chunk)))
      socket.write(answers.shift()!)
    })
    target.listen(0, '127.0.0.1')
    await once(target, 'listening')
    t.after(() => target.close())
    const authority = `127.0.0.1:${(target.address() as AddressInfo).port}`
    const { guard } = forkableSeal()
    const proxy = await openExactOriginProxy(new URL(`http://${authority}`), seal(guard).admit)
    t.after(() => proxy.close())
    for (const pipelined of ['POST /api/users/2 HTTP/1.1\r\n\r\n', clientFrame(1, 'ping')]) {
      const tunnel = await rawTunnel(t, proxy, authority)
      await tunnel.until('200 Connection Established')
      tunnel.socket.write(
        Buffer.concat([Buffer.from(upgradeRequest(authority, '/live')), Buffer.from(pipelined)]),
      )
      await tunnel.closed
    }
    assert.deepEqual(received, ['', ''])
  })

  test('a cross-site session judges ws:// messages under both custodies, and still reads', async t => {
    const app = await startLiveApp(t, HTTP)
    const authority = new URL(app.origin).host
    const { guard, refused } = forkableSeal()
    for (const custody of [
      { kind: 'guarded', admit: seal(guard).admit },
      { kind: 'read_only' },
    ] as const) {
      const proxy = await createCrossSiteLoopbackProxy(
        new URL(app.origin),
        { targetDial: CANONICAL_TARGET_DIAL, virtualUpstreams: new Map() },
        { kind: 'unobserved' },
        custody,
        () => false,
      )
      t.after(() => proxy.close())
      const tunnel = await rawTunnel(t, proxy, authority)
      await tunnel.until('200 Connection Established')
      const cookie = `Cookie: ${app.users.bob.cookie}`
      tunnel.socket.write(
        upgradeRequest(authority, LIVEVIEW_V2, 'Origin: http://other.test', cookie),
      )
      await tunnel.until('101 ')
      tunnel.socket.write(clientFrame(1, LIVEVIEW_JOIN))
      await tunnel.until('"status":"ok"')
      tunnel.socket.write(clientFrame(1, SUBMIT))
      await tunnel.closed
      assert.deepEqual(app.upgrades.at(-1)?.c2s, [LIVEVIEW_JOIN], custody.kind)
    }
    assert.deepEqual(app.mutations, [])
    assert.deepEqual(refused, [`message ${SUBMIT}`])
  })
})

describe('what a connected tunnel carries', () => {
  test('the plaintext twin of an https: tunnel keeps its port, 443 included', () => {
    const grants = (...origins: string[]) => ({
      ...{ allowHttp: true, allowConnectPort: () => true },
      allowOrigin: (o: string) => origins.includes(o),
    })
    const secure = new URL('https://app-a.test:443')
    const cargo = (...origins: string[]) => tunnelCargoOf(grants(...origins), secure)
    assert.equal(cargo('http://app-a.test:443'), 'plaintext_ws')
    assert.equal(cargo('http://app-a.test:443', 'https://app-a.test'), 'by_first_byte')
    assert.equal(
      cargo('http://app-a.test', 'https://app-a.test'),
      'opaque',
      'port 80 is another host',
    )
  })

  /** One relayed tunnel over in-memory legs: `client` and `target` are the far ends. */
  function relayed(
    kind: TunnelCargoKind,
    admit: () => Promise<void>,
    { head = '', paused = false } = {},
  ) {
    const [client, clientLeg] = duplexPair()
    const [target, targetLeg] = duplexPair()
    const refused: string[] = []
    const received: string[] = []
    target.on('data', chunk => received.push(chunk.toString('latin1')))
    if (paused) clientLeg.pause()
    relayConnectedTunnel(kind, {
      ...{ client: clientLeg, target: targetLeg, head: Buffer.from(head, 'latin1') },
      ...{ authority: 'app-a.test:443', url: new URL('https://app-a.test'), tap: null },
      ...{ admit, onRefused: (reason: string) => refused.push(reason) },
    })
    const said = () => received.join('')
    return { client: client as Duplex, target: target as Duplex, refused, said }
  }
  const settled = () => new Promise(done => setTimeout(done, 20))
  const admitAll = async () => undefined

  test('an opaque tunnel relays TLS alone, and its target may speak first', async () => {
    const tls = relayed('opaque', admitAll)
    const heard = once(tls.client, 'data')
    tls.target.write('bye')
    assert.equal(String((await heard)[0]), 'bye')
    tls.client.write('\x16\x03\x01')
    await settled()
    tls.client.write('rest')
    await settled()
    assert.deepEqual([tls.said(), tls.refused], ['\x16\x03\x01rest', []])
    for (const head of ['', 'GET /live HTTP/1.1\r\n\r\n']) {
      const plain = relayed('opaque', admitAll, { head })
      if (head === '') plain.client.write('GET /live HTTP/1.1\r\n\r\n')
      await settled()
      assert.equal(plain.said(), '')
      assert.match(plain.refused.join(), /opens no TLS handshake/)
    }
  })

  test('a client that says nothing ends its tunnel, unrefused', async () => {
    for (const kind of ['opaque', 'by_first_byte'] as const) {
      const { client, target, refused } = relayed(kind, admitAll)
      const ended = once(target, 'end')
      client.end()
      await ended
      assert.deepEqual(refused, [], kind)
    }
  })

  test('a failed admission refuses the tunnel instead of rejecting unhandled', async () => {
    const tunnel = relayed('by_first_byte', () => Promise.reject(new Error('sealed')), {
      head: '\x16',
    })
    await settled()
    assert.deepEqual([tunnel.refused, tunnel.said()], [['sealed'], ''])
  })

  test('the gate reads on after an empty or one-byte head, from a client its owner paused', async () => {
    const upgrade = upgradeRequest('app-a.test:443', '/live')
    for (const kind of ['plaintext_ws', 'by_first_byte'] as const)
      for (const size of [0, 1]) {
        const head = upgrade.slice(0, size)
        const tunnel = relayed(kind, admitAll, { head, paused: true })
        for (const part of [upgrade.slice(size, size + 1), upgrade.slice(size + 1)]) {
          tunnel.client.write(part)
          await settled()
        }
        assert.match(tunnel.said(), /^GET \/live HTTP\/1\.1\r\n/, `${kind}, head of ${size}`)
        assert.deepEqual(tunnel.refused, [])
      }
  })
})

describe('unreadable tunnel', () => {
  test('is answered 403 unless a relayed socket holds its one permit', async t => {
    const cert = trustedLoopbackCert(t, 'IP:127.0.0.1')
    const app = await startHmrApp(t, { kind: 'https', ...cert })
    const url = new URL(app.origin)
    const sweep: BrowserRequestGuard = { kind: 'guarded', consult: () => 'proceed' }
    for (const guard of [forkableSeal().guard, sweep]) {
      const { admit, permits } = seal(guard)
      const proxy = await openExactOriginProxy(url, admit)
      t.after(() => proxy.close())
      const status = async (): Promise<string> => {
        const tunnel = await rawTunnel(t, proxy, url.host)
        await tunnel.until('\r\n\r\n')
        tunnel.socket.destroy()
        return tunnel.seen().slice(9, 12)
      }
      assert.equal(await status(), '403')
      await permits.take(url)
      let second = false
      const next = permits.take(url).then(withdraw => ((second = true), withdraw))
      await new Promise(done => setImmediate(done))
      assert.equal(second, false, 'the second socket waits for the first permit')
      assert.equal(await status(), '200')
      ;(await next)()
      assert.equal(await status(), '403', 'a withdrawn permit admits nothing')
    }
  })
})

// ---- real Chromium ------------------------------------------------------------------------------

/**
 * A scoped browser on a real Chromium that trusts `cert` for the far end of a `wss:` socket.
 *
 * Chromium answers a proxy's `407` for a page load, never for a WebSocket: a context whose every load the WireTap fulfills
 * holds no proxy credential, and its sockets die at the proxy. Each context here first makes one real (refused) load, so
 * its sockets do reach the gate under test.
 */
async function realBrowser(t: TestContext, cert: string | null): Promise<ScopedBrowser | null> {
  const browser = await launchChromium(t, cert)
  if (browser === null) return null
  const broker = new SealedRunBroker({ resolve: async () => [{ address: '127.0.0.1', family: 4 }] })
  const launched = new Proxy(browser, {
    get(target, key) {
      const member: unknown = Reflect.get(target, key)
      if (key !== 'newContext') return typeof member === 'function' ? member.bind(target) : member
      return async (options: Record<string, unknown>) => {
        const context = await target.newContext(options)
        const page = await context.newPage()
        await page.goto('http://proxy-sign-in.invalid/').catch(() => undefined)
        await page.close()
        return context
      }
    },
  })
  const scoped = new ScopedBrowser(broker, { launchBrowser: async () => launched })
  t.after(() => scoped.close())
  return scoped
}

/** A real Chromium that trusts `cert`, on a local-lab server; `null` (test skipped): this node has none. */
async function launchChromium(
  t: TestContext,
  cert: string | null,
): Promise<PlaywrightBrowserLike | null> {
  const lab = process.env.KOVO_ALLOW_LOCAL_LAB
  process.env.KOVO_ALLOW_LOCAL_LAB = '1'
  t.after(() => {
    if (lab === undefined) delete process.env.KOVO_ALLOW_LOCAL_LAB
    else process.env.KOVO_ALLOW_LOCAL_LAB = lab
  })
  const { args, ...options } = buildPlaywrightChromiumLaunchOptions({ env: process.env })
  const spki =
    cert === null
      ? []
      : [
          `--ignore-certificate-errors-spki-list=${createHash('sha256')
            .update(new X509Certificate(cert).publicKey.export({ type: 'spki', format: 'der' }))
            .digest('base64')}`,
        ]
  try {
    const chromium = await loadPlaywrightChromium<PlaywrightBrowserLike>()
    return await chromium.launch({ ...options, args: [...args, ...spki] })
  } catch (err) {
    t.skip(`no Playwright Chromium on this node: ${String(err)}`)
    return null
  }
}

function visit(
  scoped: ScopedBrowser,
  origin: string,
  requestGuard: BrowserRequestGuard,
  actions: BrowserInteractiveAction[] = [],
) {
  const grant: Grant = {
    canRead: o => o === origin,
    audit: () => undefined,
    allowLocalLab: true,
    tier: 3,
    isStateChangeApproved: () => STATE_CHANGE_APPROVED,
  }
  const page = {
    universe: CANONICAL_LOGIN,
    requestGuard,
    origin,
    pathAndQuery: '/',
    runId: 'run-w1',
  }
  const dwell = { actions, waitAfterLoadMs: 1_000, timeoutMs: 6_000 }
  return scoped.visitPage({ ...page, ...dwell }, grant, AbortSignal.timeout(30_000))
}

describe('scoped browser on a real Chromium', () => {
  const schemes = (t: TestContext): readonly (LabScheme & { readonly cert?: string })[] => [
    HTTP,
    { kind: 'https', ...trustedLoopbackCert(t, 'IP:127.0.0.1') },
  ]

  test('hot reload, a LiveView join and a GraphQL subscription pass with nothing refused', async t => {
    for (const scheme of schemes(t)) {
      const scoped = await realBrowser(t, scheme.cert ?? null)
      if (scoped === null) return
      const [hmr, live] = await Promise.all([startHmrApp(t, scheme), startLiveApp(t, scheme)])
      const { guard, refused } = forkableSeal()
      const loaded = await visit(scoped, hmr.origin, guard)
      assert.equal(loaded.title, 'connected', scheme.kind)
      await visit(scoped, live.origin, guard)
      assert.deepEqual(refused, [], scheme.kind)
      assert.deepEqual(
        hmr.upgrades.map(u => [u.path, u.c2s]),
        [[HMR_PATH, []]],
      )
      const sent = new Map(live.upgrades.map(u => [u.path, u.c2s]))
      assert.deepEqual(sent.get(LIVEVIEW_PATH), [LIVEVIEW_JOIN], scheme.kind)
      assert.equal(sent.get(GRAPHQL_PATH)?.length, 2, `${GRAPHQL_SUBPROTOCOL} over ${scheme.kind}`)
    }
  })

  test('a form submit over the page socket is refused with 0 bytes of it on the wire', async t => {
    for (const scheme of schemes(t)) {
      const scoped = await realBrowser(t, scheme.cert ?? null)
      if (scoped === null) return
      const live = await startLiveApp(t, scheme)
      const { guard, refused } = forkableSeal()
      await visit(scoped, live.origin, guard, [
        { type: 'wait_for_selector', selector: 'body[data-live]' },
        { type: 'fill', selector: 'input', value: 'Renamed' },
        { type: 'click', selector: 'button' },
      ])
      const socket = live.upgrades.find(u => u.path === LIVEVIEW_PATH)
      assert.deepEqual(socket?.c2s, [LIVEVIEW_JOIN], scheme.kind)
      assert.deepEqual(refused, [`message ${SUBMIT}`], scheme.kind)
      assert.deepEqual(live.mutations, [])
    }
  })

  test('a Dedicated Worker opens no socket, on an http: page or an https: one', async t => {
    for (const scheme of schemes(t)) {
      const scoped = await realBrowser(t, scheme.cert ?? null)
      if (scoped === null) return
      const app = await startWorkerSocketApp(t, scheme, ['ping', SUBMIT])
      const { guard, refused } = forkableSeal()
      await visit(scoped, app.origin, guard)
      assert.deepEqual([app.upgrades, refused], [[], []], scheme.kind)
    }
  })

  test('a page script reaches no unjudged way to write to its socket, which stays a standard WebSocket', async t => {
    const { cert, ...tls } = trustedLoopbackCert(t, 'IP:127.0.0.1')
    const scoped = await realBrowser(t, cert)
    if (scoped === null) return
    const received: string[] = []
    const script = `
      const said = []
      const socket = new WebSocket(location.origin.replace('http', 'ws') + '/s', ['app.v1'])
      socket.addEventListener('message', event => {
        said.push(event.target === socket, event.data, socket.protocol, socket.readyState === WebSocket.OPEN)
        for (const escape of [
          () => socket._ws.send('escaped'),
          () => socket._apiSendToServer('escaped'),
          () => __pwWebSocketDispatch({ id: socket._id, type: 'sendToServer', data: { data: 'escaped' } }),
          () => { __pwWebSocketDispatch = () => undefined },
        ]) try { escape() } catch {}
        socket.send('ping')
        socket.close(1000)
      })
      socket.onclose = function (event) {
        document.title = JSON.stringify([...said, this === socket, event.code, socket instanceof WebSocket])
      }`
    const app = createTlsServer({ cert, ...tls }, (_req, res) => {
      res.writeHead(200, { 'content-type': 'text/html' }).end(`<script>${script}</script>`)
    })
    app.on('upgrade', (req, socket, head) => {
      acceptWsUpgrade(req, socket, 'app.v1')
      onWsText(socket, head, text => received.push(text))
      socket.write(wsFrame(1, Buffer.from('hello')))
    })
    app.listen(0, '127.0.0.1')
    await once(app, 'listening')
    t.after(() => (app.closeAllConnections(), app.close()))
    const { guard, refused } = forkableSeal()
    const origin = `https://127.0.0.1:${(app.address() as AddressInfo).port}`
    const { title } = await visit(scoped, origin, guard)
    assert.deepEqual(JSON.parse(title ?? ''), [true, 'hello', 'app.v1', true, true, 1000, true])
    assert.deepEqual([received, refused], [['ping'], []])
  })

  test('a 307 / 308 that repeats a write at a shared account stops at the redirect', async t => {
    const scoped = await realBrowser(t, null)
    if (scoped === null) return
    const writes: string[] = []
    const app = createServer((req, res) => {
      if (req.method === 'POST') writes.push(req.url!)
      const moved = /^\/(307|308)$/.exec(req.url!)
      if (moved) return void res.writeHead(Number(moved[1]), { location: '/api/users/2' }).end()
      res.writeHead(200, { 'content-type': 'text/html' })
      const send = `fetch('/' + status, { method: 'POST', body: 'role=admin' }).catch(() => undefined)`
      res.end(`<script>for (const status of [307, 308]) ${send}</script>`)
    })
    app.listen(0, '127.0.0.1')
    await once(app, 'listening')
    t.after(() => (app.closeAllConnections(), app.close()))
    const refused: string[] = []
    const guard: BrowserRequestGuard = {
      ...(forkableSeal().guard as Extract<BrowserRequestGuard, { kind: 'admitted' }>),
      admit: async ({ method, url }) => {
        const { pathname } = new URL(url)
        if (isReplaySafeReadMethod(method) || pathname !== '/api/users/2') return
        refused.push(pathname)
        throw new Error('refused')
      },
    }
    const origin = `http://127.0.0.1:${(app.address() as AddressInfo).port}`
    const fields = { role: 'admin' }
    await visit(scoped, origin, guard, [
      { type: 'form_post_navigate', url: `${origin}/308`, fields, declaredOrigin: origin },
    ]).catch(() => undefined)
    assert.deepEqual(writes.sort(), ['/307', '/308', '/308'], 'two fetches and one form navigation')
    assert.deepEqual(refused, Array(3).fill('/api/users/2'))
  })

  test('a render sweep withholds a message it cannot prove read-only without vetoing its visit', async t => {
    const scoped = await realBrowser(t, null)
    if (scoped === null) return
    const app = await startLiveApp(t, HTTP)
    const events: BrowserWireGuardEvent[] = []
    const sweep: BrowserRequestGuard = {
      kind: 'guarded',
      consult: event => {
        events.push(event)
        return isReplaySafeReadMethod(event.method) ? 'proceed' : 'abort'
      },
    }
    await visit(scoped, app.origin, sweep, [
      { type: 'wait_for_selector', selector: 'body[data-live]' },
      { type: 'click', selector: 'button' },
    ])
    assert.deepEqual(app.upgrades.find(u => u.path === LIVEVIEW_PATH)?.c2s, [LIVEVIEW_JOIN])
    const unsafe = events.filter(e => !isReplaySafeReadMethod(e.method))
    assert.deepEqual(
      unsafe,
      [],
      'the withheld frame is never put to the sweep, so it vetoes nothing',
    )
  })

  test('a form login loads its page and reads; it writes nothing on a socket and dials no wss: one', async t => {
    for (const scheme of schemes(t)) {
      const browser = await launchChromium(t, scheme.cert ?? null)
      if (browser === null) return
      t.after(() => browser.close())
      const live = await startLiveApp(t, scheme)
      const policy = formPolicy({ origin: live.origin, allowLocalLab: true })
      const proxy = await authProxy(policy)
      t.after(() => proxy.close())
      const context = await newHardenedBrowserContext(
        browser as unknown as {
          newContext(options?: Record<string, unknown>): Promise<BrowserContext>
        },
        {
          ...{ ignoreHTTPSErrors: false, javaScriptEnabled: true, serviceWorkers: 'block' },
          proxy: proxy.proxyConfig,
        },
      )
      const lookup = { ok: true, value: { safe: true, addresses: ['127.0.0.1'] } } as const
      const safe = { browserHostSafety: async () => lookup }
      await installFormContextEgressGuards(
        safe as unknown as PersonaAuthStrategyDeps,
        context as unknown as AuthBrowserContext,
        policy,
      )
      const page = await context.newPage()
      assert.equal((await page.goto(live.origin))?.status(), 200, scheme.kind)
      if (scheme.kind === 'http') await page.waitForSelector('body[data-live]')
      const closed = await page.evaluate(
        async ([url, submit]) => {
          const socket = new WebSocket(url!)
          socket.onopen = () => socket.send(submit!)
          return await new Promise<number>(done => (socket.onclose = event => done(event.code)))
        },
        [`${live.wsOrigin}${LIVEVIEW_V2}`, SUBMIT],
      )
      assert.equal(closed, 1008, scheme.kind)
      const sent = live.upgrades.filter(u => u.path === LIVEVIEW_PATH).map(u => u.c2s)
      assert.deepEqual(sent, scheme.kind === 'http' ? [[LIVEVIEW_JOIN], []] : [], scheme.kind)
      assert.deepEqual(live.mutations, [])
    }
  })
})

// ---- every approved origin of a run ----------------------------------------------------------------

describe('the seal of a multi-origin run', () => {
  const RUN = 'run-multi'
  const BOB = '/users/6f0c1b52-3f0e-4c1a-9a55-0d2f3a7b1c02'
  const IDS: Readonly<Record<string, string>> = {
    admin: '6f0c1b52-3f0e-4c1a-9a55-0d2f3a7b1c01',
    bob: BOB.slice('/users/'.length),
  }
  const FORKABLE = () =>
    ({ kind: 'no_lab', reason: 'test_forkable', forkability: forkableAtS0 }) as const

  /** One service of the stack: `/me` answers the caller, any other method is a write. */
  async function service(t: TestContext, host: string) {
    const writes: string[] = []
    const server = createServer((req, res) => {
      if (req.method !== 'GET') writes.push(`${req.method} ${req.url}`)
      const handle = String(req.headers.authorization ?? '').slice('Bearer '.length)
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify(req.url === '/me' ? { id: IDS[handle], name: handle } : { ok: true }))
    })
    server.listen(0, '127.0.0.1')
    await once(server, 'listening')
    t.after(() => (server.closeAllConnections(), server.close()))
    return { origin: `http://${host}:${(server.address() as AddressInfo).port}`, writes }
  }

  async function openStack(t: TestContext) {
    const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
    t.after(() => env[Symbol.dispose]())
    const [app, api, other] = await Promise.all(
      ['app.lab', 'api.lab', 'other.lab'].map(host => service(t, host)),
    )
    const personas = new Map(
      Object.keys(IDS).map(handle => [
        handle,
        {
          ...{ id: `persona-${handle}`, handle, roleLabel: handle, authKind: 'header' },
          ...{ headerName: 'Authorization', secret: `Bearer ${handle}`, canaryMarkers: [] },
          originAllowlist: [app!.origin, api!.origin, other!.origin],
        } as unknown as ResolvedPersona,
      ]),
    )
    const grant: Grant = {
      ...{ tier: 3, allowLocalLab: true, maxRpsPerOrigin: 1_000, personas },
      ...{ canRead: () => true, audit: () => undefined },
      isStateChangeApproved: () => STATE_CHANGE_APPROVED,
    }
    const broker = new RequestBroker({
      resolve: async () => [{ address: '127.0.0.1', family: 4 }],
    })
    t.after(() => broker.closeTransport())
    const http = (method: 'GET' | 'PATCH', origin: string, pathAndQuery: string, persona: string) =>
      broker.executeHttp(
        {
          ...{ origin, method, pathAndQuery, persona, runId: RUN, hopCustody: 'isolated_prove' },
          egress: { plane: 'script_http', roundId: 'r1' },
          ...(method === 'GET' ? {} : { body: '{"role":"admin"}' }),
        },
        grant,
        AbortSignal.timeout(5_000),
      )
    const attest = async () => {
      for (const persona of Object.keys(IDS)) await http('GET', app!.origin, '/me', persona)
    }
    return { app: app!, api: api!, other: other!, personas, grant, broker, http, attest }
  }

  test('a write at a shared account is refused on every approved origin and every origin its personas are allowlisted on', async t => {
    const { app, api, other, personas, broker, http, attest } = await openStack(t)
    const approvedOrigins = [app.origin, api.origin] as const
    sealRunEgress(broker, RUN, {
      ...{ authority: 'run_session', approvedOrigins, personas },
      forkUniverse: FORKABLE,
    })
    await attest()
    // Nobody approved `other`: the personas' allowlist alone lets scope send their credentials there.
    for (const { origin } of [other, api, app])
      await assert.rejects(
        http('PATCH', origin, BOB, 'admin'),
        (err: unknown) =>
          err instanceof BrokerDenied && err.reasonCode === 'fork_scope_unsupported',
      )
    assert.equal(
      broker.openRoundEgressJudge(RUN, 'r1')?.firstRefusal()?.code,
      'live_principal_write',
    )
    assert.deepEqual([app.writes, api.writes, other.writes], [[], [], []])
    assert.equal((await http('GET', api.origin, BOB, 'admin')).status, 200)
  })

  test('a write admitted on one origin exempts its revert there, not the same path elsewhere', async t => {
    const { app, api, personas, broker, http, attest } = await openStack(t)
    const approvedOrigins = [app.origin, api.origin] as const
    sealRunEgress(broker, RUN, {
      ...{ authority: 'run_session', approvedOrigins, personas },
      forkUniverse: FORKABLE,
    })
    // Nothing attested whose account the path names yet.
    assert.equal((await http('PATCH', app.origin, BOB, 'admin')).status, 200)
    await attest()
    assert.equal((await http('PATCH', app.origin, BOB, 'admin')).status, 200)
    await assert.rejects(http('PATCH', api.origin, BOB, 'admin'), BrokerDenied)
    assert.deepEqual([app.writes.length, api.writes.length], [2, 0])
  })

  test('a grant sealed beside the run session widens the seal and never replaces its forkability', async t => {
    const session = { authority: 'run_session', forkUniverse: FORKABLE } as const
    const beside = { authority: 'grant', forkUniverse: remoteForkUniverse } as const
    for (const order of [
      [session, beside],
      [beside, session],
    ]) {
      const { app, api, personas, broker, http, attest } = await openStack(t)
      const [first, second] = order
      sealRunEgress(broker, RUN, { ...first!, approvedOrigins: [app.origin], personas })
      sealRunEgress(broker, RUN, { ...second!, approvedOrigins: [api.origin], personas: new Map() })
      await attest()
      for (const { origin } of [app, api])
        await assert.rejects(http('PATCH', origin, BOB, 'admin'), BrokerDenied)
      assert.deepEqual([app.writes, api.writes], [[], []])
      // A disposed run starts over: nothing of the ended session's seal is left to merge.
      broker.disposeRun(RUN)
      sealRunEgress(broker, RUN, { ...beside, approvedOrigins: [app.origin], personas })
      await attest()
      assert.equal((await http('PATCH', app.origin, BOB, 'admin')).status, 200)
    }
  })

  test('a retest latches its HTTP and WebSocket refusals on their round, and releases the round', async t => {
    const { app, personas, grant, broker, attest } = await openStack(t)
    const forkUniverse = FORKABLE
    const approvedOrigins = [app.origin] as const
    sealRunEgress(broker, RUN, { authority: 'grant', approvedOrigins, personas, forkUniverse })
    const deps = gate6ProveRetestDeps({
      ...{ runId: RUN, broker, grant, sanitizedRepoDir: SOURCE_REPO_DIR },
      artifact: { targetOrigin: app.origin } as PersistedProveArtifact,
    })
    const patch = (session: string) =>
      deps.send(
        'admin',
        {
          ...{ method: 'PATCH', url: `${app.origin}${BOB}`, body: '{"role":"admin"}', session },
          ...{ round: { kind: 'round', session }, hopCustody: 'isolated_prove' },
        },
        AbortSignal.timeout(5_000),
      )
    const latch = (session: string) =>
      broker.openRoundEgressJudge(RUN, roundSessionBrokerHandle(session))?.firstRefusal()?.code
    // Admitted before the ledger knows bob: only this round may still revert it.
    assert.equal((await patch('r1:1')).status, 200)
    await attest()
    assert.equal((await patch('r1:1')).status, 200)
    await assert.rejects(patch('r1:2'), BrokerDenied)
    assert.deepEqual([latch('r1:1'), latch('r1:2')], [undefined, 'live_principal_write'])

    assert.equal(deps.sendWebsocket.kind, 'bound')
    if (deps.sendWebsocket.kind !== 'bound') return
    const conversation = { origin: app.origin, pathAndQuery: '/live', sendMessages: ['promote'] }
    await assert.rejects(
      deps.sendWebsocket.send(
        'admin',
        conversation,
        { kind: 'hop_lease' },
        'x1',
        'r1:3',
        null,
        RUN_SESSION_CALLER,
      ),
      BrokerDenied,
    )
    assert.equal(latch('r1:3'), 'ws_frame_shared_principal')

    // An ended round keeps neither its revert exemption nor its wire.
    deps.endSession('r1:1')
    await assert.rejects(patch('r1:1'), BrokerDenied)
    deps.endSession('r1:2')
    assert.equal(latch('r1:2'), 'live_principal_write', 'an ended round still answers')
    assert.equal(app.writes.length, 2)
  })

  test('the grant and the run session both seal every approved origin, and only those', async t => {
    const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
    t.after(() => env[Symbol.dispose]())
    const { storage } = makeStore(t)
    const seeds = ['http://127.0.0.1:3000', 'http://127.0.0.1:4000']
    const { run } = await setupApprovedRun(storage, { seeds, environment: 'local-lab', tier: 1 })
    assert.equal(run.approved.length, 2)
    const sealed: (readonly string[])[] = []
    class RecordingBroker extends RequestBroker {
      override bindRunEgressSeal(...args: Parameters<RequestBroker['bindRunEgressSeal']>): void {
        sealed.push(args[1].approvedOrigins)
        super.bindRunEgressSeal(...args)
      }
    }
    const broker = new RecordingBroker({})
    t.after(() => broker.closeTransport())
    const labRunner = new LabRunner()
    sealGrantEgress(broker, labRunner, run, new Map())
    sealGrantEgress(broker, labRunner, { ...run, approved: run.approved.slice(1) }, new Map())
    sealGrantEgress(broker, labRunner, { ...run, candidates: [], approved: [] }, new Map())
    const second = run.candidates.find(c => c.id === run.approved[1])!.origin
    assert.deepEqual(sealed.splice(0), [seeds, [second], ['http://127.0.0.1']])
    placeRun(storage, run.id, { status: 'running' })
    const execution = new Execution(storage)
    const session = openLiveTestSession(
      {
        ...{ storage, broker, personaAuth: execution.personaAuth, profiles: [] },
        ...{ canaryBroker: execution.canaryBroker, signal: new AbortController().signal },
        ...{ maxDurationMs: 60_000, permitted: () => true },
      },
      storage.run(run.id),
    )
    await session.dispose()
    assert.deepEqual(sealed, [seeds])
  })
})
