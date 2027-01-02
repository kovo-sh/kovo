import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { after, describe, test } from 'node:test'
import { runInNewContext } from 'node:vm'
import { installBrowserContextEgressGuards } from '../src/server/boundary/browser/launch.ts'
import type { BrowserGuardWebSocketRoute } from '../src/server/boundary/browser/launch.ts'
import {
  BrowserWsVisitLedger,
  httpEquivalentOf,
  relayTappedWebSocket,
} from '../src/server/boundary/browser/scoped-browser-ws-tap.ts'
import type {
  BrowserObservedWsClose,
  BrowserObservedWsFrame,
  BrowserWsConnectionObservation,
  BrowserWsFrameTap,
  BrowserWsRelay,
  TappablePageWebSocketRoute,
  TappableWebSocketRoute,
} from '../src/server/boundary/browser/scoped-browser-ws-tap.ts'

import { ROUTED_SOCKET_SEAL_SCRIPT } from '../src/server/boundary/browser/routed-socket-seal.ts'
import { WsConnectPermits } from '../src/server/boundary/browser/ws-connect-permits.ts'
import { realGrant } from './helpers/real-grant.ts'

type MessageHandler = (message: string | Buffer) => unknown
type CloseHandler = (code: number | undefined, reason: string | undefined) => unknown

/** One side of a fake Playwright `WebSocketRoute`: records what the relay sends/closes, lets the test emit inbound. */
interface FakeSide extends TappableWebSocketRoute {
  readonly sent: Array<string | Buffer>
  readonly closes: Array<{ code?: number; reason?: string }>
  /** Settles once the relay handled the message. */
  emitMessage(message: string | Buffer): unknown
  emitClose(code: number | undefined, reason: string | undefined): void
}

function fakeSide(url: string): FakeSide {
  let onMessage: MessageHandler | null = null
  let onClose: CloseHandler | null = null
  const sent: Array<string | Buffer> = []
  const closes: Array<{ code?: number; reason?: string }> = []
  return {
    sent,
    closes,
    url: () => url,
    send: message => {
      sent.push(message)
    },
    onMessage: handler => {
      onMessage = handler
    },
    onClose: handler => {
      onClose = handler
    },
    close: async options => {
      closes.push(options ?? {})
    },
    emitMessage: message => {
      assert.ok(onMessage, 'relay installed an onMessage handler')
      return onMessage(message)
    },
    emitClose: (code, reason) => {
      assert.ok(onClose, 'relay installed an onClose handler')
      onClose(code, reason)
    },
  }
}

function fakePageRoute(
  url: string,
  offered: string[] = [],
): {
  page: TappablePageWebSocketRoute & FakeSide
  server: FakeSide
  connects: () => number
} {
  const server = fakeSide(url)
  let connects = 0
  const page = Object.assign(fakeSide(url), {
    protocols: () => offered,
    connectToServer: () => {
      connects += 1
      return server
    },
  })
  return { page, server, connects: () => connects }
}

function recordingTap(): BrowserWsFrameTap & {
  opens: Array<{ connectionId: string; url: string }>
  frames: BrowserObservedWsFrame[]
  closes: BrowserObservedWsClose[]
} {
  const opens: Array<{ connectionId: string; url: string }> = []
  const frames: BrowserObservedWsFrame[] = []
  const closes: BrowserObservedWsClose[] = []
  return {
    opens,
    frames,
    closes,
    open: c => {
      opens.push({ ...c })
    },
    frame: f => {
      frames.push(f)
    },
    close: c => {
      closes.push(c)
    },
  }
}

/** A relay that admits every client message: the frame records are the subject. */
const admitting = (tap: BrowserWsFrameTap): BrowserWsRelay => ({
  tap,
  admitClientMessage: async () => undefined,
  dial: { kind: 'open', reason: 'test: no proxy' },
})

const sha = (bytes: string | Buffer) => createHash('sha256').update(bytes).digest('hex')

describe('browser_observed WebSocket frame relay tap', () => {
  test('relays both directions unchanged and tags every frame browser_observed', async () => {
    const { page, server, connects } = fakePageRoute('wss://app.localhost/socket?token=secret#frag')
    const tap = recordingTap()
    await relayTappedWebSocket(page, admitting(tap), 'blocked')
    assert.equal(connects(), 1)
    assert.equal(tap.opens.length, 1)
    assert.equal(
      tap.opens[0]!.url,
      'wss://app.localhost/socket',
      'query and fragment never reach the tap',
    )

    const binary = Buffer.from([0, 1, 2, 255])
    await page.emitMessage('{"op":"subscribe"}')
    server.emitMessage(binary)
    server.emitMessage('ack')

    assert.deepEqual(server.sent, ['{"op":"subscribe"}'], 'page->server text forwarded verbatim')
    assert.equal(page.sent.length, 2)
    assert.ok(Buffer.isBuffer(page.sent[0]), 'binary stays binary')
    assert.deepEqual(page.sent[0], binary)
    assert.equal(page.sent[1], 'ack')

    const connectionId = tap.opens[0]!.connectionId
    assert.deepEqual(tap.frames, [
      {
        provenance: 'browser_observed',
        connectionId,
        seq: 0,
        direction: 'c2s',
        opcode: 'text',
        byteLength: 18,
        sha256: sha('{"op":"subscribe"}'),
      },
      {
        provenance: 'browser_observed',
        connectionId,
        seq: 1,
        direction: 's2c',
        opcode: 'binary',
        byteLength: 4,
        sha256: sha(binary),
      },
      {
        provenance: 'browser_observed',
        connectionId,
        seq: 2,
        direction: 's2c',
        opcode: 'text',
        byteLength: 3,
        sha256: sha('ack'),
      },
    ])
  })

  test('a tap failure never drops the relayed frame', async () => {
    const { page, server } = fakePageRoute('wss://app.localhost/ws')
    const tap = recordingTap()
    tap.frame = () => {
      throw new Error('sink down')
    }
    const warn = console.warn
    const warnings: string[] = []
    console.warn = (msg: string) => {
      warnings.push(msg)
    }
    try {
      await relayTappedWebSocket(page, admitting(tap), 'blocked')
      await page.emitMessage('hello')
    } finally {
      console.warn = warn
    }
    assert.deepEqual(server.sent, ['hello'])
    assert.equal(warnings.length, 1)
    assert.match(warnings[0]!, /sink down/)
  })

  test('server close is forwarded to the page with code and reason, and the page answer is recorded too', async () => {
    const { page, server } = fakePageRoute('wss://app.localhost/ws')
    const tap = recordingTap()
    await relayTappedWebSocket(page, admitting(tap), 'blocked')
    server.emitClose(4001, 'session ended')
    page.emitClose(4001, 'session ended')
    assert.deepEqual(page.closes, [{ code: 4001, reason: 'session ended' }])
    assert.deepEqual(
      server.closes,
      [{ code: 4001, reason: 'session ended' }],
      'the page answer is forwarded (Playwright default)',
    )
    assert.deepEqual(
      tap.closes.map(c => [c.closedBy, c.code, c.reason]),
      [
        ['server', 4001, 'session ended'],
        ['page', 4001, 'session ended'],
      ],
    )
  })

  test('a page-initiated close completes: the server answer is forwarded back to the page', async () => {
    const { page, server } = fakePageRoute('wss://app.localhost/ws')
    const tap = recordingTap()
    await relayTappedWebSocket(page, admitting(tap), 'blocked')
    page.emitClose(4000, 'bye')
    server.emitClose(4000, 'bye')
    assert.deepEqual(server.closes, [{ code: 4000, reason: 'bye' }])
    assert.deepEqual(
      page.closes,
      [{ code: 4000, reason: 'bye' }],
      'without this the page socket never fires onclose',
    )
    assert.deepEqual(
      tap.closes.map(c => c.closedBy),
      ['page', 'server'],
    )
  })

  test('page close without code is forwarded without inventing one', async () => {
    const { page, server } = fakePageRoute('wss://app.localhost/ws')
    const tap = recordingTap()
    await relayTappedWebSocket(page, admitting(tap), 'blocked')
    page.emitClose(undefined, undefined)
    assert.deepEqual(server.closes, [{}])
    assert.equal(tap.closes[0]!.closedBy, 'page')
    assert.equal(tap.closes[0]!.code, null)
  })
})

describe('BrowserWsVisitLedger (per-visit host tap)', () => {
  test('emits one observation per connection on close and settles open sockets on visit teardown', async () => {
    const observations: BrowserWsConnectionObservation[] = []
    const ledger = new BrowserWsVisitLedger(o => observations.push(o), { kind: 'anonymous' })
    const a = fakePageRoute('wss://app.localhost/a')
    const b = fakePageRoute('wss://app.localhost/b')
    await relayTappedWebSocket(a.page, admitting(ledger), 'blocked')
    await relayTappedWebSocket(b.page, admitting(ledger), 'blocked')
    await a.page.emitMessage('x')
    a.server.emitMessage('y')
    await b.page.emitMessage('z')
    a.server.emitClose(1000, 'done')
    assert.equal(observations.length, 0, 'half-closed until the page answers')
    a.page.emitClose(1000, 'done')
    assert.equal(observations.length, 1)
    assert.equal(observations[0]!.url, 'wss://app.localhost/a')
    assert.equal(observations[0]!.frameCount, 2)
    assert.deepEqual(
      observations[0]!.frames.map(f => f.direction),
      ['c2s', 's2c'],
    )
    assert.deepEqual(observations[0]!.end, {
      kind: 'closed',
      initiatedBy: 'server',
      code: 1000,
      reason: 'done',
      peerCode: 1000,
    })

    ledger.flush()
    assert.equal(observations.length, 2)
    assert.equal(observations[1]!.url, 'wss://app.localhost/b')
    assert.equal(observations[1]!.provenance, 'browser_observed')
    assert.deepEqual(observations[1]!.end, { kind: 'visit_teardown', halfClosedBy: null })
    ledger.flush()
    assert.equal(observations.length, 2, 'flush is idempotent')
  })

  test('frame digests past the per-visit ceiling are counted, never kept', async () => {
    const observations: BrowserWsConnectionObservation[] = []
    const ledger = new BrowserWsVisitLedger(o => observations.push(o), { kind: 'anonymous' })
    const { page } = fakePageRoute('wss://app.localhost/flood')
    await relayTappedWebSocket(page, admitting(ledger), 'blocked')
    for (let i = 0; i < 2_050; i += 1) await page.emitMessage(String(i))
    ledger.flush()
    const [obs] = observations
    assert.equal(obs!.frameCount, 2_050)
    assert.equal(obs!.frames.length, 2_048)
    assert.equal(obs!.framesOmitted, 2)
  })
})

describe('egress guard wsRelay', () => {
  async function routedHandler(
    mode: Parameters<typeof installBrowserContextEgressGuards>[1]['wsRelay'],
  ) {
    let handler: ((ws: BrowserGuardWebSocketRoute) => Promise<void> | void) | null = null
    await installBrowserContextEgressGuards(
      {
        routeWebSocket: async (_pattern, cb) => {
          handler = cb
        },
      },
      { blockedReason: 'blocked', allowWebSocket: () => true, wsRelay: mode },
    )
    assert.ok(handler)
    return handler as (ws: BrowserGuardWebSocketRoute) => Promise<void> | void
  }

  test('relay_tap relays an admitted socket through the host tap', async () => {
    const observations: BrowserWsConnectionObservation[] = []
    const ledger = new BrowserWsVisitLedger(o => observations.push(o), { kind: 'anonymous' })
    const handler = await routedHandler(admitting(ledger))
    const { page, server, connects } = fakePageRoute('wss://app.localhost/live')
    await handler(page)
    assert.equal(connects(), 1)
    await page.emitMessage('ping')
    assert.deepEqual(server.sent, ['ping'])
    ledger.flush()
    assert.equal(observations[0]!.frameCount, 1)
  })

  test('relay_tap fails closed (1008) on a route that cannot be relayed through the tap', async () => {
    const handler = await routedHandler(admitting(recordingTap()))
    let connected = 0
    const closes: Array<{ code?: number; reason?: string }> = []
    await handler({
      url: () => 'wss://app.localhost/opaque',
      close: options => {
        closes.push(options ?? {})
      },
      connectToServer: () => {
        connected += 1
      },
    })
    assert.equal(connected, 0, 'an untappable socket is never connected unobserved')
    assert.deepEqual(closes, [{ code: 1008, reason: 'blocked' }])
  })

  test('client messages are judged one at a time in order; the first refusal closes both sides', async () => {
    const tap = recordingTap()
    const { page, server } = fakePageRoute('wss://app.localhost/live')
    const judged: string[] = []
    const handler = await routedHandler({
      ...admitting(tap),
      admitClientMessage: async ({ payload, upgradeUrl }) => {
        assert.equal(upgradeUrl.href, 'https://app.localhost/live')
        const text = payload.toString()
        // The first message takes longest to judge: a relay that did not queue would forward the second one first.
        await new Promise(done => setTimeout(done, text === 'one' ? 20 : 0))
        judged.push(text)
        if (text === 'bad') throw new Error('refused')
      },
    })
    await handler(page)
    await Promise.all(['one', 'two', 'bad', 'late'].map(text => page.emitMessage(text)))
    assert.deepEqual(server.sent, ['one', 'two'])
    assert.deepEqual(judged, ['one', 'two', 'bad'])
    const closed = [{ code: 1008, reason: 'blocked' }]
    assert.deepEqual([page.closes, server.closes], [closed, closed])
    assert.deepEqual(
      tap.closes.map(c => [c.closedBy, c.code]),
      [['host', 1008]],
    )
    server.emitMessage('after')
    assert.deepEqual(page.sent, [])
  })

  test('a page close waits for the message still being judged', async () => {
    const { page, server } = fakePageRoute('wss://app.localhost/live')
    const { promise: verdict, resolve: admit } = Promise.withResolvers<void>()
    const handler = await routedHandler({
      ...admitting(recordingTap()),
      admitClientMessage: () => verdict,
    })
    await handler(page)
    const sent = page.emitMessage('last')
    page.emitClose(1000, 'bye')
    assert.deepEqual(server.closes, [])
    admit()
    await sent
    await new Promise(done => setImmediate(done))
    assert.deepEqual([server.sent, server.closes], [['last'], [{ code: 1000, reason: 'bye' }]])
  })
})

describe('the dial of a wss: socket', () => {
  const URL_ = 'wss://app.localhost/live'
  const authority = httpEquivalentOf(new URL(URL_))
  const permitted = (permits: WsConnectPermits): BrowserWsRelay => ({
    ...admitting(recordingTap()),
    dial: { kind: 'permitted', permits },
  })
  /** Whether the next socket gets its turn at once, i.e. nothing still holds the authority's permit. */
  const isFree = async (permits: WsConnectPermits): Promise<boolean> => {
    let taken = false
    const next = permits.take(authority).then(spend => ((taken = true), spend()))
    await new Promise(done => setImmediate(done))
    if (taken) await next
    return taken
  }

  test('its permit is spent when the connect throws, either side closes, or a message is refused', async () => {
    const endings: Record<string, (r: ReturnType<typeof fakePageRoute>) => unknown> = {
      page: r => r.page.emitClose(1000, 'bye'),
      server: r => r.server.emitClose(1006, ''),
      refused: r => r.page.emitMessage('bad'),
    }
    for (const [name, end] of Object.entries(endings)) {
      const permits = new WsConnectPermits()
      const route = fakePageRoute(URL_)
      const admitClientMessage = () => Promise.reject(new Error('refused'))
      await relayTappedWebSocket(route.page, { ...permitted(permits), admitClientMessage }, 'no')
      assert.equal(await isFree(permits), false, `${name}: held while the socket dials`)
      await end(route)
      assert.equal(await isFree(permits), true, name)
      assert.equal(permits.redeem(authority), null, `${name}: nothing is left for another tunnel`)
    }
    const permits = new WsConnectPermits()
    const { page } = fakePageRoute(URL_)
    page.connectToServer = () => {
      throw new Error('page is gone')
    }
    await assert.rejects(relayTappedWebSocket(page, permitted(permits), 'no'), /page is gone/)
    assert.equal(await isFree(permits), true)
  })

  test('a permit whose socket never dials is withdrawn, and the next socket gets its turn', async t => {
    const warn = t.mock.method(console, 'warn', () => undefined)
    const permits = new WsConnectPermits(20)
    await permits.take(authority)
    // The withdrawal timer never keeps the process alive by itself.
    const alive = setInterval(() => undefined, 1_000)
    t.after(() => clearInterval(alive))
    const spend = await permits.take(authority)
    assert.equal(warn.mock.callCount(), 1)
    assert.notEqual(permits.redeem(authority), null)
    spend()
  })

  // One run for all of them: opening one takes longer than a permit waits here, and a timer that an earlier test left
  // running has to fire where the next one counts warnings.
  const { grant } = realGrant(
    { after: done => after(done as () => unknown) },
    { origins: ['https://app.localhost'] },
  )

  /** Permits whose context holds the marker cookies of `app.localhost`; `jar` is what the browser holds of them. */
  async function markedPermits(unspentMs?: number) {
    const permits = new WsConnectPermits(unspentMs)
    const jar = new Set<string>()
    const taking = { until: Promise.resolve() }
    await permits.markers.mark(
      {
        addCookies: async cookies => cookies.forEach(({ name }) => jar.add(name)),
        clearCookies: async filter => {
          await taking.until
          jar.delete(filter?.name ?? '')
        },
      },
      grant,
    )
    return { permits, jar, taking }
  }
  const image = {
    ...{ url: () => 'https://app.localhost/logo', method: () => 'GET', headers: () => ({}) },
    ...{ resourceType: () => 'image', redirectedFrom: () => null },
  }

  test('a socket whose page ends it before it dials is not connected, and holds nothing back', async () => {
    for (const kind of ['permitted', 'unjudged'] as const) {
      const { permits, jar, taking } = await markedPermits()
      const { promise, resolve: go } = Promise.withResolvers<void>()
      taking.until = promise
      const tap = recordingTap()
      const { page, connects } = fakePageRoute(URL_)
      const relayed = relayTappedWebSocket(
        page,
        { ...admitting(tap), dial: { kind, permits } },
        'no',
      )
      await new Promise(done => setImmediate(done)) // its turn began
      const asked = permits.markers.mustAskAgain(image)
      page.emitClose(1001, 'gone')
      go()
      await relayed
      assert.deepEqual([connects(), tap.closes, page.closes], [0, [], [{ code: 1006 }]], kind)
      assert.equal(await asked, true, `${kind}: a request that came meanwhile goes on`)
      assert.equal(jar.size, 3, `${kind}: the markers are back`)
      assert.equal(await isFree(permits), true)
      assert.equal(permits.redeem(authority), null)
    }
  })

  test('the end of a socket counts from before the scope is asked about it', async () => {
    const { permits, jar } = await markedPermits()
    const { page, connects } = fakePageRoute(URL_)
    let route: ((ws: typeof page) => Promise<void> | void) | null = null
    await installBrowserContextEgressGuards(
      { routeWebSocket: async (_pattern, handler) => void (route = handler as never) },
      {
        blockedReason: 'no',
        allowWebSocket: async () => {
          page.emitClose(1001, 'gone')
          return true
        },
        wsRelay: permitted(permits),
      },
    )
    await route!(page)
    assert.deepEqual([connects(), jar.size], [0, 3])
  })

  test('markers put away for a socket that never dials come back after the time a permit has', async t => {
    const warn = t.mock.method(console, 'warn', () => undefined)
    const { permits, jar } = await markedPermits(20)
    const alive = setInterval(() => undefined, 1_000)
    t.after(() => clearInterval(alive))
    await permits.markers.putAway(authority)
    assert.equal(jar.size, 0)
    assert.equal(await permits.markers.mustAskAgain(image), true)
    assert.equal(jar.size, 3)
    assert.equal(warn.mock.callCount(), 1)
  })

  test('a turn that lapses while the markers are being taken leaves every one of them in', async t => {
    t.mock.method(console, 'warn', () => undefined)
    const { permits, jar, taking } = await markedPermits(10)
    taking.until = new Promise(done => setTimeout(done, 60))
    await permits.markers.putAway(authority)
    assert.equal(await permits.markers.mustAskAgain(image), true)
    assert.equal(jar.size, 3)
    const late = { kind: 'tunnel', url: authority } as const
    assert.throws(() => permits.markers.admitForward(late), /unrelayed_hop_refused/)
  })

  test('a ws: socket waits for nobody and leaves the markers where they are', async () => {
    const { permits, jar } = await markedPermits()
    await permits.markers.putAway(authority)
    const { page, connects } = fakePageRoute('ws://app.localhost/live')
    await relayTappedWebSocket(page, permitted(permits), 'no')
    assert.equal(connects(), 1)
    const other = await markedPermits()
    const plain = fakePageRoute('ws://app.localhost/live')
    await relayTappedWebSocket(plain.page, permitted(other.permits), 'no')
    assert.deepEqual([plain.connects(), other.jar.size, jar.size], [1, 3, 0])
  })

  test('a refused dial never connects a wss: socket, and leaves a ws: one to the proxy', async () => {
    const relay: BrowserWsRelay = {
      ...admitting(recordingTap()),
      dial: { kind: 'refused', reason: 'test' },
    }
    const secure = fakePageRoute(URL_)
    await assert.rejects(relayTappedWebSocket(secure.page, relay, 'no'), /wss: socket refused/)
    assert.equal(secure.connects(), 0)
    const plain = fakePageRoute('ws://app.localhost/live')
    await relayTappedWebSocket(plain.page, relay, 'no')
    assert.equal(plain.connects(), 1)
  })

  test('a message is judged with the subprotocol its open socket is sure to speak', async () => {
    for (const [offered, assured] of [
      [[], null],
      [['graphql-transport-ws'], 'graphql-transport-ws'],
      [['graphql-transport-ws', 'graphql-ws'], 'graphql-transport-ws'],
      [['graphql-transport-ws', 'app.v1'], null],
    ] as const) {
      const { page } = fakePageRoute(URL_, [...offered])
      const seen: (string | null)[] = []
      const admitClientMessage: BrowserWsRelay['admitClientMessage'] = async m =>
        void seen.push(m.negotiatedSubprotocol)
      await relayTappedWebSocket(page, { ...admitting(recordingTap()), admitClientMessage }, 'no')
      await page.emitMessage('x')
      assert.deepEqual(seen, [assured])
    }
  })
})

describe('the page side of a routed socket', () => {
  /** Runs the seal in a fresh realm where `entry` describes the routing's entry point, then opens a page socket. */
  function pageSocketUnder(entry: PropertyDescriptor | null) {
    const opened: string[] = []
    class Found extends EventTarget {
      constructor(url: string) {
        super()
        opened.push(url)
      }
    }
    const realm: Record<string, unknown> = { EventTarget, DOMException, WebSocket: Found }
    if (entry) Object.defineProperty(realm, '__pwWebSocketDispatch', entry)
    runInNewContext(ROUTED_SOCKET_SEAL_SCRIPT, realm)
    const open = (): unknown => runInNewContext(`new WebSocket('wss://app.localhost/live')`, realm)
    return { realm, open, opened, Found }
  }
  const dispatch = () => undefined

  test('a missing, locked or foreign entry point leaves the document no WebSocket at all', () => {
    for (const entry of [
      null,
      { value: dispatch, writable: true, configurable: false },
      { value: dispatch, writable: false, configurable: false },
      { get: () => dispatch, configurable: true },
      { value: undefined, configurable: true },
    ]) {
      const { realm, open, opened, Found } = pageSocketUnder(entry)
      assert.throws(open, /no host routing/)
      assert.deepEqual(opened, [], 'the socket it found was never constructed')
      runInNewContext(`try { delete globalThis.WebSocket } catch {}; WebSocket = 1`, realm)
      assert.throws(open, /no host routing/)
      assert.notEqual(realm.WebSocket, Found)
    }
  })

  test('an installed routing is wrapped', () => {
    const routing = { value: dispatch, writable: true, configurable: true, enumerable: true }
    const { open, opened, Found } = pageSocketUnder(routing)
    assert.ok(!(open() instanceof Found), 'the page never holds the routed socket')
    assert.deepEqual(opened, ['wss://app.localhost/live'])
  })
})
