import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { describe, test } from 'node:test'
import { installBrowserContextEgressGuards } from '../src/server/boundary/browser/launch.ts'
import type { BrowserGuardWebSocketRoute } from '../src/server/boundary/browser/launch.ts'
import {
  BrowserWsVisitLedger,
  relayTappedWebSocket,
} from '../src/server/boundary/browser/scoped-browser-ws-tap.ts'
import type {
  BrowserObservedWsClose,
  BrowserObservedWsFrame,
  BrowserWsConnectionObservation,
  BrowserWsFrameTap,
  TappablePageWebSocketRoute,
  TappableWebSocketRoute,
} from '../src/server/boundary/browser/scoped-browser-ws-tap.ts'

type MessageHandler = (message: string | Buffer) => unknown
type CloseHandler = (code: number | undefined, reason: string | undefined) => unknown

/** One side of a fake Playwright `WebSocketRoute`: records what the relay sends/closes, lets the test emit inbound. */
interface FakeSide extends TappableWebSocketRoute {
  readonly sent: Array<string | Buffer>
  readonly closes: Array<{ code?: number; reason?: string }>
  emitMessage(message: string | Buffer): void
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
      onMessage(message)
    },
    emitClose: (code, reason) => {
      assert.ok(onClose, 'relay installed an onClose handler')
      onClose(code, reason)
    },
  }
}

function fakePageRoute(url: string): {
  page: TappablePageWebSocketRoute & FakeSide
  server: FakeSide
  connects: () => number
} {
  const server = fakeSide(url)
  let connects = 0
  const page = Object.assign(fakeSide(url), {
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

const sha = (bytes: string | Buffer) => createHash('sha256').update(bytes).digest('hex')

describe('browser_observed WebSocket frame relay tap', () => {
  test('relays both directions unchanged and tags every frame browser_observed', () => {
    const { page, server, connects } = fakePageRoute('wss://app.example/socket?token=secret#frag')
    const tap = recordingTap()
    relayTappedWebSocket(page, tap)
    assert.equal(connects(), 1)
    assert.equal(tap.opens.length, 1)
    assert.equal(
      tap.opens[0]!.url,
      'wss://app.example/socket',
      'query and fragment never reach the tap',
    )

    const binary = Buffer.from([0, 1, 2, 255])
    page.emitMessage('{"op":"subscribe"}')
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

  test('a tap failure never drops the relayed frame', () => {
    const { page, server } = fakePageRoute('wss://app.example/ws')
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
      relayTappedWebSocket(page, tap)
      page.emitMessage('hello')
    } finally {
      console.warn = warn
    }
    assert.deepEqual(server.sent, ['hello'])
    assert.equal(warnings.length, 1)
    assert.match(warnings[0]!, /sink down/)
  })

  test('server close is forwarded to the page with code and reason and recorded once', async () => {
    const { page, server } = fakePageRoute('wss://app.example/ws')
    const tap = recordingTap()
    relayTappedWebSocket(page, tap)
    server.emitClose(4001, 'session ended')
    page.emitClose(4001, 'session ended')
    assert.deepEqual(page.closes, [{ code: 4001, reason: 'session ended' }])
    assert.deepEqual(
      server.closes,
      [{ code: 4001, reason: 'session ended' }],
      'the page answer is forwarded (Playwright default)',
    )
    assert.equal(tap.closes.length, 1)
    assert.deepEqual(
      {
        closedBy: tap.closes[0]!.closedBy,
        code: tap.closes[0]!.code,
        reason: tap.closes[0]!.reason,
      },
      { closedBy: 'server', code: 4001, reason: 'session ended' },
    )
  })

  test('a page-initiated close completes: the server answer is forwarded back to the page', () => {
    const { page, server } = fakePageRoute('wss://app.example/ws')
    const tap = recordingTap()
    relayTappedWebSocket(page, tap)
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
      ['page'],
    )
  })

  test('page close without code is forwarded without inventing one', () => {
    const { page, server } = fakePageRoute('wss://app.example/ws')
    const tap = recordingTap()
    relayTappedWebSocket(page, tap)
    page.emitClose(undefined, undefined)
    assert.deepEqual(server.closes, [{}])
    assert.equal(tap.closes[0]!.closedBy, 'page')
    assert.equal(tap.closes[0]!.code, null)
  })
})

describe('BrowserWsVisitLedger (per-visit host tap)', () => {
  test('emits one observation per connection on close and settles open sockets on visit teardown', () => {
    const observations: BrowserWsConnectionObservation[] = []
    const ledger = new BrowserWsVisitLedger(o => observations.push(o), { kind: 'anonymous' })
    const a = fakePageRoute('wss://app.example/a')
    const b = fakePageRoute('wss://app.example/b')
    relayTappedWebSocket(a.page, ledger)
    relayTappedWebSocket(b.page, ledger)
    a.page.emitMessage('x')
    a.server.emitMessage('y')
    b.page.emitMessage('z')
    a.server.emitClose(1000, 'done')
    assert.equal(observations.length, 1)
    assert.equal(observations[0]!.url, 'wss://app.example/a')
    assert.equal(observations[0]!.frameCount, 2)
    assert.deepEqual(
      observations[0]!.frames.map(f => f.direction),
      ['c2s', 's2c'],
    )
    assert.deepEqual(observations[0]!.end, {
      kind: 'closed',
      closedBy: 'server',
      code: 1000,
      reason: 'done',
    })

    ledger.flush()
    assert.equal(observations.length, 2)
    assert.equal(observations[1]!.url, 'wss://app.example/b')
    assert.equal(observations[1]!.provenance, 'browser_observed')
    assert.deepEqual(observations[1]!.end, { kind: 'visit_teardown' })
    ledger.flush()
    assert.equal(observations.length, 2, 'flush is idempotent')
  })

  test('frame digests past the per-visit ceiling are counted, never kept', () => {
    const observations: BrowserWsConnectionObservation[] = []
    const ledger = new BrowserWsVisitLedger(o => observations.push(o), { kind: 'anonymous' })
    const { page } = fakePageRoute('wss://app.example/flood')
    relayTappedWebSocket(page, ledger)
    for (let i = 0; i < 2_050; i += 1) page.emitMessage(String(i))
    ledger.flush()
    const [obs] = observations
    assert.equal(obs!.frameCount, 2_050)
    assert.equal(obs!.frames.length, 2_048)
    assert.equal(obs!.framesOmitted, 2)
  })
})

describe('egress guard wsFrames mode', () => {
  async function routedHandler(
    mode: Parameters<typeof installBrowserContextEgressGuards>[1]['wsFrames'],
  ) {
    let handler: ((ws: BrowserGuardWebSocketRoute) => Promise<void> | void) | null = null
    await installBrowserContextEgressGuards(
      {
        routeWebSocket: async (_pattern, cb) => {
          handler = cb
        },
      },
      { blockedReason: 'blocked', allowWebSocket: () => true, wsFrames: mode },
    )
    assert.ok(handler)
    return handler as (ws: BrowserGuardWebSocketRoute) => Promise<void> | void
  }

  test('relay_tap relays an admitted socket through the host tap', async () => {
    const observations: BrowserWsConnectionObservation[] = []
    const ledger = new BrowserWsVisitLedger(o => observations.push(o), { kind: 'anonymous' })
    const handler = await routedHandler({ kind: 'relay_tap', tap: ledger })
    const { page, server, connects } = fakePageRoute('wss://app.example/live')
    await handler(page)
    assert.equal(connects(), 1)
    page.emitMessage('ping')
    assert.deepEqual(server.sent, ['ping'])
    ledger.flush()
    assert.equal(observations[0]!.frameCount, 1)
  })

  test('relay_tap fails closed (1008) on a route that cannot be relayed through the tap', async () => {
    const handler = await routedHandler({ kind: 'relay_tap', tap: recordingTap() })
    let connected = 0
    const closes: Array<{ code?: number; reason?: string }> = []
    await handler({
      url: () => 'wss://app.example/opaque',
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

  test('auto_forward keeps Playwright auto-forwarding (no handlers installed)', async () => {
    const handler = await routedHandler({ kind: 'auto_forward', reason: 'test' })
    const { page, connects } = fakePageRoute('wss://app.example/plain')
    let handlersInstalled = 0
    page.onMessage = () => {
      handlersInstalled += 1
    }
    page.onClose = () => {
      handlersInstalled += 1
    }
    await handler(page)
    assert.equal(connects(), 1)
    assert.equal(handlersInstalled, 0)
  })
})
