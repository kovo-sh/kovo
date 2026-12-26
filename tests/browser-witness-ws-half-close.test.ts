/**
 * The shared WebSocket close ledger (`browser-ws-witness.ts`) under both recorders: a half-closed relayed socket keeps
 * its trailing server frames and its principal channel until the answering close, and a persistent cross-site socket
 * never holds a drain, yet is only judged once its page is gone. Fakes stand at the browser process edge only.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { BrowserWsCloseLedger } from '../src/server/boundary/browser/browser-ws-witness.ts'
import {
  attachCrossSiteWireRecorder,
  type CrossSiteWireRecorder,
} from '../src/server/boundary/browser/cross-site-ws-recorder.ts'
import type {
  PlaywrightBrowserContext,
  PlaywrightLivePage,
} from '../src/server/boundary/browser/launch.ts'
import {
  BrowserWsVisitLedger,
  relayTappedWebSocket,
  type BrowserWsConnectionObservation,
  type TappableWebSocketRoute,
} from '../src/server/boundary/browser/scoped-browser-ws-tap.ts'
import {
  judgeCrossSiteCswsh,
  type CrossSiteCswshDeps,
} from '../src/server/verify/coding-prove/prove-cross-site-cswsh.ts'
import type { CrossSitePageRecord } from '../src/server/verify/coding-prove/prove-cross-site-round-records.ts'
import type { CrossSiteDiffInput } from '../src/server/verify/coding-prove/prove-diff.ts'

describe('BrowserWsCloseLedger', () => {
  test('the first close half-closes, only the other side answers it, and a settled socket is final', () => {
    const ledger = new BrowserWsCloseLedger<string>()
    ledger.closeSide('page', 1000, 'bye')
    ledger.closeSide('page', 4000, 'again')
    const half = { kind: 'half_closed', initiatedBy: 'page', code: 1000, reason: 'bye' }
    assert.deepEqual(ledger.end, half)
    ledger.retain('trailing')
    ledger.closeSide('server', 1001, '')
    const closed = { ...half, kind: 'closed', peerCode: 1001 }
    assert.deepEqual(ledger.end, closed)
    ledger.closeBoth('host', 1008, 'refused')
    ledger.teardown()
    ledger.retain('late')
    assert.deepEqual(ledger.end, closed)
    assert.deepEqual([ledger.frames, ledger.omitted], [['trailing'], 1], 'a late frame is counted')
  })

  test('a whole-connection close keeps the close that started it, and teardown names the half-closed side', () => {
    const half = () => {
      const ledger = new BrowserWsCloseLedger<string>()
      ledger.closeSide('server', 1001, 'restart')
      return ledger
    }
    const refused = half()
    refused.closeBoth('host', 1008, 'refused')
    assert.deepEqual(refused.end, {
      kind: 'closed',
      initiatedBy: 'server',
      code: 1001,
      reason: 'restart',
      peerCode: null,
    })
    const torn = half()
    torn.teardown()
    assert.deepEqual(torn.end, { kind: 'visit_teardown', halfClosedBy: 'server' })
  })
})

/** One side of a routed socket: the Playwright process edge. */
function side() {
  const on = {
    message: (_: string | Buffer): unknown => assert.fail('no message handler'),
    close: (_code?: number, _reason?: string): unknown => assert.fail('no close handler'),
  }
  const sent: (string | Buffer)[] = []
  const route: TappableWebSocketRoute = {
    url: () => 'ws://app.example/live',
    send: message => void sent.push(message),
    onMessage: handler => void (on.message = handler),
    onClose: handler => void (on.close = handler),
    close: () => undefined,
  }
  return { route, on, sent }
}

/** A relayed persona socket on a visit ledger, with what the ledger emitted and its channel's closes. */
async function relayed(admitClientMessage: () => Promise<void> = async () => undefined) {
  const [page, server] = [side(), side()]
  const observations: BrowserWsConnectionObservation[] = []
  const channelCloses: boolean[] = []
  const ledger = new BrowserWsVisitLedger(o => observations.push(o), {
    kind: 'persona',
    openChannel: () => ({ close: active => void channelCloses.push(active) }),
  })
  await relayTappedWebSocket(
    { ...page.route, protocols: () => [], connectToServer: () => server.route },
    { tap: ledger, admitClientMessage, dial: { kind: 'open', reason: 'test: no proxy' } },
    'blocked',
  )
  return { page, server, ledger, observations, channelCloses }
}

describe('a relayed socket (Mode 1)', () => {
  test('frames the server sends after the page closed are kept, and the channel is held until it answers', async t => {
    const warn = t.mock.method(console, 'warn', () => undefined)
    const { page, server, ledger, observations, channelCloses } = await relayed()
    await page.on.message('subscribe')
    page.on.close(1000, 'bye')
    for (const text of ['a', 'b', 'c']) server.on.message(text)
    assert.deepEqual([observations.length, channelCloses], [0, []], 'half-closed, not settled')
    server.on.close(1000, 'bye')
    page.on.close(1000, 'bye') // Playwright's page side confirms the forwarded close.
    ledger.flush()

    assert.equal(observations.length, 1)
    const [seen] = observations
    assert.deepEqual(
      seen!.frames.map(f => [f.seq, f.direction]),
      [
        [0, 'c2s'],
        [1, 's2c'],
        [2, 's2c'],
        [3, 's2c'],
      ],
    )
    assert.deepEqual([seen!.frameCount, seen!.framesOmitted], [4, 0])
    assert.deepEqual(seen!.end, {
      kind: 'closed',
      initiatedBy: 'page',
      code: 1000,
      reason: 'bye',
      peerCode: 1000,
    })
    assert.deepEqual(page.sent, ['a', 'b', 'c'])
    assert.deepEqual(channelCloses, [true])
    assert.equal(warn.mock.callCount(), 0)
  })

  test('a close the server never answers settles on visit teardown', async () => {
    const { page, server, ledger, observations, channelCloses } = await relayed()
    page.on.close(1000, 'bye')
    server.on.message('trailing')
    ledger.flush()
    assert.deepEqual(observations[0]!.end, { kind: 'visit_teardown', halfClosedBy: 'page' })
    assert.equal(observations[0]!.frameCount, 1)
    assert.deepEqual(channelCloses, [false], 'the page sent nothing')
  })

  test('a refused message settles the socket at once', async () => {
    const { page, observations, channelCloses } = await relayed(() => Promise.reject(new Error()))
    await page.on.message('bad')
    const end = observations[0]?.end
    assert.deepEqual(end?.kind === 'closed' && [end.initiatedBy, end.code], ['host', 1008])
    assert.deepEqual(channelCloses, [false])
  })
})

const CANARY_ORIGIN = 'https://kovo-xs-0123456789abcdef.invalid'
const TARGET = 'http://app.example'

/** The real cross-site recorder over a fake CDP session, after it saw one socket send its handshake. */
async function crossSiteSocket() {
  const listeners = new Map<string, (p: unknown) => void>()
  const cdp = {
    send: async (method: string) =>
      method === 'Page.getFrameTree'
        ? { frameTree: { frame: { id: 'F', url: `${CANARY_ORIGIN}/page` } } }
        : {},
    on: (event: string, listener: (p: unknown) => void) => void listeners.set(event, listener),
  }
  const recorder = await attachCrossSiteWireRecorder(
    { newCDPSession: async () => cdp } as unknown as PlaywrightBrowserContext,
    {} as unknown as PlaywrightLivePage,
    'ctx-1',
    Buffer.alloc(32, 1),
    () => null,
  )
  const emit = (event: string, params: object) => {
    const listener = listeners.get(`Network.${event}`)
    assert.ok(listener, `the recorder listens to ${event}`)
    listener({ requestId: 'w', ...params })
  }
  emit('webSocketCreated', { url: 'ws://app.example/live' })
  emit('webSocketWillSendHandshakeRequest', { request: { headers: {} } })
  const upgrade = () =>
    emit('webSocketHandshakeResponseReceived', { response: { status: 101, headers: {} } })
  const receive = (payloadData: string) =>
    emit('webSocketFrameReceived', { response: { opcode: 1, payloadData } })
  return { recorder, emit, upgrade, receive }
}

/** Whether `drain` settles by itself (its abort signal never fires). */
async function drains(recorder: CrossSiteWireRecorder): Promise<boolean> {
  let done = false
  void recorder.drain(new AbortController().signal).then(() => (done = true))
  await new Promise(resolve => setImmediate(resolve))
  return done
}

const captureOf = (recorder: CrossSiteWireRecorder) => {
  const [only] = recorder.webSockets()
  assert.ok(only?.kind === 'settled')
  return only.capture
}

/** Judge a call whose probe page is `recorder`'s, with no control page. */
function judged(recorder: CrossSiteWireRecorder) {
  const page = {
    origin: CANARY_ORIGIN,
    targetOrigin: TARGET,
    session: Object.assign(recorder, {
      browserContextId: 'ctx-1',
      authenticated: true,
      sessionCookies: [],
    }),
  } as unknown as CrossSitePageRecord
  const input = {
    ownerPages: [page],
    twinPages: [],
    twinBefore: null,
    twinAfter: null,
    victimBefore: null,
    victimAfter: null,
  } as unknown as CrossSiteDiffInput
  const deps: CrossSiteCswshDeps = {
    judge: evaluate => evaluate(),
    readbackOf: () => null,
    windowBreach: () => null,
    roundTraffic: () => ({ kind: 'lossless', requests: [] }),
  }
  return judgeCrossSiteCswsh(input, [], deps)
}

describe('a cross-site socket (Mode 2)', () => {
  test('drain waits for the handshake, never for a persistent socket to close', async () => {
    const { recorder, upgrade, receive } = await crossSiteSocket()
    assert.equal(await drains(recorder), false, 'the handshake is unanswered')
    assert.deepEqual(await recorder.drain(AbortSignal.abort()), {
      kind: 'deadline',
      pending: ['websocket'],
    })
    upgrade()
    assert.equal(await drains(recorder), true)
    receive('tick')
    assert.deepEqual(captureOf(recorder).end, { kind: 'open' })
    recorder.teardown()
    const { end, frames, omitted } = captureOf(recorder)
    assert.deepEqual(end, { kind: 'visit_teardown', halfClosedBy: null })
    assert.deepEqual([frames.length, omitted], [1, 0])
  })

  test('a close Chromium reports settles the socket without inventing who closed it', async () => {
    const { recorder, emit, upgrade } = await crossSiteSocket()
    upgrade()
    emit('webSocketClosed', {})
    recorder.teardown()
    assert.deepEqual(captureOf(recorder).end, {
      kind: 'closed',
      initiatedBy: 'unattributed',
      code: null,
      reason: null,
      peerCode: null,
    })
  })

  test('teardown never turns an unanswered handshake into an outcome', async () => {
    const { recorder } = await crossSiteSocket()
    recorder.teardown()
    assert.equal(recorder.webSockets()[0]?.kind, 'unsettled')
    const outcome = judged(recorder)
    assert.equal(outcome.kind === 'incomplete' && outcome.reasonCode, 'cswsh_handshake_unsettled')
  })

  test('a socket is judged only once its frame log is final', async () => {
    const { recorder, upgrade } = await crossSiteSocket()
    upgrade()
    const live = judged(recorder)
    assert.equal(live.kind === 'incomplete' && live.reasonCode, 'cswsh_socket_unsettled')
    recorder.teardown()
    assert.equal(judged(recorder).kind, 'judged', 'a persistent socket still reaches the kernel')
  })
})
