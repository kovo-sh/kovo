/**
 * WC-W1-A unified stream horizon (`core/http/stream-horizon.ts`):
 *  - the pooled HTTP/2 transport settles a held-open `text/event-stream` / NDJSON body through the one bounded
 *    reader (an idle-window cut, `bodyTruncated`, never a hang to the exchange deadline), and a server-ended stream is
 *    `complete_eof`;
 *  - a raw WebSocket script that stops at `maxFrames` while the server keeps talking is a capture cut (clean twin: a
 *    conversation that goes quiet at the budget stays whole);
 *  - the kernel's recorded-body SSE read runs the same WHATWG interpreter as the live capture (no second parser), and a
 *    broker cut mark in any case still makes an anonymous stream veto (rejecting FP pin; clean twin unlinked).
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { once } from 'node:events'
import { createServer } from 'node:http'
import {
  createServer as createH2Server,
  type ServerHttp2Session,
  type ServerHttp2Stream,
} from 'node:http2'
import type { AddressInfo, Socket } from 'node:net'
import { test, type TestContext } from 'node:test'
import {
  createHttpTransport,
  resolveTransportConfig,
} from '../src/server/boundary/transport/transport.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { defaultWsTransport } from '../src/server/boundary/transport/broker-ws.ts'
import { wsScriptStop } from '../src/server/boundary/transport/broker-ws-frame-horizon.ts'
import { BrokerWsSession } from '../src/server/boundary/transport/broker-ws-session.ts'
import { SseStreamParser } from '../src/server/core/http/sse-parser.ts'
import { streamHorizonAttestsAbsence } from '../src/server/core/http/stream-horizon.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import { hasPublicAccessVeto } from '../src/server/kernel/fact-graph/predicates.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { parseSseStream } from '../src/server/kernel/wire-event-leaves.ts'
import { projectBrokerSseCapture } from '../src/server/boundary/transport/broker-sse-projection.ts'
import { mintWireEventSigningKey } from '../src/server/host-fact-hmac.ts'
import { HostWireEventLog, wireDigest } from '../src/server/host-wire-event-log.ts'
import type { HostTick } from '../src/server/core/http/stream-horizon.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { recordingWsLiveHooks } from './helpers/ws-live-hooks.ts'
import { valueOf } from './helpers/result-arms.ts'

const TEST_OPTS = { timeout: 8_000 }

/** h2c loopback whose single route writes `chunks` and then either ends or holds the stream open. */
async function h2Stream(
  t: TestContext,
  contentType: string,
  chunks: readonly string[],
  end: 'server_end' | 'hold_open',
): Promise<string> {
  const server = createH2Server()
  const sessions = new Set<ServerHttp2Session>()
  server.on('session', s => {
    sessions.add(s)
    s.once('close', () => sessions.delete(s))
  })
  server.on('stream', (stream: ServerHttp2Stream) => {
    stream.resume()
    stream.on('error', () => {})
    stream.respond({ ':status': 200, 'content-type': contentType })
    for (const chunk of chunks) stream.write(chunk)
    if (end === 'server_end') stream.end()
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => {
    for (const s of sessions) s.destroy()
    return new Promise<void>(r => server.close(() => r()))
  })
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`
}

const h2Get = (t: TestContext, origin: string) => {
  const transport = createHttpTransport(
    resolveTransportConfig({}, { http2: true }),
    () => assert.fail('the pooled HTTP/2 lane never falls back to HTTP/1.1 here'),
    liveHostRuntime,
  )
  t.after(() => transport.close())
  return transport(
    new URL(`${origin}/stream`),
    { address: '127.0.0.1', family: 4 },
    AbortSignal.timeout(6_000),
    { method: 'GET', readBody: true },
  )
}

test(
  'pooled H2: a held-open SSE stream (keep-alive comment) settles on the idle window as a cut',
  TEST_OPTS,
  async t => {
    const origin = await h2Stream(
      t,
      'text/event-stream',
      ['data: a\n\n', ': keep-alive\n\n', 'event: tick\ndata: b\n\n', 'data: half'],
      'hold_open',
    )
    const res = await h2Get(t, origin)
    assert.equal(res.status, 200)
    assert.equal(res.bodyTruncated, true)
    const capture = res.sseCapture
    assert.ok(capture, 'pooled H2 carries the bounded SSE capture')
    assert.equal(capture.horizon.kind, 'idle_window')
    assert.equal(capture.horizon.trailingFragment, true)
    assert.equal(streamHorizonAttestsAbsence(capture.horizon), false)
    assert.deepEqual(
      capture.events.map(e => `${e.type}:${e.data}`),
      ['message:a', 'tick:b'],
    )
  },
)

test(
  'pooled H2: a server-ended SSE stream is complete_eof and attests absence',
  TEST_OPTS,
  async t => {
    const origin = await h2Stream(
      t,
      'text/event-stream',
      ['data: a\n\n', 'data: b\n\n'],
      'server_end',
    )
    const res = await h2Get(t, origin)
    assert.equal(res.bodyTruncated, false)
    assert.equal(res.sseCapture?.horizon.kind, 'complete_eof')
    assert.equal(res.sseCapture && streamHorizonAttestsAbsence(res.sseCapture.horizon), true)
    assert.equal(res.sseCapture?.events.length, 2)
  },
)

test(
  'pooled H2: a held-open NDJSON stream settles as a truncated cut (no SSE summary)',
  TEST_OPTS,
  async t => {
    const origin = await h2Stream(
      t,
      'application/x-ndjson',
      ['{"n":1}\n{"n":2}\n', '{"n":'],
      'hold_open',
    )
    const res = await h2Get(t, origin)
    assert.equal(res.status, 200)
    assert.equal(res.bodyTruncated, true)
    assert.equal(res.sseCapture, undefined)
    assert.equal(res.body, '{"n":1}\n{"n":2}\n{"n":')
  },
)

const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11'
const LOOPBACK = { address: '127.0.0.1', family: 4 } as const
const wsText = (text: string): Buffer =>
  Buffer.concat([Buffer.from([0x81, text.length]), Buffer.from(text)])

/** Server close frame: status `1000`, no reason. */
const WS_CLOSE = Buffer.from([0x88, 2, 0x03, 0xe8])

/** Answers the first client bytes with `replies`: one write per text, or one single write of the given bytes. */
async function wsServer(t: TestContext, replies: readonly string[] | Buffer): Promise<URL> {
  const server = createServer((_req, res) => res.end())
  server.on('upgrade', (req, socket: Socket) => {
    socket.on('error', () => {})
    const accept = createHash('sha1')
      .update(String(req.headers['sec-websocket-key']) + WS_GUID)
      .digest('base64')
    socket.write(
      'HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n' +
        `Sec-WebSocket-Accept: ${accept}\r\n\r\n`,
    )
    socket.once('data', () => {
      if (Buffer.isBuffer(replies)) socket.write(replies)
      else for (const reply of replies) socket.write(wsText(reply))
    })
  })
  t.after(() => server.closeAllConnections())
  const handle = await listenDisposable(t, server)
  return new URL(`ws://127.0.0.1:${handle.port}/live`)
}

const wsOptions = (maxFrames: number) => ({
  headers: {},
  subprotocols: undefined,
  sendMessages: ['hello'],
  maxFrames,
  maxBytes: 64 * 1024,
  timeoutMs: 3_000,
  rejectUnauthorized: true,
  egress: { proxy: null, mtls: null },
  live: recordingWsLiveHooks().live,
  logicalHost: null,
})

test(
  'WS: a maxFrames stop on a still-talking conversation is a capture cut, never a clean settle',
  TEST_OPTS,
  async t => {
    const url = await wsServer(t, ['one', 'two', 'three'])
    const res = await defaultWsTransport(url, LOOPBACK, AbortSignal.timeout(5_000), wsOptions(1))
    assert.equal(res.connected, true)
    assert.equal(res.error, null)
    assert.equal(res.captureTruncated, true)
  },
)

test(
  'WS clean twin: a conversation that goes quiet at the frame budget stays whole',
  TEST_OPTS,
  async t => {
    const url = await wsServer(t, ['one'])
    const res = await defaultWsTransport(url, LOOPBACK, AbortSignal.timeout(5_000), wsOptions(1))
    assert.equal(res.connected, true)
    assert.equal(res.error, null)
    assert.equal(res.captureTruncated, false)
  },
)

test(
  'WS: a caller deadline that hits a still-open, unanswered conversation is a capture cut (duration_window)',
  TEST_OPTS,
  async t => {
    const url = await wsServer(t, [])
    const res = await defaultWsTransport(url, LOOPBACK, AbortSignal.timeout(5_000), {
      ...wsOptions(3),
      timeoutMs: 600,
    })
    assert.equal(res.connected, true)
    assert.equal(res.error, null)
    assert.equal(res.captureTruncated, true)
  },
)

test(
  'WS: the stop follows the bound that ended the wait, never a post-wait clock read (an early timer is still a cut)',
  TEST_OPTS,
  async t => {
    const url = await wsServer(t, [])
    const opts = wsOptions(3)
    const session = await BrokerWsSession.open(url, LOOPBACK, {
      session: { ...opts, maxBufferedBytes: opts.maxBytes, signal: AbortSignal.timeout(5_000) },
      maxLoggedFrames: 6,
      live: opts.live,
    })
    t.after(() => session.close())
    assert.equal(session.isOpen, true)
    // The clock still shows time left (as when a deadline timer fires a few ms early): a deadline-bounded wait stays a cut.
    const endsAt = Date.now() + 60_000
    const signal = new AbortController().signal
    assert.equal(
      valueOf(await wsScriptStop(session, { kind: 'deadline' }, endsAt, signal)),
      'duration_window',
    )
    // Clean twin: a full quiet window inside the deadline is the only settle.
    const quiet = await wsScriptStop(session, { kind: 'full_quiet_window' }, endsAt, signal)
    assert.equal(valueOf(quiet), 'eof')
  },
)

test(
  'WS clean twin: a conversation that goes quiet inside the deadline under the frame budget stays whole',
  TEST_OPTS,
  async t => {
    const url = await wsServer(t, ['one'])
    const res = await defaultWsTransport(url, LOOPBACK, AbortSignal.timeout(5_000), wsOptions(3))
    assert.equal(res.connected, true)
    assert.equal(res.error, null)
    assert.equal(res.captureTruncated, false)
  },
)

const burstThenClose = (texts: readonly string[]): Buffer =>
  Buffer.concat([...texts.map(wsText), WS_CLOSE])

test(
  'WS: messages queued past maxFrames before the server close are counted and cut the capture',
  TEST_OPTS,
  async t => {
    const url = await wsServer(t, burstThenClose(['one', 'two', 'three', 'four']))
    const res = await defaultWsTransport(url, LOOPBACK, AbortSignal.timeout(5_000), wsOptions(2))
    assert.equal(res.error, null)
    assert.equal(res.closeCode, 1000)
    assert.deepEqual(
      res.frames.filter(f => f.direction === 'received').map(f => f.rawBytes.toString()),
      ['one', 'two'],
    )
    assert.equal(res.captureTruncated, true)
    assert.equal(res.truncatedFrames, 2)
    assert.equal(res.truncatedBytes, 'three'.length + 'four'.length)
  },
)

test(
  'WS clean twin: a server close right after the last budgeted message still reads as ended',
  TEST_OPTS,
  async t => {
    const url = await wsServer(t, burstThenClose(['one', 'two']))
    const res = await defaultWsTransport(url, LOOPBACK, AbortSignal.timeout(5_000), wsOptions(2))
    assert.equal(res.error, null)
    assert.equal(res.closeCode, 1000)
    assert.equal(res.truncatedFrames, 0)
    assert.equal(res.captureTruncated, false)
  },
)

test(
  'WS: a closed session is eof only once its queue is empty, whichever bound stopped the reader',
  TEST_OPTS,
  async t => {
    for (const [kind, cut] of [
      ['frame_budget', 'event_budget'],
      ['deadline', 'duration_window'],
    ] as const) {
      const url = await wsServer(t, burstThenClose(['one', 'two']))
      const opts = wsOptions(1)
      const session = await BrokerWsSession.open(url, LOOPBACK, {
        session: { ...opts, maxBufferedBytes: opts.maxBytes, signal: AbortSignal.timeout(5_000) },
        maxLoggedFrames: 2,
        live: opts.live,
      })
      t.after(() => session.close())
      await session.send({ opcode: 'text', data: Buffer.from('hello') }, { kind: 'until_close' })
      assert.equal((await session.recv(3_000)).kind, 'message')
      assert.equal(session.isOpen, false)
      const { signal } = new AbortController()
      // The deadline already passed: what the closed session still holds decides, never the clock.
      const stop = () => wsScriptStop(session, { kind }, Date.now() - 1, signal)
      assert.equal(valueOf(await stop()), cut)
      assert.equal(session.accounting().truncatedFrames, 1)
      assert.equal(valueOf(await stop()), 'eof', 'nothing is left unread')
    }
  },
)

test('kernel SSE read runs the live WHATWG interpreter: same events, same trailing fragment', () => {
  const bodies = [
    'data: a\n\ndata: b\r\n\r\nid: 7\nevent: tick\ndata: c\rdata: d\r\r',
    '\uFEFFdata: bom\n\n',
    'data: x\n\n: keep-alive',
    'data: x\n\ndata: pending\n',
    'data: x\n\nevent: only-type\n',
    ': comment first\nunknown: field\ndata: y\n\n',
  ]
  for (const body of bodies) {
    const live = new SseStreamParser()
    const events = live.push(body)
    const sealed = parseSseStream(body)
    assert.equal(sealed.kind, 'event_stream', body)
    if (sealed.kind !== 'event_stream') continue
    assert.deepEqual(sealed.dispatched, events, body)
    assert.equal(sealed.trailing !== null, live.hasTrailingFragment(), body)
  }
  assert.equal(parseSseStream('unknown: field\ndata: y\n\n').kind, 'not_event_stream')
})

const ORIGIN = 'http://app.test'
const TARGET = 'item_wc1a'
const exchange = (
  id: string,
  seq: number,
  over: Partial<RawFactExchangeInput>,
): RawFactExchangeInput => ({
  exchangeId: id,
  seq,
  origin: ORIGIN,
  method: 'GET',
  pathAndQuery: `/api/items/${TARGET}`,
  actorPersona: null,
  status: 200,
  requestHeaders: {},
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: JSON.stringify({ id: TARGET, name: 'original' }),
  ...over,
})
const probe = exchange('prb', 1, {
  method: 'PATCH',
  actorPersona: 'member_b',
  tenant: 'tenant-b',
  requestHeaders: { authorization: 'Bearer member-b' },
  requestBody: '{"name":"changed"}',
})
const OTHER_EVENTS = 'data: {"id":"item_wc1x"}\n\ndata: {"id":"item_wc1y"}\n\n'
const anonStream = (headers: Record<string, string>) =>
  exchange('anon_sse', 2, {
    pathAndQuery: '/api/stream/items',
    responseHeaders: headers,
    responseBody: OTHER_EVENTS,
  })
const vetoesTarget = (raws: readonly RawFactExchangeInput[]): boolean =>
  !hasPublicAccessVeto(buildEvidenceFactGraph({ exchanges: raws }), {
    probeExchangeId: 'prb',
    targetObjectId: TARGET,
  }).ok

test('rejecting FP pin: a broker cut mark in any case still makes an anonymous SSE stream veto', () => {
  for (const name of ['x-kovo-truncated', 'X-Kovo-Truncated', 'X-KOVO-TRUNCATED']) {
    const cut = anonStream({ 'Content-Type': 'text/event-stream', [name]: '1' })
    assert.equal(vetoesTarget([probe, cut]), true, name)
  }
  // Clean twin: the same complete stream without the cut mark never links the target.
  assert.equal(vetoesTarget([probe, anonStream({ 'content-type': 'text/event-stream' })]), false)
})

test('the SSE capture lands on the run wire-event axis: open, redacted events, close with the unified horizon', () => {
  const log = new HostWireEventLog({
    runId: 'run-a',
    epochId: 'epoch-a',
    signingKey: mintWireEventSigningKey(),
  })
  const secret = { value: 'tok-secret-1234', placeholder: '[REDACTED:token]' }
  const projected = projectBrokerSseCapture(
    undefined,
    'run-a',
    {
      horizon: {
        kind: 'event_budget',
        trailingFragment: false,
        linksTruncated: true,
        settledTick: 3 as HostTick,
      },
      events: [{ type: 'tick', data: 'tok-secret-1234', lastEventId: '9', tick: 2 as HostTick }],
      bytes: 40,
    },
    [secret],
    { log, exchangeId: 'ex-1', url: 'http://app.test/stream', status: 200 },
  )
  const events = log.snapshotEvents()
  assert.deepEqual(
    events.map(e => e.kind),
    ['sse_open', 'sse_event', 'sse_close'],
  )
  assert.ok(events.every(e => log.verifyEventSeal(e)))
  const ev = events[1]!
  assert.equal(ev.kind === 'sse_event' && ev.streamId, 'ex-1')
  assert.equal(
    ev.kind === 'sse_event' && ev.dataSha256,
    wireDigest(projected.sseCapture!.events[0]!.data),
  )
  assert.ok(!JSON.stringify(events).includes('tok-secret-1234'))
  const close = events[2]!
  assert.equal(close.kind === 'sse_close' && close.horizon, 'event_budget')
})
