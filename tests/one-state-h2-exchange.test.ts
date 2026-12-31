/**
 * The order of events in one HTTP/2 exchange, through `createHttpTransport` against a real loopback h2c peer. Node's own
 * `http2.client.stream.*` diagnostics channels hand over the client stream and fix the order of two events: `created`
 * fires inside `session.request()`, and `finish` fires when the response headers are in but `response` is not out yet.
 */
import assert from 'node:assert/strict'
import { subscribe, unsubscribe } from 'node:diagnostics_channel'
import { errorMonitor } from 'node:events'
import {
  constants,
  performServerHandshake,
  type ClientHttp2Stream,
  type ServerHttp2Stream,
} from 'node:http2'
import type { Socket } from 'node:net'
import { test, type TestContext } from 'node:test'
import { setImmediate as tick } from 'node:timers/promises'
import { wireFailureOf } from '../src/server/boundary/egress/wire-stream.ts'
import {
  createHttpTransport,
  resolveTransportConfig,
} from '../src/server/boundary/transport/transport.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { listenDisposable } from './helpers/disposable.ts'

const TEST_OPTS = { timeout: 5_000 }
const LOOPBACK = { address: '127.0.0.1', family: 4 } as const
const timeout = () => new DOMException('deadline canary', 'TimeoutError')

/** Run `act` with each client stream at the moment Node publishes `event` for it. */
function onClientStream(
  t: TestContext,
  event: 'created' | 'finish',
  act: (stream: ClientHttp2Stream) => void,
): void {
  const channel = `http2.client.stream.${event}`
  const listener = (message: unknown) => act((message as { stream: ClientHttp2Stream }).stream)
  subscribe(channel, listener)
  t.after(() => unsubscribe(channel, listener))
}

/** Every `uncaughtException` raised until the test ends. */
function uncaughtErrors(t: TestContext): readonly unknown[] {
  const seen: unknown[] = []
  const spy = (err: unknown) => void seen.push(err)
  process.on('uncaughtException', spy)
  t.after(() => process.off('uncaughtException', spy))
  return seen
}

/** One exchange with a peer that answers through `onStream`; `streams` are the client's own streams. */
async function exchange(
  t: TestContext,
  readBody: boolean,
  onStream: (stream: ServerHttp2Stream) => void,
) {
  const { server, origin } = await listenDisposable(t, () => undefined)
  server.off('connection', server.listeners('connection')[0] as (socket: Socket) => void)
  server.on('connection', (socket: Socket) => {
    socket.on('error', () => {})
    const session = performServerHandshake(socket)
    session.on('error', () => {})
    session.on('stream', stream => {
      stream.on('error', () => {})
      onStream(stream)
    })
  })
  const transport = createHttpTransport(
    resolveTransportConfig({}, { http2: true }),
    () => assert.fail('a submitted h2 request never falls back to HTTP/1.1'),
    liveHostRuntime,
  )
  t.after(() => transport.close())
  const streams: ClientHttp2Stream[] = []
  onClientStream(t, 'created', stream => void streams.push(stream))
  const controller = new AbortController()
  const send = () =>
    transport(new URL(`${origin}/`), LOOPBACK, controller.signal, { method: 'GET', readBody })
  return { controller, streams, send }
}

/** The error `call` rejects with. */
const failureOf = (call: Promise<unknown>): Promise<unknown> =>
  call.then(
    () => assert.fail('the exchange must reject'),
    (err: unknown) => err,
  )

const partialBody = (stream: ServerHttp2Stream) => {
  stream.respond({ ':status': 200, 'content-type': 'text/plain' })
  stream.write('part')
}

/** Fail a settled exchange's stream. Only watches (`errorMonitor`): a real listener here would itself catch the error. */
async function failLate(stream: ClientHttp2Stream): Promise<void> {
  const late = new Error('late stream error')
  const closed = Promise.withResolvers<void>()
  let seen: unknown = null
  stream.once(errorMonitor, err => (seen = err))
  stream.once('close', () => closed.resolve())
  stream.destroy(late)
  await closed.promise
  await tick()
  assert.equal(seen, late, 'the late error really was emitted')
}

test(
  'headers, then abort: the reason names the headers phase and the peer sees a cancel',
  TEST_OPTS,
  async t => {
    const reason = timeout()
    const cancelled = Promise.withResolvers<number>()
    const x = await exchange(t, true, stream => {
      stream.once('close', () => cancelled.resolve(stream.rstCode ?? -1))
      x.controller.abort(reason)
    })
    assert.equal(await failureOf(x.send()), reason)
    assert.equal(wireFailureOf(reason), 'headers_timeout')
    assert.equal(await cancelled.promise, constants.NGHTTP2_CANCEL)
  },
)

test(
  'abort between the submission and the abort listener: the headers phase, no wait for the peer',
  TEST_OPTS,
  async t => {
    const reason = timeout()
    const x = await exchange(t, true, () => {})
    onClientStream(t, 'created', () => x.controller.abort(reason))
    assert.equal(await failureOf(x.send()), reason)
    assert.equal(wireFailureOf(reason), 'headers_timeout')
    assert.equal(x.streams[0]?.rstCode, constants.NGHTTP2_CANCEL)
  },
)

test(
  'abort, then the response event: the abort stands and the body is never read',
  TEST_OPTS,
  async t => {
    const reason = timeout()
    const x = await exchange(t, true, partialBody)
    const responded = Promise.withResolvers<number>()
    onClientStream(t, 'finish', stream => {
      // Registered last, so it runs after the exchange's own `response` listener.
      stream.once('response', () => responded.resolve(stream.listenerCount('data')))
      x.controller.abort(reason)
    })
    assert.equal(await failureOf(x.send()), reason)
    assert.equal(wireFailureOf(reason), 'headers_timeout')
    assert.equal(await responded.promise, 0, 'no body reader on a settled exchange')
  },
)

test('the response event, then abort: the reason names the body phase', TEST_OPTS, async t => {
  const reason = timeout()
  const x = await exchange(t, true, partialBody)
  onClientStream(t, 'finish', stream => {
    stream.once('response', () => x.controller.abort(reason))
  })
  assert.equal(await failureOf(x.send()), reason)
  assert.equal(wireFailureOf(reason), 'body_timeout')
  assert.equal(x.streams[0]?.rstCode, constants.NGHTTP2_CANCEL)
})

test(
  'a stream error before the headers, then its close: the error is the answer',
  TEST_OPTS,
  async t => {
    const x = await exchange(t, true, stream => stream.close(constants.NGHTTP2_INTERNAL_ERROR))
    const err = await failureOf(x.send())
    assert.equal((err as { code?: unknown }).code, 'ERR_HTTP2_STREAM_ERROR')
    assert.equal(wireFailureOf(err), null)
  },
)

test(
  'a late stream error never escapes: after an abort in either phase, and after an answer',
  TEST_OPTS,
  async t => {
    const uncaught = uncaughtErrors(t)

    const beforeHeaders = await exchange(t, true, () => beforeHeaders.controller.abort(timeout()))
    await failureOf(beforeHeaders.send())
    await failLate(beforeHeaders.streams[0]!)

    const inBody = await exchange(t, true, partialBody)
    onClientStream(t, 'finish', stream => {
      stream.once('response', () => inBody.controller.abort(timeout()))
    })
    await failureOf(inBody.send())
    await failLate(inBody.streams[0]!)
    assert.deepEqual(uncaught, [])
  },
)

test(
  'an answer without its body, then a late stream error and an abort: the answer stands',
  TEST_OPTS,
  async t => {
    const uncaught = uncaughtErrors(t)
    const reason = timeout()
    const x = await exchange(t, false, partialBody)
    const res = await x.send()
    assert.equal(res.status, 200)
    assert.equal(res.body, '')
    await failLate(x.streams[0]!)
    x.controller.abort(reason)
    await tick()
    assert.equal(wireFailureOf(reason), null, 'an abort after the answer is not reported')
    assert.deepEqual(uncaught, [])
  },
)
