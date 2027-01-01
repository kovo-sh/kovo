/**
 * HTTP/2 session single-flight vs per-request abort: a burst of requests to one origin shares one pending
 * session dial, but each request's outcome must follow its OWN signal. When the request that started the dial is
 * aborted during the h2 connect wait, the requests that joined the dial (live signals, non-idempotent POSTs)
 * must still reach the target instead of inheriting the starter's abort reason.
 */
import assert from 'node:assert/strict'
import { performServerHandshake } from 'node:http2'
import type { Socket } from 'node:net'
import { test, type TestContext } from 'node:test'
import { createHttpTransport } from '../src/server/boundary/transport/transport.ts'
import type { HttpTransport } from '../src/server/boundary/transport/transport.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { listenDisposable } from './helpers/disposable.ts'

const TEST_OPTS = { timeout: 5_000 }
const LOOPBACK = { address: '127.0.0.1', family: 4 } as const

function h2Transport(t: TestContext): HttpTransport {
  const noHttp1 = () => Promise.reject(new Error('no http/1.1 fallback'))
  const transport = createHttpTransport({ http2: true }, noHttp1, liveHostRuntime)
  t.after(() => transport.close())
  return transport
}

/** A loopback listener whose accepted sockets go to `onSocket`, with no HTTP/1.1 handler of its own. */
async function rawOrigin(t: TestContext, onSocket: (socket: Socket) => void): Promise<URL> {
  const { server, origin } = await listenDisposable(t, () => undefined)
  server.off('connection', server.listeners('connection')[0] as (socket: Socket) => void)
  server.on('connection', onSocket)
  return new URL(`${origin}/burst`)
}

function serveH2c(socket: Socket): void {
  performServerHandshake(socket).on('stream', stream => {
    stream.respond({ ':status': 200 })
    stream.end('ok')
  })
}

function outcome(p: Promise<{ status: number }>): Promise<string> {
  return p.then(
    res => `status:${res.status}`,
    (err: unknown) => `rejected:${err instanceof Error ? err.message : String(err)}`,
  )
}

test(
  'clean twin: a POST burst sharing one h2 session dial all reach the target',
  TEST_OPTS,
  async t => {
    const url = await rawOrigin(t, serveH2c)
    const transport = h2Transport(t)
    const send = () =>
      outcome(transport(url, LOOPBACK, new AbortController().signal, { method: 'POST', body: 'x' }))
    assert.deepEqual(await Promise.all([send(), send(), send()]), [
      'status:200',
      'status:200',
      'status:200',
    ])
  },
)

test(
  'starter abort during h2 connect does not reject live POSTs that joined the pending session dial',
  TEST_OPTS,
  async t => {
    // The target holds its SETTINGS back. Client bytes on the accepted socket are the h2 preface, so from then until
    // the handshake the shared dial is inside its h2 connect wait, whatever the machine load.
    const dials: Socket[] = []
    const prefaceSent = Promise.withResolvers<Socket>()
    const url = await rawOrigin(t, socket => {
      dials.push(socket)
      socket.once('readable', () => prefaceSent.resolve(socket))
    })
    const transport = h2Transport(t)
    const controllerA = new AbortController()
    const reasonA = new Error('starter A deadline canary')
    const send = (signal: AbortSignal, body: string) =>
      outcome(transport(url, LOOPBACK, signal, { method: 'POST', body }))
    const a = send(controllerA.signal, 'a')
    // B and C are issued in the same tick, so they join A's pending session dial; their signals stay live.
    const b = send(new AbortController().signal, 'b')
    const c = send(new AbortController().signal, 'c')

    const socket = await prefaceSent.promise
    controllerA.abort(reasonA)
    assert.equal(
      await a,
      `rejected:${reasonA.message}`,
      'the aborted starter itself must reject with its own reason',
    )
    serveH2c(socket)
    assert.equal(await b, 'status:200', 'joined request B must not inherit starter A abort')
    assert.equal(await c, 'status:200', 'joined request C must not inherit starter A abort')
    assert.equal(dials.length, 1, 'all three requests shared one dial')
  },
)
