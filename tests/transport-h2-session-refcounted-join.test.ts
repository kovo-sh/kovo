import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { performServerHandshake } from 'node:http2'
import type { Socket } from 'node:net'
import {
  createHttpTransport,
  resolveTransportConfig,
} from '../src/server/boundary/transport/transport.ts'
import type { Transport } from '../src/server/boundary/transport/broker.ts'
import { listenDisposable } from './helpers/disposable.ts'

const LOOPBACK = { address: '127.0.0.1', family: 4 } as const

/** Disposable loopback h2c origin (prior-knowledge handshake on each accepted socket) counting its TCP dials. */
async function h2cOrigin(t: TestContext) {
  const listener = await listenDisposable(t, () => undefined)
  const { server } = listener
  // Replace the HTTP/1.1 connection handler (registered first, by the constructor) with an h2c handshake.
  server.off('connection', server.listeners('connection')[0] as (socket: Socket) => void)
  const dials: Socket[] = []
  server.on('connection', (socket: Socket) => {
    dials.push(socket)
    performServerHandshake(socket).on('stream', stream => {
      stream.respond({ ':status': 200 })
      stream.end('ok')
    })
  })
  return { url: new URL(`${listener.origin}/`), dials }
}

function h2Transport(t: TestContext) {
  const fallbackCalls: string[] = []
  const fallback: Transport = async (url, _address, signal) => {
    fallbackCalls.push(url.href)
    throw signal.reason ?? new Error('fallback not expected')
  }
  const transport = createHttpTransport(
    resolveTransportConfig({}, { http2: true }),
    fallback,
    liveHostRuntime,
  )
  t.after(() => transport.close())
  return { transport, fallbackCalls }
}

test('one joined caller aborting detaches alone; the shared H2 dial completes for the other caller', async t => {
  const origin = await h2cOrigin(t)
  const { transport, fallbackCalls } = h2Transport(t)
  const a = new AbortController()
  const b = new AbortController()
  const callA = transport(origin.url, LOOPBACK, a.signal, { method: 'POST' })
  const callB = transport(origin.url, LOOPBACK, b.signal, { method: 'POST' })
  // Both callers joined synchronously; abort A while the shared dial is still opening its socket.
  a.abort(new Error('caller A gave up'))
  await assert.rejects(callA, /caller A gave up/)

  const res = await callB
  assert.equal(res.status, 200)
  assert.equal(origin.dials.length, 1, 'both callers shared one dial')
  assert.deepEqual(fallbackCalls, [])
})

test('every joined caller aborting aborts the shared dial and evicts it so the next call dials fresh', async t => {
  const origin = await h2cOrigin(t)
  const { transport, fallbackCalls } = h2Transport(t)
  const a = new AbortController()
  const b = new AbortController()
  const callA = transport(origin.url, LOOPBACK, a.signal, { method: 'POST' })
  const callB = transport(origin.url, LOOPBACK, b.signal, { method: 'POST' })
  // Abort both joined callers while the shared dial is still opening its socket: each rejects with its OWN reason.
  a.abort(new Error('caller A gave up'))
  b.abort(new Error('caller B gave up'))
  await assert.rejects(callA, /caller A gave up/)
  await assert.rejects(callB, /caller B gave up/)

  const dialsBefore = origin.dials.length
  const res = await transport(origin.url, LOOPBACK, new AbortController().signal, {
    method: 'POST',
  })
  assert.equal(res.status, 200)
  assert.ok(
    origin.dials.length > dialsBefore,
    'the aborted flight was evicted, so a fresh dial ran',
  )
  assert.deepEqual(fallbackCalls, [])
})
