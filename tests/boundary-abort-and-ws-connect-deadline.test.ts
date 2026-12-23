/**
 * Boundary abort/deadline containment (Bug-Hunt R38, Rung-1 loopback, no mocks):
 *  1. `dialPinnedRawHttp1` (via `egressRawHttp1`) and the proxied `proxyHttp1` path, called with an
 *     already-aborted `AbortSignal`, must reject cleanly and never let Node's async AbortError escape
 *     as an unhandled request 'error' event (`uncaughtException`).
 *  2. `WebSocketSession.connect` must enforce `timeoutMs` / `signal` across the TCP/TLS connect
 *     handshake itself: a TCP peer that never speaks TLS rejects within the deadline and the client
 *     socket is destroyed.
 */
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer as createHttpServer } from 'node:http'
import { createServer as createNetServer } from 'node:net'
import type { AddressInfo, Server, Socket } from 'node:net'
import { test } from 'node:test'

import { egressRawHttp1 } from '../src/server/boundary/egress/gateway.ts'
import {
  createHttpTransport,
  WebSocketSession,
} from '../src/server/boundary/transport/transport.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'

const TEST_OPTS = { timeout: 5_000 }
const LOOPBACK = { address: '127.0.0.1', family: 4 } as const

async function listen(server: Server): Promise<number> {
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  return (server.address() as AddressInfo).port
}

const tick = () => new Promise<void>(resolve => setImmediate(resolve))

/** Run `fn`, then two `setImmediate` ticks, counting every `uncaughtException` raised meanwhile. */
async function countUncaught(
  fn: () => Promise<unknown>,
): Promise<{ uncaught: unknown[]; outcome: unknown }> {
  const uncaught: unknown[] = []
  const spy = (err: unknown) => uncaught.push(err)
  process.on('uncaughtException', spy)
  try {
    const outcome = await fn().then(
      () => ({ resolved: true }),
      (err: unknown) => ({ rejected: err }),
    )
    await tick()
    await tick()
    return { uncaught, outcome }
  } finally {
    process.off('uncaughtException', spy)
  }
}

test(
  'egressRawHttp1 with an already-aborted signal rejects without an uncaught request error',
  TEST_OPTS,
  async () => {
    let hits = 0
    const server = createHttpServer((_req, res) => {
      hits += 1
      res.end('ok')
    })
    const port = await listen(server)
    try {
      const reason = new Error('pre-aborted canary')
      const { uncaught, outcome } = await countUncaught(() =>
        egressRawHttp1(new URL(`http://127.0.0.1:${port}/`), LOOPBACK, {
          signal: AbortSignal.abort(reason),
        }),
      )
      assert.deepEqual(uncaught, [])
      assert.ok(outcome && typeof outcome === 'object' && 'rejected' in outcome, 'must reject')
      assert.equal(hits, 0, 'an aborted request must never reach the target')
    } finally {
      server.close()
    }
  },
)

test(
  'proxied HTTP/1.1 with an already-aborted signal rejects without an uncaught request error',
  TEST_OPTS,
  async () => {
    let hits = 0
    const proxy = createHttpServer((_req, res) => {
      hits += 1
      res.end('ok')
    })
    const port = await listen(proxy)
    try {
      const fallback = () =>
        Promise.reject(new Error('fallback transport must not run when a proxy is configured'))
      const transport = createHttpTransport(
        { http2: false, proxy: { protocol: 'http:', host: '127.0.0.1', port } },
        fallback,
        liveHostRuntime,
      )
      const reason = new Error('pre-aborted canary')
      const { uncaught, outcome } = await countUncaught(() =>
        transport(new URL(`http://127.0.0.1:${port}/`), LOOPBACK, AbortSignal.abort(reason)),
      )
      assert.deepEqual(uncaught, [])
      assert.deepEqual(outcome, { rejected: reason })
      assert.equal(hits, 0, 'an aborted request must never reach the proxy')
    } finally {
      proxy.close()
    }
  },
)

/** A TCP listener that accepts but never writes a byte (a TLS ClientHello is never answered). */
async function silentTcpServer(): Promise<{
  server: Server
  port: number
  peerClosed: Promise<void>
}> {
  let markClosed: () => void = () => undefined
  const peerClosed = new Promise<void>(resolve => {
    markClosed = resolve
  })
  const server = createNetServer((socket: Socket) => {
    socket.on('error', () => undefined)
    socket.once('close', () => markClosed())
    socket.resume() // drain the ClientHello so the peer's FIN surfaces as 'end' -> 'close'
  })
  const port = await listen(server)
  return { server, port, peerClosed }
}

test(
  'WebSocketSession.connect enforces timeoutMs across a stalled TLS handshake',
  TEST_OPTS,
  async () => {
    const { server, port, peerClosed } = await silentTcpServer()
    try {
      const started = Date.now()
      await assert.rejects(
        WebSocketSession.connect(new URL(`https://127.0.0.1:${port}/socket`), LOOPBACK, {
          egress: { proxy: null, mtls: null },
          maxBufferedBytes: 64 * 1024,
          timeoutMs: 200,
        }),
        (err: Error) => err.name === 'TimeoutError',
      )
      checkPerfBudget({
        file: import.meta.filename,
        name: 'ws-connect-deadline',
        ms: Date.now() - started,
        budgetMs: 1_000,
      })
      await peerClosed // the client socket was destroyed, so the server-side peer observes close
    } finally {
      server.close()
    }
  },
)

test(
  'WebSocketSession.connect honors a caller abort signal during the TLS handshake',
  TEST_OPTS,
  async () => {
    const { server, port, peerClosed } = await silentTcpServer()
    try {
      const controller = new AbortController()
      const reason = new Error('caller deadline canary')
      setTimeout(() => controller.abort(reason), 50)
      await assert.rejects(
        WebSocketSession.connect(new URL(`https://127.0.0.1:${port}/socket`), LOOPBACK, {
          egress: { proxy: null, mtls: null },
          maxBufferedBytes: 64 * 1024,
          timeoutMs: 10_000,
          signal: controller.signal,
        }),
        (err: unknown) => err === reason,
      )
      await peerClosed
    } finally {
      server.close()
    }
  },
)
