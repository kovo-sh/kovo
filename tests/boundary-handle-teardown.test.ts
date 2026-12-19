/**
 * Boundary handle teardown: every boundary listener / pool must release its OS handles on stop, abort,
 * or close, even when a peer is still connected or a launch lands after the owner was disposed.
 *  - Canary HTTP listener: `stop()` destroys open client connections instead of waiting for them.
 *  - H2 pool: a connect aborted before SETTINGS forgets the entry and destroys session + socket.
 *  - Loopback proxy: `close()` drops idle keep-alive HTTP connections.
 *  - ScopedBrowser: `close()` waits for an in-flight visit whose proxy binds late; its listener is closed.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { connect, createServer as createNetServer } from 'node:net'
import type { AddressInfo, Server, Socket } from 'node:net'
import { test } from 'node:test'
import '../src/server/storage/oob-relay.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { createHttpTransport } from '../src/server/boundary/transport/transport.ts'
import { EgressGateway } from '../src/server/boundary/egress/gateway.ts'
import type { EgressLoopbackProxy } from '../src/server/boundary/egress/gateway-types.ts'
import { ScopedBrowser } from '../src/server/boundary/browser/scoped-browser.ts'
import type { Grant, RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { UNGUARDED_REQUESTS } from '../src/server/boundary/browser/wire-tap-request-guard.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'

const TEST_OPTS = { timeout: 5_000 }
const LOOPBACK = { address: '127.0.0.1', family: 4 } as const

async function portAcceptsConnections(port: number): Promise<boolean> {
  return await new Promise(resolve => {
    const socket = connect({ host: '127.0.0.1', port })
    socket.once('connect', () => {
      socket.destroy()
      resolve(true)
    })
    socket.once('error', () => resolve(false))
  })
}

test(
  'canary HTTP listener stop() resolves in <1s while a client connection is still open',
  TEST_OPTS,
  async () => {
    const broker = new CanaryBroker({ dnsDomain: 'sink.canary.test' })
    try {
      const info = await broker.startListener({ host: '127.0.0.1', port: 0 })
      const port = info.port
      assert.ok(port, 'HTTP listener must bind')
      const client = connect({ host: '127.0.0.1', port })
      client.on('error', () => undefined)
      await once(client, 'connect')
      const clientClosed = once(client, 'close')
      const started = Date.now()
      await broker.stop()
      checkPerfBudget({
        file: import.meta.filename,
        name: 'broker-stop',
        ms: Date.now() - started,
        budgetMs: 1_000,
      })
      await clientClosed
      assert.equal(await portAcceptsConnections(port), false, 'listener must be closed')
    } finally {
      broker.closeOob()
    }
  },
)

test(
  'H2 connect aborted before SETTINGS destroys the socket and leaves no pooled session',
  TEST_OPTS,
  async () => {
    let accepted = 0
    const peerClosed: Array<Promise<unknown>> = []
    // Accepts TCP but never speaks HTTP/2, so the h2c session stays in `connecting`.
    const server: Server = createNetServer((socket: Socket) => {
      accepted += 1
      socket.on('error', () => undefined)
      peerClosed.push(once(socket, 'close'))
      socket.resume()
    })
    server.listen(0, '127.0.0.1')
    await once(server, 'listening')
    const { port } = server.address() as AddressInfo
    const transport = createHttpTransport({ http2: true }, () =>
      Promise.reject(new Error('no http/1.1 fallback')),
    )
    try {
      for (let attempt = 1; attempt <= 2; attempt += 1) {
        const controller = new AbortController()
        const reason = new Error(`connect abort canary ${attempt}`)
        // An h2c session emits 'connect' in the same tick its socket connects, so a timer never lands
        // inside the handshake wait. The dial runs on the single-flight's own signal (never the caller's),
        // so abort the caller — the flight's last waiter — exactly when the TCP dial detaches its abort
        // listener from that flight signal (socket connected, h2 session not yet connected) — the window
        // the pool used to leak in.
        const { signal } = controller
        const proto = AbortSignal.prototype
        const detach = proto.removeEventListener
        proto.removeEventListener = function (
          this: AbortSignal,
          ...args: Parameters<typeof detach>
        ) {
          detach.apply(this, args)
          if (this !== signal && !signal.aborted) controller.abort(reason)
        } as typeof detach
        try {
          await assert.rejects(
            transport(new URL(`http://127.0.0.1:${port}/`), LOOPBACK, signal, {
              method: 'POST',
              body: 'x',
            }),
            (err: unknown) => err === reason,
          )
        } finally {
          proto.removeEventListener = detach
        }
        // Socket destroyed on abort: the peer sees the close without any transport.close().
        await peerClosed[attempt - 1]
        // Pool forgot the dead entry: the next request dials a fresh connection instead of reusing it.
        assert.equal(accepted, attempt)
      }
    } finally {
      transport.close()
      server.close()
    }
  },
)

test('loopback proxy close() drops a connection stalled mid-request', TEST_OPTS, async () => {
  const proxy = await EgressGateway.createLoopbackProxy({})
  const port = Number(new URL(proxy.proxyConfig.server).port)
  // Plain (non-CONNECT) request whose headers never finish: an active HTTP connection that
  // server.close() alone waits on until the headers timeout fires.
  const client = connect({ host: '127.0.0.1', port })
  client.on('error', () => undefined)
  await once(client, 'connect')
  client.write('GET http://example.test/ HTTP/1.1\r\nHost: example.test\r\n')
  await new Promise(resolve => setTimeout(resolve, 20))
  const clientClosed = once(client, 'close')
  const started = Date.now()
  await proxy.close()
  checkPerfBudget({
    file: import.meta.filename,
    name: 'proxy-close',
    ms: Date.now() - started,
    budgetMs: 1_000,
  })
  await clientClosed
  assert.equal(await portAcceptsConnections(port), false)
})

function makeScopedBrowser(): ScopedBrowser {
  const broker = {
    sessionCookiesForBrowser: () => [],
    getRegisteredSecrets: () => [],
    getStorage: () => undefined,
  } as unknown as RequestBroker
  return new ScopedBrowser(broker, {
    launchBrowser: async () => {
      throw new Error('chromium is never launched by this test')
    },
  })
}

const visitGrant = {
  tier: 1,
  canRead: (origin: string) => origin === 'https://app.example',
  audit: () => undefined,
} as unknown as Grant

test(
  'ScopedBrowser close() settles an in-flight visit whose proxy binds late and closes that listener',
  TEST_OPTS,
  async t => {
    const realCreate = EgressGateway.createLoopbackProxy
    const created: EgressLoopbackProxy[] = []
    let release: () => void = () => undefined
    const gate = new Promise<void>(resolve => {
      release = resolve
    })
    t.mock.method(
      EgressGateway,
      'createLoopbackProxy',
      async (policy: Parameters<typeof realCreate>[0]) => {
        const proxy = await realCreate(policy)
        created.push(proxy)
        await gate // slow bind: close() runs while the visit proxy is still binding
        return proxy
      },
    )
    const scoped = makeScopedBrowser()
    const req = {
      origin: 'https://app.example',
      pathAndQuery: '/',
      requestGuard: UNGUARDED_REQUESTS,
    }
    const visitOutcome = scoped.visitPage(req, visitGrant, new AbortController().signal).then(
      () => 'resolved',
      (err: Error) => err.message,
    )
    await new Promise(resolve => setImmediate(resolve))
    const closing = scoped.close()
    release()
    await closing
    assert.notEqual(await visitOutcome, 'resolved')
    assert.equal(created.length, 1)
    const port = Number(new URL(created[0]!.proxyConfig.server).port)
    assert.equal(await portAcceptsConnections(port), false, 'late proxy listener must be closed')
    // Entry guard: a visit after close() never binds another listener.
    await assert.rejects(
      scoped.visitPage(req, visitGrant, new AbortController().signal),
      /ScopedBrowser was closed/,
    )
    assert.equal(created.length, 1)
  },
)
