/**
 * How a request through the lab vendor relay ends (`boundary/browser/lab-vendor-relay.ts`): with an answer or a named failure, and
 * when its client leaves before it was sent whole, with nothing that stops the server. The relay and the session behind it are the real
 * ones; the lab's gate is a loopback server of the test.
 */
import assert from 'node:assert/strict'
import { subscribe, unsubscribe } from 'node:diagnostics_channel'
import type { IncomingMessage } from 'node:http'
import net from 'node:net'
import { describe, test, type TestContext } from 'node:test'
import tls from 'node:tls'
import { openLabVendorRelay } from '../src/server/boundary/browser/lab-vendor-relay.ts'
import { LabVendorSession } from '../src/server/boundary/egress/lab-vendor-route.ts'
import { listenDisposableStream } from '../src/server/runtime/disposable-handles.ts'
import { fromTest } from './helpers/disposable.ts'

const CHECKOUT = 'checkout.stripe.com'
const PROVIDER = 'mock-idp'

/** The relay of one browser, whose lab gate takes every connection and closes it at the first bytes. */
async function openRelay(t: TestContext) {
  const lab = { asked: 0 }
  const onConnection = (socket: net.Socket) => {
    socket.on('error', () => socket.destroy())
    socket.once('data', () => {
      lab.asked += 1
      socket.end()
    })
  }
  const gate = await listenDisposableStream(fromTest(t), onConnection, { port: 0 })
  assert(gate.kind === 'tcp')
  const { port } = gate
  const refusals: string[] = []
  const relay = await openLabVendorRelay(
    {
      ...{ kind: 'gate', caPem: 'not used', proxy: { host: '127.0.0.1', port } },
      hosts: [
        { host: CHECKOUT, vendor: 'stripe', label: 'Stripe' },
        { host: PROVIDER, vendor: 'oidc', label: 'OpenID' },
      ],
    },
    {
      custody: { session: new LabVendorSession(), secrets: () => [] },
      // It ends only a wait that nothing else ends.
      signal: AbortSignal.timeout(2_000),
      onRefused: (url, code) => void refusals.push(`${code} ${url.href}`),
    },
  )
  t.after(() => relay.close())
  /** A connection to the relay as the browser of it has one to `host`. */
  const connect = async (host: string): Promise<net.Socket> => {
    const [[, at] = assert.fail(`no relay for ${host}`)] = [...relay.upstreams].filter(([key]) =>
      key.includes(host),
    )
    const to = { host: at.host, port: at.port }
    const secured = host === CHECKOUT
    const socket = secured
      ? tls.connect({ ...to, servername: host, rejectUnauthorized: false })
      : net.connect(to)
    t.after(() => socket.destroy())
    socket.on('error', () => socket.destroy())
    await new Promise<void>(done => socket.once(secured ? 'secureConnect' : 'connect', done))
    return socket
  }
  return { lab, relay, refusals, connect }
}

test('a gate that closes the connection without an answer is a named failure, told to the page and to the host', async t => {
  const { lab, refusals, connect } = await openRelay(t)
  const socket = await connect(CHECKOUT)
  socket.write(`GET /visit HTTP/1.1\r\nhost: ${CHECKOUT}\r\n\r\n`)
  let answer = ''
  for await (const chunk of socket) answer += String(chunk)
  assert.match(answer, /^HTTP\/1\.1 502 /)
  assert.match(answer, /\r\nx-kovo-egress-denied: gate_unreachable\r\n/)
  assert.deepEqual(refusals, [`gate_unreachable https://${CHECKOUT}/visit`])
  assert.equal(lab.asked, 1)
})

describe('a client that leaves while it still sends its request', () => {
  for (const [host, origin] of [
    [CHECKOUT, `https://${CHECKOUT}`],
    [PROVIDER, `http://${PROVIDER}:8080`],
  ] as const)
    for (const how of ['it closes its connection', 'the relay closes'] as const)
      test(`stops nothing, and the request does not leave: ${how}, ${origin}`, async t => {
        const unhandled: unknown[] = []
        const onUnhandled = (reason: unknown) => void unhandled.push(reason)
        process.on('unhandledRejection', onUnhandled)
        t.after(() => process.off('unhandledRejection', onUnhandled))
        const { lab, relay, refusals, connect } = await openRelay(t)
        const socket = await connect(host)
        const begun = Promise.withResolvers<IncomingMessage>()
        const onRequest = (message: unknown) =>
          begun.resolve((message as { request: IncomingMessage }).request)
        subscribe('http.server.request.start', onRequest)
        t.after(() => unsubscribe('http.server.request.start', onRequest))
        socket.write(
          `POST /visit HTTP/1.1\r\nhost: ${new URL(origin).host}\r\ncontent-length: 100\r\n\r\nhalf of it`,
        )
        const request = await begun.promise
        const over = new Promise(done => request.once('close', done))
        if (how === 'it closes its connection') socket.destroy()
        else await relay.close()
        await over
        // Node tells of an unhandled rejection before the next turn of the event loop.
        await new Promise(done => setImmediate(done))
        assert.deepEqual(unhandled, [])
        // Kovo refused nothing: the client left.
        assert.deepEqual(refusals, [])
        assert.equal(lab.asked, 0)
      })
})
