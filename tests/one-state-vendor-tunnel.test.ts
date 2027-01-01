/**
 * One exchange with a faked vendor host, by the order of its events (`exchangeThroughGate` in `lab-vendor-route.ts`): when
 * its connection breaks and when it is cancelled, relative to the handshake, the last judgement and the answer. The lab's
 * gate and the host behind it are one loopback server, so each test decides the order itself.
 */
import assert from 'node:assert/strict'
import { subscribe, unsubscribe } from 'node:diagnostics_channel'
import { getEventListeners } from 'node:events'
import { createServer } from 'node:http'
import net from 'node:net'
import { resolve } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import tls from 'node:tls'
import { pathToFileURL } from 'node:url'
import type { LabVendorRoutes } from '../src/domain.ts'
import type { FirebaseBrowser } from '../src/server/boundary/egress/lab-firebase-service.ts'
import { OUTSIDE_SCAN } from '../src/server/boundary/egress/lab-firestore-turns.ts'
import {
  LabVendorSession,
  matchLabVendorHost,
} from '../src/server/boundary/egress/lab-vendor-route.ts'
import { asRawCallerHeaders } from '../src/server/core/http/header-planes.ts'
import { ADA, BOB } from './helpers/firebase-sign-in-lab.ts'
import { SIGN_IN_URL } from './helpers/firebase-sign-in-review-lab.ts'

const labCa: any = await import(
  pathToFileURL(resolve(import.meta.dirname, '../packages/cli/src/lab-ca.mjs')).href
)
const SECURED = 'https://checkout.stripe.com/visit'
const PLAIN = 'http://mock-idp:8080/visit'
const HOSTS = [
  { host: new URL(SECURED).hostname, vendor: 'stripe', label: 'Stripe' },
  { host: new URL(PLAIN).hostname, vendor: 'oidc', label: 'OpenID' },
  { host: new URL(SIGN_IN_URL).hostname, vendor: 'firebase', label: 'Firebase' },
]
const ca = labCa.createLabCa('app-a', Date.now())
const leaf = labCa.issueLeaf(
  ca,
  HOSTS.map(({ host }) => host),
  Date.now(),
)

const answers = (socket: net.Socket) =>
  void socket.write('HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok')
const ends = (socket: net.Socket) => void socket.destroy()
const resets = (socket: net.Socket) => void socket.resetAndDestroy()

/**
 * `onConnect`: when the gate is asked for a tunnel, in place of its answer. `onHello`: at the first bytes in the tunnel, in place of a
 * handshake. `onRequest`: at the first bytes of a request.
 */
async function openLab(
  t: TestContext,
  does:
    | { readonly onConnect: typeof ends }
    | { readonly onHello: typeof ends }
    | { readonly onRequest: typeof ends },
) {
  const sockets = new Set<net.Socket>()
  const lab = { tunnels: 0, got: '' }
  const gate = createServer()
  gate.on('connect', (req, socket: net.Socket) => {
    sockets.add(socket)
    lab.tunnels += 1
    socket.on('error', () => socket.destroy())
    if ('onConnect' in does) return void does.onConnect(socket)
    socket.write('HTTP/1.1 200 Connection Established\r\n\r\n')
    if ('onHello' in does) return void socket.once('data', () => does.onHello(socket))
    const { cert, key } = leaf
    const inside = req.url?.endsWith(':443')
      ? new tls.TLSSocket(socket, { isServer: true, cert, key })
      : socket
    inside.on('error', () => socket.destroy())
    // An HTTP server leaves its half of a connection open when the other side closes.
    inside.on('end', () => socket.destroy())
    inside.on('data', (chunk: Buffer) => {
      lab.got += chunk.toString('latin1')
      // A reset is one of the connection itself, not of the TLS layer on it.
      does.onRequest(does.onRequest === resets ? socket : inside)
    })
  })
  await new Promise<void>(done => gate.listen(0, '127.0.0.1', done))
  t.after(() => {
    for (const socket of sockets) socket.destroy()
    gate.closeAllConnections()
    gate.close()
  })
  const { port } = gate.address() as net.AddressInfo
  const routes: LabVendorRoutes = {
    ...{ kind: 'gate', caPem: ca.cert as string, proxy: { host: '127.0.0.1', port } },
    hosts: HOSTS,
  }
  /** Every connection of the lab is gone, so nothing can arrive any more. */
  const quiet = async () => {
    for (const socket of sockets)
      if (!socket.closed) await new Promise(done => socket.once('close', done))
  }
  return { lab, routes, quiet }
}

async function ask(
  routes: LabVendorRoutes,
  href: string,
  signal: AbortSignal,
  browser: FirebaseBrowser = { kind: 'no_account' },
) {
  const url = new URL(href)
  const match = matchLabVendorHost(routes, url)
  assert.ok(match.kind === 'vendor')
  const signsIn = href === SIGN_IN_URL
  const credentials = { email: ADA.email, password: ADA.password, returnSecureToken: true }
  const outcome = await new LabVendorSession(browser).exchange(
    match,
    {
      ...{ method: signsIn ? 'POST' : 'GET', url },
      headers: asRawCallerHeaders(signsIn ? { 'content-type': 'application/json' } : {}),
      body: signsIn ? Buffer.from(JSON.stringify(credentials)) : null,
    },
    [ADA.password],
    signal,
  )
  return outcome.kind === 'refused' ? `${outcome.code}: ${outcome.reason}` : outcome.kind
}
const never = () => new AbortController().signal

describe('a connection that breaks', () => {
  for (const [how, breaks] of [
    ['ends', ends],
    ['is reset', resets],
    ['ends within the answer', (socket: net.Socket) => void socket.end('HTTP/1.1 200 Conn')],
  ] as const)
    for (const href of [SECURED, PLAIN])
      test(`and ${how} before the gate answered says that the gate is unreachable: ${href}`, async t => {
        const { lab, routes } = await openLab(t, { onConnect: breaks })
        // The signal ends only a wait that nothing else ends.
        assert.match(await ask(routes, href, AbortSignal.timeout(2_000)), /^gate_unreachable: /)
        assert.deepEqual(lab, { tunnels: 1, got: '' })
      })

  for (const [how, breaks] of [
    ['ends', ends],
    ['is reset', resets],
  ] as const) {
    test(`and ${how} before the handshake is over says that the certificate is not trusted`, async t => {
      const { routes } = await openLab(t, { onHello: breaks })
      assert.match(
        await ask(routes, SECURED, never()),
        /^tls_untrusted: checkout\.stripe\.com did not present a lab-CA certificate/,
      )
    })
    for (const href of [SECURED, PLAIN])
      test(`and ${how} after the request left says that the host did not answer: ${href}`, async t => {
        const { lab, routes } = await openLab(t, { onRequest: breaks })
        assert.match(await ask(routes, href, never()), /^vendor_unreachable: .* did not answer/)
        assert.match(lab.got, /^GET \/visit HTTP/)
      })
  }
})

describe('a request that is cancelled', () => {
  for (const href of [SECURED, PLAIN])
    test(`between the open tunnel and the exchange in it does not leave: ${href}`, async t => {
      const { lab, routes, quiet } = await openLab(t, { onRequest: answers })
      const stop = new AbortController()
      // Runs once every listener of the gate's `200` did, and before the code that waits for the tunnel goes on.
      const onSocket = (message: unknown) => {
        const { socket } = message as { socket: net.Socket }
        socket.once('data', () => queueMicrotask(() => stop.abort()))
      }
      subscribe('net.client.socket', onSocket)
      t.after(() => unsubscribe('net.client.socket', onSocket))
      assert.match(await ask(routes, href, stop.signal), /^aborted: /)
      await quiet()
      assert.deepEqual(lab, { tunnels: 1, got: '' })
    })

  for (const [ruling, typed] of [
    ['lets it go', ADA],
    ['refuses it', BOB],
  ] as const)
    test(`while the last judgement ${ruling} does not leave, and counts as cancelled`, async t => {
      const { lab, routes, quiet } = await openLab(t, { onRequest: answers })
      const stop = new AbortController()
      const outcome = await ask(routes, SIGN_IN_URL, stop.signal, {
        ...{ kind: 'sign_in', turns: OUTSIDE_SCAN },
        typed: () => {
          if (lab.tunnels === 0) return { password: ADA.password, account: ADA.email }
          stop.abort()
          return { password: typed.password, account: typed.email }
        },
      })
      assert.match(outcome, /^aborted: /)
      assert.ok(stop.signal.aborted)
      await quiet()
      assert.deepEqual(lab, { tunnels: 1, got: '' })
    })
})

test('nothing listens for a cancellation once the exchange is over, however it ended', async t => {
  const signals: AbortSignal[] = []
  const any = AbortSignal.any.bind(AbortSignal)
  t.mock.method(AbortSignal, 'any', (from: AbortSignal[]) => {
    const signal = any(from)
    signals.push(signal)
    return signal
  })
  for (const [does, ended] of [
    [{ onRequest: answers }, /^answered$/],
    [{ onRequest: ends }, /^vendor_unreachable/],
    [{ onHello: ends }, /^tls_untrusted/],
    [{ onConnect: ends }, /^gate_unreachable/],
  ] as const) {
    const { routes } = await openLab(t, does)
    assert.match(await ask(routes, SECURED, AbortSignal.timeout(2_000)), ended)
  }
  assert.deepEqual(
    signals.map(signal => getEventListeners(signal, 'abort').length),
    [0, 0, 0, 0],
  )
})
