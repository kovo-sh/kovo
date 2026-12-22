/**
 * Browser custody for composed chains: (1) every same-origin XHR/fetch record a WireTap captures carries the immutable
 * host-minted id of the ONE context that issued it (distinct contexts never share an id; documents and cross-origin
 * records carry none); (2) `ScopedBrowser.runCrossOriginWsProbe` returns a structured witness from a real Mode 2
 * cross-site Chromium page, and fails closed (`unavailable`) when the browser cannot launch or the request is unusable.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { createServer } from 'node:http'
import type { AddressInfo, Socket } from 'node:net'
import { after, before, describe, test } from 'node:test'
import { wireTapDeps } from '../src/server/boundary/browser/scoped-browser-request-policy.ts'
import { runCrossSiteWsProbe } from '../src/server/boundary/browser/cross-site-browser-session.ts'
import {
  buildPlaywrightChromiumLaunchOptions,
  launchPlaywrightChromium,
} from '../src/server/boundary/browser/launch.ts'
import { ScopedBrowser } from '../src/server/boundary/browser/scoped-browser.ts'
import { HOP_LEASE_ONLY, installWireTap } from '../src/server/boundary/browser/wire-tap.ts'
import type {
  WireTapContext,
  WireTapRecord,
  WireTapRoute,
  WireTapSite,
} from '../src/server/boundary/browser/wire-tap.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type {
  Grant,
  PublicAddress,
  RawHttpResponse,
} from '../src/server/boundary/transport/broker.ts'

const APP = 'https://app.example.test'
const API = 'https://api.example.test'
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/

const publicAddr: PublicAddress = { address: '93.184.216.34', family: 4 }
const jsonOk = async (): Promise<RawHttpResponse> => ({
  status: 200,
  headers: { 'content-type': 'application/json' },
  body: '{"ok":true}',
  bodyBytes: 11,
})
/** Real `RequestBroker`; only the outer-edge DNS resolver and wire transport are stubbed (200 JSON). */
const wireBroker = new RequestBroker({ resolve: async () => [publicAddr], transport: jsonOk })

function tapGrant(): Grant {
  return {
    tier: 1,
    canRead: (o: string) => o === APP || o === API,
    audit: () => undefined,
  } as unknown as Grant
}

/** One fake Playwright context: captures the WireTap route handler and drives requests through it. */
async function tappedContext(): Promise<{
  records: WireTapRecord[]
  fire: (url: string, resourceType: string) => Promise<void>
}> {
  let handler: ((route: WireTapRoute) => Promise<void> | void) | null = null
  const context: WireTapContext = {
    addInitScript: async () => undefined,
    route: async (_pattern, h) => {
      handler = h
    },
  }
  const records: WireTapRecord[] = []
  const site: WireTapSite = {
    broker: wireBroker,
    grant: tapGrant(),
    tier: 1,
    allowLocalLab: false,
    assetScope: undefined,
    pageOrigin: APP,
    persona: undefined,
    brokerScope: {},
    quiesceOf: HOP_LEASE_ONLY,
    requestGuard: { kind: 'unguarded' },
    secrets: [],
    timeoutMs: 2_000,
    signal: AbortSignal.timeout(4_000),
    xhrBodyBudget: { chars: 0 },
    onDenied: () => undefined,
    onRecord: rec => {
      records.push(rec)
    },
  }
  await installWireTap(context, wireTapDeps, () => site)
  const fire = async (url: string, resourceType: string) => {
    assert.ok(handler, 'installWireTap registers exactly one route handler')
    await handler({
      request: () => ({
        url: () => url,
        method: () => 'GET',
        headers: () => ({}),
        postData: () => null,
        resourceType: () => resourceType,
        isNavigationRequest: () => resourceType === 'document',
        frame: () => ({ parentFrame: () => null }),
      }),
      abort: async () => undefined,
      fulfill: async () => undefined,
    })
  }
  return { records, fire }
}

describe('WireTap wireTapContextId provenance', () => {
  test('same-origin XHR/fetch carry their own context id; contexts never share one', async () => {
    const a = await tappedContext()
    const b = await tappedContext()
    await a.fire(`${APP}/api/me`, 'fetch')
    await a.fire(`${APP}/api/orders`, 'xhr')
    await a.fire(`${API}/v1/me`, 'fetch')
    await a.fire(`${APP}/`, 'document')
    await b.fire(`${APP}/api/me`, 'fetch')

    assert.equal(a.records.length, 4)
    const [aFetch, aXhr, aCross, aDoc] = a.records
    assert.ok(aFetch?.wireTapContextId && UUID_RE.test(aFetch.wireTapContextId))
    assert.equal(aXhr?.wireTapContextId, aFetch.wireTapContextId, 'one immutable id per context')
    assert.equal(aCross?.wireTapContextId, undefined, 'cross-origin exchanges are never attributed')
    assert.equal(aDoc?.wireTapContextId, undefined, 'documents are never attributed')

    const bFetch = b.records[0]
    assert.ok(bFetch?.wireTapContextId && UUID_RE.test(bFetch.wireTapContextId))
    assert.notEqual(bFetch.wireTapContextId, aFetch.wireTapContextId)
  })
})

// ---------------------------------------------------------------------------------------------
// runCrossOriginWsProbe
// ---------------------------------------------------------------------------------------------

/** Minimal RFC 6455 loopback server: accepts, sends one text frame, answers the client close with 1000. */
let wsServer: ReturnType<typeof createServer>
let wsPort = 0
let lastHandshakeCookie: string | null = null
const sockets = new Set<Socket>()
before(async () => {
  wsServer = createServer((_req, res) => res.writeHead(404).end())
  wsServer.on('upgrade', (req, socket: Socket) => {
    sockets.add(socket)
    lastHandshakeCookie = req.headers.cookie ?? null
    const key = String(req.headers['sec-websocket-key'] ?? '')
    const accept = createHash('sha1')
      .update(`${key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`)
      .digest('base64')
    socket.write(
      'HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n' +
        `Sec-WebSocket-Accept: ${accept}\r\n\r\n`,
    )
    socket.write(Buffer.concat([Buffer.from([0x81, 5]), Buffer.from('hello')]))
    socket.once('data', () => socket.end(Buffer.from([0x88, 0x02, 0x03, 0xe8])))
    socket.on('close', () => sockets.delete(socket))
  })
  await new Promise<void>(resolve => wsServer.listen(0, '127.0.0.1', resolve))
  wsPort = (wsServer.address() as AddressInfo).port
})
after(async () => {
  for (const s of sockets) s.destroy()
  wsServer.closeAllConnections()
  await new Promise<void>(resolve => wsServer.close(() => resolve()))
})

const httpTarget = () => `http://127.0.0.1:${wsPort}`

function probeGrant(opts: { cookies?: boolean; tier?: number } = {}): Grant {
  const cookies =
    opts.cookies === false
      ? []
      : [
          {
            name: 'sid',
            value: 'persona-session-value',
            domain: '127.0.0.1',
            path: '/',
            httpOnly: true,
          },
        ]
  return {
    tier: opts.tier ?? 2,
    canRead: (o: string) => o === httpTarget(),
    audit: () => undefined,
    personas: new Map([['alice', { session: { bundle: { cookies } } }]]),
  } as unknown as Grant
}

let chromiumGap: string | null = null
before(async () => {
  try {
    const browser = await launchPlaywrightChromium<{ close(): Promise<void> }>(
      buildPlaywrightChromiumLaunchOptions({ env: process.env }),
    )
    await browser.close()
  } catch (err) {
    chromiumGap = `no Playwright Chromium on this node: ${err instanceof Error ? err.message : String(err)}`
  }
})

const probeReq = (url = `ws://127.0.0.1:${wsPort}/socket`) => ({
  targetWsUrl: url,
  persona: 'alice',
  observeMs: 300,
})

describe('ScopedBrowser.runCrossOriginWsProbe witness contract (Mode 2, real Chromium)', () => {
  test('connected socket from the virtual cross-site page: frame digests, close code, Lax-seeded persona cookie', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const scoped = new ScopedBrowser(wireBroker)
    const w = await scoped.runCrossOriginWsProbe(
      probeReq(),
      probeGrant(),
      AbortSignal.timeout(20_000),
    )
    assert.equal(w.kind, 'observed', JSON.stringify(w))
    if (w.kind !== 'observed') return
    assert.equal(w.connected, true)
    assert.deepEqual(w.receivedFrameDigests, [createHash('sha256').update('hello').digest('hex')])
    assert.equal(w.frameDigestsOmitted, 0)
    assert.equal(w.closeCode, 1000)
    assert.equal(w.blockedByBrowser, false)
    assert.equal(w.seededCookies, 1)
    assert.ok(UUID_RE.test(w.browserContextId))
    assert.match(w.canaryOrigin, /^https:\/\/kovo-xs-[0-9a-f]{16}\.invalid$/)
    assert.equal(
      lastHandshakeCookie,
      null,
      'the Lax-defaulted cookie never rides a cross-site handshake',
    )
    await scoped.close()
  })

  test('refused handshake: not connected, 1006, not a browser block', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const closed = createServer()
    await new Promise<void>(resolve => closed.listen(0, '127.0.0.1', resolve))
    const port = (closed.address() as AddressInfo).port
    closed.closeAllConnections()
    await new Promise<void>(resolve => closed.close(() => resolve()))
    const grant = {
      ...probeGrant(),
      canRead: (o: string) => o === `http://127.0.0.1:${port}`,
      personas: new Map([
        [
          'alice',
          {
            session: {
              bundle: { cookies: [{ name: 'sid', value: 'v', domain: '127.0.0.1', path: '/' }] },
            },
          },
        ],
      ]),
    } as unknown as Grant
    const w = await runCrossSiteWsProbe(
      probeReq(`ws://127.0.0.1:${port}/socket`),
      grant,
      AbortSignal.timeout(20_000),
    )
    assert.equal(w.kind, 'observed', JSON.stringify(w))
    if (w.kind !== 'observed') return
    assert.equal(w.connected, false)
    assert.equal(w.closeCode, 1006)
    assert.equal(w.blockedByBrowser, false)
    assert.deepEqual(w.receivedFrameDigests, [])
  })

  test('browser unavailable fails closed as unavailable', async () => {
    const w = await runCrossSiteWsProbe(
      probeReq(),
      probeGrant(),
      AbortSignal.timeout(4_000),
      async () => {
        throw new Error('chromium binary missing')
      },
    )
    assert.deepEqual(w, {
      kind: 'unavailable',
      reason: 'browser_launch_unavailable: chromium binary missing',
    })
  })

  test('unusable requests fail closed before any launch; Tier 0 is refused', async () => {
    const signal = AbortSignal.timeout(4_000)
    const neverLaunch = async () => assert.fail('an unusable probe never launches Chromium')
    const reason = async (req: ReturnType<typeof probeReq>, grant = probeGrant()) => {
      const w = await runCrossSiteWsProbe(req, grant, signal, neverLaunch)
      return w.kind === 'unavailable' ? w.reason : w.kind
    }
    assert.equal(await reason(probeReq('http://127.0.0.1:1/')), 'cswsh_probe_url_not_websocket')
    assert.equal(
      await reason(probeReq('ws://other.example.test/')),
      'cswsh_probe_target_out_of_grant',
    )
    assert.equal(
      await reason({ ...probeReq(), observeMs: 0 }),
      'cswsh_probe_observe_window_invalid',
    )
    assert.equal(
      await reason(probeReq(), probeGrant({ cookies: false })),
      'cswsh_probe_persona_no_browser_cookies',
    )
    const scoped = new ScopedBrowser(wireBroker)
    await assert.rejects(
      scoped.runCrossOriginWsProbe(probeReq(), probeGrant({ tier: 0 }), signal),
      /Tier 0/,
    )
  })
})
