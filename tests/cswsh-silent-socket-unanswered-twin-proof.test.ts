/**
 * `browser_cswsh` credential-free twin of a silent socket (@kernel): principal_b's page only listens, so both sent-frame
 * logs are empty and match trivially. Only a twin the server answered with an upgrade or an authorization refusal (`401` /
 * `403`) shows what a signed-out visitor receives; a throttled, failing or unanswered twin handshake is no control.
 *
 * Real path: wire observer -> cross-site recorder -> `judgeCrossSiteCswsh` -> kernel. Fakes stand only at the CDP session
 * edge (with the bytes Chromium's tunnel carried) and at the page custody record.
 */
import assert from 'node:assert/strict'
import { createHash, randomBytes } from 'node:crypto'
import { describe, test } from 'node:test'
import { setTimeout as sleep } from 'node:timers/promises'
import { crossSiteCookieHmac } from '../src/server/boundary/browser/browser-witness-wire-ledger.ts'
import { attachCrossSiteWireRecorder } from '../src/server/boundary/browser/cross-site-ws-recorder.ts'
import type {
  PlaywrightBrowserContext,
  PlaywrightLivePage,
} from '../src/server/boundary/browser/launch.ts'
import { createWsHandshakeWireObserver } from '../src/server/boundary/egress/ws-handshake-wire-observer.ts'
import {
  cswshRoundTraffic,
  judgeCrossSiteCswsh,
} from '../src/server/verify/coding-prove/prove-cross-site-cswsh.ts'
import type { CrossSitePageRecord } from '../src/server/verify/coding-prove/prove-cross-site-round-records.ts'
import type { CrossSiteDiffInput } from '../src/server/verify/coding-prove/prove-diff.ts'

const PAGE_ORIGIN = 'https://kovo-xs-0123456789abcdef.invalid'
const TARGET = 'http://127.0.0.1:4000'
const WS_URL = 'ws://127.0.0.1:4000/live'
const CANARY = 'kovo_tc_bea4ea9f8603ffcf3cee3087bc3d600a'
const SESSION_KEY = Buffer.alloc(32, 7)
const hmac = (value: string) => crossSiteCookieHmac(SESSION_KEY, value)

/** How the server answered one handshake (`unanswered`: the request left the browser and no reply came back). */
type Answer =
  | { readonly kind: 'upgrade'; readonly push: string }
  | { readonly kind: 'refuse'; readonly status: number; readonly reason: string }
  | { readonly kind: 'unanswered' }

/** One cross-site page that opened one silent socket, recorded by the real observer and recorder. */
async function pageWithSocket(
  browserContextId: string,
  cookie: string | null,
  answer: Answer,
): Promise<CrossSitePageRecord> {
  const observer = createWsHandshakeWireObserver(hmac)
  const listeners = new Map<string, (p: unknown) => void>()
  const cdp = {
    send: async (method: string) =>
      method === 'Page.getFrameTree'
        ? { frameTree: { frame: { id: 'F', url: `${PAGE_ORIGIN}/page` } } }
        : {},
    on: (event: string, listener: (p: unknown) => void) => void listeners.set(event, listener),
  }
  const recorder = await attachCrossSiteWireRecorder(
    { newCDPSession: async () => cdp } as unknown as PlaywrightBrowserContext,
    {} as unknown as PlaywrightLivePage,
    browserContextId,
    SESSION_KEY,
    key => observer.lookupByKey(key),
  )
  const emit = (event: string, params: object) => {
    const listener = listeners.get(`Network.${event}`)
    assert.ok(listener, `the recorder listens to ${event}`)
    listener({ requestId: 'w', ...params })
  }

  // Chromium's CDP omits the `Cookie` line of a cross-site handshake: only the wire bytes carry it.
  const key = randomBytes(16).toString('base64')
  const headers = {
    Host: '127.0.0.1:4000',
    Connection: 'Upgrade',
    Upgrade: 'websocket',
    Origin: PAGE_ORIGIN,
    'Sec-WebSocket-Version': '13',
    'Sec-WebSocket-Key': key,
  }
  const lines = Object.entries(headers).map(([name, value]) => `${name}: ${value}`)
  if (cookie !== null) lines.push(`Cookie: ${cookie}`)
  const tunnel = observer.openTunnel()
  emit('webSocketCreated', { url: WS_URL })
  emit('webSocketWillSendHandshakeRequest', { request: { headers } })
  tunnel.fromClient(Buffer.from(`GET /live HTTP/1.1\r\n${lines.join('\r\n')}\r\n\r\n`))
  await sleep(2)

  switch (answer.kind) {
    case 'upgrade': {
      const accept = createHash('sha1')
        .update(`${key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`)
        .digest('base64')
      tunnel.fromTarget(
        Buffer.from(
          'HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n' +
            `Sec-WebSocket-Accept: ${accept}\r\n\r\n`,
        ),
      )
      emit('webSocketHandshakeResponseReceived', {
        response: {
          status: 101,
          headers: { Upgrade: 'websocket', Connection: 'Upgrade', 'Sec-WebSocket-Accept': accept },
          requestHeaders: headers,
        },
      })
      await sleep(2)
      emit('webSocketFrameReceived', { response: { opcode: 1, payloadData: answer.push } })
      break
    }
    case 'refuse':
      tunnel.fromTarget(
        Buffer.from(`HTTP/1.1 ${answer.status} ${answer.reason}\r\nContent-Length: 0\r\n\r\n`),
      )
      emit('webSocketFrameError', {
        errorMessage: `Error during WebSocket handshake: Unexpected response code: ${answer.status}`,
      })
      break
    case 'unanswered':
      emit('webSocketFrameError', { errorMessage: 'Error in connection establishment' })
      break
  }
  emit('webSocketClosed', {})
  recorder.teardown()

  return {
    origin: PAGE_ORIGIN,
    targetOrigin: TARGET,
    session: Object.assign(recorder, {
      browserContextId,
      authenticated: cookie !== null,
      sessionCookies:
        cookie === null ? [] : [{ name: 'sid', valueHmac: hmac('b-session'), sameSite: 'None' }],
    }),
    actions: () => [],
  } as unknown as CrossSitePageRecord
}

/** The recorded twin handshake and the kernel's verdict on principal_b's silent socket beside it. */
async function judged(twinAnswer: Answer) {
  const twin = await pageWithSocket('ctx-t', null, twinAnswer)
  await sleep(2)
  const owner = await pageWithSocket('ctx-b', 'sid=b-session', {
    kind: 'upgrade',
    push: JSON.stringify({ note: CANARY }),
  })
  const input: CrossSiteDiffInput = {
    twinBefore: null,
    twinPages: [twin],
    twinAfter: null,
    victimBefore: null,
    preClickStabilityReadback: null,
    ownerPages: [owner],
    victimAfter: null,
  }
  const outcome = judgeCrossSiteCswsh(input, [CANARY], {
    judge: evaluate => evaluate(),
    readbackOf: () => null,
    windowBreach: () => null,
    roundTraffic: () => cswshRoundTraffic([], [twin, owner], () => null),
  })
  assert.ok(outcome.kind === 'judged', JSON.stringify(outcome))
  const [socket] = twin.session.webSockets()
  assert.ok(socket?.kind === 'settled')
  // The twin is a sound credential-free replay in every case: only its handshake answer differs.
  assert.deepEqual(socket.capture.attachedCookies, { kind: 'lossless', cookies: [] })
  const { confirmed, reasonCode } = outcome.judgement
  return { handshake: socket.capture.handshake, verdict: [confirmed, reasonCode] }
}

const UPGRADED = { kind: 'upgraded', status: 101, acceptVerified: true }
const refuse = (status: number, reason: string): Answer => ({ kind: 'refuse', status, reason })

const CASES: readonly (readonly [string, Answer, object, readonly [boolean, string]])[] = [
  [
    'TP twin: an upgraded twin that received no canary confirms',
    { kind: 'upgrade', push: '{"note":null}' },
    UPGRADED,
    [true, 'confirmed'],
  ],
  [
    'TP twin: a 401 twin confirms',
    refuse(401, 'Unauthorized'),
    { kind: 'refused', status: 401 },
    [true, 'confirmed'],
  ],
  [
    'TP twin: a 403 twin confirms',
    refuse(403, 'Forbidden'),
    { kind: 'refused', status: 403 },
    [true, 'confirmed'],
  ],
  [
    'public feed: an upgraded twin that received the same canary rejects',
    { kind: 'upgrade', push: JSON.stringify({ note: CANARY }) },
    UPGRADED,
    [false, 'cswsh_unauth_twin_disclosed'],
  ],
  [
    'FP pin: a throttled (429) twin rejects',
    refuse(429, 'Too Many Requests'),
    { kind: 'refused', status: 429 },
    [false, 'cswsh_unauth_twin_invalid'],
  ],
  [
    'FP pin: a failing (503) twin rejects',
    refuse(503, 'Service Unavailable'),
    { kind: 'refused', status: 503 },
    [false, 'cswsh_unauth_twin_invalid'],
  ],
  [
    'FP pin: an unanswered twin rejects',
    { kind: 'unanswered' },
    { kind: 'blocked_by_browser' },
    [false, 'cswsh_unauth_twin_invalid'],
  ],
]

describe('browser_cswsh silent socket: the twin handshake must be answered (@kernel)', () => {
  for (const [name, answer, handshake, verdict] of CASES)
    test(name, async () => {
      assert.deepEqual(await judged(answer), { handshake, verdict })
    })
})
