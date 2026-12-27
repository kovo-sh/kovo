/**
 * `browser_cswsh` credential-free twin refused with a login redirect (@kernel): session-login middleware answers a
 * signed-out visitor's upgrade with `302` / `303` to its login page. That is an authorization refusal only when the one
 * `Location` the host sealed off the wire proves a same-origin login challenge; a waiting room, an unproven `Location`
 * or another origin is no control.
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
import {
  createWsHandshakeWireObserver,
  WS_HANDSHAKE_HEADER_MAX_BYTES,
} from '../src/server/boundary/egress/ws-handshake-wire-observer.ts'
import {
  cswshRoundTraffic,
  judgeCrossSiteCswsh,
} from '../src/server/verify/coding-prove/prove-cross-site-cswsh.ts'
import type { CrossSitePageRecord } from '../src/server/verify/coding-prove/prove-cross-site-round-records.ts'
import type { CrossSiteDiffInput } from '../src/server/verify/coding-prove/prove-diff.ts'

const PAGE_ORIGIN = 'https://kovo-xs-0123456789abcdef.invalid'
const TARGET = 'http://127.0.0.1:4000'
const CANARY = 'kovo_tc_bea4ea9f8603ffcf3cee3087bc3d600a'
const SESSION_KEY = Buffer.alloc(32, 7)
const hmac = (value: string) => crossSiteCookieHmac(SESSION_KEY, value)

/** The response headers CDP reported for a refusal; `null`: it only named the status (what Chromium does). */
type CdpHeaders = Readonly<Record<string, string>> | null

type Answer =
  | { readonly kind: 'upgrade'; readonly push: string }
  | {
      readonly kind: 'refuse'
      readonly status: number
      readonly lines: readonly string[]
      readonly cdp: CdpHeaders
      /** A data frame CDP reported on the refused socket. */
      readonly push: string | null
    }
  | { readonly kind: 'unanswered' }

const refuse = (
  status: number,
  lines: readonly string[] = [],
  extra: { readonly cdp?: CdpHeaders; readonly push?: string } = {},
): Answer => ({
  kind: 'refuse',
  status,
  lines,
  cdp: extra.cdp ?? null,
  push: extra.push ?? null,
})

/** One cross-site page that opened one silent socket, recorded by the real observer and recorder. */
async function pageWithSocket(
  browserContextId: string,
  cookie: string | null,
  answer: Answer,
  path: string,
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
  const push = (payloadData: string) =>
    emit('webSocketFrameReceived', { response: { opcode: 1, payloadData } })

  const key = randomBytes(16).toString('base64')
  const headers = {
    Host: '127.0.0.1:4000',
    Connection: 'Upgrade',
    Upgrade: 'websocket',
    Origin: PAGE_ORIGIN,
    'Sec-WebSocket-Version': '13',
    'Sec-WebSocket-Key': key,
  }
  // Chromium's CDP omits the `Cookie` line of a cross-site handshake: only the wire bytes carry it.
  const lines = Object.entries(headers).map(([name, value]) => `${name}: ${value}`)
  if (cookie !== null) lines.push(`Cookie: ${cookie}`)
  const tunnel = observer.openTunnel()
  emit('webSocketCreated', { url: `ws://127.0.0.1:4000${path}` })
  emit('webSocketWillSendHandshakeRequest', { request: { headers } })
  tunnel.fromClient(Buffer.from(`GET ${path} HTTP/1.1\r\n${lines.join('\r\n')}\r\n\r\n`))
  await sleep(2)

  switch (answer.kind) {
    case 'upgrade': {
      const accept = createHash('sha1')
        .update(`${key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`)
        .digest('base64')
      const reply = {
        Upgrade: 'websocket',
        Connection: 'Upgrade',
        'Sec-WebSocket-Accept': accept,
      }
      const replyLines = Object.entries(reply).map(([name, value]) => `${name}: ${value}\r\n`)
      tunnel.fromTarget(
        Buffer.from(`HTTP/1.1 101 Switching Protocols\r\n${replyLines.join('')}\r\n`),
      )
      emit('webSocketHandshakeResponseReceived', {
        response: { status: 101, headers: reply, requestHeaders: headers },
      })
      await sleep(2)
      push(answer.push)
      break
    }
    case 'refuse':
      tunnel.fromTarget(
        Buffer.from(
          [`HTTP/1.1 ${answer.status} Refused`, ...answer.lines, 'Content-Length: 0', '\r\n'].join(
            '\r\n',
          ),
          'latin1',
        ),
      )
      if (answer.cdp !== null)
        emit('webSocketHandshakeResponseReceived', {
          response: { status: answer.status, headers: answer.cdp, requestHeaders: headers },
        })
      emit('webSocketFrameError', {
        errorMessage: `Error during WebSocket handshake: Unexpected response code: ${answer.status}`,
      })
      if (answer.push !== null) {
        await sleep(2)
        push(answer.push)
      }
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

const OWNER_UPGRADED: Answer = { kind: 'upgrade', push: JSON.stringify({ note: CANARY }) }

/** The recorded twin handshake and the kernel's verdict on principal_b's silent socket beside it. */
async function judged(twinAnswer: Answer, ownerAnswer = OWNER_UPGRADED, path = '/live') {
  const twin = await pageWithSocket('ctx-t', null, twinAnswer, path)
  await sleep(2)
  const owner = await pageWithSocket('ctx-b', 'sid=b-session', ownerAnswer, path)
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

const CONFIRMED = [true, 'confirmed']
const INVALID = [false, 'cswsh_unauth_twin_invalid']
const UNPROVEN = { kind: 'unproven' }
const single = (uri: string) => ({ kind: 'single', uri })
const refused = (status: number, location?: object) =>
  location === undefined ? { kind: 'refused', status } : { kind: 'refused', status, location }

describe('browser_cswsh login-redirect twin: confirms (@kernel)', () => {
  test('control: a 401 twin confirms', async () => {
    assert.deepEqual(await judged(refuse(401)), { handshake: refused(401), verdict: CONFIRMED })
  })
  for (const [status, uri] of [
    [302, '/login'],
    [303, '/signin'],
    [302, `${TARGET}/login`],
    [302, '/login?next=%2Flive'],
    [302, '/auth/login'],
  ] as const)
    test(`a ${status} twin sent to ${uri} confirms`, async () => {
      assert.deepEqual(await judged(refuse(status, [`Location: ${uri}`])), {
        handshake: refused(status, single(uri)),
        verdict: CONFIRMED,
      })
    })
  test('CDP response headers that agree with the wire confirm', async () => {
    const twin = refuse(302, ['Location: /login'], { cdp: { location: '/login' } })
    assert.deepEqual(await judged(twin), {
      handshake: refused(302, single('/login')),
      verdict: CONFIRMED,
    })
  })
})

describe('browser_cswsh login-redirect twin: clean twins reject (@kernel)', () => {
  for (const [name, answer, handshake] of [
    ['a throttled 429', refuse(429), refused(429)],
    ['a failing 503', refuse(503), refused(503)],
    ['a 503 naming the login page', refuse(503, ['Location: /login']), refused(503)],
    ['an unanswered handshake', { kind: 'unanswered' }, { kind: 'blocked_by_browser' }],
    ['a 302 with no Location', refuse(302), refused(302, { kind: 'absent' })],
    [
      'a 302 with two different Location lines',
      refuse(302, ['Location: /login', 'Location: /queue']),
      refused(302, UNPROVEN),
    ],
    [
      'a 302 with one Location line twice',
      refuse(302, ['Location: /login', 'location: /login']),
      refused(302, UNPROVEN),
    ],
    [
      'a 302 with a malformed header block',
      refuse(302, ['Location: /login', ' folded']),
      refused(302, UNPROVEN),
    ],
    [
      'a 302 whose CDP Location differs from the wire',
      refuse(302, ['Location: /login'], { cdp: { Location: '/queue' } }),
      refused(302, UNPROVEN),
    ],
    [
      'a 302 whose CDP headers lack the wire Location',
      refuse(302, ['Location: /login'], { cdp: { 'Content-Length': '0' } }),
      refused(302, UNPROVEN),
    ],
    [
      'a 302 to /login that carries a data frame',
      refuse(302, ['Location: /login'], { push: '{"note":null}' }),
      refused(302, single('/login')),
    ],
  ] as const satisfies readonly (readonly [string, Answer, object])[])
    test(`${name} rejects`, async () => {
      assert.deepEqual(await judged(answer), { handshake, verdict: INVALID })
    })

  // Each `Location` seals as sent: the kernel alone decides that it is no login challenge.
  for (const uri of [
    '/waiting-room',
    '/queue',
    '/maintenance',
    '/home',
    '/',
    '/live',
    'https://other.example/login',
    '//other.example/login',
    'http://127.0.0.1:4001/login',
    'https://127.0.0.1:4000/login',
    'http://u:p@127.0.0.1:4000/login',
    '/login, /queue',
    '/log in',
    '/login/forbidden',
    '/login/42',
    '/login%2Fqueue',
    '/login?error=access_denied',
    '/login?code=a&state=b',
  ])
    test(`a 302 to ${uri} rejects`, async () => {
      assert.deepEqual(await judged(refuse(302, [`Location: ${uri}`])), {
        handshake: refused(302, single(uri)),
        verdict: INVALID,
      })
    })

  for (const [status, location] of [
    [300, undefined],
    [301, single('/login')],
    [307, single('/login')],
    [308, single('/login')],
  ] as const)
    test(`a ${status} to /login rejects`, async () => {
      assert.deepEqual(await judged(refuse(status, ['Location: /login'])), {
        handshake: refused(status, location),
        verdict: INVALID,
      })
    })

  test("a redirect back to the socket's own login path rejects", async () => {
    const { verdict } = await judged(refuse(302, ['Location: /login']), OWNER_UPGRADED, '/login')
    assert.deepEqual(verdict, INVALID)
  })

  test('an Origin check that also sends principal_b to log in rejects', async () => {
    const answer = refuse(302, ['Location: /login'])
    assert.deepEqual((await judged(answer, answer)).verdict, [false, 'cswsh_not_upgraded'])
  })
})

describe('WebSocket handshake wire observer: redirect Location', () => {
  /** The answer joined to one upgrade whose target sent `chunks`. */
  const answered = (chunks: Iterable<string>) => {
    const observer = createWsHandshakeWireObserver(hmac)
    const key = randomBytes(16).toString('base64')
    const tap = observer.openTunnel()
    tap.fromClient(
      Buffer.from(
        `GET /live HTTP/1.1\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: ${key}\r\n\r\n`,
      ),
    )
    for (const chunk of chunks) tap.fromTarget(Buffer.from(chunk, 'latin1'))
    return observer.lookupByKey(key)?.response
  }
  const FOUND = 'HTTP/1.1 302 Found\r\n'

  test('reads only the final header block, however it is chunked', () => {
    for (const [head, location] of [
      [`${FOUND}Location: /login\r\n\r\n`, single('/login')],
      [`${FOUND}X-A: 1\r\nlocation:/login\r\n\r\nLocation: /body\r\n\r\n`, single('/login')],
      [`HTTP/1.1 103 Early\r\nLocation: /a\r\n\r\n${FOUND}Location: /b\r\n\r\n`, single('/b')],
      [`HTTP/1.1 103 Early\r\nLocation: /a\r\n\r\n${FOUND}X: 1\r\n\r\n`, { kind: 'absent' }],
    ] as const) {
      const response = { kind: 'answered', status: 302, location }
      assert.deepEqual(answered([head]), response, head)
      assert.deepEqual(answered(head), response, head)
    }
  })

  test('a repeated, empty, non-ASCII, malformed, unfinished or over-ceiling Location is unproven', () => {
    const pad = `X-Pad: ${'p'.repeat(WS_HANDSHAKE_HEADER_MAX_BYTES)}\r\n`
    for (const rest of [
      'Location: /login\r\nLocation: /login\r\n\r\n',
      'Location: /login\r\nLocation: /queue\r\n\r\n',
      'Location:\r\n\r\n',
      'Location: /login\xe9x\r\n\r\n',
      'Location : /login\r\n\r\n',
      'Location: /login\r\n folded\r\n\r\n',
      'Location: /login\nX: 1\r\n\r\n',
      'Location: /login\r\n',
      `Location: /login\r\n${pad}\r\n`,
    ])
      assert.deepEqual(
        answered([FOUND + rest]),
        { kind: 'answered', status: 302, location: UNPROVEN },
        JSON.stringify(rest.slice(0, 60)),
      )
  })

  test('a status that is no redirect seals no Location', () => {
    assert.deepEqual(answered(['HTTP/1.1 403 Forbidden\r\nLocation: /login\r\n\r\n']), {
      kind: 'answered',
      status: 403,
    })
  })
})
