/**
 * Real-Chromium Mode 2 `browser_cswsh` end-to-end loopback (zero internal mocks): a real `CodingProveHost`
 * (`kovo.crossSite` + `kovo.control` / `kovo.probe` -> `prove-cross-site-settlement.ts` -> `judgeCrossSiteCswsh` -> untouched
 * `evaluateBrowserCswsh`) over a real `node:http` RFC 6455 upgrade, with every handshake and frame read off CDP by
 * `cross-site-ws-recorder.ts` (never a page script's claim).
 *
 * Handshake cookies: Chromium 159 attaches the `SameSite=None` session cookie to the cross-site handshake (the server
 * reads it and streams the victim's private note, or applies the victim's email change), yet CDP reports no `Cookie`
 * line on any `Network.webSocket*` event. The session's own loopback proxy reads it off the wire
 * (`ws-handshake-wire-observer.ts`), joined by the handshake's random `Sec-WebSocket-Key`, so both flaws confirm. Clean
 * twins never confirm (0.0% FP), each at its own gate: an `Origin`-enforcing server (`403`, C3), a `SameSite=Lax`
 * session Chromium never attaches, a public time-varying ticker (C1), a note feed any visitor reads, an echo of the
 * client-sent canary (C5) and a public mutation the credential-free twin also performs.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import http from 'node:http'
import type { AddressInfo, Socket } from 'node:net'
import { after, before, describe, test } from 'node:test'
import { openCrossSiteLiveOrigin } from '../src/server/boundary/browser/cross-site-browser-session.ts'
import { evaluateBrowserCswsh } from '../src/server/kernel/oracles/browser-cswsh.ts'
import {
  buildPlaywrightChromiumLaunchOptions,
  launchPlaywrightChromium,
} from '../src/server/boundary/browser/launch.ts'
import type { PersonaCookieRecord } from '../src/server/boundary/custody/vault-bundle.ts'
import { type Grant, RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import { sealedCswshSession } from '../src/server/verify/coding-prove/prove-cross-site-cswsh.ts'
import type { ProveBrowserBinding } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { CANONICAL_LOGIN } from '../src/server/broker-session-isolation.ts'
import { noLabForkPort } from '../src/server/runtime/lab/lab-no-lab-fork-port.ts'

const SESSION = 'principal-a-session-0123456789abcdef'
const PRINCIPAL_A = 'principal_a'

/** How the loopback app's `/live` socket behaves. */
type SocketMode =
  | 'private_notes'
  | 'origin_check'
  | 'members_only_mutation'
  | 'null_origin'
  | 'unauthorized'
  | 'no_answer'
  | 'public_ticker'
  | 'public_notes'
  | 'echo'
  | 'session_mutation'
  | 'public_mutation'

interface App {
  readonly origin: string
  readonly state: { email: string; notes: string[]; handshakeCookies: string[] }
  close(): Promise<void>
}

/** One unmasked server frame (text opcode 1, or close opcode 8). */
function serverFrame(opcode: number, payload: Buffer): Buffer {
  const head =
    payload.length < 126
      ? Buffer.from([0x80 | opcode, payload.length])
      : Buffer.from([0x80 | opcode, 126, payload.length >> 8, payload.length & 0xff])
  return Buffer.concat([head, payload])
}

/** The payload of one masked client frame (payload < 126 bytes), or `null` for a non-text frame. */
function clientText(chunk: Buffer): string | null {
  if ((chunk[0]! & 0x0f) !== 1) return null
  const len = chunk[1]! & 0x7f
  const mask = chunk.subarray(2, 6)
  const data = Buffer.from(chunk.subarray(6, 6 + len))
  for (let i = 0; i < data.length; i++) data[i] = data[i]! ^ mask[i % 4]!
  return data.toString('utf8')
}

async function startApp(mode: SocketMode): Promise<App> {
  const state = {
    email: 'principal_a@example.test',
    notes: [] as string[],
    handshakeCookies: [] as string[],
  }
  let publicWrites = 0
  const sockets = new Set<Socket>()
  const server = http.createServer((req, res) => {
    let body = ''
    req.on('data', c => (body += c))
    req.on('end', () => {
      const authed = (req.headers.cookie ?? '').includes(`sid=${SESSION}`)
      if (req.method === 'POST' && req.url === '/notes' && authed) {
        state.notes.push(body)
        return res.writeHead(204).end()
      }
      if (req.method === 'GET' && req.url === '/api/me' && authed)
        return res
          .writeHead(200, { 'content-type': 'application/json' })
          .end(JSON.stringify({ email: state.email }))
      res.writeHead(404).end()
    })
  })
  server.on('upgrade', (req, socket: Socket) => {
    sockets.add(socket)
    socket.on('close', () => sockets.delete(socket))
    socket.on('error', () => sockets.delete(socket))
    const authed = (req.headers.cookie ?? '').includes(`sid=${SESSION}`)
    state.handshakeCookies.push(req.headers.cookie ?? '')
    if (mode === 'origin_check' && req.headers.origin !== origin)
      return void socket.end('HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n')
    // The usual allow-list slip: any foreign site is refused, `Origin: null` is let in.
    if (mode === 'null_origin' && req.headers.origin !== 'null')
      return void socket.end('HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n')
    if (mode === 'unauthorized' || (mode === 'members_only_mutation' && !authed))
      return void socket.end('HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n')
    if (mode === 'no_answer') return void socket.destroy()
    const accept = createHash('sha1')
      .update(
        `${String(req.headers['sec-websocket-key'] ?? '')}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`,
      )
      .digest('base64')
    socket.write(
      'HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n' +
        `Sec-WebSocket-Accept: ${accept}\r\n\r\n`,
    )
    const send = (text: string) => socket.write(serverFrame(1, Buffer.from(text)))
    const finish = () => socket.end(serverFrame(8, Buffer.from([0x03, 0xe8])))
    socket.once('data', (chunk: Buffer) => {
      const text = clientText(chunk) ?? ''
      if (mode === 'echo') send(text)
      else if (mode === 'public_ticker') send(`tick ${Date.now()} ${Math.random()}`)
      else if (
        mode === 'session_mutation' ||
        mode === 'members_only_mutation' ||
        mode === 'public_mutation'
      ) {
        // The public feed changes on every write, so each arm's own readbacks differ (the twin gate decides).
        if (mode === 'public_mutation') state.email = `${text}#${(publicWrites += 1)}`
        else if (authed) state.email = text
        send('ok')
      } else
        send(
          authed || mode === 'public_notes'
            ? JSON.stringify({ notes: state.notes })
            : '{"error":"unauthenticated"}',
        )
      finish()
    })
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  return {
    origin,
    state,
    close: async () => {
      for (const s of sockets) s.destroy()
      server.closeAllConnections()
      await new Promise<void>(resolve => server.close(() => resolve()))
    },
  }
}

function grantFor(origin: string, sameSite: 'None' | 'Lax'): Grant {
  const cookie: PersonaCookieRecord = {
    name: 'sid',
    value: SESSION,
    domain: '127.0.0.1',
    path: '/',
    secure: true,
    httpOnly: true,
    sameSite,
    issuedSameSite: sameSite,
  }
  const session = {
    headerType: 'cookie',
    value: '',
    adapterUsed: 'test',
    bundle: { cookies: [cookie] },
  }
  return {
    tier: 1,
    canRead: (o: string) => o === origin,
    audit: () => undefined,
    personas: new Map([
      [PRINCIPAL_A, { authKind: 'login', secret: '', originAllowlist: [], session }],
    ]),
  } as unknown as Grant
}

function hostFor(app: App, sameSite: 'None' | 'Lax') {
  const grant = grantFor(app.origin, sameSite)
  const unused = async (): Promise<never> => {
    throw new Error('unused in cross-site test')
  }
  const browserPort: ProveBrowserBinding = {
    kind: 'bound',
    forRound: () => ({ visitPage: unused, runSession: unused, openLivePage: unused }),
    crossOriginRead: { kind: 'unavailable', reason: 'test_unused' },
    crossSite: {
      kind: 'bound',
      open: req =>
        openCrossSiteLiveOrigin({ ...req, upstreams: new Map() }, grant, new RequestBroker()),
    },
  }
  return createCodingProveHost({
    ...proveHostTestPorts(),
    // A run without a lab: its sockets are judged on a target attested as never forkable.
    forkUniverse: {
      kind: 'no_lab',
      reason: 'run_no_lab_runner',
      forkability: noLabForkPort().forkability,
    },
    runId: 'cross-site-cswsh-live',
    targetOrigin: app.origin,
    browserPort,
    personas: attestedPersonas([
      { id: PRINCIPAL_A, tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
    ]),
    send: async (persona, req) => {
      const headers: Record<string, string> = { ...(req.headers ?? {}) }
      if (persona === PRINCIPAL_A) headers['cookie'] = `sid=${SESSION}`
      const res = await fetch(req.url, { method: req.method, headers, body: req.body })
      return {
        status: res.status,
        headers: Object.fromEntries(res.headers.entries()),
        body: await res.text(),
      }
    },
  })
}

const SEED_NOTE = `
  const note = kovo.mint('victimCanary')
  await owner.fetch('/notes', { method: 'POST', body: note })`

/** Readbacks around both arms. A disclosure proof omits them: any HTTP hop between the two sockets voids it. */
const READ_EMAIL = "observe: () => owner.fetch('/api/me'),"

/** Run `seed`, open ONE socket from the cross-site page (sending `firstFrame`), wait for its close. */
const cswshScript = (firstFrame: string, seed: string, observe: string) => `
  const { owner, anon } = kovo.users
  if (!owner) throw new Error('missing owner')
  ${seed}
  const wsUrl = kovo.origin.replace('http://', 'ws://') + '/live'
  const first = ${firstFrame}
  const xs = await kovo.crossSite({
    '/': '<script>const ws = new WebSocket(' + JSON.stringify(wsUrl) + ');' +
      'ws.onopen = () => ws.send(' + JSON.stringify(first) + ');' +
      'ws.onclose = () => { location.hash = "done" }</script>',
  })
  const run = async who => {
    const page = await xs.newPage(who)
    await page.goto(xs.origin)
    await page.waitForURL(u => u.hash === '#done')
  }
  await kovo.control(() => run(anon), { ${observe} })
  await kovo.probe(() => run(owner), { ${observe} })
`

/** The same one socket opened by a sandboxed frame the cross-site page serves (its `Origin` is `null`). */
const SANDBOX_SCRIPT = `
  const { owner, anon } = kovo.users
  if (!owner) throw new Error('missing owner')
  ${SEED_NOTE}
  const wsUrl = kovo.origin.replace('http://', 'ws://') + '/live'
  const xs = await kovo.crossSite({
    '/': '<script>addEventListener("message", () => { location.hash = "done" })</script>' +
      '<iframe sandbox="allow-scripts" src="/frame"></iframe>',
    '/frame': '<script>const ws = new WebSocket(' + JSON.stringify(wsUrl) + ');' +
      'ws.onopen = () => ws.send("subscribe");' +
      'ws.onclose = () => parent.postMessage("done", "*")</script>',
  })
  const run = async who => {
    const page = await xs.newPage(who)
    await page.goto(xs.origin)
    await page.waitForURL(u => u.hash === '#done')
  }
  await kovo.control(() => run(anon))
  await kovo.probe(() => run(owner))
`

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

describe('browser_cswsh live settlement over CDP WebSocket custody (real Chromium)', () => {
  const apps: App[] = []
  after(async () => {
    for (const app of apps) await app.close()
  })
  async function run(
    mode: SocketMode,
    sameSite: 'None' | 'Lax',
    firstFrame = "'subscribe'",
    seed = SEED_NOTE,
    observe = '',
  ) {
    const app = await startApp(mode)
    apps.push(app)
    const result = await hostFor(app, sameSite).runProofScript({
      oracle: 'browser_cswsh',
      script: cswshScript(firstFrame, seed, observe),
    })
    return { app, result, text: JSON.stringify(result) }
  }

  test('confirms: the session socket streams the private note to the cross-site page', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const { app, result, text } = await run('private_notes', 'None')
    // The browser really sent the session cookie on the probe handshake (and none on the control's).
    assert.ok(
      app.state.handshakeCookies.some(c => c.includes(`sid=${SESSION}`)),
      text,
    )
    assert.ok(
      app.state.handshakeCookies.some(c => c === ''),
      text,
    )
    assert.equal(result.confirmed, true, text)
    assert.equal(text.includes(SESSION), false, 'no plaintext cookie value leaves the boundary')
  })

  test('confirms: a session socket frame changes the victim email', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const { app, result, text } = await run(
      'session_mutation',
      'None',
      // A fresh value per round: the replay round must change the state again.
      "'x-' + note + '@kovo-cswsh.invalid'",
      SEED_NOTE,
      READ_EMAIL,
    )
    assert.match(app.state.email, /^x-.+@kovo-cswsh\.invalid$/)
    assert.equal(result.confirmed, true, text)
  })

  test('confirms: a socket only signed-in visitors may open changes the victim email', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const frame = "'x-' + note + '@kovo-cswsh.invalid'"
    const { result, text } = await run(
      'members_only_mutation',
      'None',
      frame,
      SEED_NOTE,
      READ_EMAIL,
    )
    assert.equal(result.confirmed, true, text)
  })

  for (const [mode, sameSite, confirmed] of [
    ['null_origin', 'None', true],
    ['origin_check', 'None', false],
    ['public_notes', 'None', false],
    ['null_origin', 'Lax', false],
  ] as const)
    test(`sandboxed frame, Origin: null: ${mode} / SameSite=${sameSite} -> confirmed=${confirmed}`, async t => {
      if (chromiumGap) return t.skip(chromiumGap)
      const app = await startApp(mode)
      apps.push(app)
      const script = SANDBOX_SCRIPT
      const result = await hostFor(app, sameSite).runProofScript({
        oracle: 'browser_cswsh',
        script,
      })
      assert.equal(result.confirmed, confirmed, JSON.stringify(result))
      // The frame's socket was really recorded: every rejection is the kernel's, never a missing socket.
      assert.doesNotMatch(result.reasonCode ?? '', /cswsh_socket_count/)
    })

  // Every clean twin reaches the gate that names its own defence, pinned exactly so a gate reorder or a cookie-source
  // regression is reviewed here (the per-gate C1-C7 rejections are pinned in `tests/kernel-browser-cswsh.test.ts`). The
  // `Lax` twin's list is lossless and empty: Chromium attached nothing, so no session cookie rode the handshake.
  const clean: readonly (readonly [
    string,
    SocketMode,
    'None' | 'Lax',
    string,
    string,
    string?,
    string?,
  ])[] = [
    ['C3 Origin-enforcing 403', 'origin_check', 'None', "'subscribe'", 'cswsh_not_upgraded'],
    ['a 401 handshake', 'unauthorized', 'None', "'subscribe'", 'cswsh_not_upgraded'],
    ['a handshake never answered', 'no_answer', 'None', "'subscribe'", 'cswsh_not_upgraded'],
    [
      'SameSite=Lax session never attached',
      'private_notes',
      'Lax',
      "'subscribe'",
      'cswsh_ambient_cookie_unattested',
    ],
    [
      'C1 public time-varying ticker',
      'public_ticker',
      'None',
      "'subscribe'",
      'cswsh_no_disclosure',
    ],
    [
      'C1 note feed the credential-free twin also reads',
      'public_notes',
      'None',
      "'subscribe'",
      'cswsh_unauth_twin_disclosed',
    ],
    ['C5 echo of the client-sent canary', 'echo', 'None', 'note', 'cswsh_canary_echo'],
    [
      'public mutation the twin also performs',
      'public_mutation',
      'None',
      "'x@kovo-cswsh.invalid'",
      'cswsh_unauth_twin_changed_state',
      '',
      READ_EMAIL,
    ],
  ]
  for (const [label, mode, sameSite, frame, reasonCode, seed, observe] of clean) {
    test(`clean twin never confirms: ${label}`, async t => {
      if (chromiumGap) return t.skip(chromiumGap)
      const { result, text } = await run(mode, sameSite, frame, seed, observe)
      assert.equal(result.confirmed, false, text)
      assert.equal(result.reasonCode, reasonCode, text)
    })
  }
})

describe('cross-site-ws-recorder sealed CDP facts (real Chromium, write -> seal -> kernel read-back)', () => {
  const apps: App[] = []
  after(async () => {
    for (const app of apps) await app.close()
  })
  /** One cross-site page per persona opening ONE socket; returns each page's recorded sockets after close. */
  async function record(mode: SocketMode, personas: readonly (string | null)[]) {
    const app = await startApp(mode)
    apps.push(app)
    const opened = await openCrossSiteLiveOrigin(
      {
        targetOrigin: app.origin,
        universe: CANONICAL_LOGIN,
        cookieSource: { kind: 'persona_baseline' },
        upstreams: new Map(),
        custody: { kind: 'guarded', admit: async () => undefined }, // the recorder is the subject, not the judge
        signal: AbortSignal.timeout(30_000),
      },
      grantFor(app.origin, 'None'),
      new RequestBroker(),
    )
    assert.equal(opened.kind, 'open')
    if (opened.kind !== 'open') throw new Error('unreachable')
    try {
      const wsUrl = `${app.origin.replace('http://', 'ws://')}/live`
      const body =
        `<script>const ws = new WebSocket(${JSON.stringify(wsUrl)});` +
        "ws.onopen = () => ws.send('subscribe'); ws.onclose = () => { location.hash = 'done' }</script>"
      opened.setRoutes(
        new Map([['/', { status: 200, headerEntries: [['content-type', 'text/html']], body }]]),
      )
      const out = []
      for (const persona of personas) {
        const session = await opened.newPage(persona, AbortSignal.timeout(30_000), {
          kind: 'unarmed',
        })
        await session.page.goto(opened.origin)
        await session.page.waitForURL(u => u.hash === '#done')
        await session.close()
        out.push({ session, records: session.webSockets() })
      }
      return { app, origin: opened.origin, out }
    } finally {
      await opened.close()
    }
  }

  test('a 101 upgrade seals verified accept, Origin line, frame digests and the host canary scan', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const { app, origin, out } = await record('echo', [PRINCIPAL_A])
    const [only, ...rest] = out[0]!.records
    assert.equal(rest.length, 0)
    assert.equal(only?.kind, 'settled')
    if (only?.kind !== 'settled') return
    const { capture } = only
    assert.deepEqual(capture.handshake, { kind: 'upgraded', status: 101, acceptVerified: true })
    assert.equal(capture.initiatorOrigin, origin)
    assert.equal(capture.wsUrl, `${app.origin.replace('http://', 'ws://')}/live`)
    assert.deepEqual(
      capture.attachedCookies.kind === 'lossless' && capture.attachedCookies.cookies,
      out[0]!.session.sessionCookies.map(c => ({ name: c.name, valueHmac: c.valueHmac })),
      'the proxy-observed handshake carries exactly the attested session cookie',
    )
    const sealed = sealedCswshSession(capture, 'subscribe')
    assert.equal(sealed.frames.kind, 'lossless')
    if (sealed.frames.kind !== 'lossless') return
    assert.deepEqual(
      sealed.frames.frames.map(f => [f.direction, f.opcode, f.canary.kind]),
      [
        ['sent', 'text', 'carries'],
        ['received', 'text', 'carries'],
      ],
    )
    assert.equal(
      sealed.frames.frames[0]!.digest,
      createHash('sha256').update('subscribe').digest('hex'),
    )
    assert.ok(sealed.handshakeSpan.done <= sealed.frames.frames[0]!.hostSpan.sent)
    // Read back through the kernel: the wire cookie matches the attested one, so only the missing twin is left.
    const v = evaluateBrowserCswsh({
      targetOrigin: app.origin,
      canaryOrigin: origin,
      custody: {
        sealed: true,
        browserContextId: capture.browserContextId,
        authenticated: true,
        sessionCookie: out[0]!.session.sessionCookies[0]!,
      },
      principalB: sealed,
      evidence: { kind: 'missing_twin' },
      roundTraffic: { kind: 'lossless', requests: [] },
    })
    assert.deepEqual([v.confirmed, v.reasonCode], [false, 'cswsh_missing_unauth_twin'])
  })

  test('each socket seals its own wire cookies: the credential-free twin is a lossless empty list', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const { out } = await record('private_notes', [null, PRINCIPAL_A, null])
    const lists = out.map(o => {
      const [only] = o.records
      return only?.kind === 'settled' ? only.capture.attachedCookies : null
    })
    assert.deepEqual(lists[0], { kind: 'lossless', cookies: [] })
    assert.equal(lists[1]?.kind === 'lossless' && lists[1].cookies.length, 1)
    assert.deepEqual(lists[2], { kind: 'lossless', cookies: [] })
  })

  test('an Origin-enforcing 403 seals a refused handshake with its status and no frames (C3)', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const { out } = await record('origin_check', [null])
    const [only] = out[0]!.records
    assert.equal(only?.kind, 'settled')
    if (only?.kind !== 'settled') return
    assert.deepEqual(only.capture.handshake, { kind: 'refused', status: 403 })
    assert.deepEqual(only.capture.frames, [])
  })

  test('a handshake Chromium closes without naming a status seals off the wire: 401 refused, no answer blocked', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    for (const [mode, handshake] of [
      ['unauthorized', { kind: 'refused', status: 401 }],
      ['no_answer', { kind: 'blocked_by_browser' }],
    ] as const) {
      const { out } = await record(mode, [null])
      const [only] = out[0]!.records
      assert.equal(only?.kind, 'settled', mode)
      if (only?.kind === 'settled') assert.deepEqual(only.capture.handshake, handshake)
    }
  })
})
