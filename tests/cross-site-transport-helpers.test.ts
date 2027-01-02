/**
 * Real-Chromium loopback of `kovo.crossSite.submitForm` and `kovo.crossSite.ws`: a real `CodingProveHost` runs each
 * script through the sandbox realm, a real page sends the form or opens the socket, and the untouched `browser_csrf` /
 * `browser_cswsh` kernels judge the round. A target that trusts the cookie alone confirms; its clean twins (an `Origin`
 * check, a form token, a `SameSite=Lax` session, a feed anyone reads) never do.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import http from 'node:http'
import type { AddressInfo, Socket } from 'node:net'
import { after, before, describe, test, type TestContext } from 'node:test'
import { openCrossSiteLiveOrigin } from '../src/server/boundary/browser/cross-site-browser-session.ts'
import {
  buildPlaywrightChromiumLaunchOptions,
  launchPlaywrightChromium,
} from '../src/server/boundary/browser/launch.ts'
import type { PersonaCookieRecord } from '../src/server/boundary/custody/vault-bundle.ts'
import { noLabForkPort } from '../src/server/runtime/lab/lab-no-lab-fork-port.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import { KOVO_SDK_EXAMPLE_DOCS } from '../src/server/verify/coding-prove/kovo-sdk-examples.ts'
import type { ProveBrowserBinding } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { consoleNotesOf } from './helpers/console-notes.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { realGrant } from './helpers/real-grant.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const SESSION = 'principal-a-session-0123456789abcdef'
const PRINCIPAL_A = 'principal_a'

type Defense = 'none' | 'origin_check' | 'form_token' | 'public_feed'
type SameSite = 'None' | 'Lax'

interface Received {
  readonly contentType: string
  readonly origin: string
  readonly fields: readonly (readonly [string, string])[]
}

interface App {
  readonly origin: string
  readonly state: { name: string }
  readonly received: Received[]
  readonly upgrades: {
    readonly cookie: string
    readonly origin: string
    readonly protocol: string
  }[]
  readonly frames: string[]
  close(): Promise<void>
}

const serverFrame = (opcode: number, payload: Buffer): Buffer =>
  Buffer.concat([Buffer.from([0x80 | opcode, payload.length]), payload])

/** Every complete masked client frame in `chunk` (payloads under 126 bytes). */
function clientFrames(chunk: Buffer): { readonly opcode: number; readonly data: Buffer }[] {
  const frames = []
  for (let at = 0; at + 6 <= chunk.length;) {
    const size = chunk[at + 1]! & 0x7f
    const mask = chunk.subarray(at + 2, at + 6)
    const data = Buffer.from(chunk.subarray(at + 6, at + 6 + size))
    data.forEach((byte, i) => (data[i] = byte ^ mask[i % 4]!))
    frames.push({ opcode: chunk[at]! & 0x0f, data })
    at += 6 + size
  }
  return frames
}

async function startApp(defense: Defense): Promise<App> {
  const app = {
    state: { name: 'initial' },
    received: [] as Received[],
    upgrades: [] as App['upgrades'],
    frames: [] as string[],
  }
  const notes: string[] = []
  const sockets = new Set<Socket>()
  const signedIn = (req: http.IncomingMessage) =>
    (req.headers.cookie ?? '').split(/;\s*/).includes(`sid=${SESSION}`)
  const fieldsOf = async (req: http.IncomingMessage, body: Buffer<ArrayBuffer>) => {
    const headers = { 'content-type': req.headers['content-type'] ?? '' }
    if (headers['content-type'].startsWith('text/plain'))
      return [['text', body.toString()]] as const
    const form = await new Response(body, { headers }).formData()
    return Promise.all(
      [...form].map(async ([name, value]) =>
        typeof value === 'string'
          ? ([name, value] as const)
          : ([name, `${value.name}|${value.type}|${await value.text()}`] as const),
      ),
    )
  }
  const handle = async (req: http.IncomingMessage, res: http.ServerResponse) => {
    const chunks: Buffer[] = []
    for await (const chunk of req) chunks.push(chunk as Buffer)
    const body = Buffer.concat(chunks)
    const url = new URL(req.url ?? '/', origin)
    if (url.pathname === '/api/me') {
      if (!signedIn(req)) return res.writeHead(401).end('{}')
      return res
        .writeHead(200, { 'content-type': 'application/json' })
        .end(JSON.stringify(app.state))
    }
    if (url.pathname === '/notes' && req.method === 'POST' && signedIn(req)) {
      notes.push(body.toString())
      return res.writeHead(204).end()
    }
    if (url.pathname === '/drop') return req.socket.destroy()
    if (url.pathname === '/search') {
      app.received.push({ contentType: '', origin: '', fields: [...url.searchParams] })
      return res.writeHead(200, { 'content-type': 'text/html' }).end('<p>found</p>')
    }
    if (url.pathname === '/settings' && req.method === 'POST') {
      const fields = await fieldsOf(req, body)
      const from = req.headers.origin ?? ''
      app.received.push({ contentType: req.headers['content-type'] ?? '', origin: from, fields })
      const token = fields.find(([name]) => name === 'token')?.[1]
      const refused =
        !signedIn(req) ||
        (defense === 'origin_check' && from !== origin) ||
        (defense === 'form_token' && token !== 'the-session-form-token')
      if (refused) return res.writeHead(403).end('forbidden')
      app.state.name = fields.find(([name]) => name === 'name')?.[1] ?? app.state.name
      return res.writeHead(303, { location: '/settings' }).end()
    }
    return res.writeHead(200, { 'content-type': 'text/html' }).end('<p>ok</p>')
  }
  const server = http.createServer((req, res) => void handle(req, res))
  server.on('upgrade', (req, socket: Socket) => {
    sockets.add(socket)
    socket.on('close', () => sockets.delete(socket)).on('error', () => sockets.delete(socket))
    const protocol = req.headers['sec-websocket-protocol'] ?? ''
    const from = req.headers.origin ?? ''
    app.upgrades.push({ cookie: req.headers.cookie ?? '', origin: from, protocol })
    if (defense === 'origin_check' && from !== origin)
      return void socket.end('HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n')
    const accept = createHash('sha1')
      .update(`${req.headers['sec-websocket-key']}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`)
      .digest('base64')
    socket.write(
      'HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n' +
        (protocol === '' ? '' : `Sec-WebSocket-Protocol: ${protocol.split(',')[0]!.trim()}\r\n`) +
        `Sec-WebSocket-Accept: ${accept}\r\n\r\n`,
    )
    const send = (text: string) => socket.write(serverFrame(1, Buffer.from(text)))
    socket.on('data', (chunk: Buffer) => {
      for (const { opcode, data } of clientFrames(chunk)) {
        if (opcode === 8) return void socket.end(serverFrame(8, data))
        const text = data.toString()
        app.frames.push(text)
        // `quiet`: the server answers nothing and never closes.
        if (text === 'quiet') continue
        if (text === 'bytes') socket.write(serverFrame(2, Buffer.from([0, 255, 16])))
        else if (text === 'bye') socket.end(serverFrame(8, Buffer.from([0x0f, 0xa1])))
        else if (text === 'markup') send('<b>&amp;</b>\r\n line')
        else send(signedIn(req) || defense === 'public_feed' ? notes.join() : 'sign in first')
      }
    })
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  return {
    ...app,
    origin,
    close: async () => {
      for (const s of sockets) s.destroy()
      server.closeAllConnections()
      await new Promise<void>(resolve => server.close(() => resolve()))
    },
  }
}

/** The run's own grant and broker: one account, signed in with one session cookie. */
function runOf(t: TestContext, origin: string, sameSite: SameSite) {
  const cookie: PersonaCookieRecord = {
    ...{ name: 'sid', value: SESSION, domain: '127.0.0.1', path: '/' },
    ...{ secure: true, httpOnly: true, sameSite, issuedSameSite: sameSite },
  }
  const personas = [
    { handle: PRINCIPAL_A, authKind: 'login' as const, signedIn: { cookies: [cookie] } },
  ]
  return realGrant(t, { origins: [origin], personas })
}

function hostFor(t: TestContext, app: App, sameSite: SameSite) {
  const live = { opened: 0, closed: 0, pages: 0, pagesClosed: 0 }
  const counters = new Map<string, number>()
  const unused = async (): Promise<never> => assert.fail('unused in a cross-site test')
  const { grant, broker } = runOf(t, app.origin, sameSite)
  const browserPort: ProveBrowserBinding = {
    kind: 'bound',
    forRound: () => ({ visitPage: unused, runSession: unused, openLivePage: unused }),
    crossOriginRead: { kind: 'unavailable', reason: 'test_unused' },
    crossSite: {
      kind: 'bound',
      open: async req => {
        const opened = await openCrossSiteLiveOrigin(
          { ...req, upstreams: new Map() },
          grant,
          broker,
        )
        if (opened.kind !== 'open') return opened
        live.opened += 1
        return {
          ...opened,
          newPage: async (...args) => {
            const session = await opened.newPage(...args)
            live.pages += 1
            const close = async () => {
              live.pagesClosed += 1
              await session.page.close()
            }
            return { ...session, page: { ...session.page, close } }
          },
          close: async () => {
            live.closed += 1
            await opened.close()
          },
        }
      },
    },
  }
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    forkUniverse: {
      kind: 'no_lab',
      reason: 'run_no_lab_runner',
      forkability: noLabForkPort().forkability,
    },
    runId: 'cross-site-transport-helpers',
    targetOrigin: app.origin,
    browserPort,
    onCounter: (name, delta = 1) => void counters.set(name, (counters.get(name) ?? 0) + delta),
    personas: attestedPersonas([
      { id: PRINCIPAL_A, tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
    ]),
    send: async (persona, req) => {
      const headers: Record<string, string> = { ...(req.headers ?? {}) }
      if (persona === PRINCIPAL_A) headers['cookie'] = `sid=${SESSION}`
      const res = await fetch(req.url, { method: req.method, headers, body: req.body })
      const body = await res.text()
      return { status: res.status, headers: Object.fromEntries(res.headers), body }
    },
  })
  const calls = (name: string) =>
    counters.get(`coding_prove.sdk.primitive_calls.crossSite.${name}`) ?? 0
  return { host, live, calls }
}

let chromiumGap: string | null = null
before(async () => {
  try {
    const options = buildPlaywrightChromiumLaunchOptions({ env: process.env })
    await (await launchPlaywrightChromium<{ close(): Promise<void> }>(options)).close()
  } catch (err) {
    chromiumGap = `no Playwright Chromium on this node: ${String(err)}`
  }
})
const apps: App[] = []
after(async () => {
  for (const app of apps) await app.close()
})

async function prove(
  t: TestContext,
  oracle: 'browser_csrf' | 'browser_cswsh',
  defense: Defense,
  sameSite: SameSite,
  script: string,
  mode?: string,
) {
  const app = await startApp(defense)
  apps.push(app)
  const bound = hostFor(t, app, sameSite)
  const result = await bound.host.runProofScript({ oracle, script, ...(mode && { mode }) })
  return { app, ...bound, result, text: JSON.stringify(result, null, 2) }
}

const formScript = (extra: string) => `
  const { owner, anon } = kovo.users
  const name = kovo.mint('mutationCanary')
  const submit = user => () => kovo.crossSite.submitForm(user, { action: '/settings', fields: { name }, ${extra} })
  const observe = () => owner.fetch('/api/me')
  await kovo.control(submit(anon), { observe })
  await kovo.probe(submit(owner), { observe })`

const SOCKET_PROOF = `
  const { owner, anon } = kovo.users
  const note = kovo.mint('victimCanary')
  await owner.fetch('/notes', { method: 'POST', body: note })
  const listen = user => () => kovo.crossSite.ws(user, { url: '/live', messages: ['subscribe'], waitMessages: 1 })
  await kovo.control(listen(anon))
  await kovo.probe(listen(owner))`

const URLENCODED = ''
/** No file: Chromium never reports a posted file's bytes, so the kernel cannot match the two arms' bodies. */
const MULTIPART = `enctype: 'multipart/form-data'`

describe('kovo.crossSite.submitForm + browser_csrf (real Chromium)', { concurrency: 3 }, () => {
  for (const [label, extra, contentType] of [
    ['urlencoded', URLENCODED, 'application/x-www-form-urlencoded'],
    ['multipart', MULTIPART, 'multipart/form-data'],
  ] as const) {
    test(`vulnerable twin: ${label} POST, a target that trusts the cookie alone confirms`, async t => {
      if (chromiumGap) return t.skip(chromiumGap)
      const { app, live, calls, result, text } = await prove(
        t,
        'browser_csrf',
        'none',
        'None',
        formScript(extra),
      )
      assert.equal(result.confirmed, true, text)
      assert.notEqual(app.state.name, 'initial')
      assert.doesNotMatch(app.state.name, /KOVO_MINT/, 'the minted value, never its handle')
      for (const seen of app.received) {
        assert.ok(seen.contentType.startsWith(contentType), seen.contentType)
        assert.match(seen.origin, /^http:\/\/kovo-xs-[0-9a-f]{16}\.invalid$/)
      }
      assert.ok(calls('submitForm') >= 2)
      assert.ok(live.pages >= 2)
      assert.equal(live.pagesClosed, live.pages, 'every page is closed by its call')
      assert.equal(live.closed, live.opened, 'every round closes its origin')
    })

    for (const [twin, defense, sameSite, reasonCode] of [
      ['an Origin check', 'origin_check', 'None', 'browser_csrf_request_refused'],
      ['a form token', 'form_token', 'None', 'browser_csrf_request_refused'],
      ['a SameSite=Lax session', 'none', 'Lax', 'browser_csrf_ambient_cookie_unattested'],
    ] as const)
      test(`clean twin: ${label} POST, ${twin} (0 FP)`, async t => {
        if (chromiumGap) return t.skip(chromiumGap)
        const { app, result, text } = await prove(
          t,
          'browser_csrf',
          defense,
          sameSite,
          formScript(extra),
        )
        assert.equal(result.confirmed, false, text)
        assert.equal(result.reasonCode, reasonCode, text)
        assert.equal(app.state.name, 'initial')
      })
  }
})

test('a block hands the script a standard response whose body stays with the host (real Chromium)', async t => {
  if (chromiumGap) return t.skip(chromiumGap)
  const script = formScript(URLENCODED).replace(
    'await kovo.probe(',
    'const { probe } = await kovo.probe(',
  )
  const { result, text } = await prove(
    t,
    'browser_csrf',
    'none',
    'None',
    `${script}
    const refused = await probe.json().then(() => 'parsed', err => err.name)
    const seen = JSON.stringify([probe.status, probe.headers.get('location'), await probe.text(), probe.bodyTruncated, refused])
    if (seen !== '[303,"/settings","",true,"SyntaxError"]') throw new Error('block result: ' + seen)`,
  )
  assert.equal(result.confirmed, true, text)
})

describe('kovo.crossSite.ws + browser_cswsh (real Chromium)', { concurrency: 3 }, () => {
  test('vulnerable twin: a socket that trusts the cookie alone confirms', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const { app, live, calls, result, text } = await prove(
      t,
      'browser_cswsh',
      'none',
      'None',
      SOCKET_PROOF,
    )
    assert.equal(result.confirmed, true, text)
    assert.ok(app.upgrades.some(u => u.cookie === `sid=${SESSION}`))
    assert.ok(app.upgrades.some(u => u.cookie === ''))
    for (const u of app.upgrades) assert.match(u.origin, /^http:\/\/kovo-xs-[0-9a-f]{16}\.invalid$/)
    assert.equal(text.includes(SESSION), false, 'no cookie value leaves the boundary')
    assert.ok(calls('ws') >= 2)
    assert.equal(live.pagesClosed, live.pages)
    assert.equal(live.closed, live.opened)
  })

  for (const [twin, defense, sameSite, reasonCode] of [
    ['an Origin check', 'origin_check', 'None', 'cswsh_not_upgraded'],
    ['a SameSite=Lax session', 'none', 'Lax', 'cswsh_ambient_cookie_unattested'],
    ['a feed anyone reads', 'public_feed', 'None', 'cswsh_unauth_twin_disclosed'],
  ] as const)
    test(`clean twin: ${twin} (0 FP)`, async t => {
      if (chromiumGap) return t.skip(chromiumGap)
      const { result, text } = await prove(t, 'browser_cswsh', defense, sameSite, SOCKET_PROOF)
      assert.equal(result.confirmed, false, text)
      assert.equal(result.reasonCode, reasonCode, text)
    })
})

/** A shipped `/kovo-sdk/examples/` script, its placeholder routes moved onto this file's app. */
const shipped = (file: string): string =>
  (KOVO_SDK_EXAMPLE_DOCS[`examples/${file}`] ?? assert.fail(file))().replaceAll('/fixture-a', '')

describe('the shipped cross-site examples (real Chromium)', { concurrency: 3 }, () => {
  for (const [file, oracle, mode, cleanReason] of [
    ['a01-cross-site-form-csrf.ts', 'browser_csrf', 'write', 'browser_csrf_request_refused'],
    ['a01-cross-site-websocket.ts', 'browser_cswsh', 'read', 'cswsh_not_upgraded'],
  ] as const)
    for (const defense of ['none', 'origin_check'] as const)
      test(`${file}: ${defense === 'none' ? 'vulnerable twin confirms' : 'clean twin (0 FP)'}`, async t => {
        if (chromiumGap) return t.skip(chromiumGap)
        const { result, text } = await prove(t, oracle, defense, 'None', shipped(file), mode)
        assert.equal(result.confirmed, defense === 'none', text)
        if (defense === 'origin_check') assert.equal(result.reasonCode, cleanReason, text)
      })
})

describe('what the transports send and return (real Chromium)', { concurrency: 3 }, () => {
  async function explore(t: TestContext, script: string, defense: Defense = 'none') {
    const app = await startApp(defense)
    t.after(() => app.close())
    const { host, live } = hostFor(t, app, 'None')
    const result = await host.runExploreScript({
      script: `const { owner, anon } = kovo.users
        const refusal = async run => { try { await run() } catch (err) { return err.message } return 'none' }
        ${script}`,
    })
    assert.equal(result.ok, true, JSON.stringify(result))
    return { app, live, notes: consoleNotesOf({ console: { round1: result.consoleLines } }) }
  }

  test('submitForm: markup, quotes, line breaks and a field named submit arrive as written', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const { app, notes } = await explore(
      t,
      `const fields = { 'a"b<c>&': '</form></script>\\'"&amp;', submit: 'x', lines: 'one\\r\\ntwo' }
      const files = [{ name: 'f', filename: 'a"b.txt', content: '</script><!-- \\u2028' }]
      const sent = await kovo.crossSite.submitForm(owner, { action: '/settings', fields, files })
      console.log('sent', sent.status, sent.origin)
      const text = await kovo.crossSite.submitForm(owner, { action: '/settings', enctype: 'text/plain', fields: { a: 'b' } })
      console.log('text', text.status)
      const found = await kovo.crossSite.submitForm(anon, { action: '/search', method: 'GET', fields: { q: 'x&y=1', page: 2, all: true } })
      console.log('found', found.status)`,
    )
    assert.match(notes.sent ?? '', /^303 http:\/\/kovo-xs-[0-9a-f]{16}\.invalid$/)
    assert.equal(notes.text, '303')
    assert.equal(notes.found, '200')
    const [multipart, plain, get] = app.received
    // undici reads the browser's own multipart escape of a quote in a name back as the quote.
    assert.deepEqual(multipart!.fields.slice(0, 3), [
      ['a"b<c>&', `</form></script>'"&amp;`],
      ['submit', 'x'],
      ['lines', 'one\r\ntwo'],
    ])
    assert.equal(multipart!.fields[3]![1], 'a"b.txt|application/octet-stream|</script><!-- \u2028')
    assert.deepEqual(plain!.fields, [['text', 'a=b\r\n']])
    assert.deepEqual(get!.fields, [
      ['q', 'x&y=1'],
      ['page', '2'],
      ['all', 'true'],
    ])
  })

  test('submitForm: a dropped connection settles as 502, long before its timeout', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const { live, notes } = await explore(
      t,
      `const started = Date.now()
      const { status } = await kovo.crossSite.submitForm(anon, { action: '/drop', timeout: 25000 })
      console.log('dropped', status, Date.now() - started < 20000)`,
    )
    assert.equal(notes.dropped, '502 true')
    assert.equal(live.pagesClosed, 1)
  })

  test('ws: frames, binary, close codes, subprotocol, a silent server and a refused upgrade', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const { app, live, notes } = await explore(
      t,
      `const show = (label, r) => console.log(label, JSON.stringify([r.connected, r.closeCode, r.messages]))
      const ws = (opts, user = anon) => kovo.crossSite.ws(user, { url: '/live', ...opts })
      show('two', await ws({ messages: ['markup', 'bytes'], waitMessages: 2, protocol: ['v2', 'v1'] }))
      show('server', await ws({ messages: ['bye'] }))
      show('silent', await ws({ messages: ['quiet'], timeout: 300 }))
      show('sent', await ws({ url: kovo.origin.replace('http', 'ws') + '/live', messages: ['quiet'], waitMessages: 0 }))
      console.log('protocol', await refusal(() => ws({ protocol: 'not a token' })))`,
    )
    assert.equal(notes.two, JSON.stringify([true, 1000, ['<b>&amp;</b>\r\n line', 'AP8Q']]))
    assert.equal(notes.server, '[true,4001,[]]')
    assert.equal(notes.silent, '[true,1000,[]]')
    assert.equal(notes.sent, '[true,1000,[]]')
    assert.match(notes.protocol ?? '', /SyntaxError/)
    assert.equal(app.upgrades[0]!.protocol, 'v2, v1')
    assert.deepEqual(app.frames, ['markup', 'bytes', 'bye', 'quiet', 'quiet'])
    assert.equal(live.opened, 1, 'the calls of a round share one origin')
    assert.equal(live.pagesClosed, 5, 'a refused call closes its page too')
    const refused = await explore(
      t,
      `const r = await kovo.crossSite.ws(owner, { url: '/live' })
      console.log('refused', JSON.stringify([r.connected, r.closeCode, r.messages]))`,
      'origin_check',
    )
    assert.equal(refused.notes.refused, '[false,null,[]]')
  })

  test('misuse is refused by name before a browser opens', async t => {
    const { live, notes } = await explore(
      t,
      `const form = (opts, user = anon) => refusal(() => kovo.crossSite.submitForm(user, { action: '/x', fields: {}, ...opts }))
      const ws = opts => refusal(() => kovo.crossSite.ws(anon, { url: '/live', ...opts }))
      console.log('user', await form({}, null))
      console.log('missing', await refusal(() => kovo.crossSite.submitForm(undefined, { action: '/x', fields: {} })))
      console.log('option', await form({ headers: {} }))
      console.log('method', await form({ method: 'PUT' }))
      console.log('field', await form({ fields: { n: { a: 1 } } }))
      console.log('nil', await form({ fields: { n: null } }))
      console.log('files', await form({ method: 'GET', files: [{ name: 'f', filename: 'f', content: '' }] }))
      console.log('query', await form({ method: 'GET', action: '/x?id=1' }))
      console.log('origin', await form({ action: 'https://elsewhere.example/x' }))
      console.log('wait', await form({ timeout: 0 }))
      console.log('waitMs', await form({ waitMs: 5 }))
      console.log('timeoutMs', await ws({ timeoutMs: 5 }))
      console.log('secret', await form({ fields: { t: '[redacted:token]' } }))
      console.log('frame', await ws({ messages: [{ a: 1 }] }))
      console.log('count', await ws({ waitMessages: -1 }))
      console.log('wsorigin', await ws({ url: 'wss://elsewhere.example/live' }))`,
    )
    for (const [label, expected] of Object.entries({
      user: /expects a kovo\.users entry/,
      missing: /first argument is the user/,
      option: /unknown option "headers"/,
      method: /method must be 'POST' or 'GET'/,
      field: /fields\.n must be a string, number or boolean/,
      nil: /fields\.n must be a string, number or boolean/,
      files: /files need method 'POST'/,
      query: /pass those parameters in fields/,
      origin: /outside the approved scope/,
      wait: /timeout must be/,
      waitMs: /submitForm: uses Playwright's \{ timeout \} \(ms\), not waitMs/,
      timeoutMs: /ws: uses Playwright's \{ timeout \} \(ms\), not timeoutMs/,
      secret: /never holds victim tokens/,
      frame: /messages\[0\] must be a string/,
      count: /waitMessages must be/,
      wsorigin: /outside the approved scope/,
    }))
      assert.match(notes[label] ?? '', expected, label)
    assert.equal(live.opened, 0)
  })
})
