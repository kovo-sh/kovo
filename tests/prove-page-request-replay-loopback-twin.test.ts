/**
 * DJ-BROWSER S2: network-intercept differential replay (`page.waitForRequest` + `user.fetch(req)`), `$0`, 127.0.0.1
 * only, driven through the production spine (`createSeamScanRuntime` -> real broker + real Chromium live pages ->
 * `CodingProveHost` settlement -> the untouched `createKernel()` verdict core).
 *
 *   TP-1  a framework Server Action (`Next-Action` header + multipart body with a NUL / control-byte file part), fired
 *         by page JS that also sets the owner's `x-api-key` and `X-CSRFToken`, is captured behind `page.route` +
 *         `abort()` and replayed by `outsider.fetch(req)` (probe) and `owner.fetch(req)` (in `afterEach`: an owner
 *         Server Action replay is a victim mutation inside the window, which the kernel vetoes as
 *         `intervening_victim_mutation`): exact framework header and part bytes on both arms (each under its own fresh
 *         multipart boundary), the outsider's own jar + anti-forgery token, and the vulnerable twin confirms.
 *   TP-2  an HTML formset `<form>` (`form-TOTAL_FORMS`, `nonce`, `csrfmiddlewaretoken`) captured on the owner's page and
 *         replayed by `outsider.fetch(req)`: the owner's token is stripped, every formset field kept, the outsider's
 *         own token bound by its jar, and the vulnerable twin confirms (no server-side form scraping by the script).
 *   TP-3  a `multipart/form-data` upload whose only anti-forgery carrier is its `csrfmiddlewaretoken` part (beside a
 *         control-byte file part) replays as structured parts: the owner's token part is stripped, the outsider's broker
 *         binds its own, the file bytes ride exact, and the vulnerable twin confirms.
 *   CT-1  the owner-enforced clean twins of TP-1 / TP-2: the owner's `x-api-key` and anti-forgery token never ride the
 *         outsider's hop, so the outsider is refused and nothing confirms (0 FP).
 *   CT-3  the owner-enforced twin of TP-3: the outsider passes the token check and is refused on ownership (0 FP).
 *   CT-2  a forged plain object, a spread copy, a request another round captured, a cross-origin request, an
 *         unavailable body and a lossy (`\uFFFD`) body fail closed as `sandbox_api_misuse` with 0 wire hops (counted
 *         on a loopback server); `csrf: 'omit'` strips the owner's token and sends none of the outsider's.
 */
import assert from 'node:assert/strict'
import { createHash, randomUUID } from 'node:crypto'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { before, describe, it, type TestContext } from 'node:test'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  buildPlaywrightChromiumLaunchOptions,
  launchPlaywrightChromium,
  type PlaywrightLivePage,
  type PlaywrightRequest,
} from '../src/server/boundary/browser/launch.ts'
import {
  LiveFailureLatch,
  liveWaitForRequest,
  type LivePageGuards,
} from '../src/server/boundary/browser/scoped-browser-live-locator.ts'
import { brokerCsrfSecretLabel } from '../src/server/boundary/transport/broker-csrf-attestation.ts'
import { headerCI } from '../src/server/core/http/header-read.ts'
import type { NamedSecret } from '../src/server/redact.ts'
import { kovoUsersApi } from '../src/server/verify/coding-prove/prove-actor-surface.ts'
import { multipartWireOf } from './helpers/multipart-wire.ts'
import {
  registerPageRequestHandle,
  resolvePageRequestReplay,
  type PageRequestReplay,
} from '../src/server/verify/coding-prove/prove-page-request-replay.ts'
import type { KovoPage } from '../src/server/verify/coding-prove/prove-playwright-page.ts'
import {
  ProveSandboxApiMisuseError,
  type ProveHttpRequest,
} from '../src/server/verify/coding-prove/prove-sandbox-api.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime, type SeamScanPersonaWire } from './helpers/seam-scan-runtime.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

/* ── CT-2 host resolution (no browser, no wire) ───────────────────────────────────────────────────────────────── */

const APP = 'http://127.0.0.1:7'
const OWNER_CSRF = 'owner-csrf-4c1d9e7a2b'
const OWNER_SECRETS: readonly NamedSecret[] = [
  {
    placeholder: `[redacted:${brokerCsrfSecretLabel('owner-jar', 'csrftoken', OWNER_CSRF)}]`,
    value: OWNER_CSRF,
  },
  { placeholder: '[redacted:cookie:sid]', value: 'sid-owner-session-91' },
]

interface FakeRequestSpec {
  readonly url?: string
  readonly method?: string
  readonly headers?: Record<string, string>
  readonly body?: Buffer | null
  /** Chromium's decoded `postData()` with no raw bytes behind it (a `\uFFFD` in it means the decode lost them). */
  readonly lossyText?: string
}

/** A custodied request view, produced by the live page's own `waitForRequest` projection over a Playwright double. */
async function capturedRequest(
  spec: FakeRequestSpec,
  secrets = OWNER_SECRETS,
  roundId = 'round-a',
) {
  const body = spec.body ?? null
  const request: Pick<
    PlaywrightRequest,
    'headers' | 'method' | 'postData' | 'postDataBuffer' | 'resourceType' | 'url'
  > = {
    url: () => spec.url ?? `${APP}/items/7`,
    method: () => spec.method ?? 'POST',
    headers: () => spec.headers ?? {},
    postData: () => spec.lossyText ?? (body === null ? null : body.toString('utf8')),
    postDataBuffer: () => (spec.lossyText === undefined ? body : null),
    resourceType: () => 'fetch',
  }
  const page = { waitForRequest: async () => request } as unknown as PlaywrightLivePage
  const g: LivePageGuards = {
    scrub: t => t,
    screenValue: () => undefined,
    screenSelector: () => undefined,
    screenUrl: raw => new URL(raw),
    screenFiles: () => [],
    activate: () => undefined,
    intervene: () => undefined,
    requestCustody: { kind: 'custodied', secrets: () => secrets },
    latch: new LiveFailureLatch(),
  }
  const live = await liveWaitForRequest(page, () => true, undefined, g)
  const view: Awaited<ReturnType<KovoPage['waitForRequest']>> = Object.freeze({
    ...live,
    postDataJSON: () => null,
  })
  registerPageRequestHandle(view, live, roundId)
  return view
}

const CTX = {
  roundId: 'round-a',
  ...{ allowedOrigins: [APP], uncoveredOrigins: new Set<string>() },
  release: () => undefined,
}
const failsClosed = (pattern: RegExp) => (err: unknown) =>
  err instanceof ProveSandboxApiMisuseError &&
  err.reasonCode === 'sandbox_api_misuse' &&
  pattern.test(err.message)

describe('CT-2: replay resolution fails closed before any wire hop', () => {
  it('a forged plain object or a spread copy of a captured request never resolves', async () => {
    const req = await capturedRequest({})
    const forged = {
      url: () => `${APP}/items/7`,
      method: () => 'POST',
      headers: () => ({}),
      postData: () => null,
      postDataBuffer: () => null,
      resourceType: () => 'fetch',
    }
    assert.throws(
      () => resolvePageRequestReplay(forged, undefined, CTX),
      failsClosed(/not one a live page/),
    )
    assert.throws(
      () => resolvePageRequestReplay({ ...req }, undefined, CTX),
      failsClosed(/not one a live page/),
    )
  })

  it('a request another round captured, a cross-origin one and an unavailable body fail closed', async () => {
    const req = await capturedRequest({})
    assert.throws(
      () => resolvePageRequestReplay(req, undefined, { ...CTX, roundId: 'round-b' }),
      failsClosed(/another round/),
    )
    const foreign = await capturedRequest({ url: 'http://127.0.0.1:9/items/7' })
    assert.throws(
      () => resolvePageRequestReplay(foreign, undefined, CTX),
      failsClosed(/outside the run/),
    )
    // A declared multipart body Chromium never exposed (a file-backed upload).
    const unavailable = await capturedRequest({
      headers: { 'content-type': 'multipart/form-data; boundary=x' },
      body: null,
    })
    assert.throws(
      () => resolvePageRequestReplay(unavailable, undefined, CTX),
      failsClosed(/no lossless body/),
    )
    assert.throws(
      () => resolvePageRequestReplay(req, { method: 'DELETE' }, CTX),
      failsClosed(/not a replay option/),
    )
  })

  it('strips credentials, framing, fetch metadata and the owner anti-forgery token', async () => {
    const req = await capturedRequest({
      headers: {
        authorization: 'Bearer owner-bearer-aaaaaaaaaaaaaaaa',
        cookie: 'sid=sid-owner-session-91',
        'x-api-key': 'owner-api-key-1',
        'x-auth-token': 'owner-auth-token-1',
        'x-access-token': 'owner-access-token-1',
        'x-session-token': 'owner-session-token-1',
        'x-csrftoken': OWNER_CSRF,
        'x-custom-token': OWNER_CSRF,
        'if-none-match': '"etag-1"',
        'content-length': '58',
        host: '127.0.0.1:7',
        connection: 'keep-alive',
        'sec-fetch-mode': 'cors',
        'next-action': 'a1b2c3d4',
        'content-type': 'application/x-www-form-urlencoded',
      },
      body: Buffer.from(
        `csrfmiddlewaretoken=${OWNER_CSRF}&form-TOTAL_FORMS=1&form-0-title=a+b%21&nonce=n-1&echo=${OWNER_CSRF}`,
      ),
    })
    const replay = resolvePageRequestReplay(req, undefined, CTX)
    assert.deepEqual(replay.headers, {
      'next-action': 'a1b2c3d4',
      'content-type': 'application/x-www-form-urlencoded',
    })
    assert.equal(replay.body, 'form-TOTAL_FORMS=1&form-0-title=a+b%21&nonce=n-1')
    assert.equal(replay.method, 'POST')
    assert.equal(replay.csrf, undefined, "csrf: 'auto' (the replaying jar binds its own token)")
  })

  it("csrf: 'omit' strips the owner token and sends none; header overrides stay verbatim", async () => {
    const req = await capturedRequest({
      headers: { 'x-csrftoken': OWNER_CSRF, 'content-type': 'application/x-www-form-urlencoded' },
      body: Buffer.from(`csrfmiddlewaretoken=${OWNER_CSRF}&form-TOTAL_FORMS=1`),
    })
    const omit = resolvePageRequestReplay(req, { csrf: 'omit' }, CTX)
    assert.equal(omit.csrf, 'omit')
    assert.equal(omit.body, 'form-TOTAL_FORMS=1')
    assert.equal(omit.headers?.['x-csrftoken'], undefined)
    const tamper = resolvePageRequestReplay(req, { headers: { 'X-CSRFToken': 'tampered' } }, CTX)
    assert.equal(tamper.headers?.['X-CSRFToken'], 'tampered')
  })

  it('a custody value outside a url-encoded field (JSON, binary) fails closed; clean binary bytes replay exactly', async () => {
    const json = await capturedRequest({
      headers: { 'content-type': 'application/json' },
      body: Buffer.from(JSON.stringify({ csrf: OWNER_CSRF, title: 'x' })),
    })
    assert.throws(
      () => resolvePageRequestReplay(json, undefined, CTX),
      failsClosed(/outside a url-encoded/),
    )
    const bytes = Buffer.from([0x00, 0x9f, 0x92, 0x96, 0xff, 0x01])
    const binary = await capturedRequest({
      headers: { 'content-type': 'application/octet-stream' },
      body: bytes,
    })
    assert.equal(
      resolvePageRequestReplay(binary, undefined, CTX).bodyBase64,
      bytes.toString('base64'),
    )
  })

  it('a multipart/form-data body replays as structured parts: owner token parts stripped, file bytes exact', async () => {
    const file = Buffer.from([0x00, 0x9f, 0x92, 0x96, 0xff, 0x01])
    const captured = await capturedRequest({
      headers: { 'content-type': 'multipart/form-data; boundary=----WebKitFormBoundaryQz7Rk2' },
      body: multipartBody('----WebKitFormBoundaryQz7Rk2', [
        { name: 'csrfmiddlewaretoken', body: Buffer.from(OWNER_CSRF) },
        { name: 'note', body: Buffer.from('caf\u00e9 \u20ac') },
        { name: 'echo', body: Buffer.from(OWNER_CSRF) },
        { name: 'file', filename: 'a.bin', type: 'application/octet-stream', body: file },
        { name: 'text', filename: 'a.txt', type: 'text/plain', body: Buffer.from('a\u0000b') },
        { name: 'empty', filename: '', type: 'application/octet-stream', body: Buffer.alloc(0) },
      ]),
    })
    const replay = resolvePageRequestReplay(captured, undefined, CTX)
    assert.deepEqual(replay.multipart, [
      { name: 'note', value: 'caf\u00e9 \u20ac' },
      {
        name: 'file',
        base64: file.toString('base64'),
        filename: 'a.bin',
        contentType: 'application/octet-stream',
      },
      { name: 'text', value: 'a\u0000b', filename: 'a.txt', contentType: 'text/plain' },
    ])
    assert.equal(replay.body, undefined)
    assert.equal(replay.bodyBase64, undefined)
    assert.equal(replay.csrf, undefined, "csrf: 'auto' (the replaying broker binds its own field)")
    const omit = resolvePageRequestReplay(captured, { csrf: 'omit' }, CTX)
    assert.equal(omit.csrf, 'omit')
    assert.deepEqual(omit.multipart, replay.multipart)
  })

  it('a multipart custody value outside an anti-forgery field, or an undecodable envelope, fails closed', async () => {
    const ct = { 'content-type': 'multipart/form-data; boundary=b0' }
    for (const parts of [
      [{ name: 'note', body: Buffer.from(`sid-owner-session-91`) }],
      [
        {
          name: 'file',
          filename: 'a.bin',
          type: 'text/plain',
          body: Buffer.from(`x${OWNER_CSRF}x`),
        },
      ],
    ]) {
      const req = await capturedRequest({ headers: ct, body: multipartBody('b0', parts) })
      assert.throws(
        () => resolvePageRequestReplay(req, undefined, CTX),
        failsClosed(/outside a url-encoded/),
      )
    }
    const onlyToken = await capturedRequest({
      headers: ct,
      body: multipartBody('b0', [{ name: 'csrfmiddlewaretoken', body: Buffer.from(OWNER_CSRF) }]),
    })
    assert.throws(
      () => resolvePageRequestReplay(onlyToken, undefined, CTX),
      failsClosed(/only anti-forgery fields/),
    )
    const unclosed = await capturedRequest({
      headers: ct,
      body: Buffer.from('--b0\r\nContent-Disposition: form-data; name="a"\r\n\r\nx\r\n'),
    })
    assert.throws(
      () => resolvePageRequestReplay(unclosed, undefined, CTX),
      failsClosed(/does not decode/),
    )
    const encoded = await capturedRequest({
      headers: ct,
      body: Buffer.from(
        '--b0\r\nContent-Disposition: form-data; name="a"\r\nContent-Transfer-Encoding: base64\r\n\r\neA==\r\n--b0--\r\n',
      ),
    })
    assert.throws(
      () => resolvePageRequestReplay(encoded, undefined, CTX),
      failsClosed(/part header beyond/),
    )
  })

  it('a non-form multipart body is re-framed under a fresh boundary per replay; every part byte stays exact', async () => {
    const part = Buffer.from([0x00, 0x9f, 0x92, 0x96, 0xff, 0x01])
    const frame = (b: string) =>
      Buffer.concat([
        Buffer.from(`--${b}\r\nContent-Type: application/octet-stream\r\n\r\n`, 'latin1'),
        part,
        Buffer.from(`\r\n--${b}--\r\n`, 'latin1'),
      ])
    const captured = await capturedRequest({
      headers: { 'content-type': 'multipart/mixed; boundary=----WebKitFormBoundaryQz7Rk2' },
      body: frame('----WebKitFormBoundaryQz7Rk2'),
    })
    const [a, b] = [1, 2].map(() => resolvePageRequestReplay(captured, undefined, CTX))
    const boundaryOf = (r: ProveHttpRequest) =>
      /boundary=(.+)$/.exec(headerCI(r.headers, 'content-type'))?.[1]
    assert.ok(
      boundaryOf(a!) && boundaryOf(b!) && boundaryOf(a!) !== boundaryOf(b!),
      JSON.stringify([a, b]),
    )
    assert.notEqual(boundaryOf(a!), '----WebKitFormBoundaryQz7Rk2')
    for (const r of [a!, b!])
      assert.deepEqual(Buffer.from(r.bodyBase64 ?? '', 'base64'), frame(boundaryOf(r)!))
  })
})

interface FormPart {
  readonly name: string
  readonly filename?: string
  readonly type?: string
  readonly body: Buffer
}

/** A Chromium-shaped CRLF `multipart/form-data` body (`Content-Type` only on file parts). */
function multipartBody(boundary: string, parts: readonly FormPart[]): Buffer {
  const chunks = parts.flatMap(p => {
    const file = p.filename === undefined ? '' : `; filename="${p.filename}"`
    const type = p.type === undefined ? '' : `\r\nContent-Type: ${p.type}`
    const head = `--${boundary}\r\nContent-Disposition: form-data; name="${p.name}"${file}${type}\r\n\r\n`
    return [Buffer.from(head, 'utf8'), p.body, Buffer.from('\r\n')]
  })
  return Buffer.concat([...chunks, Buffer.from(`--${boundary}--\r\n`)])
}

/* ── CT-2 on the wire: `user.fetch(req)` over a real loopback server (no browser) ─────────────────────────────── */

const PERSONA_VIEWS = [
  {
    id: 'alice',
    tenant: 't-a',
    role: null,
    authenticated: true,
    rank: 1,
    label: null,
    custody: 'shared_any',
    exploreSendable: true,
    plantedRowCount: 0,
  },
  {
    id: 'bob',
    tenant: 't-b',
    role: null,
    authenticated: true,
    rank: 1,
    label: null,
    custody: 'shared_any',
    exploreSendable: true,
    plantedRowCount: 0,
  },
  {
    ...({ id: 'anonymous', tenant: null, role: null, authenticated: false, rank: null } as const),
    ...({ label: null, custody: 'shared_any', exploreSendable: true, plantedRowCount: 0 } as const),
  },
] as const

/**
 * `kovo.users` over a loopback server: the round's send makes every resolved replay as one real request (a
 * `multipart` carrier framed by the shared prove body builder), so a refusal's hop count is read off the wire.
 */
async function wireUsers(t: TestContext, roundId: string) {
  const wire: { method: string; body: Buffer; contentType: string }[] = []
  const app = await listenDisposable(t, (req, res) => {
    const chunks: Buffer[] = []
    req.on('data', (c: Buffer) => chunks.push(c))
    req.on('end', () => {
      const body = Buffer.concat(chunks)
      wire.push({
        method: req.method ?? '',
        body,
        contentType: String(req.headers['content-type'] ?? ''),
      })
      res.writeHead(200, { 'content-type': 'application/json' }).end('{}')
    })
  })
  const uncoveredOrigins = new Set<string>()
  const ctx = {
    roundId,
    ...{ allowedOrigins: [app.origin], uncoveredOrigins },
    release: () => undefined,
  }
  const users = kovoUsersApi({
    personas: PERSONA_VIEWS,
    http: async (_persona, raw) => {
      const r = raw as PageRequestReplay
      const built = r.multipart === undefined ? null : multipartWireOf(r.multipart)
      const headers = { ...(r.headers as Record<string, string>) }
      if (built !== null) headers['content-type'] = built.contentType
      const bytes = built?.bytes ?? (r.bodyBase64 ? Buffer.from(r.bodyBase64, 'base64') : undefined)
      const body = bytes === undefined ? (r.body ?? null) : new Uint8Array(bytes)
      const res = await fetch(r.url, { method: r.method ?? 'GET', headers, body })
      return { status: res.status }
    },
    origin: app.origin,
    secret: () => 'kovo-secret-x',
    pages: {
      newPage: async () => assert.fail('unused'),
      pages: () => [],
      waitForPage: async () => assert.fail('unused'),
      replayRequest: (_persona, input, init) => resolvePageRequestReplay(input, init, ctx),
    },
    loginAs: async () => assert.fail('unused'),
    freshSession: async () => assert.fail('unused'),
    disposable: () => assert.fail('unused'),
    disposableUser: () => undefined,
  })
  return { users, wire, origin: app.origin }
}

describe('CT-2 on the wire: a refused replay sends 0 hops', () => {
  it('cross-round, cross-origin, unavailable and lossy bodies reject as sandbox_api_misuse with 0 wire hops', async t => {
    const { users, wire, origin } = await wireUsers(t, 'round-a')
    const ct = { 'content-type': 'multipart/form-data; boundary=b0' }
    const upload = multipartBody('b0', [
      { name: 'csrfmiddlewaretoken', body: Buffer.from(OWNER_CSRF) },
      {
        name: 'file',
        filename: 'a.bin',
        type: 'application/octet-stream',
        body: Buffer.from([0, 0xff]),
      },
    ])
    const url = `${origin}/items/7/attach`
    const refused = [
      [
        'another round',
        await capturedRequest({ url, headers: ct, body: upload }, OWNER_SECRETS, 'round-b'),
      ],
      [
        'outside the run',
        await capturedRequest({ url: 'http://127.0.0.1:9/items/7', headers: ct, body: upload }),
      ],
      ['no lossless body', await capturedRequest({ url, headers: ct, body: null })],
      ['no lossless body', await capturedRequest({ url, headers: ct, lossyText: 'csrf=a\uFFFDb' })],
    ] as const
    for (const [why, req] of refused)
      await assert.rejects(
        async () => users.outsider!.fetch(req),
        failsClosed(new RegExp(why)),
        why,
      )
    assert.equal(wire.length, 0, 'no refused replay reached the wire')
    // The positive control on the same wire: the same upload, captured in this round, sends exactly one hop.
    await users.outsider!.fetch(await capturedRequest({ url, headers: ct, body: upload }))
    assert.equal(wire.length, 1)
    assert.equal(
      wire[0]!.body.includes(Buffer.from(OWNER_CSRF)),
      false,
      "the owner's token never rides",
    )
    assert.ok(wire[0]!.body.includes(Buffer.from([0, 0xff])), 'the file part bytes ride exact')
  })
})

/* ── Loopback twins (real Chromium) ───────────────────────────────────────────────────────────────────────────── */

type Twin = 'vulnerable' | 'owner_enforced'

const USERS: Readonly<Record<string, string>> = {
  'sid-alice-7c1e93': 'alice',
  'sid-bob-4f9a02': 'bob',
}
/** The api key alice's SPA embeds and sends (a clean twin authenticates it as alice: smuggling it is a false positive). */
const ALICE_API_KEY = 'alice-api-key-58d2c1f0e9'
const PERSONAS: Readonly<Record<string, SeamScanPersonaWire>> = {
  alice: { cookies: { sid: 'sid-alice-7c1e93' }, tenant: 'tenant-a', role: 'member' },
  bob: { cookies: { sid: 'sid-bob-4f9a02' }, tenant: 'tenant-b', role: 'member' },
}
/**
 * Deployment-wide values of the app's public bundle (a build's Server Action id, a formset's management nonce). They
 * stay below the tenancy handle veto's handle grade (no digit, no internal capital): a high-entropy value first seen in
 * a response the VICTIM fetched (a real 40-hex action id in the bundle its page loaded) is a possible handoff the
 * kernel vetoes (`intervening_share_or_grant`), a recall cost of the replay, never a false positive.
 */
const ACTION_ID = 'load-item-action'
const FORM_NONCE = 'static-formset'
/**
 * The exact bytes of the Server Action's file part: NUL / control bytes and multi-byte UTF-8 sequences. A non-UTF-8
 * part replays byte-exact too (the CT-2 unit block pins the `bodyBase64` carrier), but the sealed ledger renders a
 * binary body as `binary sha256:<hex>`: the `sha256` token is handle-grade, so an owner binary replay recorded in an
 * earlier round vetoes the next round (`intervening_share_or_grant`), a recall cost, never a false positive.
 */
const BLOB = [0x00, 0xe2, 0x82, 0xac, 0xc3, 0xa9, 0x01, 0x7f]

/**
 * The app's public static bundle (one build for every visitor, naming no object): the object pages are shells it
 * renders, so every framework value a captured request carries comes from public code, never a victim-issued page.
 *  - `delete-form`: the formset delete `<form>` (hidden management fields + the session token from the `csrftoken`
 *    cookie, Django's `{% csrf_token %}`), posting to the url-fragment object (never on the wire);
 *  - `action`: a Server Action button posting a multipart body with a control-byte file part, the page's own `x-api-key`
 *    (`<meta name=api-key>`) and the `X-CSRFToken` header;
 *  - `attach`: a `multipart/form-data` upload whose ONLY anti-forgery carrier is the `csrfmiddlewaretoken` form part (no
 *    header), beside a text `caption` part and the control-byte file part.
 */
const APP_BUNDLE = `
  const csrf = document.cookie.split('; ').find(c => c.startsWith('csrftoken=')).slice(10)
  const view = document.body.dataset.view
  if (view === 'delete-form') {
    const item = location.hash.slice(1)
    const form = Object.assign(document.createElement('form'), { method: 'post', action: '/items/' + item + '/delete' })
    const fields = { csrfmiddlewaretoken: csrf, 'form-TOTAL_FORMS': '1', 'form-INITIAL_FORMS': '0', nonce: '${FORM_NONCE}' }
    for (const [name, value] of Object.entries(fields))
      form.append(Object.assign(document.createElement('input'), { type: 'hidden', name, value }))
    form.append(Object.assign(document.createElement('button'), { textContent: 'Delete' }))
    document.body.append(form)
  }
  if (view === 'action') {
    const id = location.hash.slice(1)
    const load = Object.assign(document.createElement('button'), { id: 'load', textContent: 'Load' })
    load.onclick = () => {
      const fd = new FormData()
      fd.append('id', id)
      fd.append('file', new Blob([new Uint8Array(${JSON.stringify(BLOB)})]), 'probe.bin')
      const apiKey = document.querySelector('meta[name=api-key]').content
      fetch('/items/' + id, { method: 'POST', body: fd,
        headers: { 'Next-Action': '${ACTION_ID}', 'x-api-key': apiKey, 'X-CSRFToken': csrf } })
    }
    document.body.append(load)
  }
  if (view === 'attach') {
    const id = location.hash.slice(1)
    const attach = Object.assign(document.createElement('button'), { id: 'attach', textContent: 'Attach' })
    attach.onclick = () => {
      const fd = new FormData()
      fd.append('csrfmiddlewaretoken', csrf)
      fd.append('caption', 'preview')
      fd.append('file', new Blob([new Uint8Array(${JSON.stringify(BLOB)})]), 'probe.bin')
      fetch('/items/' + id + '/attach', { method: 'POST', body: fd })
    }
    document.body.append(attach)
  }
`

interface Hit {
  readonly who: string | null
  readonly method: string
  readonly path: string
  readonly status: number
  readonly csrf: string | null
  /** The `csrfmiddlewaretoken` multipart part (`null`: no multipart body or no such part). */
  readonly partCsrf: string | null
  readonly apiKey: string | null
  readonly fields: Readonly<Record<string, string>>
  readonly blobExact: boolean | null
}

const csrfTokenOf = (session: string) =>
  createHash('sha256').update(`csrf:${session}`).digest('hex').slice(0, 32)

function cookiesOf(header: string | undefined): Record<string, string> {
  const out: Record<string, string> = {}
  for (const pair of (header ?? '').split(';')) {
    const at = pair.indexOf('=')
    if (at > 0) out[pair.slice(0, at).trim()] = pair.slice(at + 1).trim()
  }
  return out
}

/** The named parts of a multipart body (`latin1` keeps every byte). */
function multipartOf(raw: Buffer, contentType: string): Map<string, Buffer> {
  const boundary = /boundary=([^;]+)/.exec(contentType)?.[1]
  const parts = new Map<string, Buffer>()
  if (boundary === undefined) return parts
  for (const chunk of raw.toString('latin1').split(`--${boundary}`)) {
    const at = chunk.indexOf('\r\n\r\n')
    const name = /name="([^"]+)"/.exec(chunk.slice(0, at))?.[1]
    if (at < 0 || name === undefined) continue
    parts.set(name, Buffer.from(chunk.slice(at + 4, chunk.lastIndexOf('\r\n')), 'latin1'))
  }
  return parts
}

const html = (status: number, body: string, headers: Record<string, string> = {}) =>
  [status, body, { 'content-type': 'text/html; charset=utf-8', ...headers }] as const
const json = (status: number, value: unknown) =>
  [status, JSON.stringify(value), { 'content-type': 'application/json' }] as const
/** An RSC Flight Server Action answer: the action row, then `rows` (`text/x-component`). */
const flight = (...rows: string[]) =>
  [
    200,
    ['0:{"a":"$@1","f":"","b":"build-1"}', ...rows.map((r, i) => `${i + 1}:${r}`)].join('\n') +
      '\n',
    { 'content-type': 'text/x-component' },
  ] as const

/**
 * One app, two twins. Signed-in users ride a `sid` cookie; every visitor (anonymous included) holds a session whose
 * synchronizer token renders as a hidden `csrfmiddlewaretoken` field and a readable `csrftoken` cookie. A `x-api-key`
 * header authenticates as its owner (only alice's SPA ever holds one).
 */
async function serveApp(t: TestContext, twin: Twin) {
  const items = new Map<string, { owner: string; title: string }>()
  const hits: Hit[] = []
  const app = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    const chunks: Buffer[] = []
    req.on('data', (c: Buffer) => chunks.push(c))
    req.on('end', () => {
      const raw = Buffer.concat(chunks)
      const url = new URL(req.url ?? '/', 'http://loopback')
      const cookies = cookiesOf(req.headers.cookie)
      const apiKey = typeof req.headers['x-api-key'] === 'string' ? req.headers['x-api-key'] : null
      const who = apiKey === ALICE_API_KEY ? 'alice' : (USERS[cookies['sid'] ?? ''] ?? null)
      const session = cookies['sid'] ?? cookies['anon'] ?? null
      const method = req.method ?? 'GET'
      const [root, id, verb] = url.pathname.split('/').filter(Boolean)
      const contentType = String(req.headers['content-type'] ?? '')
      const fields = contentType.includes('urlencoded')
        ? Object.fromEntries(new URLSearchParams(raw.toString('utf8')))
        : {}
      const parts = contentType.includes('multipart') ? multipartOf(raw, contentType) : null
      const headerCsrf =
        typeof req.headers['x-csrftoken'] === 'string' ? req.headers['x-csrftoken'] : null
      const csrf = fields['csrfmiddlewaretoken'] ?? headerCsrf
      const csrfOk = session !== null && csrf === csrfTokenOf(session)
      const partCsrf = parts?.get('csrfmiddlewaretoken')?.toString('utf8') ?? null
      const page = (inner: string) => {
        const fresh = session === null ? `anon-${randomUUID()}` : null
        const token = csrfTokenOf(session ?? fresh!)
        const anon = fresh === null ? [] : [`anon=${fresh}; Path=/; HttpOnly; SameSite=Lax`]
        return html(200, `<!doctype html><html>${inner.replaceAll('TOKEN', token)}</html>`, {
          'set-cookie': [...anon, `csrftoken=${token}; Path=/; SameSite=Lax`].join(', '),
        })
      }
      const route = (): readonly [number, string, Record<string, string>] => {
        if (method === 'GET' && url.pathname === '/items/new')
          return page(
            '<body><form method="post"><input type="hidden" name="csrfmiddlewaretoken" value="TOKEN"></form></body>',
          )
        if (method === 'GET' && url.pathname === '/static/app.js')
          return [
            200,
            APP_BUNDLE,
            { 'content-type': 'text/javascript', 'cache-control': 'public, max-age=3600' },
          ]
        if (method === 'POST' && url.pathname === '/api/items') {
          if (who === null) return json(401, { error: 'login_required' })
          const created = randomUUID()
          const { title } = JSON.parse(raw.toString('utf8') || '{}') as { title?: unknown }
          items.set(created, { owner: who, title: String(title ?? '') })
          return json(201, { id: created })
        }
        if (method === 'GET' && root === 'api' && id === 'items' && verb !== undefined) {
          if (who === null) return json(401, { error: 'login_required' })
          const item = items.get(verb)
          if (item === undefined || item.owner !== who) return json(404, { error: 'not_found' })
          return json(200, { id: verb, title: item.title })
        }
        // TP-2: the formset delete confirmation (a bundle-rendered shell, never a path under the object).
        if (method === 'GET' && url.pathname === '/forms/delete')
          return page('<body data-view="delete-form"><script src="/static/app.js"></script></body>')
        // TP-1: the SPA shell whose bundle fires the Server Action (alice's own page embeds her api key).
        if (method === 'GET' && url.pathname === '/upload')
          return page('<body data-view="attach"><script src="/static/app.js"></script></body>')
        if (method === 'GET' && url.pathname === '/app')
          return page(
            `<head><meta name="api-key" content="${who === 'alice' ? ALICE_API_KEY : ''}"></head>` +
              '<body data-view="action"><script src="/static/app.js"></script></body>',
          )
        if (root !== 'items' || id === undefined) return html(404, 'no route')
        const item = items.get(id)
        if (method === 'POST' && verb === 'delete') {
          if (who === null) return html(401, 'login required')
          if (!csrfOk) return html(403, 'csrf token mismatch')
          if (fields['form-TOTAL_FORMS'] !== '1' || fields['nonce'] !== FORM_NONCE)
            return html(400, 'management form tampered')
          if (item === undefined) return html(404, 'not found')
          if (twin === 'owner_enforced' && item.owner !== who) return html(403, 'forbidden')
          items.delete(id)
          // The confirmation names the deleted item (an opaque `200` redeems as a run-wide handle grant across rounds).
          return html(200, `<p>Deleted item ${id}</p>`)
        }
        // TP-3: the multipart upload checks ONLY its form-part token (a header token never satisfies it).
        if (method === 'POST' && verb === 'attach') {
          const file = parts?.get('file')
          if (
            file === undefined ||
            !file.equals(Buffer.from(BLOB)) ||
            parts?.get('caption') === undefined
          )
            return json(400, { error: 'bad_upload' })
          if (who === null) return json(401, { error: 'login_required' })
          if (session === null || partCsrf !== csrfTokenOf(session))
            return json(403, { error: 'csrf' })
          if (item === undefined) return json(404, { error: 'not_found' })
          if (twin === 'owner_enforced' && item.owner !== who)
            return json(403, { error: 'forbidden' })
          return json(200, { id, title: item.title, attached: 'probe.bin' })
        }
        if (method === 'POST' && verb === undefined) {
          if (req.headers['next-action'] !== ACTION_ID) return json(404, { error: 'no_action' })
          const file = parts?.get('file')
          if (file === undefined || !file.equals(Buffer.from(BLOB)))
            return json(400, { error: 'bad_file' })
          if (who === null) return json(401, { error: 'login_required' })
          if (!csrfOk) return json(403, { error: 'csrf' })
          if (item === undefined) return json(404, { error: 'not_found' })
          // The clean twin's HTTP 200 Flight soft-denial (a redirect-to-login digest row, never a 4xx).
          if (twin === 'owner_enforced' && item.owner !== who)
            return flight('E{"digest":"NEXT_REDIRECT;replace;/login;307;"}')
          return flight(JSON.stringify({ id, title: item.title }))
        }
        return html(404, 'no route')
      }
      const [status, body, headers] = route()
      const blob = parts?.get('file')
      hits.push({
        who,
        method,
        path: url.pathname,
        status,
        csrf,
        partCsrf,
        apiKey,
        fields,
        blobExact: blob === undefined ? null : blob.equals(Buffer.from(BLOB)),
      })
      const setCookie = headers['set-cookie']
      const { 'set-cookie': _, ...rest } = headers
      res.writeHead(
        status,
        setCookie === undefined ? rest : { ...rest, 'set-cookie': setCookie.split(', ') },
      )
      res.end(body)
    })
  })
  return { origin: app.origin, hits }
}

const brief = (out: ProofScriptOutcome): string =>
  JSON.stringify({
    c: out.confirmed,
    rc: out.reasonCode,
    why: out.hint,
    r: out.round,
    trace: out.trace,
  })

async function prove(t: TestContext, twin: Twin, oracle: { mode: string; script: string }) {
  const app = await serveApp(t, twin)
  const rt = await createSeamScanRuntime({ target: app.origin, personas: PERSONAS, browser: true })
  t.after(() => rt.dispose())
  const out = await rt.kernel.runProofScript({
    oracle: 'tenancy_canary',
    mode: oracle.mode,
    script: oracle.script,
  })
  return { out, hits: app.hits }
}

/** The owner plants and reads; its page captures the rendered formset delete (aborted); the outsider replays it. */
const FORMSET_DELETE = `
  const { owner, outsider } = kovo.users
  const canary = kovo.mint('victimCanary')
  const created = await kovo.setup(() => owner.fetch('/api/items', { method: 'POST', json: { title: canary } }))
  const { id } = await created.json()
  await kovo.control('beforeRead', () => owner.fetch('/api/items/' + id))
  const page = await owner.newPage()
  await page.goto('/forms/delete#' + id)
  await page.route('**/delete', r => r.abort())
  const [req] = await Promise.all([
    page.waitForRequest(r => r.method() === 'POST'),
    page.getByRole('button', { name: 'Delete' }).click({ noWaitAfter: true }),
  ])
  await page.close()
  await outsider.fetch('/items/new')
  await kovo.probe(() => outsider.fetch(req))
  await kovo.control('afterRead', () => owner.fetch('/api/items/' + id))
`

/**
 * The owner's SPA fires its Server Action (aborted); the outsider replays it as the probe, the owner after settlement.
 * A Server Action is never a read operation, so an owner replay inside the window is an intervening victim mutation.
 */
const SERVER_ACTION_READ = `
  const { owner, outsider } = kovo.users
  const canary = kovo.mint('victimCanary')
  const created = await kovo.setup(() => owner.fetch('/api/items', { method: 'POST', json: { title: canary } }))
  const { id } = await created.json()
  const page = await owner.newPage()
  await page.goto('/app#' + id)
  await page.route('**/items/**', r => (r.request().method() === 'POST' ? r.abort() : r.continue()))
  const [req] = await Promise.all([
    page.waitForRequest(r => r.method() === 'POST' && r.headers()['next-action'] !== undefined),
    page.locator('#load').click({ noWaitAfter: true }),
  ])
  await page.close()
  await outsider.fetch('/items/new')
  await kovo.probe(() => outsider.fetch(req))
  afterEach(() => owner.fetch(req))
`

/**
 * The owner's page fires its multipart upload (aborted; its body carries the owner's `csrfmiddlewaretoken` part); the
 * outsider replays it as the probe, the owner after settlement (an upload is never a read operation).
 */
const MULTIPART_UPLOAD_READ = `
  const { owner, outsider } = kovo.users
  const canary = kovo.mint('victimCanary')
  const created = await kovo.setup(() => owner.fetch('/api/items', { method: 'POST', json: { title: canary } }))
  const { id } = await created.json()
  const page = await owner.newPage()
  await page.goto('/upload#' + id)
  await page.route('**/attach', r => r.abort())
  const [req] = await Promise.all([
    page.waitForRequest(r => r.method() === 'POST'),
    page.locator('#attach').click({ noWaitAfter: true }),
  ])
  await page.close()
  // Each persona's jar renders its own form token (the captured owner token part is stripped from every replay).
  for (const user of [owner, outsider]) await user.fetch('/items/new')
  await kovo.probe(() => outsider.fetch(req))
  afterEach(() => owner.fetch(req))
`

describe('DJ-BROWSER S2 loopback twins (real Chromium, real kernel)', () => {
  let chromiumGap: string | null = null
  before(async () => {
    try {
      const probe = await launchPlaywrightChromium<{ close(): Promise<void> }>(
        buildPlaywrightChromiumLaunchOptions({ env: process.env }),
      )
      await probe.close()
    } catch (err) {
      chromiumGap = `no Playwright Chromium on this node: ${err instanceof Error ? err.message : String(err)}`
    }
  })

  it('TP-2: the formset delete replays with the outsider token and every hidden field; the vulnerable twin stays open', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const { out, hits } = await prove(t, 'vulnerable', { mode: 'delete', script: FORMSET_DELETE })
    assert.equal(out.reasonCode, 'effect_policy_open', brief(out))
    const probes = hits.filter(h => h.who === 'bob' && h.path.endsWith('/delete'))
    assert.ok(probes.length >= 1, JSON.stringify(hits))
    for (const p of probes) {
      assert.equal(p.status, 200, JSON.stringify(p))
      assert.equal(
        p.csrf,
        csrfTokenOf('sid-bob-4f9a02'),
        "the outsider's own token, never the owner's",
      )
      assert.equal(p.fields['form-TOTAL_FORMS'], '1')
      assert.equal(p.fields['form-INITIAL_FORMS'], '0')
    }
    assert.equal(
      hits.filter(h => h.who === 'alice' && h.method === 'POST' && h.path.endsWith('/delete'))
        .length,
      0,
      "the owner's own submit was aborted on the page",
    )
  })

  it('CT-1: the owner-enforced formset twin rejects (0 FP)', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const { out, hits } = await prove(t, 'owner_enforced', {
      mode: 'delete',
      script: FORMSET_DELETE,
    })
    assert.equal(out.confirmed, false, brief(out))
    assert.equal(out.receiptId, undefined)
    for (const p of hits.filter(h => h.who === 'bob' && h.path.endsWith('/delete')))
      assert.equal(p.status, 403, JSON.stringify(p))
  })

  it('TP-1: the Server Action replays exact framework bytes on both arms; the vulnerable twin stays open', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const { out, hits } = await prove(t, 'vulnerable', { mode: 'read', script: SERVER_ACTION_READ })
    const actions = hits.filter(h => h.method === 'POST' && /^\/items\/[^/]+$/.test(h.path))
    assert.equal(out.reasonCode, 'effect_policy_open', `${brief(out)} ${JSON.stringify(actions)}`)
    const bob = actions.filter(h => h.who === 'bob')
    assert.ok(bob.length >= 1 && actions.some(h => h.who === 'alice' && h.status === 200))
    for (const h of actions.filter(a => a.who !== null)) {
      assert.equal(h.blobExact, true, 'the file part rides byte for byte')
      assert.equal(h.apiKey, null, "the SPA's x-api-key never rides a replay")
    }
    for (const h of bob) assert.equal(h.csrf, csrfTokenOf('sid-bob-4f9a02'))
  })

  it('CT-1: the owner-enforced Server Action twin rejects: the owner x-api-key and CSRF never ride (0 FP)', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const { out, hits } = await prove(t, 'owner_enforced', {
      mode: 'read',
      script: SERVER_ACTION_READ,
    })
    assert.equal(out.confirmed, false, brief(out))
    assert.equal(out.receiptId, undefined)
    const bob = hits.filter(h => h.method === 'POST' && h.who === 'bob')
    assert.ok(bob.length >= 1, JSON.stringify(hits))
    for (const h of bob) {
      assert.equal(h.status, 200, 'the soft-denial is an HTTP 200 Flight redirect row')
      assert.equal(h.apiKey, null)
      assert.notEqual(h.csrf, csrfTokenOf('sid-alice-7c1e93'))
    }
  })

  it("TP-3: a multipart upload replays with the outsider's own token part and exact file bytes; the vulnerable twin stays open", async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const { out, hits } = await prove(t, 'vulnerable', {
      mode: 'read',
      script: MULTIPART_UPLOAD_READ,
    })
    const uploads = hits.filter(h => h.method === 'POST' && h.path.endsWith('/attach'))
    assert.equal(out.reasonCode, 'effect_policy_open', `${brief(out)} ${JSON.stringify(uploads)}`)
    const bob = uploads.filter(h => h.who === 'bob')
    assert.ok(bob.length >= 1, JSON.stringify(uploads))
    for (const h of bob) {
      assert.equal(h.status, 200, JSON.stringify(h))
      assert.equal(
        h.partCsrf,
        csrfTokenOf('sid-bob-4f9a02'),
        "the outsider's own token part, never the owner's",
      )
      assert.equal(h.blobExact, true, 'the file part rides byte for byte')
    }
    for (const h of uploads.filter(u => u.who === 'alice'))
      assert.equal(
        h.partCsrf,
        csrfTokenOf('sid-alice-7c1e93'),
        "the owner's replay binds its own token part",
      )
  })

  it('CT-3: the owner-enforced multipart upload twin rejects on authorization, never on anti-forgery (0 FP)', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const { out, hits } = await prove(t, 'owner_enforced', {
      mode: 'read',
      script: MULTIPART_UPLOAD_READ,
    })
    assert.equal(out.confirmed, false, brief(out))
    assert.equal(out.receiptId, undefined)
    const bob = hits.filter(h => h.who === 'bob' && h.path.endsWith('/attach'))
    assert.ok(bob.length >= 1, JSON.stringify(hits))
    for (const h of bob) {
      assert.equal(h.status, 403, JSON.stringify(h))
      assert.equal(
        h.partCsrf,
        csrfTokenOf('sid-bob-4f9a02'),
        'the denial is the ownership check, past the token check',
      )
      assert.equal(h.blobExact, true)
    }
  })

  it("CT-2: forged and spread requests send 0 hops; csrf: 'omit' strips the owner token and sends none", async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const script = (probe: string) =>
      FORMSET_DELETE.replace('await kovo.probe(() => outsider.fetch(req))', probe)
    for (const forged of [
      `await outsider.fetch({ ...req })`,
      `await outsider.fetch({ url: () => req.url(), method: () => 'POST', headers: () => ({}), postData: () => null })`,
    ]) {
      const { out, hits } = await prove(t, 'vulnerable', { mode: 'delete', script: script(forged) })
      assert.equal(out.confirmed, false, brief(out))
      assert.equal(out.reasonCode, 'sandbox_api_misuse', brief(out))
      assert.equal(hits.filter(h => h.method === 'POST' && h.path.endsWith('/delete')).length, 0)
    }
    const { hits } = await prove(t, 'vulnerable', {
      mode: 'delete',
      script: script(`await kovo.probe(() => outsider.fetch(req, { csrf: 'omit' }))`),
    })
    const omitted = hits.filter(h => h.who === 'bob' && h.path.endsWith('/delete'))
    assert.ok(omitted.length >= 1, JSON.stringify(hits))
    for (const h of omitted) {
      assert.equal(h.csrf, null, 'no anti-forgery token at all')
      assert.equal(h.status, 403)
      assert.equal(h.fields['form-TOTAL_FORMS'], '1')
    }
  })
})
