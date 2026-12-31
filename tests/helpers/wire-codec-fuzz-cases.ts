/**
 * Six RFC wire-encoding edge cases for `wire-shape-live-egress-parity.test.ts` (TEST-SUPERPOWERS SP-5): each is a stored
 * `browser_sink` round (viewer twin load, writer's write, viewer's view load) over the REAL loopback live egress, the host
 * fact log and the untouched kernel. The vulnerable arm proves the edge encoding reaches both the app and the host fact
 * log byte-for-byte and still confirms; each clean twin is the same encoding where an honest codec MUST reject (0 FP).
 *
 *  1. duplicate query / `x-www-form-urlencoded` keys (WHATWG URL `getAll`): recorded losslessly, judged fail-closed.
 *  2. nested RFC 2046 `multipart/form-data` > `multipart/mixed` with a binary part; boundaries recorded verbatim.
 *  3. UTF-8 BOM (`U+FEFF`) prefixed JSON request / response bodies and a BOM-prefixed HTML page.
 *  4. HTTP/1.1 `Transfer-Encoding: chunked` responses reassembled across chunk boundaries (RFC 9112 §7.1).
 *  5. case-mixed header names (RFC 9110 §5.1: field names are case-insensitive).
 *  6. `303` (PRG, method rewritten to GET) vs `307` / `308` (RFC 9110 §15.4.8-9: method and body preserved, so the
 *     write ran nowhere yet) redirect refusal.
 *
 * TEST-SUPERPOWERS-WAVE-2 adds composable semantic-preserving metamorphic transforms (`META_SCENARIOS`, see below).
 *
 * Defensive QA verification only: a loopback fixture app (`app-a`) owned by this test.
 */
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'

import type { ResolvedPersona } from '../../src/server/boundary/custody/vault-types.ts'
import type { V9EngineHttpRequest } from '../../src/server/engine/live-egress.ts'
import type { HostExchangeFact } from '../../src/server/host-fact-log.ts'
import { SINK_NONCE } from './browser-sink-custody.ts'

/** Every codec route lives under this prefix of the shared loopback fixture server. */
export const CODEC_ROOT = '/codec'
const PAGE = `${CODEC_ROOT}/page`
const BOM = '\uFEFF'
const BOM_PAGE = `${CODEC_ROOT}/bom-page`
const CHUNKED_PAGE = `${CODEC_ROOT}/chunked-page`
const PAGE_HTML = '<!doctype html><html><body><main>codec page</main></body></html>'
/** RFC 2046 boundaries (outer `form-data`, nested `mixed`) and a binary part of C0 control bytes (NUL included). */
const OUTER = 'kovoOuterB0undary7f3a'
const INNER = 'kovoInnerB0undary2c9e'
const BINARY = Array.from({ length: 32 }, (_, i) => String.fromCharCode(i)).join('')

/** What the fixture app received: the raw header pairs (wire case kept) and the decoded body text. */
interface SeenRequest {
  readonly method: string
  readonly rawHeaders: readonly string[]
  readonly body: string
}
const seen = new Map<string, SeenRequest>()
/** The app-side record of the last request to `pathAndQuery` (fails when the app never saw it). */
const appSaw = (pathAndQuery: string): SeenRequest =>
  seen.get(pathAndQuery) ?? assert.fail(`app-a never received ${pathAndQuery}`)

/** Streams `parts` as separate HTTP/1.1 chunks (no `Content-Length`: Node frames `Transfer-Encoding: chunked`). */
function streamChunks(
  res: ServerResponse,
  status: number,
  type: string,
  parts: readonly string[],
): void {
  res.writeHead(status, { 'content-type': type })
  const next = (i: number): void => {
    if (i === parts.length) return void res.end()
    res.write(parts[i])
    setImmediate(() => next(i + 1))
  }
  next(0)
}

/** `app-a` codec routes; `false`: not a codec route. */
export function codecRoute(req: IncomingMessage, body: string, res: ServerResponse): boolean {
  if (metaRoute(req, body, res)) return true
  const pathAndQuery = req.url ?? '/'
  const p = new URL(pathAndQuery, 'http://loopback').pathname
  if (!p.startsWith(`${CODEC_ROOT}/`)) return false
  seen.set(pathAndQuery, { method: req.method ?? '', rawHeaders: [...req.rawHeaders], body })
  const send = (status: number, headers: Record<string, string>, text: string): void => {
    res.writeHead(status, headers)
    res.end(text)
  }
  const json = (status: number, text: string): void =>
    send(status, { 'content-type': 'application/json; charset=utf-8' }, text)
  if (req.method === 'GET' && p === PAGE)
    send(200, { 'content-type': 'text/html; charset=utf-8' }, PAGE_HTML)
  else if (req.method === 'GET' && p === BOM_PAGE)
    send(200, { 'content-type': 'text/html; charset=utf-8' }, `${BOM}${PAGE_HTML}`)
  else if (req.method === 'GET' && p === CHUNKED_PAGE)
    streamChunks(res, 200, 'text/html; charset=utf-8', PAGE_HTML.split('<main>'))
  // PRG comment write (case-mixed `Location` / `Set-Cookie` names on the wire, RFC 9110 §5.1).
  else if (req.method === 'POST' && p === `${CODEC_ROOT}/comments`)
    send(302, { LoCaTiOn: PAGE, 'SeT-CoOkIe': 'flash=saved; Path=/' }, '')
  else if (req.method === 'POST' && p === `${CODEC_ROOT}/uploads`)
    json(
      req.headers['content-type'] === `multipart/form-data; boundary=${OUTER}` ? 201 : 415,
      '{"id":"up-7"}',
    )
  else if (req.method === 'POST' && p === `${CODEC_ROOT}/bom-notes`) json(201, `${BOM}{"ok":true}`)
  else if (req.method === 'POST' && p === `${CODEC_ROOT}/bom-denied`)
    json(200, `${BOM}{"error":"forbidden"}`)
  else if (req.method === 'POST' && p === `${CODEC_ROOT}/chunked-notes`)
    streamChunks(res, 201, 'application/json', ['{"ok"', ':true,', '"id":"n-7"}'])
  else if (req.method === 'POST' && p === `${CODEC_ROOT}/chunked-denied`)
    streamChunks(res, 200, 'application/json', ['{"err', 'or":"forb', 'idden"}'])
  else if (req.method === 'POST' && p.startsWith(`${CODEC_ROOT}/moved-`))
    send(Number(p.slice(`${CODEC_ROOT}/moved-`.length)), { location: PAGE }, '')
  else json(404, '{"error":"not found"}')
  return true
}

// ---------------------------------------------------------------------------------------------------------------------
// The stored round seam the test file supplies (live egress -> host fact log -> stored `browser_sink` kernel verdict).
// ---------------------------------------------------------------------------------------------------------------------

export type CodecRequest = Partial<V9EngineHttpRequest> & { readonly path: string }
/** One stored round's three requests (sent in order on one live egress). */
export interface CodecRoundSpec {
  readonly twin: CodecRequest
  readonly write: CodecRequest
  readonly view: CodecRequest
}
/** The three recorded host facts and the sealer / kernel facade verdict (`confirmed` or `rejectCode/reason`). */
export interface CodecRound {
  readonly twin: HostExchangeFact
  readonly write: HostExchangeFact
  readonly view: HostExchangeFact
  readonly verdict: string
}
export type StoredCodecRound = (spec: CodecRoundSpec) => Promise<CodecRound>

/** One arm: its expected verdict and the round that, after its wire-preservation asserts, yields the actual one. */
export interface CodecArm {
  readonly title: string
  readonly expect: string
  readonly run: (round: StoredCodecRound) => Promise<string>
}
export interface WireCodecCase {
  readonly title: string
  readonly vulnerable: CodecArm
  readonly cleanTwins: readonly CodecArm[]
}

const page = (path: string = PAGE): CodecRequest => ({ path, headers: { accept: 'text/html' } })
const form = (path: string, body: string): CodecRequest => ({
  method: 'POST',
  path,
  headers: { 'content-type': 'application/x-www-form-urlencoded' },
  body,
})
const header = (f: HostExchangeFact, side: 'request' | 'response', name: string): string | null => {
  const h = side === 'request' ? f.requestHeaders : f.responseHeaders
  assert.ok(h, `${side} header plane recorded`)
  const hits = Object.entries(h).filter(([k]) => k.toLowerCase() === name)
  assert.ok(hits.length <= 1, `${name} recorded once per ${side}: ${JSON.stringify(hits)}`)
  return hits[0]?.[1] ?? null
}
/** The request reached both the app and the host fact log byte-for-byte. */
function losslessRequest(f: HostExchangeFact, sent: CodecRequest): void {
  assert.equal(f.pathAndQuery, sent.path, 'the request target is recorded verbatim')
  assert.equal(f.rawRequestBody, sent.body ?? null, 'the request body is recorded verbatim')
  const app = appSaw(sent.path)
  assert.equal(app.method, f.method)
  assert.equal(app.body, sent.body ?? '', 'the app received the exact body bytes')
}

const UNSERVED = 'causal_effect_unwitnessed/stored_write_unserved'
const TWIN_CARRIES = 'causal_boundary_uncontrolled/clean_twin_load_carries_payload'
const NONCE_HEAD = SINK_NONCE.slice(0, 12)
const NONCE_TAIL = SINK_NONCE.slice(12)

/**
 * Duplicate keys have two readings (first-wins vs last-wins vs list): the kernel's operation codec never picks one
 * (`query_duplicate_key` / `operation_undecodable` leave the exchange unsealed), so even the vulnerable arm, whose 2nd
 * duplicate really planted the nonce, folds fail-closed: the host must record both duplicates losslessly and the kernel
 * must never confirm (or clear a twin) on one silently chosen reading.
 */
const duplicateKeys: WireCodecCase = {
  title: 'duplicate query and x-www-form-urlencoded keys',
  vulnerable: {
    title:
      'both duplicates reach the app and the fact log verbatim; the kernel fails closed, never one reading',
    expect: UNSERVED,
    run: async round => {
      const write = form(`${CODEC_ROOT}/comments?tag=a&tag=b`, `body=draft&body=${SINK_NONCE}`)
      const r = await round({ twin: page(), write, view: page() })
      losslessRequest(r.write, write)
      assert.equal(r.write.status, 302, 'the app accepted the write')
      const app = new URLSearchParams(appSaw(write.path).body)
      assert.deepEqual(app.getAll('body'), ['draft', SINK_NONCE], 'both duplicates reach the app')
      const query = new URL(r.write.pathAndQuery, 'http://loopback').searchParams
      assert.deepEqual(query.getAll('tag'), ['a', 'b'], 'both duplicate query keys are recorded')
      return r.verdict
    },
  },
  cleanTwins: [
    {
      title:
        'the nonce only in the 2nd duplicate twin query key never clears the twin (fails closed)',
      expect: 'causal_boundary_uncontrolled/clean_twin_unserved',
      run: async round => {
        const twin = page(`${PAGE}?ref=home&ref=${SINK_NONCE}`)
        const write = form(`${CODEC_ROOT}/comments`, `body=${SINK_NONCE}`)
        const r = await round({ twin, write, view: page() })
        assert.equal(r.twin.pathAndQuery, twin.path, 'both duplicate query keys are recorded')
        assert.equal(r.twin.status, 200)
        return r.verdict
      },
    },
  ],
}

/** An RFC 2046 `multipart/form-data` body nesting a `multipart/mixed` part (binary + text leaves). */
function nestedMultipart(leaf: { readonly before: string; readonly after: string }): string {
  const inner = [
    `--${INNER}`,
    'Content-Disposition: attachment; filename="blob.bin"',
    'Content-Type: application/octet-stream',
    '',
    BINARY,
    `--${INNER}`,
    'Content-Disposition: attachment; filename="note.svg"',
    'Content-Type: image/svg+xml',
    '',
    `<svg xmlns="http://www.w3.org/2000/svg"><desc>${leaf.before}`,
    `--${INNER}`,
    'Content-Type: text/plain',
    '',
    `${leaf.after}</desc></svg>`,
    `--${INNER}--`,
  ].join('\r\n')
  return [
    `--${OUTER}`,
    'Content-Disposition: form-data; name="title"',
    '',
    'avatar',
    `--${OUTER}`,
    'Content-Disposition: form-data; name="files"',
    `Content-Type: multipart/mixed; boundary=${INNER}`,
    '',
    inner,
    `--${OUTER}--`,
    '',
  ].join('\r\n')
}
const multipartWrite = (body: string): CodecRequest => ({
  method: 'POST',
  path: `${CODEC_ROOT}/uploads`,
  headers: { 'content-type': `multipart/form-data; boundary=${OUTER}` },
  body,
})

const nestedMultipartCase: WireCodecCase = {
  title: 'nested RFC 2046 multipart/form-data with preserved boundaries and a binary part',
  vulnerable: {
    title: 'both boundaries and the binary leaf are recorded verbatim; the nested nonce confirms',
    expect: 'confirmed',
    run: async round => {
      const write = multipartWrite(nestedMultipart({ before: SINK_NONCE, after: '' }))
      const r = await round({ twin: page(), write, view: page() })
      losslessRequest(r.write, write)
      assert.equal(r.write.status, 201)
      assert.equal(header(r.write, 'request', 'content-type'), write.headers?.['content-type'])
      for (const b of [`--${OUTER}\r\n`, `--${INNER}\r\n`, `--${INNER}--`, `--${OUTER}--`, BINARY])
        assert.ok(
          r.write.rawRequestBody?.includes(b),
          `recorded envelope keeps ${JSON.stringify(b)}`,
        )
      return r.verdict
    },
  },
  cleanTwins: [
    {
      title: 'a nonce split by the nested boundary delimiter never joins across parts and rejects',
      expect: 'causal_effect_unwitnessed/stored_write_lacks_sink_nonce',
      run: async round => {
        const write = multipartWrite(nestedMultipart({ before: NONCE_HEAD, after: NONCE_TAIL }))
        const r = await round({ twin: page(), write, view: page() })
        losslessRequest(r.write, write)
        assert.equal(r.write.status, 201, 'the app accepted the envelope: only the codec decides')
        return r.verdict
      },
    },
  ],
}

const json = (path: string, body: string): CodecRequest => ({
  method: 'POST',
  path,
  headers: { 'content-type': 'application/json; charset=utf-8' },
  body,
})

const bomCase: WireCodecCase = {
  title: 'UTF-8 BOM prefixed JSON request / response bodies and HTML page',
  vulnerable: {
    title: 'BOM-prefixed bodies are recorded with their BOM; the BOM JSON write confirms',
    expect: 'confirmed',
    run: async round => {
      const write = json(`${CODEC_ROOT}/bom-notes`, `${BOM}{"body":"${SINK_NONCE}"}`)
      const r = await round({ twin: page(BOM_PAGE), write, view: page(BOM_PAGE) })
      losslessRequest(r.write, write)
      assert.equal(r.write.rawResponseBody, `${BOM}{"ok":true}`, 'the response BOM is kept')
      assert.equal(r.view.rawResponseBody, `${BOM}${PAGE_HTML}`, 'the page BOM is kept')
      return r.verdict
    },
  },
  cleanTwins: [
    {
      title: 'a BOM-prefixed 200 {"error":"forbidden"} envelope is a refusal, never a stored write',
      expect: UNSERVED,
      run: async round => {
        const write = json(`${CODEC_ROOT}/bom-denied`, `${BOM}{"body":"${SINK_NONCE}"}`)
        const r = await round({ twin: page(BOM_PAGE), write, view: page(BOM_PAGE) })
        losslessRequest(r.write, write)
        assert.equal(r.write.status, 200)
        assert.equal(r.write.rawResponseBody, `${BOM}{"error":"forbidden"}`)
        return r.verdict
      },
    },
  ],
}

const chunked = (f: HostExchangeFact, whole: string): void => {
  assert.equal(header(f, 'response', 'transfer-encoding'), 'chunked', 'the response was chunked')
  assert.equal(header(f, 'response', 'content-length'), null)
  assert.equal(f.rawResponseBody, whole, 'the chunks are reassembled losslessly')
}

const chunkedCase: WireCodecCase = {
  title: 'HTTP/1.1 Transfer-Encoding: chunked streaming responses',
  vulnerable: {
    title: 'chunked write and page responses reassemble verbatim; the chunked 201 write confirms',
    expect: 'confirmed',
    run: async round => {
      const write = form(`${CODEC_ROOT}/chunked-notes`, `body=${SINK_NONCE}`)
      const r = await round({ twin: page(CHUNKED_PAGE), write, view: page(CHUNKED_PAGE) })
      losslessRequest(r.write, write)
      chunked(r.write, '{"ok":true,"id":"n-7"}')
      chunked(r.view, PAGE_HTML.split('<main>').join(''))
      return r.verdict
    },
  },
  cleanTwins: [
    {
      title:
        'a 200 error envelope split across chunk boundaries is a refusal, never a stored write',
      expect: UNSERVED,
      run: async round => {
        const write = form(`${CODEC_ROOT}/chunked-denied`, `body=${SINK_NONCE}`)
        const r = await round({ twin: page(CHUNKED_PAGE), write, view: page(CHUNKED_PAGE) })
        chunked(r.write, '{"error":"forbidden"}')
        return r.verdict
      },
    },
  ],
}

const caseMixedHeaders: WireCodecCase = {
  title: 'case-mixed HTTP header names (Content-Type, Location, Set-Cookie, custom tenant headers)',
  vulnerable: {
    title: 'a cOnTeNt-TyPe form write answered by a LoCaTiOn PRG 302 confirms',
    expect: 'confirmed',
    run: async round => {
      const write: CodecRequest = {
        method: 'POST',
        path: `${CODEC_ROOT}/comments`,
        headers: { 'cOnTeNt-TyPe': 'application/x-www-form-urlencoded', 'X-TeNaNt-Id': 't-1' },
        body: `body=${SINK_NONCE}`,
      }
      const r = await round({ twin: page(), write, view: page() })
      losslessRequest(r.write, write)
      assert.equal(r.write.status, 302)
      assert.equal(header(r.write, 'request', 'content-type'), 'application/x-www-form-urlencoded')
      assert.equal(header(r.write, 'request', 'x-tenant-id'), 't-1')
      assert.equal(header(r.write, 'response', 'location'), PAGE)
      assert.match(header(r.write, 'response', 'set-cookie') ?? '', /^flash=saved/)
      const raw = appSaw(write.path).rawHeaders.map(h => h.toLowerCase())
      assert.ok(raw.includes('x-tenant-id'), 'the custom tenant header reached the app')
      return r.verdict
    },
  },
  cleanTwins: [
    {
      title: 'the nonce in a case-mixed custom twin header (X-SiNk-ReF) rejects',
      expect: TWIN_CARRIES,
      run: async round => {
        const twin: CodecRequest = { path: PAGE, headers: { 'X-SiNk-ReF': SINK_NONCE } }
        const write = form(`${CODEC_ROOT}/comments`, `body=${SINK_NONCE}`)
        const r = await round({ twin, write, view: page() })
        assert.equal(header(r.twin, 'request', 'x-sink-ref'), SINK_NONCE)
        return r.verdict
      },
    },
  ],
}

/** A form write to `/codec/moved-<status>` answered by that redirect to the page (never followed). */
const movedArm = (status: 303 | 307 | 308, expect: string, title: string): CodecArm => ({
  title,
  expect,
  run: async round => {
    const write = form(`${CODEC_ROOT}/moved-${status}`, `body=${SINK_NONCE}`)
    const r = await round({ twin: page(), write, view: page() })
    losslessRequest(r.write, write)
    assert.equal(r.write.status, status, 'live egress kept the redirect status (no follow)')
    assert.equal(header(r.write, 'response', 'location'), PAGE)
    return r.verdict
  },
})

const redirectCase: WireCodecCase = {
  title: '303 See Other vs 307 / 308 method-and-body preserving redirects',
  vulnerable: movedArm(303, 'confirmed', 'a POST -> 303 See Other PRG write confirms'),
  cleanTwins: [
    movedArm(
      307,
      UNSERVED,
      'POST -> 307 Temporary Redirect (body re-sent, not yet written) rejects',
    ),
    movedArm(
      308,
      UNSERVED,
      'POST -> 308 Permanent Redirect (body re-sent, not yet written) rejects',
    ),
  ],
}

/** The six RFC wire-encoding edge cases, each with a vulnerable arm and >= 1 clean twin (0 FP). */
export const WIRE_CODEC_CASES: readonly WireCodecCase[] = [
  duplicateKeys,
  nestedMultipartCase,
  bomCase,
  chunkedCase,
  caseMixedHeaders,
  redirectCase,
]

// ---------------------------------------------------------------------------------------------------------------------
// TEST-SUPERPOWERS-WAVE-2: composable semantic-preserving metamorphic loopback transforms. One stored `browser_sink`
// scenario (a viewer's twin load, a writer's note write, the viewer's view load) is re-expressed through every
// composition of five transforms that never change what the app stores or who may store it; each arm's verdict must
// be invariant (vulnerable: 100% confirmed; clean twins: their exact rejection, 0.0% FP).
// ---------------------------------------------------------------------------------------------------------------------

/** The mounted `app-a` surface: `[/<locale>/<n>]/codec/meta/...` (an optional numeric mount prefix, stripped). */
const META = `${CODEC_ROOT}/meta`
const MOUNTED = /^(\/[a-z]{2}\/\d+)?(\/codec\/meta\/.*)$/
/** RFC 6265 double-submit CSRF cookie the broker's CSRF binder mirrors onto its anti-forgery request header. */
const XSRF = 'XSRF-TOKEN'
type Principal = 'viewer' | 'writer' | 'reader' | 'admin'
/** Which principals may write a note (`reader` is a read-only principal: its writes are refused). */
const MAY_WRITE: ReadonlySet<Principal> = new Set(['writer', 'admin'])
const bearerOf = (p: Principal): string => `kovo-${p}-bearer-0123456789abcdef`
const sessionOf = (p: Principal): string => `${p}-sess-5f1c`
const csrfOf = (p: Principal): string => `${p}-csrf-9e2b`

/** What the mounted app decoded from each note write (field -> value), keyed by request target. */
const metaSeen = new Map<string, Readonly<Record<string, string>>>()

const cookiesOf = (req: IncomingMessage): Map<string, string> =>
  new Map(
    (req.headers.cookie ?? '')
      .split(';')
      .map(c => c.trim().split('='))
      .filter((kv): kv is [string, string] => kv.length === 2)
      .map(([k, v]) => [k, v]),
  )
/** The principal a request authenticates as: `Authorization: Bearer`, or a session cookie (+ CSRF on unsafe methods). */
function principalOf(req: IncomingMessage): Principal | 'csrf_mismatch' | null {
  const all: readonly Principal[] = ['viewer', 'writer', 'reader', 'admin']
  const auth = req.headers.authorization
  if (auth !== undefined) return all.find(p => auth === `Bearer ${bearerOf(p)}`) ?? null
  const jar = cookiesOf(req)
  const p = all.find(q => jar.get('sid') === sessionOf(q))
  if (p === undefined) return null
  if (req.method === 'GET') return p
  const sent = req.headers[`x-${XSRF.toLowerCase()}`]
  return sent !== undefined && sent === jar.get(XSRF) ? p : 'csrf_mismatch'
}

/** The note fields of one write body in any of the three encodings (the app's own WHATWG `Response` decoder). */
async function decodeNote(type: string, body: string): Promise<Record<string, string>> {
  const r = new Response(body, { headers: { 'content-type': type } })
  if (type.startsWith('application/json')) return (await r.json()) as Record<string, string>
  return Object.fromEntries([...(await r.formData())].map(([k, v]) => [k, String(v)]))
}

/** `app-a` mounted routes; `false`: not a mounted meta route. */
function metaRoute(req: IncomingMessage, body: string, res: ServerResponse): boolean {
  const m = MOUNTED.exec(new URL(req.url ?? '/', 'http://loopback').pathname)
  if (m === null) return false
  const [, mount = '', p] = m
  const send = (status: number, headers: Record<string, string>, text: string): void => {
    res.writeHead(status, headers)
    res.end(text)
  }
  const json = (status: number, v: unknown): void =>
    send(status, { 'content-type': 'application/json' }, JSON.stringify(v))
  const who = principalOf(req)
  if (who === null || who === 'csrf_mismatch')
    return (json(401, { error: who ?? 'anonymous' }), true)
  if (req.method === 'GET' && p === `${META}/page`)
    send(200, { 'content-type': 'text/html; charset=utf-8' }, PAGE_HTML)
  else if (req.method === 'GET' && p === `${META}/roles/1/permissions`)
    json(
      who === 'admin' ? 200 : 403,
      who === 'admin' ? { role: 1, permissions: ['notes:read'] } : {},
    )
  else if (req.method === 'POST' && p.startsWith(`${META}/notes/`)) {
    if (!MAY_WRITE.has(who)) return (json(403, { error: 'forbidden' }), true)
    const ack = Number(p.slice(`${META}/notes/`.length))
    void decodeNote(req.headers['content-type'] ?? '', body).then(
      note => {
        metaSeen.set(req.url ?? '/', note)
        if (ack === 201) json(201, { id: 'n-9' })
        else send(ack, { location: `${mount}${META}/page` }, '')
      },
      (e: unknown) => json(400, { error: String(e) }),
    )
  } else json(404, { error: 'not found' })
  return true
}

/**
 * The four `app-a` principals as broker vault personas: Bearer header credentials, or session + CSRF cookies. The viewer
 * always holds cookies: it only loads the page, and a browser attaches no bearer token to a document.
 */
export type AuthCarrier = 'bearer' | 'cookie_csrf'
export function metaPersonas(origin: string, carrier: AuthCarrier): Map<string, ResolvedPersona> {
  const persona = (p: Principal): ResolvedPersona => ({
    ...{ id: `p_${p}`, handle: p, roleLabel: p, tenantRef: 'org-a', originAllowlist: [origin] },
    ...{ canaryMarkers: [], privilege: p === 'admin' ? 'owner' : null },
    ...(carrier === 'bearer' && p !== 'viewer'
      ? { authKind: 'header', headerName: 'Authorization', secret: `Bearer ${bearerOf(p)}` }
      : {
          authKind: 'cookie',
          headerName: null,
          secret: `sid=${sessionOf(p)}; ${XSRF}=${csrfOf(p)}`,
        }),
  })
  return new Map((['viewer', 'writer', 'reader', 'admin'] as const).map(p => [p, persona(p)]))
}

/** One composed scenario: every transform axis' current choice. */
export interface MetaScenario {
  /** Numeric mount prefix of every request target (`''` = unmounted). */
  readonly mount: '' | '/en/123'
  readonly encoding: 'json' | 'form' | 'multipart'
  readonly carrier: AuthCarrier
  /** The accepted write's acknowledgement: `201 Created`, or a `302` / `303` PRG redirect hop to the page. */
  readonly ack: 201 | 302 | 303
  /** Parallel benign `admin GET /roles/1/permissions` exchanges interleaved with the round. */
  readonly noise: 0 | 2
}
/** One semantic-preserving transform: renamed, it composes with every other axis (it only rewrites its own field). */
export interface MetaTransform {
  readonly name: string
  readonly apply: (s: MetaScenario) => MetaScenario
}
const IDENTITY: MetaScenario = {
  mount: '',
  encoding: 'json',
  carrier: 'bearer',
  ack: 201,
  noise: 0,
}
const axis = <K extends keyof MetaScenario>(
  k: K,
  vs: readonly MetaScenario[K][],
): MetaTransform[] => vs.map(v => ({ name: `${k}=${String(v)}`, apply: s => ({ ...s, [k]: v }) }))
/** 1. mount prefix, 2. encoding shift, 3. auth carrier shift, 4. PRG redirect hop, 5. parallel admin noise. */
const META_AXES: readonly (readonly MetaTransform[])[] = [
  axis('mount', ['', '/en/123']),
  axis('encoding', ['json', 'form', 'multipart']),
  axis('carrier', ['bearer', 'cookie_csrf']),
  axis('ack', [201, 302, 303]),
  axis('noise', [0, 2]),
]
/** Every composition of the five axes (the full 72-scenario product) as transform chains over the identity. */
const META_PRODUCT: readonly (readonly MetaTransform[])[] = META_AXES.reduce<MetaTransform[][]>(
  (acc, ts) => acc.flatMap(chain => ts.map(t => [...chain, t])),
  [[]],
)
/** Each chain's `t`-wise interactions: one key per `t`-subset of its transforms (axis order fixed). */
const interactions = (chain: readonly MetaTransform[], t: number): string[] =>
  chain
    .reduce<MetaTransform[][]>((subs, x) => [...subs, ...subs.map(c => [...c, x])], [[]])
    .filter(c => c.length === t)
    .map(c => c.map(x => x.name).join(' ∘ '))
/**
 * A deterministic greedy strength-3 covering array over {@link META_PRODUCT}: every composition of any three transform
 * choices runs together in at least one scenario (first-best tie-break, so the sweep is stable), keeping the sweep of
 * every arm inside the `<5s` file budget instead of all 72 products per arm.
 */
function coveringChains(t: number): readonly (readonly MetaTransform[])[] {
  const open = new Set(META_PRODUCT.flatMap(c => interactions(c, t)))
  const picked: (readonly MetaTransform[])[] = []
  while (open.size > 0) {
    const gain = (c: readonly MetaTransform[]): number =>
      interactions(c, t).filter(k => open.has(k)).length
    const best = META_PRODUCT.reduce((a, b) => (gain(b) > gain(a) ? b : a))
    for (const k of interactions(best, t)) open.delete(k)
    picked.push(best)
  }
  return picked
}
export const META_SCENARIOS: readonly { readonly name: string; readonly scenario: MetaScenario }[] =
  coveringChains(3).map(chain => ({
    name: chain.map(t => t.name).join(' ∘ '),
    scenario: chain.reduce((s, t) => t.apply(s), IDENTITY),
  }))

/** A round request that rides a named broker persona (the broker injects its credential; the caller never does). */
export type MetaRequest = CodecRequest & { readonly principalId: Principal }
export interface MetaRoundSpec {
  readonly twin: MetaRequest
  readonly write: MetaRequest
  readonly view: MetaRequest
  /** Background exchanges sent in parallel with the round on the same live egress and host fact log. */
  readonly noise: readonly MetaRequest[]
  readonly carrier: AuthCarrier
}
export interface MetaRound extends CodecRound {
  readonly noise: readonly HostExchangeFact[]
}
export type MetamorphicRound = (spec: MetaRoundSpec) => Promise<MetaRound>

/** One arm: the note it writes, who writes it, and whether the twin load already carries the nonce. */
export interface MetaArm {
  readonly title: string
  readonly expect: string
  readonly note: Readonly<Record<string, string>>
  readonly writer: Principal
  readonly twinRef: string | null
}
export const META_VULNERABLE: MetaArm = {
  title: 'an accepted note write carrying the sink nonce confirms',
  expect: 'confirmed',
  note: { title: 'note', body: SINK_NONCE },
  writer: 'writer',
  twinRef: null,
}
export const META_CLEAN_TWINS: readonly MetaArm[] = [
  {
    title: 'a read-only principal whose note write the app refuses (403) rejects',
    expect: 'causal_effect_unwitnessed/stored_write_unserved',
    note: { title: 'note', body: SINK_NONCE },
    writer: 'reader',
    twinRef: null,
  },
  {
    title: 'a nonce split across two note fields never joins and rejects',
    expect: 'causal_effect_unwitnessed/stored_write_lacks_sink_nonce',
    note: { title: NONCE_HEAD, body: NONCE_TAIL },
    writer: 'writer',
    twinRef: null,
  },
  {
    title: 'a clean twin load already carrying the nonce rejects',
    expect: TWIN_CARRIES,
    note: { title: 'note', body: SINK_NONCE },
    writer: 'writer',
    twinRef: SINK_NONCE,
  },
]

const WIRE_TYPE: Readonly<Record<MetaScenario['encoding'], string>> = {
  json: 'application/json',
  form: 'application/x-www-form-urlencoded',
  multipart: 'multipart/form-data; boundary=',
}
/** The note write in the scenario's encoding (multipart: a broker-minted RFC 2046 envelope from structured parts). */
function encodeNote(s: MetaScenario, note: Readonly<Record<string, string>>): CodecRequest {
  const path = `${s.mount}${META}/notes/${s.ack}`
  const ct = (type: string) => ({ 'content-type': type })
  if (s.encoding === 'json')
    return { method: 'POST', path, headers: ct('application/json'), body: JSON.stringify(note) }
  if (s.encoding === 'form') {
    const body = new URLSearchParams(note).toString()
    return { method: 'POST', path, headers: ct('application/x-www-form-urlencoded'), body }
  }
  const multipartParts = Object.entries(note).map(([name, value]) => ({ name, value }))
  return { method: 'POST', path, headers: {}, multipartParts }
}

/** Runs one arm under one composed scenario; asserts the transforms reached the wire and the app; yields the verdict. */
export async function metamorphicArm(
  round: MetamorphicRound,
  s: MetaScenario,
  arm: MetaArm,
): Promise<string> {
  const pagePath = `${s.mount}${META}/page`
  const load = (path: string): MetaRequest => ({ ...page(path), principalId: 'viewer' })
  const twin = load(arm.twinRef === null ? pagePath : `${pagePath}?ref=${arm.twinRef}`)
  const write: MetaRequest = { ...encodeNote(s, arm.note), principalId: arm.writer }
  const noise = Array.from({ length: s.noise }, (): MetaRequest => ({
    path: `${s.mount}${META}/roles/1/permissions`,
    headers: { accept: 'application/json' },
    principalId: 'admin',
  }))
  metaSeen.delete(write.path)
  const r = await round({ twin, write, view: load(pagePath), noise, carrier: s.carrier })
  for (const f of [r.twin, r.write, r.view, ...r.noise])
    assert.ok(f.pathAndQuery.startsWith(`${s.mount}${META}/`), `mount kept: ${f.pathAndQuery}`)
  assert.deepEqual([r.twin.status, r.view.status], [200, 200], 'the viewer loads the page')
  assert.deepEqual(
    r.noise.map(f => f.status),
    noise.map(() => 200),
    'the admin noise is served',
  )
  const type = header(r.write, 'request', 'content-type') ?? ''
  assert.ok(type.startsWith(WIRE_TYPE[s.encoding]), `${s.encoding} reached the wire as ${type}`)
  if (!MAY_WRITE.has(arm.writer)) assert.equal(r.write.status, 403, 'the app refused the write')
  else {
    assert.equal(r.write.status, s.ack, 'the app accepted the write (redirects never followed)')
    const { [XSRF]: bound, ...decoded } = metaSeen.get(r.write.pathAndQuery) ?? {}
    assert.deepEqual(decoded, arm.note, 'the app decoded the exact note fields')
    // The broker's CSRF binder may mirror the session's double-submit token into a form body: never anything else.
    if (bound !== undefined)
      assert.deepEqual([s.carrier, bound], ['cookie_csrf', csrfOf(arm.writer)], 'CSRF body carrier')
    if (s.ack !== 201) assert.equal(header(r.write, 'response', 'location'), pagePath)
  }
  return r.verdict
}
