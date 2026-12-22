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
 * Defensive QA verification only: a loopback fixture app (`app-a`) owned by this test.
 */
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'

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
