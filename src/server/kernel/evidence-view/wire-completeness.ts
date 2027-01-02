/**
 * C60 EvidenceView wire-completeness leaf (Wave 0, slice S1a). Pure, sync, zero-I/O, no module state.
 *
 * It returns raw internal results to `./seal.ts` and never mints a brand. Its rules:
 *   - query strings decode losslessly into ordered pairs (and a multi-map built from them): a repeated (decoded) key
 *     keeps every value in wire order and a second `?` is reported, so the sealer can reject both instead of folding
 *     last-wins;
 *   - JSON decodes only from raw wire text whose envelope is provably complete (`ok: true` is unrepresentable for a
 *     `pre_parsed_lossy` body);
 *   - envelope completeness and the wire-body walk are separate questions, each bounded only by a registered
 *     `src/server/run-safety-budgets.ts` ceiling (mirrored below, equality-pinned in
 *     `tests/kernel-evidence-view-core.test.ts`). The walk is unpruned: it visits every node or reports the ceiling;
 *   - every adapter frames a recorded response body through `frameResponseWireBody`: an RFC 9110 bodiless response
 *     (final-hop `HEAD`, `204`) or a `304` revalidation is `framed_no_content`, never a cut message body, but only
 *     while it carries zero bytes, no capture cut and a `Content-Length` its rule admits (else it reads as truncated);
 *   - an interim `1xx` / `101` record never frames the content that follows it: it always reads as capture-cut.
 */
import type {
  BodyFraming,
  DecodedValue,
  DeclaredLength,
  EnvelopeCompleteness,
  RevalidatedIssuer,
  SealInputCarriedExchange,
  WireBody,
  WireHeaderLines,
  WireScalar,
} from './types.ts'
import { CREDENTIAL_HEADERS } from '../../core/http/credential-headers.ts'
import { BROKER_CUT_MARK_HEADER } from '../../core/http/stream-horizon.ts'
import { parseWireJsonText } from '../../core/json/wire-json.ts'
import { nonCredHeadersMatch } from '../support/request-credentials.ts'

// kovo-cap: physical:BROKER_RESPONSE_BODY_HARD_MAX_BYTES — a body at the registered broker capture ceiling may be cut.
const ENVELOPE_CEILING_BYTES = 4 * 1024 * 1024
// kovo-cap: physical:WITNESS_FLIGHT_MAX_STRUCTURAL_NODES — wire-body nodes one walk visits before it reports the ceiling.
const WALK_CEILING_NODES = 131_072

/** Lossless query parse: every decoded key with every value, in wire order. */
export type QueryParse =
  | {
      readonly kind: 'parsed'
      readonly multi: ReadonlyMap<string, readonly string[]>
      readonly secondQuestionMark: boolean
    }
  | { readonly kind: 'undecodable' }

/** Raw unpruned walk result for one scalar needle. */
export type PayloadWalk =
  | { readonly kind: 'found'; readonly path: readonly (string | number)[] }
  | { readonly kind: 'exhausted' }
  | { readonly kind: 'ceiling' }

/** Trimmed values of one case-insensitive header name, every repeated line kept in recorded order. */
const headerValues = (lines: WireHeaderLines | null, name: string): readonly string[] =>
  (lines ?? []).filter(([n]) => n.trim().toLowerCase() === name).map(([, v]) => v.trim())

const UNDECLARED: DeclaredLength = Object.freeze({ kind: 'undeclared' })
const MALFORMED: DeclaredLength = Object.freeze({ kind: 'malformed' })

/** The `Content-Length` declared for the content-decoded body (a content coding counts encoded bytes: undeclared). */
export function declaredLength(lines: WireHeaderLines | null): DeclaredLength {
  const codings = headerValues(lines, 'content-encoding').flatMap(v =>
    v.split(',').map(c => c.trim()),
  )
  if (codings.some(c => c !== '' && c.toLowerCase() !== 'identity')) return UNDECLARED
  const lengths = headerValues(lines, 'content-length')
  const [first] = lengths
  if (first === undefined) return UNDECLARED
  // @syntactic-regex: RFC 9110 8.6 Content-Length is 1*DIGIT.
  if (lengths.some(v => v !== first) || !/^\d+$/.test(first)) return MALFORMED
  const n = Number(first)
  return Number.isSafeInteger(n) ? { kind: 'declared', bytes: n } : MALFORMED
}

/** {@link declaredLength} in the `raw_wire` encoding: `null` = undeclared, `-1` = malformed (matches no body). */
export function declaredBodyBytes(lines: WireHeaderLines | null): number | null {
  const declared = declaredLength(lines)
  switch (declared.kind) {
    case 'undeclared':
      return null
    case 'declared':
      return declared.bytes
    case 'malformed':
      return -1
    default:
      return assertNever(declared)
  }
}

/** The final-hop exchange facts a response's RFC 9110 framing depends on, all read from the sealed wire record. */
export interface ResponseFrame {
  /** Method of the sealed final-hop request line (never an SDK helper argument). */
  readonly method: string
  readonly status: number
  /** Sealed request-target of that request line. */
  readonly target: string
  /** `null` = plane unrecorded. */
  readonly requestHeaders: WireHeaderLines | null
  readonly responseHeaders: WireHeaderLines | null
}

/** Method-override carriers (BH4-02): the verb the app acted on is unknowable, so the request line frames nothing. */
// @syntactic-regex: protocol header names of the method-override convention (wire syntax, not app vocabulary).
const METHOD_OVERRIDE_HEADERS: ReadonlySet<string> = new Set([
  'x-http-method-override',
  'x-http-method',
  'x-method-override',
  'x-method',
])
const METHOD_OVERRIDE_QUERY_KEY = '_method'

/** An unrecorded request plane, an override header, or an undecodable / `_method` query: the verb is unknowable. */
function isMethodOverridden(frame: ResponseFrame): boolean {
  if (frame.requestHeaders === null) return true
  if (frame.requestHeaders.some(([n]) => METHOD_OVERRIDE_HEADERS.has(n.trim().toLowerCase())))
    return true
  const query = parseQueryPairs(frame.target)
  return (
    query.kind === 'undecodable' ||
    query.pairs.some(([key]) => key.toLowerCase() === METHOD_OVERRIDE_QUERY_KEY)
  )
}

const HEAD_BODILESS: BodyFraming = Object.freeze({ kind: 'framing_bodiless', rule: 'head_method' })
const STATUS_204_BODILESS: BodyFraming = Object.freeze({
  kind: 'framing_bodiless',
  rule: 'status_204',
})
const BLIND_ISSUER: RevalidatedIssuer = Object.freeze({ kind: 'blind' })
const BLIND_304: BodyFraming = Object.freeze({ kind: 'revalidated_304', issuer: BLIND_ISSUER })

/** RFC 9110 framing of a final-status response with no content, else `null` (a message body; `1xx` / `101` included). */
function bodyFramingOf(frame: ResponseFrame): BodyFraming | null {
  if (!(frame.status >= HTTP_FIRST_FINAL_STATUS)) return null
  if (frame.method === 'HEAD') return isMethodOverridden(frame) ? null : HEAD_BODILESS
  if (frame.status === HTTP_NO_CONTENT) return STATUS_204_BODILESS
  return frame.status === HTTP_NOT_MODIFIED ? BLIND_304 : null
}

/** The request line a bare status is framed under: a final-hop `GET` (never `HEAD`), no headers, no revalidation. */
const BARE_STATUS_LINE = Object.freeze({
  method: 'GET',
  target: '/',
  requestHeaders: [],
  responseHeaders: [],
})
/**
 * G9: a bare `status` (no request line) frames its response with no content only as a `204` (RFC 9110 15.3.5). A `304`
 * or a final-hop `HEAD` frames none only through its own request line or revalidation, so a bare status never reads as
 * either (`frameResponseWireBody` and the write-ack `framesNoContent` take the whole frame).
 */
export function statusFramesNoContent(status: number | null): boolean {
  if (status === null) return false
  return bodyFramingOf({ ...BARE_STATUS_LINE, status })?.kind === 'framing_bodiless'
}

const LOSSY_BODY: WireBody = Object.freeze({ kind: 'pre_parsed_lossy' })
const NO_CONTENT: WireBody = Object.freeze({ kind: 'absent' })

/**
 * The one response-body framer every seal adapter uses: raw wire text when custody kept it (framed by its final-hop
 * `frame`), a pre-parsed-only record is lossy, else absent. `captureFlagged` is the capture layer's own cut flag; the
 * broker's `x-kovo-truncated` mark is folded in here, and both always dominate any framing rule.
 */
export function frameResponseWireBody(
  text: unknown,
  preParsed: unknown,
  frame: ResponseFrame,
  captureFlagged: boolean,
): WireBody {
  if (typeof text !== 'string')
    return preParsed === undefined || preParsed === null ? NO_CONTENT : LOSSY_BODY
  const wireBytes = Buffer.byteLength(text, 'utf8')
  // RFC 9110 15.2: a `1xx` (incl. `101 Switching Protocols`) is interim; the content that follows it (the final
  // response, or the upgraded stream's frames) is outside this record's custody, so it never reads as complete.
  const interim =
    Number.isInteger(frame.status) &&
    frame.status >= HTTP_FIRST_INTERIM_STATUS &&
    frame.status < HTTP_FIRST_FINAL_STATUS
  const captureTruncated =
    interim ||
    captureFlagged ||
    headerValues(frame.responseHeaders, BROKER_CUT_MARK_HEADER).length > 0
  const framing = bodyFramingOf(frame)
  if (framing === null) {
    const declaredBytes = declaredBodyBytes(frame.responseHeaders)
    return { kind: 'raw_wire', text, wireBytes, declaredBytes, captureTruncated }
  }
  const declared = declaredLength(frame.responseHeaders)
  return { kind: 'framed_no_content', framing, wireBytes, declared, captureTruncated }
}

type FramedNoContent = Extract<WireBody, { readonly kind: 'framed_no_content' }>

/** RFC 9110 8.6: `HEAD` / `304` may declare the selected representation's length; a `204` declares none or `0`. */
const declaredAdmitted = (body: FramedNoContent): boolean => {
  if (body.declared.kind === 'undeclared') return true
  if (body.declared.kind === 'malformed') return false
  return body.framing.kind !== 'framing_bodiless' || body.framing.rule !== 'status_204'
    ? true
    : body.declared.bytes === 0
}

function assessFramedNoContent(body: FramedNoContent): EnvelopeCompleteness {
  if (body.captureTruncated) return { kind: 'truncated', cause: 'capture_flagged' }
  if (!declaredAdmitted(body)) return { kind: 'truncated', cause: 'declared_length_mismatch' }
  if (body.wireBytes !== 0) return { kind: 'truncated', cause: 'bodiless_framing_violated' }
  const { framing } = body
  switch (framing.kind) {
    case 'framing_bodiless':
      return { kind: 'complete', wireBytes: 0 }
    case 'revalidated_304':
      return framing.issuer.kind === 'inherited'
        ? assessEnvelopeCompleteness(framing.issuer.body)
        : { kind: 'complete', wireBytes: 0 }
    default:
      return assertNever(framing)
  }
}

function assertNever(value: never): never {
  throw new TypeError(`unknown wire framing ${JSON.stringify(value)}`)
}

/** Whether `body` is provably the whole body the wire delivered (registered broker ceiling only). */
export function assessEnvelopeCompleteness(body: WireBody): EnvelopeCompleteness {
  if (body.kind === 'framed_no_content') return assessFramedNoContent(body)
  if (body.kind !== 'raw_wire') return { kind: body.kind }
  if (body.captureTruncated) return { kind: 'truncated', cause: 'capture_flagged' }
  if (body.declaredBytes !== null && body.declaredBytes !== body.wireBytes) {
    return { kind: 'truncated', cause: 'declared_length_mismatch' }
  }
  if (body.wireBytes >= ENVELOPE_CEILING_BYTES) {
    return { kind: 'truncated', cause: 'at_registered_ceiling' }
  }
  // A caller-built `SealInput` may carry any `wireBytes`: text that does not count them is not that wire body.
  if (Buffer.byteLength(body.text, 'utf8') !== body.wireBytes)
    return { kind: 'truncated', cause: 'text_length_mismatch' }
  return { kind: 'complete', wireBytes: body.wireBytes }
}

/** Content the capture never saw (a blind `304`, or a frame that broke its rule): always reads as cut. */
const UNOBSERVED_CONTENT: WireBody = Object.freeze({
  kind: 'raw_wire',
  text: '',
  wireBytes: 0,
  declaredBytes: null,
  captureTruncated: true,
})
/** The complete zero-byte content of a conforming bodiless frame. */
const EMPTY_CONTENT: WireBody = Object.freeze({
  kind: 'raw_wire',
  text: '',
  wireBytes: 0,
  declaredBytes: 0,
  captureTruncated: false,
})

/** A conforming `framing_bodiless` frame: RFC 9110 sends no content at all. */
const isConformingBodiless = (body: WireBody): boolean =>
  body.kind === 'framed_no_content' &&
  body.framing.kind === 'framing_bodiless' &&
  assessFramedNoContent(body).kind === 'complete'

/**
 * The content plane a body reader sees: a message body as is; a conforming bodiless frame is complete zero-byte
 * content; an inherited `304` reads its matched `200` body; a blind `304` or a frame that broke its rule is cut.
 */
export function contentBody(body: WireBody): WireBody {
  if (body.kind !== 'framed_no_content') return body
  if (isConformingBodiless(body)) return EMPTY_CONTENT
  const { framing } = body
  if (
    framing.kind === 'revalidated_304' &&
    framing.issuer.kind === 'inherited' &&
    assessFramedNoContent(body).kind === 'complete'
  )
    return framing.issuer.body
  return UNOBSERVED_CONTENT
}

/** One entity-tag under RFC 9110 8.8.3.2 weak comparison (`W/` dropped), or `null` when not a single quoted tag. */
const opaqueTag = (values: readonly string[]): string | null => {
  const [value] = values
  if (values.length !== 1 || value === undefined) return null
  const tag = value.startsWith('W/') ? value.slice(2) : value
  return tag.length >= 2 && tag.startsWith('"') && tag.endsWith('"') && !tag.includes(',')
    ? tag
    : null
}
/** Request headers that steer caches and conditions (RFC 9110 10.1.3, 13.1; RFC 9111 5.2, 5.4), never the content. */
const REVALIDATION_NEUTRAL: ReadonlySet<string> = new Set([
  'cache-control',
  'pragma',
  'referer',
  'if-none-match',
  'if-modified-since',
  'if-match',
  'if-unmodified-since',
  'if-range',
])
const single = (values: readonly string[]): string | null =>
  values.length === 1 && values[0] !== undefined && values[0] !== '' ? values[0] : null

/** The `304`'s validator matches the `200`'s, and any validator the `304` echoes is that same one. */
function validatorMatches(
  revalidated: SealInputCarriedExchange,
  issuer: SealInputCarriedExchange,
): boolean {
  const req = revalidated.wire.requestHeaders
  const [res304, res200] = [revalidated.wire.responseHeaders, issuer.wire.responseHeaders]
  if (headerValues(req, 'if-none-match').length > 0) {
    const etag = opaqueTag(headerValues(res200, 'etag'))
    const echoed = headerValues(res304, 'etag')
    return (
      etag !== null &&
      opaqueTag(headerValues(req, 'if-none-match')) === etag &&
      (echoed.length === 0 || opaqueTag(echoed) === etag)
    )
  }
  const lastModified = single(headerValues(res200, 'last-modified'))
  const echoed = headerValues(res304, 'last-modified')
  return (
    lastModified !== null &&
    single(headerValues(req, 'if-modified-since')) === lastModified &&
    (echoed.length === 0 || single(echoed) === lastModified)
  )
}

/**
 * Same credential jar: every value of every credential-bearing request header (the one shared `CREDENTIAL_HEADERS`
 * vocabulary: `cookie`, `authorization`, `proxy-authorization`, `x-api-key`, ...) plus every host-attested credential
 * header, in wire order. Any differing (or one-sided) credential header is a different jar: the `304` stays blind.
 */
function sameJar(a: SealInputCarriedExchange, b: SealInputCarriedExchange): boolean {
  const [linesA, linesB] = [a.wire.requestHeaders, b.wire.requestHeaders]
  if (linesA === null || linesB === null) return false
  const names = new Set(
    [...CREDENTIAL_HEADERS, ...a.request.attestedAuthHeaders, ...b.request.attestedAuthHeaders].map(
      n => n.trim().toLowerCase(),
    ),
  )
  return [...names].every(name => {
    const [va, vb] = [headerValues(linesA, name), headerValues(linesB, name)]
    return va.length === vb.length && va.every((v, i) => v === vb[i])
  })
}

/**
 * `a` and `b` ask for the same representation: equal non-credential request headers apart from the
 * {@link REVALIDATION_NEUTRAL} ones, and equal values of `accept-encoding` and of every header either reply names in `Vary`.
 */
export function sameSelection(a: SealInputCarriedExchange, b: SealInputCarriedExchange): boolean {
  const varied = new Set(
    [a, b].flatMap(e =>
      headerValues(e.wire.responseHeaders, 'vary').flatMap(v =>
        v.split(',').map(n => n.trim().toLowerCase()),
      ),
    ),
  )
  const plane = (e: SealInputCarriedExchange) => {
    const lines = (e.wire.requestHeaders ?? []).filter(([n]) => {
      const name = n.trim().toLowerCase()
      return varied.has(name) || !REVALIDATION_NEUTRAL.has(name)
    })
    const names = new Set(lines.map(([n]) => n.trim().toLowerCase()))
    // A repeated header is two readings: it compares equal to nothing.
    if (e.wire.requestHeaders === null || names.size !== lines.length) return null
    return {
      requestHeaders: Object.fromEntries(lines),
      attestedAuthHeaders: e.request.attestedAuthHeaders,
    }
  }
  const [pa, pb] = [plane(a), plane(b)]
  const values = (e: SealInputCarriedExchange, name: string): string =>
    JSON.stringify(headerValues(e.wire.requestHeaders, name))
  return (
    pa !== null &&
    pb !== null &&
    nonCredHeadersMatch(pa, pb) &&
    [...varied, 'accept-encoding'].every(name => values(a, name) === values(b, name))
  )
}

/** RFC 9110 status codes the framing rules name exactly (a 2xx / 3xx class fold would admit `206` / `303`). */
const HTTP_FIRST_INTERIM_STATUS = 100 // 15.2: 1xx Informational
const HTTP_FIRST_FINAL_STATUS = 200 // 15.2: every 1xx (incl. 101 Switching Protocols) is interim
const HTTP_OK = 200 // 15.3.1: the only status whose content a 304 can stand for here
const HTTP_NO_CONTENT = 204 // 15.3.5
export const HTTP_NOT_MODIFIED = 304 // 15.4.5

const isRevalidation = (body: WireBody): body is FramedNoContent =>
  body.kind === 'framed_no_content' && body.framing.kind === 'revalidated_304'

/**
 * Whether `candidate` may be the issuer of the `304` frame on `revalidated`: same epoch, origin and target, both `GET`,
 * same credential jar, and not itself a `304`. The seal picks the latest such candidate that surely completed first.
 */
export function isRevalidationCandidate(
  revalidated: SealInputCarriedExchange,
  candidate: SealInputCarriedExchange,
): boolean {
  const [x, e] = [revalidated, candidate]
  if (e.status === HTTP_NOT_MODIFIED) return false
  if (x.request.method !== 'GET' || e.request.method !== 'GET' || e.epoch.id !== x.epoch.id)
    return false
  return e.request.origin === x.request.origin && e.target === x.target && sameJar(x, e)
}

/**
 * The body a `304` frame (`body`, sealed on `revalidated`) seals with: `issuer` is the seal-selected latest candidate
 * that surely completed before the `304` was sent, with its own sealed body. It inherits only a complete `200` whose
 * validator the `304` matched; otherwise (and for every other body) `body` is returned unchanged, so it stays blind.
 * `Vary: *` is no bar: the origin itself answered this request with the `304` (RFC 9110 15.4.5), no cache chose it.
 */
export function revalidatedBody(
  body: WireBody,
  revalidated: SealInputCarriedExchange,
  issuer: { readonly exchange: SealInputCarriedExchange; readonly body: WireBody } | null,
): WireBody {
  if (!isRevalidation(body) || issuer === null) return body
  const { exchange, body: issued } = issuer
  if (!isRevalidationCandidate(revalidated, exchange) || exchange.status !== HTTP_OK) return body
  if (issued.kind !== 'raw_wire' || assessEnvelopeCompleteness(issued).kind !== 'complete')
    return body
  if (!validatorMatches(revalidated, exchange)) return body
  const inherited: RevalidatedIssuer = {
    kind: 'inherited',
    exchangeId: exchange.exchangeId,
    body: issued,
  }
  return { ...body, framing: { kind: 'revalidated_304', issuer: inherited } }
}

/** Freezes every container of a decoded JSON value (explicit stack: no native-stack depth bound). */
function deepFreeze(root: unknown): unknown {
  const stack: unknown[] = [root]
  while (stack.length > 0) {
    const node = stack.pop()
    if (typeof node !== 'object' || node === null || Object.isFrozen(node)) continue
    Object.freeze(node)
    for (const child of Object.values(node)) stack.push(child)
  }
  return root
}

/**
 * Decodes JSON from raw wire text only; a lossy, cut or absent body never yields `ok: true`, and a body repeating an
 * object key (two readings: first-wins / last-wins) fails closed as `json_duplicate_key`.
 */
export function decodeRawWireJson(framed: WireBody): DecodedValue<unknown> {
  // RFC 9110: a bodiless response carries no content, so nothing decodes (never `ok`, never a cut envelope).
  if (isConformingBodiless(framed))
    return { ok: false, source: 'raw_wire', reason: 'envelope_absent' }
  const body = contentBody(framed)
  if (body.kind === 'pre_parsed_lossy') {
    return { ok: false, source: 'pre_parsed_lossy', reason: 'pre_parsed_lossy' }
  }
  const envelope = assessEnvelopeCompleteness(body)
  if (envelope.kind === 'absent')
    return { ok: false, source: 'raw_wire', reason: 'envelope_absent' }
  if (body.kind !== 'raw_wire' || envelope.kind !== 'complete') {
    return { ok: false, source: 'raw_wire', reason: 'envelope_truncated' }
  }
  const wj = parseWireJsonText(body.text)
  switch (wj.kind) {
    case 'unique':
      // Every container is frozen, so a reader can never mutate attested JSON.
      return { ok: true, source: 'raw_wire', value: deepFreeze(wj.value) }
    case 'duplicate_key':
      return { ok: false, source: 'raw_wire', reason: 'json_duplicate_key' }
    case 'invalid_or_truncated':
      return { ok: false, source: 'raw_wire', reason: 'json_malformed' }
    default:
      return assertNeverWireJson(wj)
  }
}

function assertNeverWireJson(wj: never): never {
  throw new Error(`wire-completeness: unhandled wire JSON reading ${JSON.stringify(wj)}`)
}

/** One query part, `+` as space (`application/x-www-form-urlencoded`); `null` on a malformed escape (fail closed). */
export const decodeQueryPart = (raw: string): string | null => {
  try {
    return decodeURIComponent(raw.replaceAll('+', ' '))
  } catch (err) {
    if (err instanceof URIError) return null
    throw err
  }
}

/** Lossless ordered query parse: every decoded (key, value) pair in exact wire order, repeated keys kept. */
export type QueryPairsParse =
  | {
      readonly kind: 'parsed'
      readonly pairs: readonly (readonly [string, string])[]
      readonly secondQuestionMark: boolean
    }
  | { readonly kind: 'undecodable' }

/** Decoded query pairs of the request-target in wire order (never sorted, never folded). */
export function parseQueryPairs(target: string): QueryPairsParse {
  const at = target.indexOf('?')
  const pairs: (readonly [string, string])[] = []
  if (at < 0) return { kind: 'parsed', pairs, secondQuestionMark: false }
  const query = target.slice(at + 1)
  for (const segment of query.split('&')) {
    if (segment === '') continue
    const eq = segment.indexOf('=')
    const key = decodeQueryPart(eq < 0 ? segment : segment.slice(0, eq))
    const value = decodeQueryPart(eq < 0 ? '' : segment.slice(eq + 1))
    if (key === null || value === null) return { kind: 'undecodable' }
    pairs.push(Object.freeze([key, value] as const))
  }
  return { kind: 'parsed', pairs: Object.freeze(pairs), secondQuestionMark: query.includes('?') }
}

/** Lossless multi-map of the request-target query (decoded keys, so `%61` and `a` are the same key). */
export function parseQueryMultiMap(target: string): QueryParse {
  const parsed = parseQueryPairs(target)
  if (parsed.kind === 'undecodable') return parsed
  const multi = new Map<string, string[]>()
  for (const [key, value] of parsed.pairs) {
    const values = multi.get(key)
    if (values) values.push(value)
    else multi.set(key, [value])
  }
  return { kind: 'parsed', multi, secondQuestionMark: parsed.secondQuestionMark }
}

const matches = (candidate: unknown, needle: WireScalar): boolean => candidate === needle

/**
 * Unpruned walk of a decoded payload for `needle`: every array element, object key and value, with no depth or
 * width pruning. A string needle also matches an object key, so presence is the wider reading and absence the
 * stricter one. Once more nodes are queued than the registered ceiling it reports `ceiling`, never `exhausted`.
 */
export function walkPayload(root: unknown, needle: WireScalar): PayloadWalk {
  type Item = { readonly node: unknown; readonly path: readonly (string | number)[] }
  const stack: Item[] = [{ node: root, path: [] }]
  let queued = 1
  const enqueue = (node: unknown, path: readonly (string | number)[]): boolean => {
    queued += 1
    if (queued > WALK_CEILING_NODES) return false
    stack.push({ node, path })
    return true
  }
  for (let item = stack.pop(); item !== undefined; item = stack.pop()) {
    const { node, path } = item
    if (matches(node, needle)) return { kind: 'found', path }
    if (typeof node !== 'object' || node === null) continue
    // Only JSON containers enumerate losslessly; a Map/Set/class instance hides its entries, so never `exhausted`.
    const proto: unknown = Object.getPrototypeOf(node)
    if (!Array.isArray(node) && proto !== Object.prototype && proto !== null)
      return { kind: 'ceiling' }
    const children: readonly (readonly [string | number, unknown])[] = Array.isArray(node)
      ? node.map((child: unknown, index): readonly [number, unknown] => [index, child])
      : Object.entries(node)
    for (const [key, child] of children) {
      if (typeof key === 'string' && matches(key, needle))
        return { kind: 'found', path: [...path, key] }
      if (!enqueue(child, [...path, key])) return { kind: 'ceiling' }
    }
  }
  return { kind: 'exhausted' }
}

/** A structured (object, array or function) args bag that was never narrowed to a wire scalar. */
export function isUnnarrowedArgs(value: unknown): boolean {
  return value !== null && (typeof value === 'object' || typeof value === 'function')
}

/**
 * C60-S3B: a recorded request body, read losslessly. Raw wire text is authoritative whenever the host recorded it: its
 * JSON decodes only through the raw-wire `DecodedValue<T>` codec, and a pre-parsed `requestJson` beside it is never
 * read (a pre-parsed record can disagree with, or fold, what the wire carried). A body kept only pre-parsed is
 * `pre_parsed_lossy`: it is the sole record of that request, so it still reaches the codec, tagged as lossy.
 * R3-05 review: wire text that is not one JSON document (form, multipart, multi-frame WS, an empty carrier) keeps the
 * host's pre-parsed record as `undecodedRecord`; `requestWireJson` reads it only when the raw decode failed, so a
 * non-JSON wire never silently erases the grant / object-id facts that record carries (veto polarity).
 */
export type RequestWireBody =
  | {
      readonly kind: 'raw_wire'
      readonly text: string
      readonly decoded: DecodedValue<unknown>
      readonly undecodedRecord: unknown
    }
  | { readonly kind: 'pre_parsed_lossy'; readonly json: unknown }
  | { readonly kind: 'absent' }

/** Reads the request body of one recorded exchange: raw wire text first, never a `requestJson ?? requestBody` fold. */
export function readRequestWireBody(
  requestBody: string | null | undefined,
  requestJson: unknown,
): RequestWireBody {
  if (typeof requestBody === 'string') {
    const decoded = decodeRawWireJson({
      kind: 'raw_wire',
      text: requestBody,
      wireBytes: new TextEncoder().encode(requestBody).length,
      declaredBytes: null,
      captureTruncated: false,
    })
    return { kind: 'raw_wire', text: requestBody, decoded, undecodedRecord: requestJson }
  }
  if (requestJson !== undefined) return { kind: 'pre_parsed_lossy', json: requestJson }
  return { kind: 'absent' }
}

/** The body the protocol codec decodes: the raw wire text (the codec keeps `bodyText`), else the lossy record. */
export function codecRequestBody(body: RequestWireBody): unknown {
  switch (body.kind) {
    case 'raw_wire':
      return body.text
    case 'pre_parsed_lossy':
      return body.json
    case 'absent':
      return undefined
    default:
      return assertNever(body)
  }
}

/**
 * The request JSON a fact reads: the raw-wire decode when it decoded within `decodeCeilingChars` (the caller's kernel
 * wire-leaf codec ceiling), else the host's (lossy) pre-parsed record. Wire text past the ceiling stays undecoded, so a
 * leaf walk fails closed on it instead of proving a principal absent from a body the wire codec never reads whole.
 */
export function requestWireJson(body: RequestWireBody, decodeCeilingChars: number): unknown {
  switch (body.kind) {
    case 'raw_wire':
      return body.decoded.ok && body.text.length <= decodeCeilingChars
        ? body.decoded.value
        : body.undecodedRecord
    case 'pre_parsed_lossy':
      return body.json
    case 'absent':
      return undefined
    default:
      return assertNever(body)
  }
}
