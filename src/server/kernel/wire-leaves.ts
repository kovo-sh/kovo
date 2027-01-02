/**
 * Canonical protocol-agnostic wire-leaf codec (Council 23 Move 2; R3-05 confirmation kernel).
 *
 * `extractWireLeafSet()` flattens one HTTP message into deterministic scalar leaves with canonical paths: JSON
 * `json:$.a[0].b` / `json:$["odd key"]`, Next.js Flight rows `flight:<row>:$.a` (length-prefixed `T` rows `flight:<row>:$`),
 * form `form:<name>`, multipart text parts `multipart:<name>`, XML/SVG `xml:/root/child[/@attr]`, SSE `sse:<n>:$...` /
 * `sse:<n>:event` / `sse:<n>:id`, headers `hdr:<lower-name>`, `Set-Cookie` `cookie:<name>`. A missing / generic / wrong
 * `Content-Type` falls back to structural sniffing. Paths may repeat: consumers needing one value MUST fail closed.
 *
 * Invariants: pure, synchronous, zero I/O, no semantic vocabulary; XML (shared `tokenizeXml`) rejects DTD subsets and
 * unknown entities. Every recursion / size dimension has a physical ceiling that sets `truncated` (never a prefix
 * posing as the whole message), so absence claims MUST fail closed on it. The second half holds the Plane-1 witnessed-exchange views of the oracles.
 */
import { createHash } from 'node:crypto'
import { decodeProtocolRequest } from '../protocol/operation-ir.ts'
import { CREDENTIAL_HEADERS } from '../core/http/credential-headers.ts'
import { setCookieAttributes, setCookieEntries } from '../core/http/html-wire-codec.ts'
import { isReplaySafeReadMethod } from '../core/http/method-semantics.ts'
import { isHttp2xxStatus, isHttpAuthDeniedStatus } from '../core/http/next-flight.ts'
import {
  sealLiveEvidenceView,
  witnessedExchangeError,
  witnessedRequestCustody,
} from './evidence-view/seal.ts'
import { readBinaryUpload, type BinaryUploadReading } from './evidence-view/wire-body-custody.ts'
import type { AttestedExchangeRef } from '../../shared/brands.ts'
import type { EvidenceView, WirePlane } from './evidence-view/types.ts'
import {
  assertNever,
  decodeWireBody,
  MAX_WIRE_LEAVES,
  newSink,
  push,
  safeDecodeComponent,
  type Sink,
  stringLeaf,
  walkInto,
  type WireBodyDecode,
  type WireBodyFormat,
  type WireLeaf,
} from './wire-body-dispatch.ts'
import { htmlPrivateLeafVetoText } from './wire-html-leaves.ts'
import {
  normalizeWireOrigin,
  type WireHeadersLike,
  type WitnessedWireExchange,
} from './evidence-view/wire-leaf-primitives.ts'

export {
  MAX_WIRE_LEAVES,
  walkJsonLeaves,
  type JsonLeafWalk,
  type JsonLeafWalkOptions,
  type WireBodyFormat,
  type WireLeaf,
  type WireLeafFormat,
  type WireLeafKind,
} from './wire-body-dispatch.ts'
export { sealWitnessedWireExchange, witnessedExchangeError } from './evidence-view/seal.ts'
export {
  normalizeWireOrigin,
  type WireHeaderValue,
  type WireHeadersLike,
  type WitnessedWireExchange,
} from './evidence-view/wire-leaf-primitives.ts'

export interface WireLeafInput {
  readonly body?: string | null
  /** Overrides the `content-type` header when supplied. */
  readonly contentType?: string | null
  /** Header map emitted as `hdr:` / `cookie:` leaves. */
  readonly headers?: WireHeadersLike | null
  /** Pre-parsed JSON body; when defined it replaces body decoding. */
  readonly json?: unknown
}
interface WireLeafSetBase {
  readonly leaves: readonly WireLeaf[]
}
/**
 * One message's leaves, closed over the two facts an absence claim needs. `opaque`: no decoder read the body, so it has
 * no body leaves (header leaves stay). `cut` / `opaque_cut`: a physical ceiling was hit, the stream was cut or a repeated
 * key was folded, so callers MUST fail closed. `truncated` and `bodyFormat` are literal per arm, never free-floating.
 */
export type WireLeafExtraction =
  | (WireLeafSetBase & {
      readonly kind: 'complete'
      readonly truncated: false
      readonly bodyFormat: WireBodyFormat | 'none'
    })
  | (WireLeafSetBase & {
      readonly kind: 'opaque'
      readonly truncated: false
      readonly bodyFormat: 'opaque'
    })
  | (WireLeafSetBase & {
      readonly kind: 'cut'
      readonly truncated: true
      readonly bodyFormat: WireBodyFormat | 'none'
    })
  | (WireLeafSetBase & {
      readonly kind: 'opaque_cut'
      readonly truncated: true
      readonly bodyFormat: 'opaque'
    })

/** `set` with its remainder unseen: the same leaves and body format, never complete again. */
function cutLeafSet(set: WireLeafExtraction): WireLeafExtraction {
  switch (set.kind) {
    case 'complete':
      return { ...set, kind: 'cut', truncated: true }
    case 'opaque':
      return { ...set, kind: 'opaque_cut', truncated: true }
    case 'cut':
    case 'opaque_cut':
      return set
    default:
      return assertNever(set)
  }
}
/** The leaves of a body read whole by a decoder; `null` when it was cut or no decoder read it (fail closed). */
export function wholeWireLeaves(set: WireLeafExtraction): readonly WireLeaf[] | null {
  switch (set.kind) {
    case 'complete':
      return set.leaves
    case 'opaque':
    case 'cut':
    case 'opaque_cut':
      return null
    default:
      return assertNever(set)
  }
}

// kovo-cap: physical:WIRE_BODY_CHARS — never decode more than 1 MiB of body text (a clipped prefix is never decoded).
export const MAX_WIRE_BODY_CHARS = 1_048_576
// kovo-cap: physical:WIRE_HEADER_VALUES — values per header name before `truncated`.
const MAX_WIRE_HEADER_VALUES = 64

const HEADER_NAME_RE = /^[!#$%&'*+.^_`|~0-9a-z-]+$/
const DECIMAL_RE = /^-?(?:0|[1-9]\d*)(?:\.\d+)?$/

// --- Headers ---

/** Lower-cased header name -> values (multi-value arrays + case-variant duplicates merged in key order). */
export function wireHeaderValues(headers: WireHeadersLike | null | undefined): {
  values: Map<string, string[]>
  malformed: boolean
} {
  const values = new Map<string, string[]>()
  let malformed = false
  if (headers === null || headers === undefined) return { values, malformed }
  if (typeof headers !== 'object' || Array.isArray(headers)) return { values, malformed: true }
  const lower = (k: string): string => k.trim().toLowerCase()
  const names = Object.keys(headers).sort((a, b) =>
    lower(a) < lower(b) ? -1 : lower(a) > lower(b) ? 1 : a < b ? -1 : a > b ? 1 : 0,
  )
  for (const rawName of names) {
    const name = lower(rawName)
    if (!HEADER_NAME_RE.test(name)) {
      malformed = true
      continue
    }
    const raw = headers[rawName]
    const list =
      typeof raw === 'string'
        ? [raw]
        : Array.isArray(raw)
          ? raw
          : raw === null || raw === undefined
            ? []
            : null
    if (list === null) {
      malformed = true
      continue
    }
    const acc = values.get(name) ?? []
    for (const v of list) {
      if (typeof v !== 'string') {
        malformed = true
        continue
      }
      if (acc.length >= MAX_WIRE_HEADER_VALUES) {
        malformed = true
        break
      }
      acc.push(v)
    }
    values.set(name, acc)
  }
  return { values, malformed }
}

function headerLeaves(headers: WireHeadersLike | null | undefined, sink: Sink): void {
  const { values, malformed } = wireHeaderValues(headers)
  if (malformed) sink.truncated = true
  for (const [name, list] of values) {
    for (const v of list) {
      if (name !== 'set-cookie') {
        push(sink, stringLeaf(`hdr:${name}`, 'hdr', name, v.trim()))
        continue
      }
      // One shared folded-header grammar: a `\n` or `, token=` fold is its own cookie. A comma the wire cannot place
      // (more than one segment) or a nameless line leaves a reading unread: fail closed.
      const entries = setCookieEntries(v)
      if (entries.length === 0) sink.truncated = true
      for (const segments of entries) {
        const cookie = setCookieAttributes(segments.join(','))
        if (!cookie || segments.length > 1) sink.truncated = true
        if (cookie)
          push(sink, stringLeaf(`cookie:${cookie.name}`, 'cookie', cookie.name, cookie.value))
      }
    }
  }
}

// --- Public extraction API ---

/** Full extraction: one closed {@link WireLeafExtraction} arm, `cut` / `opaque_cut` when the message was not seen whole. */
export function extractWireLeafSet(input: WireLeafInput): WireLeafExtraction {
  const sink = newSink(MAX_WIRE_LEAVES)
  if (input === null || typeof input !== 'object')
    return { kind: 'cut', leaves: [], bodyFormat: 'none', truncated: true }
  headerLeaves(input.headers, sink)
  let decoded: WireBodyDecode | null = null
  if (input.json !== undefined) {
    walkInto(sink, input.json, 'json:', 'json')
    decoded = { kind: 'decoded', format: 'json' }
  } else if (typeof input.body === 'string' && input.body.trim()) {
    const body = input.body
    if (body.length > MAX_WIRE_BODY_CHARS)
      return { kind: 'opaque_cut', leaves: sink.leaves, bodyFormat: 'opaque', truncated: true }
    const ct =
      typeof input.contentType === 'string'
        ? input.contentType
        : (wireHeaderValues(input.headers).values.get('content-type')?.[0] ?? '')
    decoded = decodeWireBody(body, ct, sink)
  } else if (input.body !== undefined && input.body !== null && typeof input.body !== 'string') {
    sink.truncated = true
  }
  const { leaves } = sink
  const set: WireLeafExtraction =
    decoded?.kind === 'opaque'
      ? { kind: 'opaque', leaves, bodyFormat: 'opaque', truncated: false }
      : { kind: 'complete', leaves, bodyFormat: decoded?.format ?? 'none', truncated: false }
  return sink.truncated ? cutLeafSet(set) : set
}

/** Values of every leaf at an exact canonical path. */
export const wireLeafValuesAt = (leaves: readonly WireLeaf[], path: string): string[] =>
  leaves.filter(l => l.path === path).map(l => l.value)

/** Exact finite number at a path: one numeric / strict-decimal leaf, else `null` (fail closed). */
export function wireLeafNumberAt(leaves: readonly WireLeaf[], path: string): number | null {
  const hits = leaves.filter(l => l.path === path)
  if (hits.length !== 1) return null
  const leaf = hits[0]!
  const text = leaf.value.trim()
  if (leaf.kind === 'boolean' || (leaf.kind === 'string' && !DECIMAL_RE.test(text))) return null
  const n = Number(text)
  return Number.isFinite(n) && Math.abs(n) <= Number.MAX_SAFE_INTEGER ? n : null
}

/** sha256 hex of a trimmed leaf value (what a host browser witness records for a value read cross-origin). */
export const wireLeafValueDigest = (value: string): string =>
  createHash('sha256').update(value.trim(), 'utf8').digest('hex')

// --- Plane-1 witnessed exchange views (universal impact oracles) ---

const ANONYMOUS_PRINCIPAL = 'anonymous'
// kovo-cap: physical:PRIVATE_LEAF_MIN_CHARS — shorter values are too low-entropy to attribute to a victim.
const MIN_PRIVATE_LEAF_CHARS = 4

/** Same host, or one host is a dot-suffix subdomain of the other (same-site-ish). */
export function wireOriginsRelated(a: string, b: string): boolean {
  const ha = new URL(a).hostname,
    hb = new URL(b).hostname
  return ha === hb || ha.endsWith(`.${hb}`) || hb.endsWith(`.${ha}`)
}

export const isReadMethod = (m: string): boolean => isReplaySafeReadMethod(m)
/** No credential fingerprint, an anonymous principal, and no `CREDENTIAL_HEADERS` value (malformed headers fail closed). */
export const isAnonymousExchange = (ex: WitnessedWireExchange): boolean =>
  !cleanText(ex.credentialFingerprint) &&
  (cleanText(ex.principal) === '' || cleanText(ex.principal) === ANONYMOUS_PRINCIPAL) &&
  !wireHeaderValues(ex.requestHeaders).malformed &&
  [...CREDENTIAL_HEADERS].every(h => requestHeaderValues(ex, h).length === 0)
const cleanText = (v: unknown): string => (typeof v === 'string' ? v.trim() : '')

const WIRE_LEAF_EPOCH = Object.freeze({ id: 'kernel-wire-leaves' })
/** A one-exchange view: `null` when the seal refuses the exchange (fail closed). */
function sealOne(source: Parameters<typeof sealLiveEvidenceView>[0], id: unknown) {
  let view: EvidenceView
  try {
    view = sealLiveEvidenceView(source)
  } catch (err) {
    if (err instanceof TypeError) return null
    throw err
  }
  const ref = typeof id === 'string' ? view.ref(id) : null
  return ref === null || 'kind' in ref ? null : { view, ref }
}
/** Raw body wire text of one plane through the sealed view: `''` = none sent, `null` = the view cannot show it whole. */
function sealedText(sealed: ReturnType<typeof sealOne>, plane: WirePlane): string | null {
  return sealed === null ? null : sealedBodyText(sealed.view, sealed.ref, plane)
}
/**
 * Whole raw body wire text of `ref`'s `plane`: `''` = no body sent (`envelope_absent`), `null` = cut, pre-parsed only or
 * otherwise unobservable (never a false reading). The single source of every oracle's sealed-body read.
 */
export function sealedBodyText(
  view: EvidenceView,
  ref: AttestedExchangeRef,
  plane: WirePlane,
): string | null {
  const t = view.rawBodyText(ref, plane)
  return 'kind' in t ? (t.suffix === 'envelope_absent' ? '' : null) : view.read(t)
}
/** `raw` through `decodeURIComponent`, or `null` on a malformed / non-UTF-8 escape (its raw spelling is then the only reading). */
export function decodeComponentOrNull(raw: string): string | null {
  try {
    return decodeURIComponent(raw)
  } catch (err) {
    if (err instanceof URIError) return null
    throw err
  }
}
const REQUEST_ONLY = Object.freeze({
  origin: null,
  requestHeaders: null,
  responseHeaders: null,
  requestJson: undefined,
  responseBody: null,
  responseJson: undefined,
  exchangeId: 'wire-leaf-request',
  method: '',
  pathAndQuery: '',
  status: 0,
})
/**
 * Request body wire text (C60-FINAL-WIRE-LEAVES): only the seal reads `seq` / `requestBody`. A request-plane-only
 * `outcome_oracle_exchanges` record (like `header-contract.ts` `hostRecords`) admits every record the codec read before,
 * status-less ones included. `''` = no body sent, `null` = unsealable (bad `seq`) or a non-text body.
 */
const requestBodyText = (ex: WitnessedWireExchange): string | null =>
  sealedText(
    sealOne(
      {
        kind: 'outcome_oracle_exchanges',
        epoch: WIRE_LEAF_EPOCH,
        custody: 'legacy_host_window',
        exchanges: [{ ...ex, ...REQUEST_ONLY }],
      },
      REQUEST_ONLY.exchangeId,
    ),
    'request',
  )
/**
 * Response body wire text through the witnessed-exchange seal adapter: `''` = no body, `null` = not admitted (unsealed,
 * status-less) or not shown whole (capture / `Content-Length` cut, binary-only custody): absence claims fail closed.
 */
const responseBodyText = (ex: WitnessedWireExchange): string | null =>
  sealedText(
    sealOne(
      {
        kind: 'witnessed_exchanges',
        epoch: WIRE_LEAF_EPOCH,
        custody: 'legacy_host_window',
        exchanges: [ex],
      },
      ex.hostWitness?.signedExchangeId,
    ),
    'response',
  )

/** The broker-sealed binary archive upload `ex` sent (`none`: it sealed no request bytes). */
export const binaryUploadOf = (ex: WitnessedWireExchange): BinaryUploadReading =>
  readBinaryUpload(witnessedRequestCustody(ex), wireHeaderValues(ex.requestHeaders))

/** Digest of a request body the sealed view cannot show as text: a whole archive upload's parts, else the sentinel. */
function unshownBodyDigest(ex: WitnessedWireExchange): string {
  const upload = binaryUploadOf(ex)
  return upload.kind === 'archives' ? `binary_upload:${upload.partsDigest}` : 'body_unobservable'
}

/** Validates labelled exchanges; rejects reuse of one host record across roles. */
export function witnessedExchangesError(
  items: readonly (readonly [unknown, string])[],
): string | null {
  const seen = new Set<string>()
  for (const [ex, label] of items) {
    const err = witnessedExchangeError(ex, label)
    if (err) return err
    const id = (ex as WitnessedWireExchange).hostWitness.signedExchangeId
    if (seen.has(id)) return 'host_witness_reused_across_roles'
    seen.add(id)
  }
  return null
}

/** Method + origin + path + decoded operation key (+ body digest if non-read / multiplexed): two RPC ops on one URL never match. */
export function exchangeSurface(ex: WitnessedWireExchange): string {
  const headers = Object.fromEntries(
    [...wireHeaderValues(ex.requestHeaders).values].map(([k, v]) => [k, v.join(', ')]),
  )
  const sealedBody = requestBodyText(ex)
  // An unsealable body never folds into a readable surface: it decodes bodiless under a sentinel digest.
  const body = sealedBody ?? ''
  const op = decodeProtocolRequest({
    origin: ex.origin,
    method: ex.method,
    path: ex.path,
    headers,
    ...(body ? { body } : {}),
  })
  const digest =
    sealedBody === null
      ? unshownBodyDigest(ex)
      : !isReadMethod(ex.method) || op.transport !== 'rest'
        ? createHash('sha256').update(body, 'utf8').digest('hex')
        : ''
  return JSON.stringify([
    ex.method,
    normalizeWireOrigin(ex.origin),
    ex.path,
    op.operationKey,
    digest,
  ])
}
export const exchangePathname = (ex: WitnessedWireExchange): string => ex.path.split('?', 1)[0]!
/** QA-CF0E-A: the core wire status classes (this evidence-layer module never imports the fact-graph predicates). */
export const exchangeSucceeded = (ex: WitnessedWireExchange): boolean => isHttp2xxStatus(ex.status)

export const requestHeaderValues = (ex: WitnessedWireExchange, name: string): string[] =>
  (wireHeaderValues(ex.requestHeaders).values.get(name) ?? []).map(v => v.trim()).filter(Boolean)

/** Response leaves + the raw body text (`null` = the sealed view cannot show the body whole). */
function sealedResponse(ex: WitnessedWireExchange): {
  readonly set: WireLeafExtraction
  readonly body: string | null
} {
  const body = responseBodyText(ex)
  const set = extractWireLeafSet({ body, headers: ex.responseHeaders ?? null })
  // Header leaves stay (presence); an unshowable body marks the whole set truncated (absence fails closed).
  return { set: body === null ? cutLeafSet(set) : set, body }
}
/** Response leaves of a witnessed exchange, read through the EvidenceView seal. */
export const responseWireLeaves = (ex: WitnessedWireExchange): WireLeafExtraction =>
  sealedResponse(ex).set

/** Origin of the single `Location`, resolved like a browser; `null` if absent / repeated / non-http(s). */
export function exchangeLocationOrigin(ex: WitnessedWireExchange): string | null {
  const set = responseWireLeaves(ex),
    locs = wireLeafValuesAt(set.leaves, 'hdr:location')
  if (set.truncated || locs.length !== 1 || !locs[0]!.trim()) return null
  try {
    const u = new URL(locs[0]!.trim(), `${normalizeWireOrigin(ex.origin)}${ex.path}`)
    return u.protocol === 'http:' || u.protocol === 'https:' ? u.origin.toLowerCase() : null
  } catch {
    return null
  }
}

/** Decisive anon control: 2xx, 401 / 403, or 3xx to a same-site Location. A null / 404 / 429 / 5xx control proves nothing. */
export function anonControlInconclusive(anon: WitnessedWireExchange): boolean {
  if (exchangeSucceeded(anon) || isHttpAuthDeniedStatus(anon.status)) return false
  const loc =
    anon.status !== null && anon.status >= 300 && anon.status <= 399
      ? exchangeLocationOrigin(anon)
      : null
  return loc === null || !wireOriginsRelated(loc, normalizeWireOrigin(anon.origin)!)
}

const isBodyLeaf = (l: WireLeaf): boolean => l.format !== 'hdr' && l.format !== 'cookie'
const ECHO_COMPONENT_RE = /[/?&=;,]/
// @syntactic-regex: rfc RFC 3986 §2.1 pct-encoded — one ASCII byte, or neighbouring high bytes (UTF-8 characters)
const ESCAPE_RUN_RE = /%[0-7][0-9a-f]|(?:%[89a-f][0-9a-f])+/gi
// @syntactic-regex: wire-grammar ECMA-262 §B.2.1.2 unescape — one `%uXXXX` code unit
const UNICODE_UNIT_RE = /%u([0-9a-fA-F]{4})/g
/**
 * `s` as a server that keeps broken escapes reads it, and with `%uXXXX` units (IIS, JS `unescape`) decoded too. Same
 * readings as `partReadings` in `support/`, which this lower layer may not import. Echo vetoes only.
 */
const echoReadings = (s: string): string[] =>
  [s, s.replace(UNICODE_UNIT_RE, (_, h: string) => String.fromCharCode(parseInt(h, 16)))].map(t =>
    t.replace(ESCAPE_RUN_RE, run => safeDecodeComponent(run)),
  )
/** Path / header / body-leaf values raw + whole- and per-component percent / `+` decoded, plus the raw body; `null` when
 * the request decodes truncated (an echo is then unprovable). */
function requestEchoViews(ex: WitnessedWireExchange): string[] | null {
  const body = requestBodyText(ex)
  if (body === null) return null
  const set = extractWireLeafSet({ body, headers: ex.requestHeaders ?? null })
  if (set.truncated) return null
  const views = [body]
  for (const raw of [ex.path, ...set.leaves.map(l => l.value)])
    for (const t of [raw, ...raw.split(ECHO_COMPONENT_RE)])
      views.push(t, ...echoReadings(t), ...echoReadings(t.replaceAll('+', ' ')))
  return views
}

export interface PrivateWireLeafDiff {
  readonly reason: string | null
  readonly leaves: readonly WireLeaf[]
}

/** Victim-private body leaves of an authenticated read vs a decisive anonymous control on the same surface: path absent from the
 * control, value inside no decoded control leaf / raw body nor any request echo form, non-boolean, >= MIN_PRIVATE_LEAF_CHARS. */
export function privateWireLeaves(
  auth: WitnessedWireExchange,
  anon: WitnessedWireExchange,
): PrivateWireLeafDiff {
  if (anonControlInconclusive(anon)) return { reason: 'anon_control_inconclusive', leaves: [] }
  const { set: c, body: anonBody } = sealedResponse(anon)
  if (c.truncated || anonBody === null)
    return { reason: 'anonymous_control_leaves_truncated', leaves: [] }
  const echoViews = requestEchoViews(auth)
  if (echoViews === null) return { reason: 'request_leaves_truncated', leaves: [] }
  const echo = echoViews.join('\n')
  // Absence claims match the raw control body, every decoded control leaf and the control's private-leaf veto text (an
  // escaped / entity / percent / markup-split form never hides a public copy); auth-side presence tolerates truncation.
  const anonText = [
    anonBody,
    htmlPrivateLeafVetoText(anonBody),
    ...c.leaves.map(l => l.value),
  ].join('\n')
  const anonPaths = new Set(c.leaves.map(l => l.path))
  const out: WireLeaf[] = []
  for (const l of responseWireLeaves(auth).leaves) {
    const v = l.value.trim()
    if (!isBodyLeaf(l) || l.kind === 'boolean' || v.length < MIN_PRIVATE_LEAF_CHARS) continue
    if (anonPaths.has(l.path) || anonText.includes(v) || echo.includes(v)) continue
    out.push(l)
  }
  out.sort((x, y) =>
    x.path < y.path ? -1 : x.path > y.path ? 1 : x.value < y.value ? -1 : x.value > y.value ? 1 : 0,
  )
  return { reason: out.length ? null : 'no_private_leaf_beyond_anonymous_control', leaves: out }
}
