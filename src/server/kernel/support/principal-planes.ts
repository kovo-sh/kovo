/**
 * QA-9D39-A (R3-05 kernel lane): the ONE reader of every plane a principal chose on an exchange, shared by the veto-polarity
 * checks (owner-sent capability, the KU-3 public drop-box readback, the clean wire refusal, the tenancy baseline denial)
 * so a veto never reads one plane at a time and misses the next one a server reads.
 *  - request: the raw target (path + query), every header name / value, the whole raw body text (and its parsed JSON
 *    reading), every decoded argument key and value, and every multipart plane no decoded argument carries (part names
 *    and bodies the args do not hold, every part header value, preamble and epilogue);
 *  - response: the raw sealed wire text, never a last-wins folded record (a repeated JSON key has two readings).
 *
 * It is also the ONE sealed request reader (`sealedRequestOf`) and the ONE literal-token request reader
 * (`requestContainsLiteral`, `requestCarriesLiteral`); `tenancy-visibility-helpers.ts` only re-exports them.
 *
 * Fail closed: a request body the seal cannot read whole is `unsealed` (it may carry anything), and a response body kept
 * only pre-parsed, cut or unobservable is `unreadable`.
 *
 * Pure and synchronous: no I/O, clocks, randomness, or module-level mutable state.
 */
import { headerCI } from '../../core/http/header-read.ts'
import { parseWireJsonText, type WireJson } from '../../core/json/wire-json.ts'
import {
  decodeMultipartEnvelope,
  extractSelectorPlanes,
  type MultipartPart,
} from '../../protocol/operation-ir.ts'
import { sealFactCustodyView } from '../evidence-view/custody-view.ts'
import type { FactExchange } from '../fact-graph/types.ts'

/** The decoded operation arguments: every key and every scalar value (`null` on the plane: the decode failed). */
export interface DecodedArgPlanes {
  readonly keys: readonly string[]
  readonly values: readonly string[]
}

/** Every request byte the principal chose, or `unsealed` when the seal cannot read the body whole (fail closed). */
export type PrincipalRequestPlanes =
  | { readonly kind: 'unsealed' }
  | {
      readonly kind: 'sealed'
      /** The raw request target (path + query + fragment) as sent. */
      readonly target: string
      /** The raw path, before any `?` / `#`. */
      readonly path: string
      /** The raw query, without the leading `?` (`''`: none). */
      readonly query: string
      readonly headers: readonly (readonly [name: string, value: string])[]
      /** The whole raw body text (`''`: no body). */
      readonly bodyText: string
      /** The serialized parsed JSON reading of the body (`''`: none). */
      readonly bodyJson: string
      readonly decoded: DecodedArgPlanes | null
      /** Multipart planes no decoded argument carries (`[]`: not multipart; the raw body when not one framed envelope). */
      readonly framing: readonly string[]
      /** The body text the sender chose, without fixed MIME part-framing names ({@link senderBodyOf}); no other plane. */
      readonly senderBody: readonly string[]
    }

/**
 * The response as the seal shows it: the whole raw wire text and its lossless JSON reading, or `unreadable` because
 * the body is kept only as the host's pre-parsed record (`pre_parsed`: that record is its one reading) or is cut /
 * unobservable (`unobserved`: a truncated capture or an exchange the seal does not admit; it may hold anything).
 */
export type PrincipalResponsePlanes =
  | { readonly kind: 'unreadable'; readonly cause: 'pre_parsed' | 'unobserved' }
  | { readonly kind: 'whole'; readonly text: string; readonly json: WireJson | null }

export interface PrincipalPlanes {
  readonly request: PrincipalRequestPlanes
  readonly response: PrincipalResponsePlanes
}

const UNSEALED: PrincipalRequestPlanes = Object.freeze({ kind: 'unsealed' })
const UNOBSERVED: PrincipalResponsePlanes = Object.freeze({
  kind: 'unreadable',
  cause: 'unobserved',
})
const PRE_PARSED: PrincipalResponsePlanes = Object.freeze({
  kind: 'unreadable',
  cause: 'pre_parsed',
})

/**
 * The serialized parsed JSON reading of a request body (`''`: none or unserializable). Local, never the fact adapter's
 * `safeSerialize`: the builder reads {@link sealedResponseJsonReadings}, so this module stays below the builder.
 */
function serializedJson(json: unknown): string {
  if (typeof json === 'string') return json
  if (json === null || json === undefined) return ''
  try {
    return JSON.stringify(json)
  } catch {
    return ''
  }
}

/** Whether decoded arg `v` carries part body `body` verbatim (a REST form field decodes to its raw part body). */
const argCarries = (v: unknown, body: string): boolean =>
  v === body || (Array.isArray(v) && v.some(x => x === body))

/**
 * R3-05 P0 6d8a517d38b4 / 3eecb7ba2b, QA-9D39-A: the multipart planes of `f`'s body that no decoded argument carries. A
 * part is read by the args only when the decoded arg at its `Content-Disposition` field `name` holds its raw body (a REST
 * form field). A GraphQL multipart upload decodes to its operation variables only, and its codec copies the `null` upload
 * variable into the args: a file part whose name collides with that variable is still unread, so its name and (for a
 * `filename` part) its uploaded content stay principal-chosen framing values. Every part header value, the preamble and
 * the epilogue always are. A body that is not one framed envelope keeps its raw text whole (fail closed).
 */
function framingOf(f: FactExchange, text: string): string[] {
  const ct = headerCI(f.requestHeaders, 'content-type')
  if (!(ct.split(';', 1)[0] ?? '').trim().toLowerCase().startsWith('multipart/')) return []
  const env = decodeMultipartEnvelope(ct, text)
  if (env === null) return [text]
  const unread = (p: MultipartPart): string[] =>
    p.name !== null && Object.hasOwn(f.args, p.name) && argCarries(f.args[p.name], p.rawBody)
      ? []
      : [...(p.name === null ? [] : [p.name]), ...(p.filename === undefined ? [] : [p.rawBody])]
  return [env.preamble, ...env.parts.flatMap(p => [...p.headerValues, ...unread(p)]), env.epilogue]
}

/** The RFC 2045 / 7578 header names that frame a multipart part. */
// @syntactic-regex: rfc RFC 2045 §5 / §6, RFC 7578 §4.2 — MIME part-framing header field names
const MIME_FRAMING_NAMES: ReadonlySet<string> = new Set([
  'content-disposition',
  'content-type',
  'content-transfer-encoding',
])

/** `entry` without a well-formed MIME framing header name, its value kept; any other or malformed line stays verbatim. */
function withoutFramingName(entry: string): string {
  const colon = entry.indexOf(':')
  const rawName = entry.slice(0, Math.max(colon, 0))
  return rawName === rawName.trim() && MIME_FRAMING_NAMES.has(rawName.toLowerCase())
    ? entry.slice(colon + 1).trim()
    : entry
}

/**
 * pmr-9c9abd4a8814: `f`'s body text as its sender chose it. The header names every multipart part must spell
 * (`Content-Disposition`, `Content-Type`, `Content-Transfer-Encoding`) are RFC 2045 / 7578 grammar, never a value a
 * principal was handed, yet they are id-shaped and ordinary responses name them too (a CORS header list, an HTML
 * `http-equiv` meta tag). Only those names go: the boundary, preamble, epilogue, field names, every header value, every
 * other header line and every part body stay (header lines both raw and as the decoder reads them: it drops a parameter
 * with an empty key and unescapes the field name). A body not framed by its ONE declared `multipart/*` boundary stays raw and
 * whole (fail closed).
 */
function senderBodyOf(f: FactExchange, text: string): readonly string[] {
  const declared = Object.entries(f.requestHeaders).filter(
    ([k]) => k.trim().toLowerCase() === 'content-type',
  )
  const ct = declared.length === 1 ? declared[0]![1] : ''
  if (ct.includes('\r') || ct.includes('\n')) return [text]
  if (!(ct.split(';', 1)[0] ?? '').trim().toLowerCase().startsWith('multipart/')) return [text]
  const env = decodeMultipartEnvelope(ct, text)
  if (env === null || env.boundarySource !== 'header') return [text]
  const parts = env.parts.flatMap(p => [
    ...(p.name === null ? [] : [p.name]),
    ...[...p.rawHeaders.split('\n'), ...p.headerValues].map(withoutFramingName),
    p.rawBody,
  ])
  return [env.boundary, env.preamble, ...parts, env.epilogue]
}

function requestPlanes(f: FactExchange, text: string, json: unknown): PrincipalRequestPlanes {
  const target = f.pathAndQuery
  const beforeFragment = target.split('#', 1)[0] ?? ''
  const q = beforeFragment.indexOf('?')
  return Object.freeze({
    kind: 'sealed',
    target,
    path: target.split(/[?#]/, 1)[0] ?? '',
    query: q >= 0 ? beforeFragment.slice(q + 1) : '',
    headers: Object.entries(f.requestHeaders),
    bodyText: text,
    bodyJson: serializedJson(json),
    decoded: extractSelectorPlanes(f.args, f.decodeSucceeded),
    framing: framingOf(f, text),
    senderBody: senderBodyOf(f, text),
  })
}

/** A request as the sealed EvidenceView reads it: raw wire text (`null` = no body) and the builder's own decode of it. */
export interface SealedRequest {
  readonly text: string | null
  readonly json: unknown
}
const NO_REQUEST_BODY: SealedRequest = Object.freeze({ text: null, json: undefined })
type CustodyView = NonNullable<ReturnType<typeof sealFactCustodyView>>

/** The ONE sealed request-body reader: `null` when the seal cannot read the body whole (fail closed). */
function sealedRequestIn(view: CustodyView | null, f: FactExchange): SealedRequest | null {
  const body = view?.requestPayload(f)
  if (body?.kind === 'wire') return Object.freeze({ text: body.text, json: body.json })
  return body?.kind === 'none' ? NO_REQUEST_BODY : null
}
const requestPlanesIn = (view: CustodyView | null, f: FactExchange): PrincipalRequestPlanes => {
  const req = sealedRequestIn(view, f)
  return req === null ? UNSEALED : requestPlanes(f, req.text ?? '', req.json)
}

/** C60-S6B: `f`'s request body read through the sealed view, or `null` when the view cannot read it (a body kept only
 * pre-parsed, or an exchange the seal does not admit). Every caller folds `null` fail closed. */
export function sealedRequestOf(f: FactExchange): SealedRequest | null {
  return sealedRequestIn(sealFactCustodyView([f]), f)
}

/** Every plane principal `f` chose on its request and every byte served on its response (module doc). */
export function principalPlanesOf(f: FactExchange): PrincipalPlanes {
  const view = sealFactCustodyView([f])
  if (view === null) return Object.freeze({ request: UNSEALED, response: UNOBSERVED })
  return Object.freeze({ request: requestPlanesIn(view, f), response: responsePlanesIn(view, f) })
}

function responsePlanesIn(view: CustodyView | null, f: FactExchange): PrincipalResponsePlanes {
  const res = view?.responsePayload(f)
  if (res?.kind === 'wire') {
    const json = res.text.trim() === '' ? null : parseWireJsonText(res.text)
    return Object.freeze({ kind: 'whole', text: res.text, json })
  }
  if (res?.kind === 'none') return Object.freeze({ kind: 'whole', text: '', json: null })
  return res?.kind === 'lossy' ? PRE_PARSED : UNOBSERVED
}

/**
 * Every request plane text of a sealed request (target, header names and values, raw body, parsed body, decoded keys and
 * values, multipart framing); `null` when the request is unsealed (a reader must treat it as carrying anything).
 */
export function requestPlaneTexts(r: PrincipalRequestPlanes): readonly string[] | null {
  if (r.kind === 'unsealed') return null
  return [
    r.target,
    ...r.headers.flat(),
    r.bodyText,
    r.bodyJson,
    ...(r.decoded?.keys ?? []),
    ...(r.decoded?.values ?? []),
    ...r.framing,
  ]
}

/** Whether any request plane carries the literal `token` (an unsealed request may: fail closed). */
export function requestCarriesLiteral(r: PrincipalRequestPlanes, token: string): boolean {
  const texts = requestPlaneTexts(r)
  return texts === null || texts.some(s => s.includes(token))
}

/**
 * pmr-1f8aa17ad3d5: the ONE fact-level "request carries literal `token`" reader every kernel veto and attribution guard
 * calls (re-exported by `tenancy-visibility-helpers.ts`): {@link requestCarriesLiteral} over `f`'s request planes, so a
 * token a host decode alone shows (a percent-decoded query or form value, a decoded argument key) reads the same for
 * every caller. Reads the request side only (no response parse).
 */
export function requestContainsLiteral(f: FactExchange, token: string): boolean {
  return requestCarriesLiteral(requestPlanesIn(sealFactCustodyView([f]), f), token)
}

/** Every reading of a JSON response: the one value, or BOTH the first-wins and last-wins readings of a repeated key. */
function jsonReadings(json: WireJson | null): readonly unknown[] | 'cut' {
  if (json === null) return []
  switch (json.kind) {
    case 'unique':
      return [json.value]
    case 'duplicate_key':
      return [json.firstWins, json.lastWins]
    case 'invalid_or_truncated':
      return json.reason === 'malformed' ? [] : 'cut'
    default:
      return assertNeverJson(json)
  }
}
function assertNeverJson(v: never): never {
  throw new Error(`principal planes: unhandled wire JSON reading ${JSON.stringify(v)}`)
}

const surviving = (f: FactExchange, r: unknown): boolean => {
  if (!r || typeof r !== 'object') return false
  const o = r as { data?: unknown; result?: unknown }
  if (f.transport !== 'graphql') return o.result != null
  return !!o.data && typeof o.data === 'object' && Object.values(o.data).some(v => v != null)
}

/**
 * Whether a GraphQL / tRPC / JSON-RPC response serves a surviving `data` member (any non-null field) or `result`, in ANY
 * reading: the raw sealed text (both readings of a repeated key, so a later `"result": null` never hides a served one)
 * and the builder's folded record. `served`: some reading serves one; `cut`: the wire JSON text ends early, so it may
 * hold one (also a cut / unobservable body whose folded record holds none: pmr-566d9408f6a9); `none`: no reading does.
 */
export type StructuredResult = 'served' | 'cut' | 'none'
export function structuredResultOf(f: FactExchange, planes: PrincipalPlanes): StructuredResult {
  if (f.transport !== 'graphql' && f.transport !== 'trpc' && f.transport !== 'jsonrpc')
    return 'none'
  const sealed = readingsIn(f, planes.response)
  const readings = sealed.kind === 'cut' ? [f.responseJson] : sealed.readings
  if (readings.some(r => (Array.isArray(r) ? r : [r]).some(member => surviving(f, member))))
    return 'served'
  return sealed.kind === 'cut' ? 'cut' : 'none'
}

/**
 * c60-9ec9e66aef: every JSON reading of a response body, sealed so no last-wins fold hides one. `read`: the readings
 * of the raw sealed wire text (the one value, or BOTH the first-wins and last-wins readings of a repeated key) plus the
 * builder's folded record (the only reading of a body kept pre-parsed). `cut`: the wire JSON text ends early or overruns
 * the ceiling, or the body is cut / unobservable (pmr-566d9408f6a9: never its last-wins fold alone, which may hide a
 * repeated key's other reading), so it may hold anything; every caller folds it fail closed.
 */
export type SealedJsonReadings =
  | { readonly kind: 'read'; readonly readings: readonly unknown[] }
  | { readonly kind: 'cut' }
const CUT: SealedJsonReadings = Object.freeze({ kind: 'cut' })

function readingsIn(f: FactExchange, response: PrincipalResponsePlanes): SealedJsonReadings {
  const wire =
    response.kind === 'whole' ? jsonReadings(response.json) : unreadableReadings(response.cause)
  if (wire === 'cut') return CUT
  // c60-2ad13e4832: the builder leaves no fold (`undefined`) of a body it declines (a repeated key, a scalar, past its
  // ceiling); the sealed wire readings already hold every reading of those bytes, so an absent fold adds no reading. A
  // body with no wire reading (pre-parsed, malformed, empty) keeps the fold as its one reading.
  const fold = wire.length > 0 && f.responseJson === undefined ? [] : [f.responseJson]
  return Object.freeze({ kind: 'read', readings: Object.freeze([...wire, ...fold]) })
}

/** pmr-566d9408f6a9: a pre-parsed body's one reading is its record; a cut / unobservable body is never its fold alone. */
function unreadableReadings(cause: 'pre_parsed' | 'unobserved'): readonly unknown[] | 'cut' {
  switch (cause) {
    case 'pre_parsed':
      return []
    case 'unobserved':
      return 'cut'
    default:
      return assertNeverJson(cause)
  }
}

/**
 * The ONE sealed reader of `f`'s response JSON ({@link SealedJsonReadings}): a refusal / commit reading that must hold
 * on the wire holds only when it holds in EVERY reading (a repeated `data` key never folds a served root away).
 */
export function sealedResponseJsonReadings(f: FactExchange): SealedJsonReadings {
  return readingsIn(f, responsePlanesIn(sealFactCustodyView([f]), f))
}
