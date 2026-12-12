/**
 * C8-S1 (R3-05) — pure `TypedOutcome` ADT: the ONE authoritative fold from a raw recorded exchange to a typed
 * response outcome. Kernel oracles / receipts / floor recipes reason over outcome kinds through the predicates
 * below instead of raw HTTP status integers, ad-hoc status sets, or prose-regex reason heuristics.
 *
 *   ok{substantive} | unauthenticated | forbidden | not_found{gone} | refused{conflict|precondition|validation}
 *   | throttled | redirect{auth_sink|canonical|other} | error | ambiguous{informational|client|unknown}
 *
 * Trust boundary: {@link foldOutcome} ALWAYS re-folds from the raw wire fields of the exchange (status, response
 * headers/body/json and, for envelope decoding, the recorded request). It never reads a caller-supplied outcome tag
 * (e.g. a `FactExchange.semanticOutcome` or a decoded response handed in by the caller) — such fields are ignored.
 *
 * Every variant carries the raw wire `status` and a `source`: `wire` (status/headers alone decided the kind) or
 * `envelope` (a `2xx` whose protocol envelope — GraphQL `errors[]`, tRPC/JSON-RPC errors, REST error envelopes,
 * Server-Action auth denials — contradicts the wire status). Envelope refinement applies to `2xx` only, so wire
 * non-2xx kinds are never re-labelled.
 *
 * Defensive QA framing: outcomes are triage labels for control vs. variant differentials, never verdicts.
 * Pure, synchronous, zero I/O, zero clocks/randomness, zero module-level mutable state.
 */
import {
  decodeProtocolResponse,
  isUnauthenticatedDenialReason,
  type DecodedRequest,
  type ProtocolRequestInput,
} from '../../protocol/operation-ir.ts'
import type { DecodedValue } from '../evidence-view/types.ts'
import { decodeRawWireJson } from '../evidence-view/wire-completeness.ts'

/** Re-exported: the ONE structured unauthenticated-vs-forbidden denial-reason classifier lives in the protocol IR. */
export { isUnauthenticatedDenialReason }

export type RefusalKind = 'conflict' | 'precondition' | 'validation'
export type RedirectKind = 'auth_sink' | 'canonical' | 'other'
export type AmbiguousBand = 'informational' | 'client' | 'unknown'
export type OutcomeSource = 'wire' | 'envelope'

interface OutcomeBase {
  /** Integer wire status (`null` when absent / non-finite / fractional). Informational only — classify through the predicates. */
  readonly status: number | null
  readonly source: OutcomeSource
}

export type TypedOutcome =
  | (OutcomeBase & { readonly kind: 'ok'; readonly substantive: boolean })
  | (OutcomeBase & { readonly kind: 'unauthenticated' })
  | (OutcomeBase & { readonly kind: 'forbidden' })
  | (OutcomeBase & { readonly kind: 'not_found'; readonly gone: boolean })
  /** `wellFormed`: the request parsed but was refused on semantics/state (409/412/422), vs. a malformed request (400). */
  | (OutcomeBase & {
      readonly kind: 'refused'
      readonly refusal: RefusalKind
      readonly wellFormed: boolean
    })
  | (OutcomeBase & { readonly kind: 'throttled' })
  | (OutcomeBase & { readonly kind: 'redirect'; readonly redirect: RedirectKind })
  | (OutcomeBase & { readonly kind: 'error' })
  | (OutcomeBase & { readonly kind: 'ambiguous'; readonly band: AmbiguousBand })

export type TypedOutcomeKind = TypedOutcome['kind']

/**
 * Raw recorded exchange fields the fold reads. Structurally satisfied by a fact-graph `FactExchange`; extra fields
 * (including any pre-computed outcome tag) are ignored. Envelope decoding requires the recorded request `method`.
 */
export interface OutcomeExchange {
  readonly status: number | null | undefined
  readonly origin?: string | null | undefined
  readonly method?: string | null
  readonly pathAndQuery?: string | null
  readonly requestHeaders?: Readonly<Record<string, string>> | null | undefined
  readonly requestBody?: string | null | undefined
  readonly requestJson?: unknown
  readonly responseHeaders?: Readonly<Record<string, string>> | null | undefined
  readonly responseBody?: string | null | undefined
  readonly responseJson?: unknown
}

export interface FoldContext {
  /** `false` folds the wire status/headers only (no protocol-envelope refinement of `2xx`). Default `true`. */
  readonly envelope?: boolean
  /** Pre-decoded REQUEST (operation identity only — never an outcome) to skip re-decoding the request plane. */
  readonly decodedRequest?: DecodedRequest
}

const WIRE_ONLY: FoldContext = Object.freeze({ envelope: false })

/** Exact wire classes; every other status is banded by its hundreds digit. Status literals live ONLY in this module. */
type WireEntry =
  | { readonly kind: 'unauthenticated' }
  | { readonly kind: 'forbidden' }
  | { readonly kind: 'throttled' }
  | { readonly kind: 'not_found'; readonly gone: boolean }
  | { readonly kind: 'refused'; readonly refusal: RefusalKind; readonly wellFormed: boolean }
const WIRE_EXACT: ReadonlyMap<number, WireEntry> = new Map<number, WireEntry>([
  [400, { kind: 'refused', refusal: 'validation', wellFormed: false }],
  [401, { kind: 'unauthenticated' }],
  [403, { kind: 'forbidden' }],
  [404, { kind: 'not_found', gone: false }],
  [409, { kind: 'refused', refusal: 'conflict', wellFormed: true }],
  [410, { kind: 'not_found', gone: true }],
  [412, { kind: 'refused', refusal: 'precondition', wellFormed: true }],
  [422, { kind: 'refused', refusal: 'validation', wellFormed: true }],
  [429, { kind: 'throttled' }],
])

const REDIRECT_BASE = 'http://kernel.invalid'

/** Only an integer status is an HTTP status; absent / non-finite / fractional values fold fail-closed to `ambiguous`. */
const wireStatus = (status: number | null | undefined): number | null =>
  typeof status === 'number' && Number.isInteger(status) ? status : null

function headerValue(
  headers: Readonly<Record<string, string>> | null | undefined,
  name: string,
): string {
  if (!headers) return ''
  for (const [k, v] of Object.entries(headers))
    if (k.trim().toLowerCase() === name && typeof v === 'string') return v.trim()
  return ''
}

const normRedirectPath = (p: string): string => {
  const t = p.toLowerCase().replace(/\/+$/, '')
  return t.length > 0 ? t : '/'
}

/**
 * Classify a `3xx` by its `Location`: a login/SSO sink (decided by the ONE protocol-codec auth-redirect classifier,
 * never a second wordlist), a canonicalization of the same path, or anything else.
 */
function classifyRedirect(
  status: number,
  headers: Readonly<Record<string, string>> | null | undefined,
  requestPath: string | null,
): RedirectKind {
  const location = headerValue(headers, 'location')
  if (!location) return 'other'
  if (
    decodeProtocolResponse({ method: 'GET', path: '/' }, { status, headers: { location } })
      .outcome === 'denied'
  )
    return 'auth_sink'
  let target: URL
  try {
    target = new URL(location, REDIRECT_BASE)
  } catch {
    return 'other'
  }
  if (requestPath === null) return 'other'
  let source: URL
  try {
    source = new URL(requestPath, REDIRECT_BASE)
  } catch {
    return 'other'
  }
  return normRedirectPath(target.pathname) === normRedirectPath(source.pathname)
    ? 'canonical'
    : 'other'
}

function foldWire(status: number | null, ex: OutcomeExchange): TypedOutcome {
  if (status === null) return { kind: 'ambiguous', band: 'unknown', status, source: 'wire' }
  const exact = WIRE_EXACT.get(status)
  if (exact) return { ...exact, status, source: 'wire' }
  const band = Math.floor(status / 100)
  if (band === 2) return { kind: 'ok', substantive: false, status, source: 'wire' }
  if (band === 3) {
    const redirect = classifyRedirect(
      status,
      ex.responseHeaders,
      typeof ex.pathAndQuery === 'string' ? ex.pathAndQuery : null,
    )
    return { kind: 'redirect', redirect, status, source: 'wire' }
  }
  if (band === 5) return { kind: 'error', status, source: 'wire' }
  return {
    kind: 'ambiguous',
    band: band === 4 ? 'client' : band === 1 ? 'informational' : 'unknown',
    status,
    source: 'wire',
  }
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
      return assertNeverRequestWireBody(body)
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
      return assertNeverRequestWireBody(body)
  }
}

function assertNeverRequestWireBody(body: never): never {
  throw new Error(`typed-outcome: unhandled request wire body ${JSON.stringify(body)}`)
}

function toRequestInput(ex: OutcomeExchange): ProtocolRequestInput {
  return {
    ...(typeof ex.origin === 'string' ? { origin: ex.origin } : {}),
    method: ex.method ?? 'GET',
    path: typeof ex.pathAndQuery === 'string' && ex.pathAndQuery.length > 0 ? ex.pathAndQuery : '/',
    ...(ex.requestHeaders ? { headers: ex.requestHeaders } : {}),
    body: codecRequestBody(readRequestWireBody(ex.requestBody, ex.requestJson)),
  }
}

/**
 * Fold one raw recorded exchange into its {@link TypedOutcome}. Non-2xx statuses fold from the wire (plus the
 * `Location` header for `3xx`); a `2xx` with a recorded request is refined by re-decoding the protocol envelope
 * from the raw response body/json. Pure and total: never throws, never trusts a caller-supplied outcome.
 */
export function foldOutcome(ex: OutcomeExchange, ctx: FoldContext = {}): TypedOutcome {
  const status = wireStatus(ex.status)
  const wire = foldWire(status, ex)
  if (
    wire.kind !== 'ok' ||
    ctx.envelope === false ||
    (typeof ex.method !== 'string' && !ctx.decodedRequest)
  )
    return wire
  const decoded = decodeProtocolResponse(ctx.decodedRequest ?? toRequestInput(ex), {
    status: status!,
    ...(ex.responseHeaders ? { headers: ex.responseHeaders } : {}),
    ...(typeof ex.responseBody === 'string' ? { body: ex.responseBody } : {}),
    json: ex.responseJson,
  })
  switch (decoded.outcome) {
    case 'ok':
      return { kind: 'ok', substantive: decoded.hasSubstantiveData, status, source: 'wire' }
    case 'denied':
      return {
        kind: isUnauthenticatedDenialReason(decoded.denialReason) ? 'unauthenticated' : 'forbidden',
        status,
        source: 'envelope',
      }
    case 'not_found':
      return { kind: 'not_found', gone: false, status, source: 'envelope' }
    case 'invalid':
      return {
        kind: 'refused',
        refusal: 'validation',
        wellFormed: false,
        status,
        source: 'envelope',
      }
    default:
      return { kind: 'error', status, source: 'envelope' }
  }
}

/** Raw recorded step of a host / receipt transcript entry (structural: `{ origin, step: ImpactStep }`). */
export interface OutcomeTranscriptEntry {
  readonly origin?: string | null
  readonly step: {
    readonly status: number | null
    readonly method: string
    readonly pathAndQuery?: string
    readonly route?: string
    readonly requestHeaders?: Readonly<Record<string, string>> | null
    readonly requestJson?: unknown
    readonly requestBody?: string
    readonly responseHeaders?: Readonly<Record<string, string>> | null
    readonly body?: string
    readonly json?: unknown
  }
}

/** Re-fold a transcript entry's RAW wire fields (only the request decode may be reused via `decodedRequest`). */
export function foldTranscriptEntryOutcome(
  e: OutcomeTranscriptEntry,
  decodedRequest?: DecodedRequest,
): TypedOutcome {
  const st = e.step
  return foldOutcome(
    {
      status: st.status,
      origin: e.origin,
      method: st.method,
      pathAndQuery: st.pathAndQuery ?? st.route ?? '/',
      requestHeaders: st.requestHeaders,
      requestJson: st.requestJson,
      requestBody: st.requestBody,
      responseHeaders: st.responseHeaders,
      responseBody: typeof st.body === 'string' ? st.body : undefined,
      responseJson: st.json,
    },
    decodedRequest ? { decodedRequest } : {},
  )
}

/** Wire-only fold of a bare status (no headers, no envelope) — for status-only kernel call sites. */
export const foldStatus = (status: number | null | undefined): TypedOutcome =>
  foldOutcome({ status }, WIRE_ONLY)

// ---- Outcome predicates (the kernel's only status vocabulary) ----

/** Succeeding exchange (`2xx` on the wire, not contradicted by its envelope when envelope-folded). */
export const outcomeIsOk = (o: TypedOutcome): boolean => o.kind === 'ok'
/** Authentication / authorization denial (401 / 403, or a typed `2xx` envelope denial). */
export const outcomeIsAuthDenial = (o: TypedOutcome): boolean =>
  o.kind === 'unauthenticated' || o.kind === 'forbidden'
/** Not found, including `410 Gone`. */
export const outcomeIsNotFound = (o: TypedOutcome): boolean => o.kind === 'not_found'
/** Denied-control outcome: auth denial or a non-`gone` not-found (401 / 403 / 404). */
export const outcomeIsDeniedOrNotFound = (o: TypedOutcome): boolean =>
  outcomeIsAuthDenial(o) || (o.kind === 'not_found' && !o.gone)
/** Redirect of any kind (login bounce, canonicalization, other). */
export const outcomeIsRedirect = (o: TypedOutcome): boolean => o.kind === 'redirect'

/**
 * Post-Redirect-Get bounce of a write: a method-rewriting `302` / `303` that is NOT a login/SSO sink and whose
 * `Location` resolves on the exchange's own bare http(s) origin. `301` / `307` / `308`, a missing/unparseable
 * `Location`, a missing origin, or a cross-origin hop are never a PRG. Never proves the write persisted by itself.
 */
export function exchangeIsPostRedirectGet(ex: OutcomeExchange): boolean {
  const o = foldOutcome(ex)
  if (o.kind !== 'redirect' || o.redirect === 'auth_sink' || (o.status !== 302 && o.status !== 303))
    return false
  const location = headerValue(ex.responseHeaders, 'location')
  if (!location || typeof ex.origin !== 'string') return false
  let origin: URL, target: URL
  try {
    origin = new URL(ex.origin.trim())
    target = new URL(location, origin)
  } catch {
    return false
  }
  return (
    (origin.protocol === 'http:' || origin.protocol === 'https:') && target.origin === origin.origin
  )
}
/** A created-object `Location` resolved against the effective request URI (see {@link exchangeNamesCreatedLocation}). */
export interface CreatedLocation {
  /** Effective request URI (`origin` + `pathAndQuery`) the `Location` was resolved against. */
  readonly request: URL
  /** Resolved `Location` target; always on the request's own http(s) origin. */
  readonly target: URL
}

/**
 * Created-object `Location` of a write: a `201 Created` that folds `ok` (envelope-refined), or a `302` / `303` redirect,
 * carrying exactly ONE non-empty `Location` header (no commas, whitespace, control characters or backslashes) that is
 * not a login/SSO sink and resolves (RFC 3986, against the effective request URI — never the bare origin) onto the
 * exchange's own http(s) origin. Any other status, a missing / duplicated / multi-valued / unparseable `Location`, or
 * a cross-origin target -> `null`. Names a target only: never proves the object is new, server-minted, or persisted.
 */
export function exchangeNamesCreatedLocation(ex: OutcomeExchange): CreatedLocation | null {
  const o = foldOutcome(ex)
  if (
    o.status === 201
      ? o.kind !== 'ok'
      : o.kind !== 'redirect' || (o.status !== 302 && o.status !== 303)
  )
    return null
  const named = Object.entries(ex.responseHeaders ?? {}).filter(
    ([k]) => k.trim().toLowerCase() === 'location',
  )
  const raw = named.length === 1 ? named[0]![1] : null
  const location = typeof raw === 'string' ? raw.trim() : ''
  // `Location` is a single URI-reference: a comma means a folded / duplicated header list; inner whitespace, control
  // characters and backslashes are silently dropped / rewritten by the URL parser, so they never name a target.
  if (!location || /[,\s\\\u0000-\u001f\u007f]/.test(location)) return null
  // Same auth-sink classifier as a redirect's `Location`, applied to every status (a `201` naming a login page too).
  if (classifyRedirect(303, { location }, null) === 'auth_sink') return null
  if (
    typeof ex.origin !== 'string' ||
    typeof ex.pathAndQuery !== 'string' ||
    !ex.pathAndQuery.startsWith('/')
  )
    return null
  let origin: URL, request: URL, target: URL
  try {
    origin = new URL(ex.origin.trim())
    request = new URL(ex.pathAndQuery, origin)
    target = new URL(location, request)
  } catch {
    return null
  }
  return (origin.protocol === 'http:' || origin.protocol === 'https:') &&
    request.origin === origin.origin &&
    target.origin === origin.origin
    ? { request, target }
    : null
}
/** Any client-side rejection (the whole `4xx` band, typed or not). */
export const outcomeIsClientRejection = (o: TypedOutcome): boolean =>
  o.kind === 'unauthenticated' ||
  o.kind === 'forbidden' ||
  o.kind === 'not_found' ||
  o.kind === 'refused' ||
  o.kind === 'throttled' ||
  (o.kind === 'ambiguous' && o.band === 'client')
/**
 * Business-logic refusal control (single-use / limit enforcement): forbidden, conflict, well-formed validation
 * refusal, or throttling — never an anonymous 401, a not-found, a malformed-request 400, or a precondition miss.
 */
export const outcomeIsRefusalControl = (o: TypedOutcome): boolean =>
  o.kind === 'forbidden' ||
  o.kind === 'throttled' ||
  (o.kind === 'refused' &&
    (o.refusal === 'conflict' || (o.refusal === 'validation' && o.wellFormed)))
/** Malformed-request refusal (400): only a refusal control when the request body is identical to the transition. */
export const outcomeIsMalformedRefusal = (o: TypedOutcome): boolean =>
  o.kind === 'refused' && o.refusal === 'validation' && !o.wellFormed
/** Ablation-control denial: denied control or a well-formed state refusal (conflict / precondition / validation). */
export const outcomeIsAblationDenial = (o: TypedOutcome): boolean =>
  outcomeIsDeniedOrNotFound(o) || (o.kind === 'refused' && o.wellFormed)

/**
 * HTTP-status equivalent of a typed outcome for status-keyed consumers (hints, negative cache, control views):
 * an envelope-refined `2xx` reads as 401 / 403 / 404 / 400 / 500; every wire outcome returns its wire status.
 */
export function outcomeHttpStatus(o: TypedOutcome): number | null {
  if (o.source !== 'envelope') return o.status
  switch (o.kind) {
    case 'unauthenticated':
      return 401
    case 'forbidden':
      return 403
    case 'not_found':
      return 404
    case 'refused':
      return 400
    case 'error':
      return 500
    default:
      return o.status
  }
}
