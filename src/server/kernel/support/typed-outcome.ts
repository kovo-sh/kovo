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
 * Server-Action auth denials — contradicts the wire status). Envelope refinement applies to `2xx`, plus one narrow
 * non-2xx case: a REST `400` / `422` whose error body names a structured auth-denial code (the REST codec's exact
 * code-table read; prose, status hints and field items never) folds to `unauthenticated` / `forbidden`. Every other
 * wire non-2xx kind is never re-labelled.
 *
 * Defensive QA framing: outcomes are triage labels for control vs. variant differentials, never verdicts.
 * Pure, synchronous, zero I/O, zero clocks/randomness, zero module-level mutable state.
 */
import { OVERSIZED_OP_ID } from '../../protocol/operation-key-serializer.ts'
import {
  decodeProtocolRequest,
  decodeProtocolResponse,
  isUnauthenticatedDenialReason,
  restResponseServesRecord,
  type DecodedRequest,
  type ProtocolRequestInput,
  type ProtocolTransport,
} from '../../protocol/operation-ir.ts'
import type { AttestedExchangeRef } from '../../../shared/brands.ts'
import type { DecodedValue, EvidenceView, LiveSealSource } from '../evidence-view/types.ts'
import { decodeRawWireJson } from '../evidence-view/wire-completeness.ts'
import type { FactExchange } from '../fact-graph/types.ts'
import { sharesAttestedForgeryToken } from './forgery-plane-drift.ts'
import { credentialHeaderEntries, nonCredHeadersMatch } from './request-credentials.ts'
import {
  envelopeCarriesErrors,
  multiplexedEnvelopeHasPartialData,
} from './typed-outcome-control.ts'
import { headerCI } from '../../core/http/header-read.ts'
import { isCanonicalPathMove, normRedirectPath } from './canonical-path-redirect.ts'

/** Re-exported: the ONE structured unauthenticated-vs-forbidden denial-reason classifier lives in the protocol IR. */
export { isUnauthenticatedDenialReason }

export type RefusalKind = 'conflict' | 'precondition' | 'validation'
export type RedirectKind = 'auth_sink' | 'canonical' | 'other'
export type AmbiguousBand = 'informational' | 'client' | 'unknown'
export type OutcomeSource = 'wire' | 'envelope'
/** The refusal kind a served-record REST 2xx envelope decode read (veto polarity only; see `TypedOutcome` `error`). */
export type ServedRefusalVeto = 'none' | 'unauthenticated' | 'forbidden' | 'not_found'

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
  /**
   * `servedRefusal` (QA-5A51-A, VETO polarity only): the refusal a REST 2xx envelope decode read from an error member
   * beside a served record (`none` for every other error). It never credits a refusal; it only keeps a veto (e.g. the
   * session-boundary classifier) reading the refusal the fold no longer reports as its kind.
   */
  | (OutcomeBase & { readonly kind: 'error'; readonly servedRefusal: ServedRefusalVeto })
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

/**
 * Classify a `3xx` by its `Location`: a login/SSO sink (decided by the ONE protocol-codec auth-redirect classifier,
 * never a second wordlist), a canonicalization of the same path, or anything else.
 */
function classifyRedirect(
  status: number,
  headers: Readonly<Record<string, string>> | null | undefined,
  requestPath: string | null,
): RedirectKind {
  const location = headerCI(headers, 'location')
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
  if (band === 5) return { kind: 'error', servedRefusal: 'none', status, source: 'wire' }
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
 * from the raw response body/json, and a REST `400` / `422` by its structured auth-denial code only. Pure and total:
 * never throws, never trusts a caller-supplied outcome.
 */
export function foldOutcome(ex: OutcomeExchange, ctx: FoldContext = {}): TypedOutcome {
  const status = wireStatus(ex.status)
  const wire = foldWire(status, ex)
  const refusal = wire.kind === 'refused' && wire.refusal === 'validation'
  if (
    (wire.kind !== 'ok' && !refusal) ||
    ctx.envelope === false ||
    (typeof ex.method !== 'string' && !ctx.decodedRequest)
  )
    return wire
  const req = ctx.decodedRequest ?? decodeProtocolRequest(toRequestInput(ex))
  if (refusal && (req.transport !== 'rest' || req.opId === OVERSIZED_OP_ID)) return wire
  const res = {
    status: status!,
    ...(ex.responseHeaders ? { headers: ex.responseHeaders } : {}),
    ...(typeof ex.responseBody === 'string' ? { body: ex.responseBody } : {}),
    json: ex.responseJson,
  }
  const decoded = decodeProtocolResponse(req, res)
  // A REST 400 / 422 re-labels only as a typed auth denial; any other decode keeps the wire refusal.
  const typedDenial = decoded.outcome === 'denied'
  if (refusal && !typedDenial) return wire
  // QA-5A51-A: a served 2xx record beside a refusal error member is never a refusal kind; it keeps the refusal it
  // decoded as `servedRefusal` so every veto (a session boundary included) still reads it.
  if (
    (decoded.outcome === 'denied' || decoded.outcome === 'not_found') &&
    restResponseServesRecord(req, res)
  )
    return {
      kind: 'error',
      servedRefusal:
        decoded.outcome === 'not_found'
          ? 'not_found'
          : isUnauthenticatedDenialReason(decoded.denialReason)
            ? 'unauthenticated'
            : 'forbidden',
      status,
      source: 'envelope',
    }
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
      return { kind: 'error', servedRefusal: 'none', status, source: 'envelope' }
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

/** A transcript entry's RAW wire fields as one `OutcomeExchange`. */
const entryOutcomeExchange = ({ origin, step: st }: OutcomeTranscriptEntry): OutcomeExchange => ({
  status: st.status,
  origin,
  method: st.method,
  pathAndQuery: st.pathAndQuery ?? st.route ?? '/',
  requestHeaders: st.requestHeaders,
  requestJson: st.requestJson,
  requestBody: st.requestBody,
  responseHeaders: st.responseHeaders,
  responseBody: typeof st.body === 'string' ? st.body : undefined,
  responseJson: st.json,
})

/** Re-fold a transcript entry's RAW wire fields (only the request decode may be reused via `decodedRequest`). */
export const foldTranscriptEntryOutcome = (
  e: OutcomeTranscriptEntry,
  decodedRequest?: DecodedRequest,
): TypedOutcome => foldOutcome(entryOutcomeExchange(e), decodedRequest ? { decodedRequest } : {})

/** S1-RK1: {@link exchangeIsPostRedirectGet} over a transcript entry's raw wire fields. */
export const entryIsPostRedirectGet = (e: OutcomeTranscriptEntry): boolean =>
  exchangeIsPostRedirectGet(entryOutcomeExchange(e))

/** Wire-only fold of a bare status (no headers, no envelope) — for status-only kernel call sites. */
export const foldStatus = (status: number | null | undefined): TypedOutcome =>
  foldOutcome({ status }, WIRE_ONLY)

// ---- Outcome predicates (the kernel's only status vocabulary) ----

/** Succeeding exchange (`2xx` on the wire, not contradicted by its envelope when envelope-folded). */
export const outcomeIsOk = (o: TypedOutcome): boolean => o.kind === 'ok'
/** Authentication / authorization denial (401 / 403, or a typed `2xx` envelope denial). */
export const outcomeIsAuthDenial = (o: TypedOutcome): boolean =>
  o.kind === 'unauthenticated' || o.kind === 'forbidden'
/** `207 Multi-Status` (RFC 4918) and `208 Already Reported` (RFC 5842): 2xx whose outcomes live per item in the body. */
const HTTP_MULTI_STATUS: ReadonlySet<number | null> = new Set([207, 208])
/**
 * c60-aad491dbcf (Leak 7): THE kernel's one typed 2xx status reading. `whole_ok` attests the whole request;
 * `multi_status` is a per-item `207` / `208` whose items may each have succeeded or been refused; `not_ok` is the rest.
 * A caller never reads it as a bare boolean: it states its polarity through {@link statusReadingAdmits}.
 */
export type StatusReading = 'whole_ok' | 'multi_status' | 'not_ok'
const outcomeStatusReading = (o: TypedOutcome): StatusReading =>
  o.kind !== 'ok' ? 'not_ok' : HTTP_MULTI_STATUS.has(o.status) ? 'multi_status' : 'whole_ok'
/** Wire-only {@link StatusReading} of a bare status. */
export const statusReading = (status: number | null | undefined): StatusReading =>
  outcomeStatusReading(foldStatus(status))
/** `credit` admits only `whole_ok`; `veto` ("may have succeeded") also admits `multi_status`. */
export function statusReadingAdmits(r: StatusReading, polarity: OutcomePolarity): boolean {
  switch (r) {
    case 'whole_ok':
      return true
    case 'multi_status':
      return polarity === 'veto'
    case 'not_ok':
      return false
    default:
      throw new TypeError(`unhandled status reading: ${String(r satisfies never)}`)
  }
}
/** A bare status admits a succeeding exchange under `polarity` ({@link statusReadingAdmits}). */
export const statusAdmitsOk = (status: number | null | undefined, polarity: OutcomePolarity) =>
  statusReadingAdmits(statusReading(status), polarity)
/**
 * Audit 11 #3: a succeeding exchange whose 2xx attests the whole request: never a `207` / `208` multi-status, whose
 * success lives per item (any item may be the refusal a claim reads). c60-5f5dd12640: the credit-polarity reading; a
 * veto ("may have succeeded") reader keeps {@link outcomeIsOk}, which a multi-status still satisfies.
 */
export const outcomeIsWholeOk = (o: TypedOutcome): boolean =>
  statusReadingAdmits(outcomeStatusReading(o), 'credit')
/** Wire-only {@link outcomeIsWholeOk} of a bare status: whole-request 2xx credit, never a per-item `207` / `208`. */
export const isWholeOkStatus = (status: number | null | undefined): boolean =>
  statusAdmitsOk(status, 'credit')
/** Not found, including `410 Gone`. */
export const outcomeIsNotFound = (o: TypedOutcome): boolean => o.kind === 'not_found'
/** Denied-control outcome: auth denial or a non-`gone` not-found (401 / 403 / 404). */
export const outcomeIsDeniedOrNotFound = (o: TypedOutcome): boolean =>
  outcomeIsAuthDenial(o) || (o.kind === 'not_found' && !o.gone)
/** Redirect of any kind (login bounce, canonicalization, other). */
export const outcomeIsRedirect = (o: TypedOutcome): boolean => o.kind === 'redirect'

/** Origin + resolved `Location` of a same-origin, non-login-sink `302` / `303` (the PRG / canonical-move frame). */
function sameOriginBounce(
  ex: OutcomeExchange,
): { readonly origin: URL; readonly target: URL } | null {
  const o = foldOutcome(ex)
  if (o.kind !== 'redirect' || o.redirect === 'auth_sink' || (o.status !== 302 && o.status !== 303))
    return null
  const location = headerCI(ex.responseHeaders, 'location')
  if (!location || typeof ex.origin !== 'string') return null
  let origin: URL, target: URL
  try {
    origin = new URL(ex.origin.trim())
    target = new URL(location, origin)
  } catch {
    return null
  }
  return (origin.protocol === 'http:' || origin.protocol === 'https:') &&
    target.origin === origin.origin
    ? { origin, target }
    : null
}

/**
 * Post-Redirect-Get bounce of a write: a method-rewriting `302` / `303` that is NOT a login/SSO sink and whose
 * `Location` resolves on the exchange's own bare http(s) origin. `301` / `307` / `308`, a missing/unparseable
 * `Location`, a missing origin, a cross-origin hop, or a canonical-path move of the request target (P25-1
 * {@link isCanonicalPathMove}: a prepended locale / mount prefix, or a trailing-slash / case fold, query unchanged; the
 * server answered before routing, so the write never ran) are never a PRG. Never proves the write persisted by itself.
 */
export function exchangeIsPostRedirectGet(ex: OutcomeExchange): boolean {
  const b = sameOriginBounce(ex)
  return b !== null && !isCanonicalPathMove(ex.pathAndQuery, b.origin, b.target)
}
const hasCtrlOrWsOrBackslash = (s: string): boolean => {
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i)
    if (c <= 0x20 || c === 0x5c || c === 0x7f) return true
  }
  return false
}
/** Decoded, normalized redirect path; `null` on a malformed escape. */
const normDecodedRedirectPath = (p: string): string | null => {
  try {
    return normRedirectPath(decodeURIComponent(p))
  } catch {
    return null
  }
}
const isExplicitReturnRef = (v: string): boolean => {
  if (!v || hasCtrlOrWsOrBackslash(v)) return false
  if (v.startsWith('/')) return !v.startsWith('//')
  const lo = v.toLowerCase()
  return lo.startsWith('http://') || lo.startsWith('https://')
}
/**
 * Return-to redirect residue of `ex`: a `302` / `303` / `307` (never a same-path canonicalization, percent-decoded)
 * carrying exactly ONE non-empty `Location` (no commas, whitespace, control characters or backslashes, no userinfo)
 * that resolves, against the effective request URI on its http(s) origin, onto an http(s) target on ANOTHER path whose
 * `;`-free query has case-insensitively unique keys, exactly one non-empty key of which carries an explicit
 * absolute-path or http(s) value resolving to the exchange's own exact request URI (`GET /a?x=1` -> `302
 * /gate/?next=/a%3Fx%3D1`). Returns the resolved target with that return-to pair removed (path + query; the full `href`
 * off-origin), else `null`. The value resolves against the target that reads it, so an off-origin hop must name the
 * request absolutely. Names the redirect shape only, never a denial.
 */
export function returnToRedirectResidue(ex: OutcomeExchange): string | null {
  const o = foldOutcome(ex, WIRE_ONLY)
  if (o.kind !== 'redirect' || o.redirect === 'canonical') return null
  if (o.status !== 302 && o.status !== 303 && o.status !== 307) return null
  const named = Object.entries(ex.responseHeaders ?? {}).filter(
    ([k]) => k.trim().toLowerCase() === 'location',
  )
  const raw = named.length === 1 && typeof named[0]![1] === 'string' ? named[0]![1].trim() : ''
  if (!raw || hasCtrlOrWsOrBackslash(raw) || raw.includes(',')) return null
  if (typeof ex.origin !== 'string' || typeof ex.pathAndQuery !== 'string') return null
  if (!ex.pathAndQuery.startsWith('/') || ex.pathAndQuery.startsWith('//')) return null
  const origin = URL.parse(ex.origin.trim())
  const request = origin && URL.parse(ex.pathAndQuery, origin)
  const target = request && URL.parse(raw, request)
  if (!origin || !request || !target || request.hash !== '' || target.hash !== '') return null
  if (origin.protocol !== 'http:' && origin.protocol !== 'https:') return null
  if (request.origin !== origin.origin) return null
  if (target.protocol !== 'http:' && target.protocol !== 'https:') return null
  if ([origin, request, target].some(u => u.username !== '' || u.password !== '')) return null
  const targetPath = normDecodedRedirectPath(target.pathname)
  const requestPath = normDecodedRedirectPath(request.pathname)
  if (targetPath === null || requestPath === null || targetPath === requestPath) return null
  if (target.search.includes(';')) return null
  const pairs = [...target.searchParams]
  if (new Set(pairs.map(([k]) => k.toLowerCase())).size !== pairs.length) return null
  const back = pairs.filter(
    ([k, v]) => k !== '' && isExplicitReturnRef(v) && URL.parse(v, target)?.href === request.href,
  )
  if (back.length !== 1) return null
  target.searchParams.delete(back[0]![0])
  return target.origin === request.origin ? `${target.pathname}${target.search}` : target.href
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

// ---- C84-W1 (M3): the sealed outcome of one EvidenceView exchange, read under an explicit polarity ----

/** How a caller reads an outcome: `credit` needs the wire to prove it; `veto` stands unless the wire rules it out. */
export type OutcomePolarity = 'credit' | 'veto'
/** The outcome a caller asks {@link outcomeAdmits} about. */
export type OutcomeClaim = 'ok' | 'denied' | 'not_found' | 'refused' | 'redirect'
/**
 * What a sealed `ok` carries: substantive data, none, or data beside protocol-envelope errors (`partial`: a GraphQL
 * result with a non-empty `errors[]` next to `data`, a tRPC / JSON-RPC batch mixing `error` items with results, or
 * any `207 Multi-Status`).
 * A partial result never credits `ok`: the errored field may be exactly the one a claim reads.
 */
export type OkPayload = 'substantive' | 'empty' | 'partial'
/**
 * What a sealed denial rests on: the wire status (`401` / `403`), a redirect to a login / SSO sink, or a `2xx` body the
 * codec read a denial out of (`envelope`). The sealed fold sees only the folded kind, not whether the codec matched a
 * typed code or English message phrasing, so an `envelope` denial never credits; it always vetoes.
 */
export type DenialBasis = 'wire_status' | 'auth_redirect' | 'envelope'
/** Why the view cannot fold an exchange's outcome (every gap credits nothing and admits every veto). */
export type UnsealedOutcomeGap =
  | 'exchange_not_in_view'
  | 'envelope_incomplete'
  | 'operation_undecoded'
  | 'json_duplicate_key'
  | 'headers_unobserved'
  | 'header_repeated'

type OkOutcome = Extract<TypedOutcome, { readonly kind: 'ok' }>
type DenialOutcome = Extract<
  TypedOutcome,
  { readonly kind: 'unauthenticated' | 'forbidden' | 'redirect' }
>

/** One exchange's outcome folded only from what its sealing view decoded off the raw wire. */
export type SealedOutcome =
  | {
      readonly kind: 'ok'
      readonly ref: AttestedExchangeRef
      readonly outcome: OkOutcome
      readonly payload: OkPayload
    }
  | {
      readonly kind: 'denied'
      readonly ref: AttestedExchangeRef
      readonly outcome: DenialOutcome
      readonly basis: DenialBasis
    }
  | { readonly kind: 'other'; readonly ref: AttestedExchangeRef; readonly outcome: TypedOutcome }
  | {
      readonly kind: 'unsealed'
      readonly ref: AttestedExchangeRef | null
      readonly gap: UnsealedOutcomeGap
    }

/**
 * Response headers the protocol codecs and the redirect classifier read: `content-type` (Flight / media dispatch),
 * `location` (redirect + auth sink), `x-action-redirect` / `x-nextjs-action-not-found` (Server-Action classifier).
 * The sealed fold reads exactly these; a repeated one is unsealed (the codec would read one copy, the server another).
 */
const OUTCOME_RESPONSE_HEADERS = [
  'content-type',
  'location',
  'x-action-redirect',
  'x-nextjs-action-not-found',
] as const

/** An exchange whose outcome the view cannot fold (`ref` = `null`: the exchange is not in the view at all). */
const unsealedOutcome = (ref: AttestedExchangeRef | null, gap: UnsealedOutcomeGap): SealedOutcome =>
  Object.freeze({ kind: 'unsealed', ref, gap })

function sealedResponseHeaders(
  view: EvidenceView,
  ref: AttestedExchangeRef,
): Readonly<Record<string, string>> | UnsealedOutcomeGap {
  const out = Object.create(null) as Record<string, string>
  for (const name of OUTCOME_RESPONSE_HEADERS) {
    const values = view.wireHeaders(ref, 'response', name)
    if ('kind' in values) return 'headers_unobserved'
    if (values.length > 1) return 'header_repeated'
    if (values.length === 1) out[name] = view.read(values[0]!)
  }
  return out
}

const denialBasisOf = (o: DenialOutcome): DenialBasis =>
  o.kind === 'redirect' ? 'auth_redirect' : o.source === 'wire' ? 'wire_status' : 'envelope'

function sealedOf(
  ref: AttestedExchangeRef,
  o: TypedOutcome,
  transport: ProtocolTransport | null,
  json: unknown,
): SealedOutcome {
  switch (o.kind) {
    case 'ok': {
      const partial = transport !== null && envelopeCarriesErrors(transport, json)
      // Audit 11 #3: a `207 Multi-Status` (RFC 4918) answers per item; its 2xx never attests any one item's success.
      const payload: OkPayload = !outcomeIsWholeOk(o)
        ? 'partial'
        : !o.substantive
          ? 'empty'
          : partial
            ? 'partial'
            : 'substantive'
      return Object.freeze({ kind: 'ok', ref, outcome: o, payload })
    }
    case 'unauthenticated':
    case 'forbidden':
      return Object.freeze({ kind: 'denied', ref, outcome: o, basis: denialBasisOf(o) })
    case 'redirect':
      return o.redirect === 'auth_sink'
        ? Object.freeze({ kind: 'denied', ref, outcome: o, basis: denialBasisOf(o) })
        : Object.freeze({ kind: 'other', ref, outcome: o })
    default:
      return Object.freeze({ kind: 'other', ref, outcome: o })
  }
}

/**
 * C84-W1 (M3, seam E2): fold one sealed exchange through {@link foldOutcome}'s codec path, reading only what
 * `view` decoded from the raw wire: the status, the {@link OUTCOME_RESPONSE_HEADERS}, the complete response body and
 * its raw-wire JSON, and the request operation decoded from raw custody. A `2xx` (or REST `400` / `422`) whose
 * envelope or operation the view cannot read in full is `unsealed`, never a guessed `ok`. A redirect never reads as
 * `canonical` here: the raw request path is not a view read, so a non-sink `3xx` is `other`.
 */
export function foldSealedOutcome(view: EvidenceView, ref: AttestedExchangeRef): SealedOutcome {
  const status = wireStatus(view.read(view.status(ref)))
  const statusOnly = foldWire(status, { status })
  const needsEnvelope =
    statusOnly.kind === 'ok' ||
    (statusOnly.kind === 'refused' && statusOnly.refusal === 'validation')
  if (statusOnly.kind !== 'redirect' && !needsEnvelope)
    return sealedOf(ref, statusOnly, null, undefined)
  const headers = sealedResponseHeaders(view, ref)
  if (typeof headers === 'string') return unsealedOutcome(ref, headers)
  if (!needsEnvelope)
    return sealedOf(ref, foldWire(status, { status, responseHeaders: headers }), null, undefined)
  const op = view.decodedOperation(ref)
  if (!op.ok) return unsealedOutcome(ref, 'operation_undecoded')
  const envelope = view.envelope(ref)
  let body: string | undefined
  let json: unknown
  if (envelope.kind === 'complete') {
    const text = view.rawBodyText(ref, 'response')
    if ('kind' in text) return unsealedOutcome(ref, 'envelope_incomplete')
    const walked = view.walkPayload(ref, 'response', '')
    if (walked.kind === 'unwalked' && walked.fact.kind === 'contradicted')
      return unsealedOutcome(ref, 'json_duplicate_key')
    const decodedJson = view.responseJson(ref)
    body = view.read(text)
    json = 'kind' in decodedJson ? undefined : view.read(decodedJson)
  } else if (envelope.kind !== 'absent') return unsealedOutcome(ref, 'envelope_incomplete')
  const outcome = foldTranscriptEntryOutcome(
    {
      step: {
        status,
        method: op.value.key.method,
        responseHeaders: headers,
        ...(body === undefined ? {} : { body }),
        json,
      },
    },
    op.value,
  )
  return sealedOf(ref, outcome, op.value.transport, json)
}

/**
 * Whether `o` admits `claim` under `polarity`. `credit` holds only on a sealed, exact wire reading: a substantive `ok`,
 * a wire-status or auth-redirect denial, a wire non-gone not-found, a wire well-formed refusal, or a redirect; an
 * `envelope` non-`ok` reading never credits. `veto` holds unless the sealed wire rules the claim out: an unsealed
 * exchange, an `ambiguous` or `error` outcome admits every veto; a non-sink redirect or any `envelope` reading admits
 * `ok` (a PRG write may have committed; a body-read denial may sit on served data);
 * a partial `ok` admits `denied` (a field-level denial may sit beside the surviving data).
 */
export function outcomeAdmits(
  o: SealedOutcome,
  claim: OutcomeClaim,
  polarity: OutcomePolarity,
): boolean {
  if (o.kind === 'unsealed') return polarity === 'veto'
  const t = o.outcome
  const veto = polarity === 'veto'
  if (veto && (t.kind === 'ambiguous' || t.kind === 'error')) return true
  switch (claim) {
    case 'ok':
      if (o.kind === 'ok') return veto || o.payload === 'substantive'
      // R3-05: an `envelope` reading is a body guess the fold cannot type, so it never rules a served `ok` out.
      return (
        veto && ((t.kind === 'redirect' && t.redirect !== 'auth_sink') || t.source === 'envelope')
      )
    case 'denied':
      if (o.kind === 'denied') return veto || o.basis !== 'envelope'
      return veto && o.kind === 'ok' && o.payload === 'partial'
    case 'not_found':
      return t.kind === 'not_found' && (veto || (!t.gone && t.source === 'wire'))
    case 'refused':
      // R3-05: a malformed-request 400 (`!wellFormed`) never credits a state/business-logic refusal; it still vetoes.
      return t.kind === 'refused' && (veto || (t.wellFormed && t.source === 'wire'))
    case 'redirect':
      return t.kind === 'redirect'
    default:
      return assertNeverClaim(claim)
  }
}

function assertNeverClaim(claim: never): never {
  throw new Error(`typed-outcome: unhandled outcome claim ${JSON.stringify(claim)}`)
}

// ---- C84-W1 (M3, seam E3): sealed fact projection, bound-denial control premise, partial-data veto ----

/**
 * The k1 live sealer (`sealLiveEvidenceView`), passed in by the k3 caller. `evidence-view/seal.ts` folds through this
 * module, so a value import of the seal here would close a runtime cycle.
 */
export type LiveEvidenceSealer = (source: LiveSealSource) => EvidenceView

/** One sealed exchange: its view ref plus the fact the seal admitted under that ref (minted only by a projection). */
export interface CustodyArm {
  readonly ref: AttestedExchangeRef
  readonly fact: FactExchange
}

/**
 * A sealed projection of fact exchanges (`legacy_host_window` custody, one epoch). Its view-minted arms pair a sealed
 * ref with the exact fact the seal admitted, so a primitive reading both the view (outcome, planes) and the fact's
 * header plane can never pair a ref with another record.
 */
export interface FactEvidenceProjection {
  readonly view: EvidenceView
  /** Every projected fact in input order (a seal-refused one included: `arm()` returns `null` for it, never absent). */
  readonly facts: readonly FactExchange[]
  /** The sealed arm of one projected fact (`null`: not one of the projected facts, or the seal did not admit it). */
  readonly arm: (fact: FactExchange) => CustodyArm | null
  /** Identity test: this projection minted `arm` (a spread clone or a hand-built arm is foreign). */
  readonly owns: (arm: CustodyArm) => boolean
}

const PROJECTION_EPOCH = Object.freeze({ id: 'fact-transcript' })

/** Seals `exchanges` (`null` when an empty, duplicate or unsequenced exchange id makes the seal refuse: fail closed). */
export function projectFactEvidence(
  exchanges: readonly FactExchange[],
  seal: LiveEvidenceSealer,
): FactEvidenceProjection | null {
  let view: EvidenceView
  try {
    view = seal({
      kind: 'fact_exchanges',
      epoch: PROJECTION_EPOCH,
      custody: 'legacy_host_window',
      exchanges,
    })
  } catch (err) {
    if (err instanceof TypeError) return null
    throw err
  }
  const members = new Set(exchanges)
  const minted = new WeakSet<CustodyArm>()
  const arms = new Map<FactExchange, CustodyArm | null>()
  const arm = (fact: FactExchange): CustodyArm | null => {
    if (!members.has(fact)) return null
    const known = arms.get(fact)
    if (known !== undefined) return known
    const ref = view.ref(fact.exchangeId)
    const out: CustodyArm | null = 'kind' in ref ? null : Object.freeze({ ref, fact })
    if (out !== null) minted.add(out)
    arms.set(fact, out)
    return out
  }
  const facts = Object.freeze([...exchanges])
  return Object.freeze({ view, facts, arm, owns: (a: CustodyArm) => minted.has(a) })
}

/** Why a control is not a bound denial. */
export type DenialPremiseGap =
  | 'not_denied'
  | 'header_plane_drift'
  | 'request_drift'
  | 'forgery_plane_drift'
  | 'principal_unchanged'
  | 'edge_challenge_not_authz'
  | 'login_wall_only'
  | 'gone'
  | 'unsealed'

/** A sealed control outcome that credits a denial (an authorization denial or a non-gone not-found). */
type DeniedControlOutcome = Extract<SealedOutcome, { readonly kind: 'denied' | 'other' }>

export type DenialPremise =
  | {
      readonly kind: 'bound_denial'
      readonly control: CustodyArm
      readonly outcome: DeniedControlOutcome
    }
  | { readonly kind: 'no_premise'; readonly gap: DenialPremiseGap }

const noPremise = (gap: DenialPremiseGap): DenialPremise =>
  Object.freeze({ kind: 'no_premise', gap })

/** Response media type (parameters dropped, lowercased); `null` when unobserved or the header repeats. */
export function responseMediaType(p: FactEvidenceProjection, arm: CustodyArm): string | null {
  const values = p.view.wireHeaders(arm.ref, 'response', 'content-type')
  if ('kind' in values || values.length > 1) return null
  if (values.length === 0) return ''
  return (p.view.read(values[0]!).split(';', 1)[0] ?? '').trim().toLowerCase()
}

/** Raw request body (`null`: no body on the wire; `undefined`: lossy or unobserved, never equal to anything). */
function requestBodyOf(p: FactEvidenceProjection, arm: CustodyArm): string | null | undefined {
  const raw = p.view.rawBodyText(arm.ref, 'request')
  if (!('kind' in raw)) return p.view.read(raw)
  return raw.suffix === 'envelope_absent' ? null : undefined
}

/**
 * Gap 2A W1 (Move 5): how the probe a control contrasts was accepted. Every caller is `served_2xx_only` (the probe's own
 * served response is the media-type reference) except the small-domain causal stage, the sole minter of
 * `effect_witnessed_prg_mutation` (`causal/neg-control.ts` `mintPrgAcceptance`, after the value layer witnessed the
 * effect): a bodyless `302` / `303` PRG probe whose media type is the one sealed follow-up `GET` of its `Location`.
 */
export type ProbeAcceptanceMode =
  | { readonly kind: 'served_2xx_only' }
  | { readonly kind: 'effect_witnessed_prg_mutation'; readonly followUpGet: CustodyArm }

export const SERVED_2XX_ONLY: ProbeAcceptanceMode = Object.freeze({ kind: 'served_2xx_only' })

/** The arm's sealed wire status is `204` and its sealed response body is empty or absent. */
export function isBodyless204(p: FactEvidenceProjection, arm: CustodyArm): boolean {
  if (!p.owns(arm) || p.view.read(p.view.status(arm.ref)) !== 204) return false
  const body = p.view.rawBodyText(arm.ref, 'response')
  return 'kind' in body ? body.suffix === 'envelope_absent' : p.view.read(body) === ''
}

/** S1-RK5: a sealed non-empty, whole-`2xx` arm other than the probe (a media-type reference candidate for a `204`). */
function served2xxReference(p: FactEvidenceProjection, r: CustodyArm, probe: CustodyArm): boolean {
  if (!p.owns(r) || r.ref === probe.ref || foldSealedOutcome(p.view, r.ref).kind !== 'ok')
    return false
  const body = p.view.rawBodyText(r.ref, 'response')
  return !('kind' in body) && p.view.read(body) !== ''
}

/** S1-RK5: a {@link served2xxReference} on the probe's own origin, operation and object. */
const sameOperation2xx = (p: FactEvidenceProjection, r: CustodyArm, probe: CustodyArm): boolean =>
  served2xxReference(p, r, probe) &&
  !(
    'kind' in
    p.view.bind(r.ref, probe.ref, ['origin', 'object', 'operation'] as const, { baseline: null })
  )

const isRestArm = (p: FactEvidenceProjection, a: CustodyArm): boolean => {
  const op = p.view.decodedOperation(a.ref)
  return op.ok && op.value.transport === 'rest'
}

/**
 * S1-RK5: the one media type a bodyless `204`'s sealed references state: every same-operation {@link served2xxReference}
 * the projection holds, plus the caller's `sameTarget` arms (each one bound to the probe's exact REST target by the
 * caller's binding layer, under any method: a `DELETE` answered `204` states its resource's media type only on its
 * `GET` / `POST`). A non-REST probe or arm never reads a `sameTarget` arm: its target names an endpoint, not an object.
 * A reference with no `Content-Type` states none and is skipped; no stating reference: `''` (a typed denial never
 * matches it); references that disagree, or a repeated / unobserved header: `null` (fail closed).
 */
function bodyless204MediaType(
  p: FactEvidenceProjection,
  probe: CustodyArm,
  sameTarget: readonly CustodyArm[],
): string | null {
  const ops = p.facts.flatMap(f => p.arm(f) ?? []).filter(r => sameOperation2xx(p, r, probe))
  const rest = isRestArm(p, probe)
  const targets = sameTarget.filter(r => rest && isRestArm(p, r) && served2xxReference(p, r, probe))
  const refs = new Set([...ops, ...targets])
  const ms = new Set([...refs].map(r => responseMediaType(p, r)).filter(m => m !== ''))
  if (ms.size === 0) return ''
  const [m] = ms
  return ms.size === 1 ? (m ?? null) : null
}

/**
 * S1-RK5 (CF-10 follow-up): a served probe's media type where a bodyless `204` with no `Content-Type` also reads the
 * caller's `sameTargetRefs` (arms its binding layer bound to the probe's exact REST target; see
 * {@link bodyless204MediaType}). Any other probe reads its own, as {@link probeMediaType} `served_2xx_only` does.
 */
export function bodyless204TargetMediaType(
  p: FactEvidenceProjection,
  probe: CustodyArm,
  sameTargetRefs: readonly CustodyArm[],
): string | null {
  const own = responseMediaType(p, probe)
  return own === '' && isBodyless204(p, probe)
    ? bodyless204MediaType(p, probe, sameTargetRefs)
    : own
}

/**
 * The media type a control's denial must match: the probe's own; under a PRG acceptance a probe with NO `Content-Type`
 * (`''`) reads its follow-up `GET`'s (a repeated / unobserved header, `null`, still fails closed). S1-RK5: a served
 * bodyless `204` with no `Content-Type` reads its sealed same-operation `2xx` references' (`bodyless204MediaType`).
 */
export function probeMediaType(
  p: FactEvidenceProjection,
  probe: CustodyArm,
  acceptance: ProbeAcceptanceMode,
): string | null {
  const own = responseMediaType(p, probe)
  switch (acceptance.kind) {
    case 'served_2xx_only':
      return own === '' && isBodyless204(p, probe) ? bodyless204MediaType(p, probe, []) : own
    case 'effect_witnessed_prg_mutation':
      return own === '' ? responseMediaType(p, acceptance.followUpGet) : own
    default: {
      const unreachable: never = acceptance
      throw new TypeError(`unknown probe acceptance ${JSON.stringify(unreachable)}`)
    }
  }
}

/**
 * 4D-NA-01: a bodyless write acknowledgment with no stated media type nor sealed reference (`qm` `''`: a `204`, or a
 * same-origin `302` / `303` PRG bounce) matches only a structured-syntax JSON denial (`application/json`, RFC 6839
 * `+json`: the API's own refusal document); an HTML interstitial or any other media type stays an edge challenge.
 */
const untypedAckDenial = (
  p: FactEvidenceProjection,
  probe: CustodyArm,
  qm: string | null,
  cm: string,
) =>
  qm === '' &&
  (cm === 'application/json' || cm.endsWith('+json')) &&
  (isBodyless204(p, probe) || exchangeIsPostRedirectGet(probe.fact))

/** Gap 2A H1: the ONE forgery-plane carrier a peer control re-armed on its own custody (`causal/principal-echo.ts`). */
export interface ReArmedCarrier {
  readonly plane: 'body' | 'header'
  readonly name: string
  readonly from: string
  readonly to: string
}

/**
 * M1 (`causal/db-row-scope-rebase.ts`, read mode only): ONE value the control re-addresses from the probe's request into
 * its own principal's scope (σ: an actor-workspace key for the peer's, never an owner ancestor). Only that module mints
 * one, after proving the swapped value rides one decoded non-leaf path slot.
 */
export interface RebasedCarrier {
  readonly kind: 'scope_rebase'
  readonly from: string
  readonly to: string
}

const isAlnumAt = (t: string, i: number): boolean => {
  const c = t.charCodeAt(i)
  return (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122)
}

/** `text` with every whole-run spelling of each `from` swapped for its `to` at once (a run: bounded by non-alnum). */
export function rebasedSpelling(text: string, swaps: readonly RebasedCarrier[]): string {
  let [out, i] = ['', 0]
  while (i < text.length) {
    const hit = isAlnumAt(text, i - 1)
      ? undefined
      : swaps.find(
          s => s.from !== '' && text.startsWith(s.from, i) && !isAlnumAt(text, i + s.from.length),
        )
    out += hit === undefined ? text[i] : hit.to
    i += hit === undefined ? 1 : hit.from.length
  }
  return out
}

/**
 * R3-05: control and probe are the same sealed request modulo credentials (and `swap`: origin, object, operation, query,
 * body; `rebase`: the same, with the probe's target and body re-addressed by that ONE value).
 */
function sameRequestShape(
  p: FactEvidenceProjection,
  c: CustodyArm,
  q: CustodyArm,
  swap: ReArmedCarrier | null,
  rebase: RebasedCarrier | null,
): boolean {
  // A re-armed carrier differs by design, so the sealed `object` (decoded args) and `requestPlane` (header plane) binds
  // cannot hold: the same exact target plus the bytes modulo that ONE carrier stand in (headers: `headerPlaneOf`).
  const exact = swap === null && rebase === null
  const dims = exact
    ? (['origin', 'object', 'operation', 'requestPlane'] as const)
    : (['origin', 'operation'] as const)
  if ('kind' in p.view.bind(c.ref, q.ref, dims, { baseline: null })) return false
  const re = (t: string): string => (rebase === null ? t : rebasedSpelling(t, [rebase]))
  if (!exact && c.fact.pathAndQuery !== re(q.fact.pathAndQuery)) return false
  // A rebased target pins its query bytes above; the decoded pairs must still decode on both sides.
  const [cq, qq] = [p.view.queryPairs(c.ref), p.view.queryPairs(q.ref)]
  if (!cq.ok || !qq.ok) return false
  if (rebase === null && JSON.stringify(cq.value) !== JSON.stringify(qq.value)) return false
  const [cb, raw] = [requestBodyOf(p, c), requestBodyOf(p, q)]
  if (cb === undefined || raw === undefined) return false
  const qb = raw === null ? null : re(raw)
  if (swap?.plane !== 'body') return cb === qb
  return qb !== null && qb.includes(swap.from) && qb.split(swap.from).join(swap.to) === cb
}

/** The probe's header plane with the re-armed header carrier's value swapped in (the body plane: unchanged). */
function headerPlaneOf(q: CustodyArm, swap: ReArmedCarrier | null): FactExchange | null {
  if (swap?.plane !== 'header') return q.fact
  const entries = Object.entries(q.fact.requestHeaders)
  const hits = entries.filter(([k]) => k.trim().toLowerCase() === swap.name)
  if (hits.length !== 1 || hits[0]![1].trim() !== swap.from) return null
  const swapped = entries.map(([k, v]) => [k, k === hits[0]![0] ? swap.to : v] as const)
  return { ...q.fact, requestHeaders: Object.fromEntries(swapped) }
}

/**
 * C84-W1 (M3, seam E3): whether `control` is a bound denial premise for `probe` (both minted by `p`). A denied control
 * is a premise for an authorization finding only when the denial is the application's own answer to the same request
 * the probe made, with nothing but the principal changed. Returns `no_premise` with the first failing check:
 *   - `unsealed`: either arm is foreign, cloned or the same exchange, or does not fold;
 *   - `header_plane_drift`: bidirectional non-credential request-header parity fails (`nonCredHeadersMatch`: a control
 *     that drops or adds an anti-forgery, origin, mode or role-selector header);
 *   - `request_drift` (R3-05): sealed origin, object, operation, exact wire-order query pairs or raw request body differ;
 *   - `principal_unchanged` (R3-05): identical credentials, or both arms anonymous;
 *   - `forgery_plane_drift` (NC-B1): both arms present one host-attested anti-forgery digest, so the control replayed the
 *     probe principal's token outside its custody and its denial may be the forgery plane (`forgery-plane-drift.ts`);
 *   - `login_wall_only`: `unauthenticated` or an auth-sink redirect; `gone`: `410`;
 *   - `not_denied`: anything that does not credit a denial (a wire `403`) or a non-gone wire `404`;
 *   - `edge_challenge_not_authz`: the control's response media type differs from the probe's (an HTML edge challenge
 *     in front of a JSON API; under a PRG `acceptance`, a bodyless redirect probe's follow-up `GET`); a bodyless `204` /
 *     PRG probe stating none admits only a JSON denial (`untypedAckDenial`).
 * Every gap fails closed. No error-code or vendor wordlist is read: header and media-type parity are structural. `swap`
 * (Gap 2A H1, only `causal/principal-echo.ts` attests one): the control differs from the probe by exactly that carrier;
 * `rebase` (M1, only `causal/db-row-scope-rebase.ts` mints one): its target and body by exactly that rebased value.
 */
export function assessBoundDenialControl(
  p: FactEvidenceProjection,
  control: CustodyArm,
  probe: CustodyArm,
  swap: ReArmedCarrier | null = null,
  acceptance: ProbeAcceptanceMode = SERVED_2XX_ONLY,
  rebase: RebasedCarrier | null = null,
): DenialPremise {
  if (!p.owns(control) || !p.owns(probe) || control.ref === probe.ref) return noPremise('unsealed')
  const c = foldSealedOutcome(p.view, control.ref)
  if (c.kind === 'unsealed' || foldSealedOutcome(p.view, probe.ref).kind === 'unsealed')
    return noPremise('unsealed')
  const plane = headerPlaneOf(probe, swap)
  if (plane === null || !nonCredHeadersMatch(control.fact, plane))
    return noPremise('header_plane_drift')
  if (!sameRequestShape(p, control, probe, swap, rebase)) return noPremise('request_drift')
  const principalBind = p.view.bind(control.ref, probe.ref, ['principal'], { baseline: null })
  if (!('kind' in principalBind)) return noPremise('principal_unchanged')
  if (principalBind.fact.kind !== 'contradicted') {
    if (principalBind.fact.suffix !== 'principal_unobserved') return noPremise('unsealed')
    const controlAnon = credentialHeaderEntries(control.fact).length === 0
    const probeAnon = credentialHeaderEntries(probe.fact).length === 0
    if (controlAnon && probeAnon) return noPremise('principal_unchanged')
    if (!controlAnon && !probeAnon) return noPremise('unsealed')
  }
  const side = (a: CustodyArm) => ({ fact: a.fact, body: requestBodyOf(p, a) ?? null })
  if (sharesAttestedForgeryToken(side(control), side(probe)))
    return noPremise('forgery_plane_drift')
  if (c.kind === 'denied' && c.outcome.kind !== 'forbidden') return noPremise('login_wall_only')
  if (c.kind === 'ok') return noPremise('not_denied')
  if (c.outcome.kind === 'not_found' && c.outcome.gone) return noPremise('gone')
  if (!outcomeAdmits(c, 'denied', 'credit') && !outcomeAdmits(c, 'not_found', 'credit'))
    return noPremise('not_denied')
  const [cm, qm] = [responseMediaType(p, control), probeMediaType(p, probe, acceptance)]
  if (cm === null || (cm !== qm && !untypedAckDenial(p, probe, qm, cm)))
    return noPremise('edge_challenge_not_authz')
  return Object.freeze({ kind: 'bound_denial', control, outcome: c })
}

/**
 * Veto polarity only: an arm whose sealed `2xx` multiplexed response carries protocol-envelope errors beside surviving
 * substantive data (GraphQL `errors[]` beside data, or a mixed tRPC / JSON-RPC batch) still served data, even when
 * `worstOutcome` folded the envelope to an error or denial. It never credits a probe; a foreign arm reads nothing.
 */
export function sealedPartialOkVeto(p: FactEvidenceProjection, arm: CustodyArm): boolean {
  if (!p.owns(arm)) return false
  const o = foldSealedOutcome(p.view, arm.ref)
  if (o.kind === 'ok') return o.payload === 'partial' && outcomeAdmits(o, 'ok', 'veto')
  // R3-05: a 2xx response whose wire body is ambiguous (duplicate JSON key), truncated, or has repeated outcome
  // headers cannot rule out served data under veto polarity.
  if (o.kind === 'unsealed')
    return (
      (o.gap === 'json_duplicate_key' ||
        o.gap === 'header_repeated' ||
        (o.gap === 'envelope_incomplete' && p.view.envelope(arm.ref).kind === 'truncated')) &&
      outcomeIsOk(foldStatus(p.view.read(p.view.status(arm.ref))))
    )
  if (
    o.outcome.source !== 'envelope' ||
    !outcomeAdmits(o, 'ok', 'veto') ||
    !outcomeIsOk(foldStatus(o.outcome.status))
  )
    return false
  const op = p.view.decodedOperation(arm.ref)
  const res = p.view.responseJson(arm.ref)
  if (!op.ok || 'kind' in res) return false
  return multiplexedEnvelopeHasPartialData(op.value.transport, p.view.read(res))
}
