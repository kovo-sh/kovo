/**
 * C8-S1 (R3-05) — pure `TypedOutcome` ADT: the ONE authoritative fold from a raw recorded exchange to a typed
 * response outcome. Kernel oracles / receipts / floor recipes reason over outcome kinds through the predicates
 * below instead of raw HTTP status integers, ad-hoc status sets, or prose-regex reason heuristics.
 *
 *   ok{substantive} | unauthenticated | forbidden | not_found{gone} | refused{conflict|precondition|validation}
 *   | throttled | redirect{auth_sink|canonical|other} | error | ambiguous{informational|client|unknown|host_ceiling}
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
import { headerCI } from '../core/http/header-read.ts'
import { isCanonicalPathMove, normRedirectPath } from '../core/http/canonical-path-redirect.ts'
import {
  decodeProtocolRequest,
  decodeProtocolResponse,
  HTTP_MULTI_STATUS,
  type DecodedRequest,
  type ProtocolRequestInput,
} from './operation-ir.ts'

export type RefusalKind = 'conflict' | 'precondition' | 'validation'
export type RedirectKind = 'auth_sink' | 'canonical' | 'other'
/** `host_ceiling` (L1-06): a `2xx` whose JSON body the host refused to read past its own size ceiling. */
export type AmbiguousBand = 'informational' | 'client' | 'unknown' | 'host_ceiling'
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

function assertNever(outcome: never): never {
  throw new TypeError(`unhandled wire outcome ${JSON.stringify(outcome)}`)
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
export const wireStatus = (status: number | null | undefined): number | null =>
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

export function foldWire(status: number | null, ex: OutcomeExchange): TypedOutcome {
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

function toRequestInput(ex: OutcomeExchange): ProtocolRequestInput {
  return {
    ...(typeof ex.origin === 'string' ? { origin: ex.origin } : {}),
    method: ex.method ?? 'GET',
    path: typeof ex.pathAndQuery === 'string' && ex.pathAndQuery.length > 0 ? ex.pathAndQuery : '/',
    ...(ex.requestHeaders ? { headers: ex.requestHeaders } : {}),
    // Raw wire text is authoritative; a pre-parsed record is read only when no text was recorded.
    body: typeof ex.requestBody === 'string' ? ex.requestBody : ex.requestJson,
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
  const oversized = req.fidelity.kind === 'opaque' && req.fidelity.reason === 'oversized_body'
  if (refusal && (req.transport !== 'rest' || oversized)) return wire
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
    decoded.dataState === 'served_beside_refusal'
  )
    return {
      kind: 'error',
      servedRefusal: decoded.outcome === 'not_found' ? 'not_found' : decoded.denial.kind,
      status,
      source: 'envelope',
    }
  switch (decoded.outcome) {
    case 'ok':
      return { kind: 'ok', substantive: decoded.hasSubstantiveData, status, source: 'wire' }
    case 'denied':
      return {
        kind: decoded.denial.kind,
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
    case 'error':
      return { kind: 'error', servedRefusal: 'none', status, source: 'envelope' }
    case 'host_ceiling':
      return { kind: 'ambiguous', band: 'host_ceiling', status, source: 'envelope' }
    default:
      return assertNever(decoded)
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
/** How a caller reads an outcome: `credit` needs the wire to prove it; `veto` stands unless the wire rules it out. */
export type OutcomePolarity = 'credit' | 'veto'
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
/** Exactly `200 OK`: no `201 Created` / `202 Accepted` claim that a write landed or may still land (RFC 9110 15.3). */
export const isPlainOkStatus = (status: number | null | undefined): boolean => status === 200
/** Not found, including `410 Gone`. */
export const outcomeIsNotFound = (o: TypedOutcome): boolean => o.kind === 'not_found'
/** Denied-control outcome: auth denial or a non-`gone` not-found (401 / 403 / 404). */
export const outcomeIsDeniedOrNotFound = (o: TypedOutcome): boolean =>
  outcomeIsAuthDenial(o) || (o.kind === 'not_found' && !o.gone)
/** Redirect of any kind (login bounce, canonicalization, other). */
export const outcomeIsRedirect = (o: TypedOutcome): boolean => o.kind === 'redirect'

/** The status of a method-rewriting `302` / `303` redirect (whatever its sink), or `null` for any other outcome. */
export const methodRewritingRedirectStatus = (o: TypedOutcome): 302 | 303 | null =>
  o.kind === 'redirect' && (o.status === 302 || o.status === 303) ? o.status : null

/** Origin + resolved `Location` of a same-origin, non-login-sink `302` / `303` (the PRG / canonical-move frame). */
function sameOriginBounce(
  ex: OutcomeExchange,
  o: TypedOutcome,
): { readonly origin: URL; readonly target: URL } | null {
  if (methodRewritingRedirectStatus(o) === null || authDenialOf(o).kind === 'denied') return null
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
  return writeAccepted(ex).kind === 'post_redirect_get'
}

/** `202 Accepted` queues a write without committing it. */
const HTTP_ACCEPTED = 202
/**
 * How one recorded exchange acknowledges a write, off the wire alone: a whole-request `2xx` (never `202`, a per-item
 * `207` / `208`, or an envelope refusal), a Post-Redirect-Get bounce ({@link exchangeIsPostRedirectGet}), or neither
 * (a login-sink or canonical redirect included). Never proves the write persisted.
 */
export type WriteOutcome =
  | { readonly kind: 'acknowledged' }
  | { readonly kind: 'post_redirect_get' }
  | { readonly kind: 'not_accepted' }

export function writeAccepted(ex: OutcomeExchange): WriteOutcome {
  const o = foldOutcome(ex)
  if (outcomeIsWholeOk(o) && o.status !== HTTP_ACCEPTED) return { kind: 'acknowledged' }
  const b = sameOriginBounce(ex, o)
  return b !== null && !isCanonicalPathMove(ex.pathAndQuery, b.origin, b.target)
    ? { kind: 'post_redirect_get' }
    : { kind: 'not_accepted' }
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
  // @syntactic-regex: rfc RFC 3986 §2 / §4.1 characters no single URI-reference `Location` may carry raw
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
/** 408 Request Timeout and 499 Client Closed Request: the exchange ended early, which says nothing of the write. */
const ABANDONED_STATUS: ReadonlySet<number> = new Set([408, 499])
/** A status that settles a write as refused: a `4xx` other than an abandoned exchange, whose write may have landed. */
export const statusRefusesWrite = (status: number | null | undefined): boolean => {
  const o = foldStatus(status)
  return outcomeIsClientRejection(o) && o.status !== null && !ABANDONED_STATUS.has(o.status)
}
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
 * an envelope-refined `2xx` reads as 401 / 403 / 404 / 400 / 500; every wire outcome returns its wire status. A `2xx` the
 * host could not read (`ambiguous`) has no equivalent (`null`): its wire `200` never stands in for a read success.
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
    case 'ambiguous':
      return null
    case 'ok':
    case 'redirect':
    case 'throttled':
      return o.status
    default:
      return assertNever(o)
  }
}

/**
 * What a sealed denial rests on: the wire status (`401` / `403`), a redirect to a login / SSO sink, or a `2xx` body the
 * codec read a denial out of (`envelope`). The sealed fold sees only the folded kind, not whether the codec matched a
 * typed code or English message phrasing, so an `envelope` denial never credits; it always vetoes.
 */
export type DenialBasis = 'wire_status' | 'auth_redirect' | 'envelope'
/** A kind that may state an auth denial; a `redirect` states one only as an `auth_sink`. */
export type DenialOutcome = Extract<
  TypedOutcome,
  { readonly kind: 'unauthenticated' | 'forbidden' | 'redirect' }
>
/** Whether an outcome denies on authentication / authorization, and what that denial rests on. */
export type AuthDenial =
  | { readonly kind: 'denied'; readonly outcome: DenialOutcome; readonly basis: DenialBasis }
  | { readonly kind: 'not_denied' }

/** The auth denial an outcome states: `401` / `403`, a login / SSO redirect, or a denial read out of an envelope. */
export function authDenialOf(o: TypedOutcome): AuthDenial {
  switch (o.kind) {
    case 'unauthenticated':
    case 'forbidden':
      return {
        kind: 'denied',
        outcome: o,
        basis: o.source === 'wire' ? 'wire_status' : 'envelope',
      }
    case 'redirect':
      return o.redirect === 'auth_sink'
        ? { kind: 'denied', outcome: o, basis: 'auth_redirect' }
        : { kind: 'not_denied' }
    default:
      return { kind: 'not_denied' }
  }
}
