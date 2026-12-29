/**
 * THE wire error classifier (R3-05 confirmation kernel): one pure leaf every protocol codec reads a structured error
 * code, an HTTP status, an auth-redirect 3xx and a denial kind through. It owns the code tables' segment grammar, the
 * structured error-object reading, the {@link DenialEvidence} every denial is minted with, the worst-outcome fold with
 * its order-free pick of several denials ({@link worstFacts}, {@link mergeDenials}), the clean typed-denial envelope
 * reading and the HTTP preamble the frame transports share ({@link httpPreamble}).
 *
 * Fail closed: `unauthenticated` wins over `forbidden` wherever several signals meet (a dead session is never an
 * authorization refusal). Message text classifies only when the whole message is a table code: prose is never searched
 * for denial words. Imports no codec; pure, synchronous, zero I/O.
 */
import {
  AUTH_DENIAL_CODE_KINDS,
  type AuthDenialKind,
  wireCodeOf,
} from '../core/http/auth-denial-codes.ts'
import type { RowDenialKind } from '../core/http/flight-row-classify.ts'
import { headerCI } from '../core/http/header-read.ts'
import {
  httpAuthDenialKind,
  isAuthRedirectTarget,
  isHttp2xxStatus,
  isHttpAuthDeniedStatus,
  RELATIVE_REF_ORIGIN,
} from '../core/http/next-flight.ts'
import type {
  CodecResponseDecode,
  DenialEvidence,
  ErrorCause,
  OutcomeFacts,
  ProtocolResponseView,
  ProtocolTransport,
  TargetOutcome,
  TargetResponseDecode,
} from './operation-types.ts'
import { parseBoundedWireJson } from './wire-payload.ts'

const MAX_ERROR_JSON_DEPTH = 4

export const DENIAL_CODES: ReadonlySet<string> = new Set(Object.keys(AUTH_DENIAL_CODE_KINDS))
const NOT_FOUND_CODES: ReadonlySet<string> = new Set([
  'NOT_FOUND',
  'RESOURCE_NOT_FOUND',
  'NOTFOUND',
])
const INVALID_CODES: ReadonlySet<string> = new Set([
  'BAD_USER_INPUT',
  'GRAPHQL_VALIDATION_FAILED',
  'GRAPHQL_PARSE_FAILED',
  'BAD_REQUEST',
  'PARSE_ERROR',
  'VALIDATION_ERROR',
  'VALIDATION_FAILED',
  'INVALID_ARGUMENT',
  'INVALID_INPUT',
  'UNPROCESSABLE_CONTENT',
  'UNPROCESSABLE_ENTITY',
  'PERSISTED_QUERY_NOT_FOUND',
])

export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

/**
 * Map an HTTP status alone onto a semantic outcome (2xx/3xx -> `ok`). A per-item `207` / `208` multi-status stays `ok`
 * here (a veto reader must still see it may have succeeded); kernel credit additionally requires the whole-request
 * `isWholeOkStatus` reading (c60-5f5dd12640), so this `ok` never credits a multi-status on its own.
 */
export function outcomeFromHttpStatus(status: number): TargetOutcome {
  if (isHttpAuthDeniedStatus(status)) return 'denied'
  if (status === 404 || status === 410) return 'not_found'
  if (status === 400 || status === 422) return 'invalid'
  if (status >= 400 || status < 100) return 'error'
  return 'ok'
}

/** Map a structured error code (string like `FORBIDDEN`, or numeric 401/403/404/400/422) onto an outcome; `null` if unknown. */
export function classifyErrorCode(code: unknown): TargetOutcome | null {
  if (typeof code === 'number' && Number.isFinite(code)) {
    if (isHttpAuthDeniedStatus(code)) return 'denied'
    if (code === 404 || code === 410) return 'not_found'
    if (code === 400 || code === 422) return 'invalid'
    return null
  }
  if (typeof code !== 'string') return null
  const norm = normalizeErrorCode(code)
  if (DENIAL_CODES.has(norm)) return 'denied'
  if (NOT_FOUND_CODES.has(norm)) return 'not_found'
  if (INVALID_CODES.has(norm)) return 'invalid'
  return null
}

/** Canonical code spelling ({@link wireCodeOf}): camelCase split, upper-cased, whitespace / `.` / `-` runs read as `_`. */
const normalizeErrorCode = wireCodeOf

/** The Flight auth-sink class of a login redirect row; every other class is an RSC digest denial. */
const AUTH_REDIRECT_CLASS = 'auth_redirect'
const CODE_SEGMENT_SPLIT_RE = /[^A-Z0-9]+/
/** Widest {@link AUTH_DENIAL_CODE_KINDS} key in `_` segments (derived from the table, not a tuned cap). */
const DENIAL_CODE_SEGMENT_SPAN = Math.max(
  ...Object.keys(AUTH_DENIAL_CODE_KINDS).map(k => k.split('_').length),
)
const segmentsOfKind = (kind: AuthDenialKind): string[] =>
  Object.keys(AUTH_DENIAL_CODE_KINDS).flatMap(k =>
    AUTH_DENIAL_CODE_KINDS[k] === kind ? k.split('_') : [],
  )
/**
 * Segments spelled only by `unauthenticated` keys (`LOGIN`, `SESSION`, `EXPIRED`, `REQUIRED`, ...), derived from the
 * table: a compound reason carrying one (`LOGIN_FORBIDDEN`) never reads as an authorization refusal (fail closed).
 * Residual Heuristic (Debt): delete with the compound reading once a WebSocket dead session is attested by close code.
 */
const UNAUTH_ONLY_SEGMENTS: ReadonlySet<string> = new Set(
  segmentsOfKind('unauthenticated').filter(s => !segmentsOfKind('forbidden').includes(s)),
)
/**
 * The one unauthenticated-only segment that names a subsystem, not a session state: beside a spelled refusal key it is
 * that key's scope (`auth:access_denied` is a 403), alone it still reads `unauthenticated` (`auth:error`).
 */
const AUTH_SCOPE_SEGMENT = 'AUTH'

/** First {@link AUTH_DENIAL_CODE_KINDS} key spelled by whole, adjacent segments; an `unauthenticated` key wins. */
function denialKeyOfSegments(segs: readonly string[]): string | null {
  let forbidden: string | null = null
  for (let i = 0; i < segs.length; i += 1)
    for (let n = 1; n <= DENIAL_CODE_SEGMENT_SPAN && i + n <= segs.length; n += 1) {
      const key = segs.slice(i, i + n).join('_')
      const kind = Object.hasOwn(AUTH_DENIAL_CODE_KINDS, key) ? AUTH_DENIAL_CODE_KINDS[key] : null
      if (kind === 'unauthenticated') return key
      if (kind === 'forbidden') forbidden ??= key
    }
  return forbidden
}

const codeSegments = (code: string): string[] =>
  code.split(CODE_SEGMENT_SPLIT_RE).filter(s => s.length > 0)

/**
 * The {@link AUTH_DENIAL_CODE_KINDS} key whose segments a code or message spells as whole, adjacent words (camelCase-split
 * or raw, so a split never hides a whole raw token): `"Session expired"` -> `SESSION_EXPIRED`, WS frame type
 * `error:unauthorized` -> `UNAUTHORIZED`; an `unauthenticated` key wins over a `forbidden` one; `null` when none.
 * Callers pass bounded text (a sliced message, a length-checked frame type).
 */
function denialCodeOfSegments(text: string): string | null {
  const keys = [normalizeErrorCode(text), text.toUpperCase()].map(t =>
    denialKeyOfSegments(codeSegments(t)),
  )
  return (
    keys.find(k => k !== null && AUTH_DENIAL_CODE_KINDS[k] === 'unauthenticated') ??
    keys.find(k => k !== null) ??
    null
  )
}

/** Widest not-found / invalid code in `_` segments (derived from the tables). */
const OUTCOME_CODE_SEGMENT_SPAN = Math.max(
  ...[...NOT_FOUND_CODES, ...INVALID_CODES].map(k => k.split('_').length),
)

/**
 * Outcome of a code a frame type spells as whole, adjacent segments: an auth-denial key reads `denied`, else a
 * not-found / invalid table code (`item:not_found`, `bad_request_error`); `null` when none (no prose rewrite).
 */
export function codeOutcomeOfSegments(text: string): TargetOutcome | null {
  if (denialCodeOfSegments(text) !== null) return 'denied'
  const outcomes = [normalizeErrorCode(text), text.toUpperCase()].flatMap(t => {
    const segs = codeSegments(t)
    return segs.flatMap((_, i) =>
      Array.from({ length: Math.min(OUTCOME_CODE_SEGMENT_SPAN, segs.length - i) }, (_, n) =>
        classifyErrorCode(segs.slice(i, i + n + 1).join('_')),
      ),
    )
  })
  const hits = outcomes.filter((o): o is TargetOutcome => o !== null)
  return hits.length > 0 ? worstOutcome(hits) : null
}

/**
 * True when whole, adjacent segments of a code (`TRPC_UNAUTHORIZED`, a WS frame type `ERROR:UNAUTHORIZED` /
 * `SESSION_EXPIRED_ERROR`) spell an `unauthenticated` table key, carry an unauthenticated-only key segment (an
 * {@link AUTH_SCOPE_SEGMENT} scoping a refusal key excepted), or carry a 401 status segment: `unauthenticated` wins (a
 * dead-session reply never reads as an authorization refusal control).
 */
function spellsUnauthenticated(code: string): boolean {
  const segs = codeSegments(code)
  const key = denialKeyOfSegments(segs)
  if (key !== null && AUTH_DENIAL_CODE_KINDS[key] === 'unauthenticated') return true
  return segs.some(
    s =>
      (UNAUTH_ONLY_SEGMENTS.has(s) && !(s === AUTH_SCOPE_SEGMENT && key !== null)) ||
      httpAuthDenialKind(Number(s)) === 'unauthenticated',
  )
}

/**
 * The one denial of several, whatever their wire order: an `unauthenticated` one wins (a dead session among refusals is
 * never an authorization refusal), else the first.
 */
export function mergeDenials<D extends { readonly denial: DenialEvidence }>(
  denials: readonly [D, ...D[]],
): D {
  return denials.find(d => d.denial.kind === 'unauthenticated') ?? denials[0]
}

/** Denial of a structured code that maps onto one: a table code, or a bare HTTP status number (no table code). */
function codeDenial(code: string | number): DenialEvidence {
  if (typeof code === 'number') return statusHintDenial(statusKind(code), `code_${code}`)
  const canonicalCode = normalizeErrorCode(code)
  const kind = AUTH_DENIAL_CODE_KINDS[canonicalCode] ?? 'forbidden'
  return { kind, basis: 'structured_code', canonicalCode, isTableCode: true }
}

/** Denial of a status carried inside an error object: it names a kind but is no code-table entry. */
const statusHintDenial = (kind: AuthDenialKind, canonicalCode: string): DenialEvidence => ({
  kind,
  basis: 'structured_code',
  canonicalCode,
  isTableCode: false,
})
const statusKind = (status: number): AuthDenialKind => httpAuthDenialKind(status) ?? 'forbidden'

/** A failed outcome read off a structured code. */
export function codeFacts(outcome: TargetOutcome, code: string | number): OutcomeFacts {
  switch (outcome) {
    case 'denied':
      return { outcome, denial: codeDenial(code) }
    case 'not_found':
      return { outcome, basis: 'structured_code' }
    case 'ok':
    case 'invalid':
    case 'error':
      return { outcome }
  }
}

/** A transport's own refusal signal that carries no code (a Socket.IO `CONNECT_ERROR`). */
export const TRANSPORT_DENIAL: OutcomeFacts = Object.freeze({
  outcome: 'denied',
  denial: Object.freeze({ kind: 'forbidden', basis: 'transport_envelope' }),
})

/**
 * Failure a WebSocket frame type spells as whole, adjacent segments (`null` when none). The one place a compound type is
 * read: `auth:access_denied` is the table code it scopes, while `login_forbidden` names a dead session around a refusal
 * code, so it stays an `unauthenticated` envelope (fail closed).
 */
export function frameTypeFacts(type: string): OutcomeFacts | null {
  const outcome = codeOutcomeOfSegments(type)
  if (outcome !== 'denied') return outcome === null ? null : codeFacts(outcome, type)
  const key = denialCodeOfSegments(type)
  const deadSession = [normalizeErrorCode(type), type.toUpperCase()].some(spellsUnauthenticated)
  if (key === null || (deadSession && AUTH_DENIAL_CODE_KINDS[key] !== 'unauthenticated'))
    return { outcome, denial: { kind: 'unauthenticated', basis: 'transport_envelope' } }
  return { outcome, denial: codeDenial(key) }
}

/**
 * Map an error message onto an outcome only when the whole message is a table code (`"Forbidden"`, `"Not found"`,
 * `"Validation failed"`, {@link classifyErrorCode}); `null` for prose (`"You must be logged in to continue"`).
 */
export function classifyErrorText(text: unknown): TargetOutcome | null {
  return typeof text === 'string' && text.length > 0 ? classifyErrorCode(text) : null
}

/** Outcome basis: a structured code / status slot (`code`) or English message phrasing (`text`, veto-only). */
export type EnvelopeOutcomeBasis = 'code' | 'text'

/** One classified error hit: the worst recognized error object, or an `error` nothing recognized. */
export type EnvelopeHit =
  | {
      readonly outcome: 'denied'
      readonly denial: DenialEvidence
      readonly basis: EnvelopeOutcomeBasis
    }
  | {
      readonly outcome: Exclude<TargetOutcome, 'denied'>
      readonly basis: EnvelopeOutcomeBasis
    }

/** Message-coded hit: a denial message spelling a table key names that key (structural 401 vs. 403 kind). */
function messageHit(text: unknown): EnvelopeHit | null {
  const outcome = classifyErrorText(text)
  if (outcome === null || typeof text !== 'string') return null
  if (outcome !== 'denied') return { outcome, basis: 'text' }
  const canonicalCode = normalizeErrorCode(text)
  const kind = AUTH_DENIAL_CODE_KINDS[canonicalCode] ?? 'forbidden'
  return { outcome, denial: { kind, basis: 'message_code', canonicalCode }, basis: 'text' }
}

/** The outcome facts of a hit, without its basis. */
export function hitFacts(hit: EnvelopeHit): OutcomeFacts {
  switch (hit.outcome) {
    case 'denied':
      return { outcome: hit.outcome, denial: hit.denial }
    case 'not_found':
      return { outcome: hit.outcome, basis: hit.basis === 'code' ? 'structured_code' : 'text' }
    case 'ok':
    case 'invalid':
    case 'error':
      return { outcome: hit.outcome }
  }
}
const OUTCOME_PRIORITY: readonly TargetOutcome[] = ['denied', 'not_found', 'invalid', 'error']

/** Fail-closed batch aggregation: the worst sub-outcome wins (`denied` > `not_found` > `invalid` > `error` > `ok`). */
export function worstOutcome(outcomes: readonly TargetOutcome[]): TargetOutcome {
  if (outcomes.length === 0) return 'error'
  for (const o of OUTCOME_PRIORITY) if (outcomes.includes(o)) return o
  return 'ok'
}

/**
 * Classify one structured error object (`{ code, message, extensions: { code }, data: { code, httpStatus } }`):
 * structured codes win over status hints, which win over message phrasing; `null` when nothing is recognized. When the
 * winning slot is a denial, an `unauthenticated` one in any other code or status slot wins over it, whatever the order
 * (`{ extensions: { code: 'FORBIDDEN', http: { status: 401 } } }` names a dead session, never an authorization refusal).
 */
export function classifyErrorObject(input: unknown): EnvelopeHit | null {
  if (typeof input === 'string') return messageHit(input)
  let err = input
  // tRPC-style `{ json: ... }` wrappers unwrap at most MAX_ERROR_JSON_DEPTH levels (never a stack-overflow RangeError).
  for (let d = 0; isRecord(err) && isRecord(err.json); d += 1) {
    if (d >= MAX_ERROR_JSON_DEPTH) return null
    err = err.json
  }
  if (!isRecord(err)) return null
  const ext = isRecord(err.extensions) ? err.extensions : undefined
  const data = isRecord(err.data) ? err.data : undefined
  const hits: EnvelopeHit[] = []
  for (const code of [ext?.code, ext?.classification, data?.code, err.code, err.type, err.error]) {
    const o = classifyErrorCode(code)
    if (o === null || (typeof code !== 'string' && typeof code !== 'number')) continue
    if (o === 'denied') hits.push({ outcome: o, denial: codeDenial(code), basis: 'code' })
    else hits.push({ outcome: o, basis: 'code' })
  }
  for (const st of [
    data?.httpStatus,
    ext?.status,
    isRecord(ext?.http) ? (ext!.http as Record<string, unknown>).status : undefined,
    err.status,
    err.statusCode,
  ]) {
    const code = typeof st === 'string' && /^\d{3}$/.test(st) ? Number(st) : st
    const o = classifyErrorCode(code)
    if (o === null || (typeof code !== 'string' && typeof code !== 'number')) continue
    if (o !== 'denied') {
      hits.push({ outcome: o, basis: 'code' })
      continue
    }
    const kind = typeof code === 'number' ? statusKind(code) : codeDenial(code).kind
    const denial = statusHintDenial(kind, `status_${String(st)}`)
    hits.push({ outcome: o, denial, basis: 'code' })
  }
  const [first] = hits
  if (first?.outcome === 'denied') {
    const denied = hits.filter(h => h.outcome === 'denied')
    return isNonEmpty(denied) ? mergeDenials(denied) : first
  }
  if (first) return first
  return (
    messageHit(err.message) ??
    messageHit(err.error) ??
    messageHit(err.detail) ??
    messageHit(err.reason)
  )
}

/**
 * Login / SSO / IdP redirect target: the one canonical {@link isAuthRedirectTarget}. Origin-less callers read an absolute
 * or network-path (`//`, `\\`) hop on its OWN origin and a relative reference from the root (positional grammar still
 * applies): a non-auth 3xx folds `ok` / `redirect: other` here (PRG, redeem success), so a `Location` to a login page
 * must never escape as non-auth in any RFC 9110 reference form (R3-05).
 */
export function isAuthRedirect(location: string): boolean {
  const loc = location.trim()
  const abs = loc.startsWith('//') ? `http:${loc}` : loc
  const own = URL.parse(abs, `${RELATIVE_REF_ORIGIN}/`)
  return isAuthRedirectTarget(
    abs,
    own && (own.protocol === 'http:' || own.protocol === 'https:') ? own.origin : null,
  )
}

/** Worst classification over error objects (`error` when none is recognized), basis of the reported hit (REST + WS). */
export function worstErrorHit(errs: readonly unknown[]): EnvelopeHit {
  const hits = errs.map(e => classifyErrorObject(e)).filter(h => h !== null)
  if (hits.length === 0) return { outcome: 'error', basis: 'text' }
  const outcome = worstOutcome(hits.map(h => h.outcome))
  const denied = hits.filter(h => h.outcome === 'denied')
  if (isNonEmpty(denied)) return mergeDenials(denied)
  return hits.find(h => h.outcome === outcome)!
}

export const isNonEmpty = <T>(xs: readonly T[]): xs is readonly [T, ...T[]] => xs.length > 0

/**
 * THE fail-closed fold of several replies / frames / items: the worst outcome wins ({@link worstOutcome}; none reads
 * `error`), its denials merged order-free ({@link mergeDenials}).
 */
export function worstFacts(facts: readonly OutcomeFacts[]): OutcomeFacts {
  const denied = facts.filter(f => f.outcome === 'denied')
  if (isNonEmpty(denied)) return { outcome: 'denied', denial: mergeDenials(denied).denial }
  const outcome = worstOutcome(facts.map(f => f.outcome))
  const worst = facts.find(f => f.outcome === outcome)
  return worst?.outcome === 'not_found'
    ? { outcome: worst.outcome, basis: worst.basis }
    : outcome === 'ok' || outcome === 'invalid'
      ? { outcome }
      : { outcome: 'error' }
}

/**
 * One item (packet, batch member) of a multi-item reply: `read` with its own facts, or `unread`. `past_item_cap` is a tail
 * the host did not read, so what it served is unknown; `malformed_framing` decoded to nothing.
 */
export type ItemRead =
  | {
      readonly kind: 'read'
      readonly facts: OutcomeFacts
      readonly substantive: boolean
      readonly data?: unknown
    }
  | {
      readonly kind: 'unread'
      readonly reason: 'past_item_cap' | 'malformed_framing'
      readonly errorCause?: ErrorCause
    }

/** The item served data, or may have (an unread tail keeps every publicness veto). */
function itemMayServe(item: ItemRead): boolean {
  if (item.kind === 'read') return item.substantive
  switch (item.reason) {
    case 'past_item_cap':
      return true
    case 'malformed_framing':
      return false
  }
}

/**
 * THE fold of a multi-item reply: any unread item makes the whole reply an `error`, else {@link worstFacts} decides. Data
 * an item served stays visible beside whatever failure wins.
 */
export function foldItems(items: readonly [ItemRead, ...ItemRead[]]): TargetResponseDecode {
  const hasSubstantiveData = items.some(itemMayServe)
  const unread = items.find(i => i.kind === 'unread')
  if (unread) {
    const { errorCause } = unread
    return { outcome: 'error', ...(errorCause ? { errorCause } : {}), hasSubstantiveData }
  }
  const read = items.filter(i => i.kind === 'read')
  return { ...worstFacts(read.map(i => i.facts)), hasSubstantiveData }
}

/** 3xx to a login / IdP page -> `denied` (`auth_redirect`); `null` for every other response. */
export function authRedirectDecode(res: ProtocolResponseView): TargetResponseDecode | null {
  if (res.status < 300 || res.status >= 400 || !isAuthRedirect(headerCI(res.headers, 'location')))
    return null
  return {
    outcome: 'denied',
    denial: { kind: 'unauthenticated', basis: 'auth_redirect' },
    hasSubstantiveData: false,
  }
}

/**
 * L1-06: the decode of a `2xx` JSON reply the host refused to parse past its size ceiling; `null` for every reply the
 * host did read (a non-`2xx` status states its outcome without the body).
 */
export function hostCeilingDecode(res: ProtocolResponseView): CodecResponseDecode | null {
  if (!isHttp2xxStatus(res.status) || res.json !== undefined || res.bodyText === undefined)
    return null
  return parseBoundedWireJson(res.bodyText).kind === 'json_oversized'
    ? { outcome: 'host_ceiling', ceiling: 'json_oversized', hasSubstantiveData: false }
    : null
}

/** The outcome an HTTP status alone states (2xx / 3xx: `ok`). */
export function statusFacts(status: number): OutcomeFacts {
  const outcome = outcomeFromHttpStatus(status)
  switch (outcome) {
    case 'denied':
      return { outcome, denial: { kind: statusKind(status), basis: 'http_status' } }
    case 'not_found':
      return { outcome, basis: 'http_status' }
    case 'ok':
    case 'invalid':
    case 'error':
      return { outcome }
  }
}

/** A response whose status alone decides it, never `ok` (a status that maps `ok` answered nothing: `error`). */
export const statusFailureFacts = (status: number): OutcomeFacts => {
  const facts = statusFacts(status)
  return facts.outcome === 'ok' ? { outcome: 'error' } : facts
}
export const statusFailureDecode = (status: number): TargetResponseDecode => ({
  ...statusFailureFacts(status),
  hasSubstantiveData: false,
})

/**
 * Decode of a Flight denial: its own 401 / 403 kind is read off the rows, which its class label never names. An
 * ambiguous row fails closed to `unauthenticated` and keeps the ambiguity as `refusesLiveSession`.
 */
export const flightDenialDecode = (cls: string, kind: RowDenialKind): TargetResponseDecode => ({
  outcome: 'denied',
  denial:
    cls === AUTH_REDIRECT_CLASS
      ? { kind: 'unauthenticated', basis: 'auth_redirect' }
      : {
          kind: kind === 'refused_or_dead' ? 'unauthenticated' : kind,
          basis: 'rsc_auth_denial',
          refusesLiveSession: kind === 'refused_or_dead',
        },
  hasSubstantiveData: false,
})

/** RFC 9110 §15.2.2: the accepted upgrade a frame conversation rides on. */
const HTTP_SWITCHING_PROTOCOLS = 101

/**
 * THE HTTP preamble of a frame transport (WebSocket, Socket.IO): an auth redirect, then any status that is neither
 * `2xx` nor an accepted upgrade; `null` when the response carries frames / a body to decode.
 */
export function httpPreamble(res: ProtocolResponseView): TargetResponseDecode | null {
  const redirect = authRedirectDecode(res)
  if (redirect) return redirect
  return isHttp2xxStatus(res.status) || res.status === HTTP_SWITCHING_PROTOCOLS
    ? null
    : statusFailureDecode(res.status)
}

/**
 * Gen10-W2 (R3-05): the `2xx` typed authorization-denial envelope of ONE GraphQL operation or ONE tRPC procedure, read
 * as evidence over {@link classifyErrorObject}.
 *
 * A `200` is a clean typed denial only when the protocol envelope itself refuses and nothing survived:
 *   - GraphQL: top-level members are only `data` / `errors` / `extensions`, `errors` is a non-empty array, and `data`
 *     is `null` or absent (never `{}` or `{ field: null }`: partial surviving data reads `partial_data`);
 *   - tRPC: the single-procedure body is exactly `{ error }` (any `result` beside it reads `partial_data`);
 *   - JSON-RPC 2.0: the single-call reply is exactly `{ jsonrpc: "2.0", id?, error }` whose `error` record carries a
 *     structured denial code (the codec's own reading: an HTTP-status `code` such as `403`, or a `data.code` such as
 *     `FORBIDDEN`); a `result` beside it reads `partial_data`. A bare implementation-defined server code (`-32003`
 *     alone: "transaction rejected" on some servers), `error: false` / `null`, a validation or parse code and any other
 *     member stay `untyped`;
 *   - EVERY error object carries a structured code / status slot ({@link classifyErrorObject} basis `code`) that folds
 *     `denied`; one message-phrased, unknown, not-found or invalid error leaves the envelope `untyped`.
 * Batches, other transports and any other member fail closed as `untyped`.
 */
export type TypedDenialEnvelope =
  | { readonly kind: 'clean_denial'; readonly denial: AuthDenialKind }
  | { readonly kind: 'partial_data' }
  | { readonly kind: 'untyped' }

const UNTYPED: TypedDenialEnvelope = Object.freeze({ kind: 'untyped' })
const PARTIAL: TypedDenialEnvelope = Object.freeze({ kind: 'partial_data' })

// @syntactic-regex: wire-grammar GraphQL spec §7.1 — GraphQL-over-HTTP response member names, not a semantic wordlist
const GRAPHQL_MEMBERS: ReadonlySet<string> = new Set(['data', 'errors', 'extensions'])
// @syntactic-regex: wire-grammar JSON-RPC 2.0 §5 — response object member names, not a semantic wordlist
const JSONRPC_MEMBERS: ReadonlySet<string> = new Set(['jsonrpc', 'id', 'error'])

/** Every error is a structured-code denial; `unauthenticated` wins over `forbidden` (a dead session never refuses). */
function typedDenialOf(errors: readonly unknown[]): TypedDenialEnvelope {
  if (errors.length === 0) return UNTYPED
  let denial: AuthDenialKind = 'forbidden'
  for (const err of errors) {
    const hit = classifyErrorObject(err)
    if (!hit || hit.basis !== 'code' || hit.outcome !== 'denied') return UNTYPED
    if (hit.denial.kind === 'unauthenticated') denial = 'unauthenticated'
  }
  return Object.freeze({ kind: 'clean_denial', denial })
}

/** Classify one decoded `2xx` response body of a single GraphQL operation / tRPC procedure / JSON-RPC call. */
export function classifyTypedDenialEnvelope(
  transport: ProtocolTransport,
  json: unknown,
): TypedDenialEnvelope {
  if (!isRecord(json)) return UNTYPED
  const keys = Object.keys(json)
  if (transport === 'graphql') {
    if (!keys.every(k => GRAPHQL_MEMBERS.has(k)) || !Array.isArray(json.errors)) return UNTYPED
    if (json.data !== undefined && json.data !== null) return PARTIAL
    return typedDenialOf(json.errors)
  }
  if (transport === 'trpc') {
    if (!keys.includes('error')) return UNTYPED
    if (keys.includes('result')) return PARTIAL
    return keys.length === 1 && isRecord(json.error) ? typedDenialOf([json.error]) : UNTYPED
  }
  if (transport === 'jsonrpc') {
    if (keys.includes('result')) return PARTIAL
    if (json.jsonrpc !== '2.0' || !keys.every(k => JSONRPC_MEMBERS.has(k))) return UNTYPED
    return isRecord(json.error) ? typedDenialOf([json.error]) : UNTYPED
  }
  return UNTYPED
}
