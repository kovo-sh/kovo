/**
 * One structured error object read as evidence (R3-05 confirmation kernel): the code tables, the {@link DenialEvidence}
 * a code or status hint mints and the {@link EnvelopeHit} of an error object. The leaf under `wire-error.ts` (which
 * re-exports it), `codecs/rest-envelope.ts` and `typed-denial-envelope.ts`, so `src/server/protocol/` stays acyclic.
 *
 * Fail closed: `unauthenticated` wins over `forbidden` wherever several slots meet. Message text classifies only when
 * the whole message is a table code. Pure, synchronous, zero I/O.
 */
import {
  AUTH_DENIAL_CODE_KINDS,
  type AuthDenialKind,
  wireCodeOf,
} from '../core/http/auth-denial-codes.ts'
import { httpAuthDenialKind, isHttpAuthDeniedStatus } from '../core/http/next-flight.ts'
import type { DenialEvidence, OutcomeFacts, TargetOutcome } from './operation-types.ts'

const MAX_ERROR_JSON_DEPTH = 4

export const DENIAL_CODES: ReadonlySet<string> = new Set(Object.keys(AUTH_DENIAL_CODE_KINDS))
export const NOT_FOUND_CODES: ReadonlySet<string> = new Set([
  'NOT_FOUND',
  'RESOURCE_NOT_FOUND',
  'NOTFOUND',
])
export const INVALID_CODES: ReadonlySet<string> = new Set([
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
export const normalizeErrorCode = wireCodeOf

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
export function codeDenial(code: string | number): DenialEvidence {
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
export const statusKind = (status: number): AuthDenialKind =>
  httpAuthDenialKind(status) ?? 'forbidden'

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

/** Hit of a structured code slot (a table code, or a bare HTTP status number); `null` when it is neither. */
function codeHit(code: unknown): EnvelopeHit | null {
  const outcome = classifyErrorCode(code)
  if (outcome === null || (typeof code !== 'string' && typeof code !== 'number')) return null
  return outcome === 'denied'
    ? { outcome, denial: codeDenial(code), basis: 'code' }
    : { outcome, basis: 'code' }
}

/** Hit of a status slot (`403`, `"403"`, or a status spelled as a code): it names a kind but is no table code. */
function statusHit(st: unknown): EnvelopeHit | null {
  const code = typeof st === 'string' && /^\d{3}$/.test(st) ? Number(st) : st
  const hit = codeHit(code)
  if (hit?.outcome !== 'denied') return hit
  return { ...hit, denial: statusHintDenial(hit.denial.kind, `status_${String(st)}`) }
}

/**
 * Classify one structured error object (`{ code, message, extensions: { code }, data: { code, httpStatus } }`):
 * structured codes win over status hints, which win over message phrasing; `null` when nothing is recognized. When the
 * winning slot is a denial, an `unauthenticated` one in any other code or status slot wins over it, whatever the order
 * (`{ code: 'FORBIDDEN', errorCode: 'UNAUTHORIZED' }` names a dead session, never an authorization refusal).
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
  const http = isRecord(ext?.http) ? ext.http : undefined
  const hits = [
    ...[ext?.code, ext?.classification, data?.code].map(codeHit),
    ...[err.code, err.errorCode, err.type, err.error, err.err].map(codeHit),
    ...[data?.httpStatus, ext?.status, http?.status].map(statusHit),
    ...[err.status, err.statusCode, err.httpStatus].map(statusHit),
  ].filter(h => h !== null)
  const [first] = hits
  if (first?.outcome === 'denied') {
    const [head, ...others] = hits.filter(h => h.outcome === 'denied')
    return head ? mergeDenials([head, ...others]) : first
  }
  return (
    first ??
    messageHit(err.message) ??
    messageHit(err.error) ??
    messageHit(err.detail) ??
    messageHit(err.reason)
  )
}
