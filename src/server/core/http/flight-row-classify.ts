/**
 * Structural Flight row shapes (pure, zero I/O). A bare navigation-directive row is an object whose ONLY substantive
 * member is a string that is strictly an absolute `http(s)://` URL or a root-relative `/...` path: its member name is
 * never read (no redirect-key vocabulary), and a bare word (`{"name":"alice"}`) is never resolved as a relative
 * reference, so ordinary data rows keep their data semantics. A mixed row is never a directive, but its navigation
 * members ({@link navigationMembers}) still bound it: an auth-sink member beside other payload is never served data.
 */
import { type AuthDenialKind, authDenialCodeKindOf, wireCodeOf } from './auth-denial-codes.ts'
import { isBareEnvelope, isBareFailureToken, isEmptyMember } from './wire-failure-token.ts'

const hasPrefixCI = (s: string, prefix: string): boolean =>
  s.slice(0, prefix.length).toLowerCase() === prefix

/** Strictly an absolute `http(s)://` URL or a root-relative path (never a network-path `//` / `/\` reference). */
function isNavigationReference(s: string): boolean {
  if (s.startsWith('/')) return s[1] !== '/' && s[1] !== '\\'
  if (!hasPrefixCI(s, 'http://') && !hasPrefixCI(s, 'https://')) return false
  return URL.canParse(s)
}

/** The navigation target of a bare directive row (`{"to":"/login"}`), else `null` (data rows, mixed rows, non-URLs). */
export function bareNavigationDirective(row: Readonly<Record<string, unknown>>): string | null {
  let target: string | null = null
  for (const value of Object.values(row)) {
    if (isEmptyMember(value)) continue
    if (target !== null || typeof value !== 'string') return null
    target = value.trim()
  }
  return target !== null && isNavigationReference(target) ? target : null
}

/** Every top-level string member that is strictly a navigation reference (member names are never read). */
export function navigationMembers(row: Readonly<Record<string, unknown>>): string[] {
  const targets: string[] = []
  for (const value of Object.values(row)) {
    if (typeof value !== 'string') continue
    const target = value.trim()
    if (isNavigationReference(target)) targets.push(target)
  }
  return targets
}

/** The slots of a row that can hold a whole status / result / code wire token. */
const wireTokenSlots = (row: Readonly<Record<string, unknown>>): readonly unknown[] => [
  ...[row.status, row.statusCode, row.httpStatus, row.state, row.result, row.outcome],
  ...[row.code, row.errorCode, row.error_code],
]

/** True when a status / result / code slot is, as a whole, an auth-denial table code. */
export function namesAuthDenial(row: Readonly<Record<string, unknown>>): boolean {
  return wireTokenSlots(row).some(v => authDenialCodeKindOf(v) !== null)
}

/**
 * A bare error envelope whose status / result / code slot is an auth-denial table code or any other failure token
 * (`{"code":"invalid"}`). A domain record that carries a lifecycle word (`{"id":"inv_1","ownerId":"u_1","status":"failed"}`)
 * is no failure row. An auth-denial code beside a non-envelope member ({@link namesAuthDenial} on a row that is not bare)
 * is ambiguous: a refusal naming its resource, or a served record. The classifier reads it as neither data nor a denial.
 */
export function isBareFailureRow(row: Readonly<Record<string, unknown>>): boolean {
  return (
    isBareEnvelope(row) && (namesAuthDenial(row) || wireTokenSlots(row).some(isBareFailureToken))
  )
}

/**
 * True when a row carries a record member and does not declare its own failure (`ok: false`, an auth flag, a 401 / 403
 * status). Its denial words may be the record's own fields (`{"id":"d_1","status":"failed","error":"Forbidden"}`), so the
 * row is never a credited denial: the REST codec's `mixed` envelope rule.
 */
export function isUndeclaredRecordRow(
  row: Readonly<Record<string, unknown>>,
  declaresFailure: boolean,
): boolean {
  return !declaresFailure && !isBareEnvelope(row)
}

// @syntactic-regex: wire-grammar RFC 9110 §15.5.2 reason phrase of 401 (both spellings), not a semantic wordlist
const HTTP_401_REASON_PHRASES: ReadonlySet<string> = new Set(['UNAUTHORIZED', 'UNAUTHORISED'])

/**
 * {@link rowDenialKind} of one row. `refused_or_dead`: an explicit 403 status beside the bare 401 reason phrase. The
 * row alone cannot say which the server meant; only proof that the caller's session was live can.
 */
export type RowDenialKind = AuthDenialKind | 'refused_or_dead'

/**
 * Kind of an auth-denial row, over every slot the row classifier reads (its own, or an error member's):
 * `unauthenticated` when any names a dead / absent session: a 401 status (`statusKind`, the classifier's own status
 * grammar), a whole `unauthenticated` table code, or an authentication flag. One such slot wins over any `forbidden`
 * sibling, so a dead-session row never reads as an authorization refusal. One exception: the bare 401 reason phrase
 * in a message / error text slot names no session state, so beside an explicit 403 status on the same error or on the
 * row around it the row is `refused_or_dead`. Code and status slots are never ambiguous.
 */
export function rowDenialKind(
  row: Readonly<Record<string, unknown>>,
  statusKind: (raw: unknown) => AuthDenialKind | null,
): RowDenialKind {
  if (row.unauthorized === true || row.unauthenticated === true || row.authenticated === false)
    return 'unauthenticated'
  const isDeadCode = (v: unknown): boolean => authDenialCodeKindOf(v) === 'unauthenticated'
  const isReasonPhrase = (v: unknown): boolean =>
    typeof v === 'string' && HTTP_401_REASON_PHRASES.has(wireCodeOf(v))
  const statusesOf = (o: Readonly<Record<string, unknown>>): readonly unknown[] => [
    o.status,
    o.statusCode,
    o.httpStatus,
  ]
  const names403 = (o: Readonly<Record<string, unknown>>): boolean =>
    statusesOf(o).some(s => statusKind(s) === 'forbidden')
  const rowRefused = names403(row)
  const errors: readonly unknown[] = [
    ...[row.error, row.err, row.errorMessage, row.error_message, row.serverError],
    ...(Array.isArray(row.errors) ? (row.errors as unknown[]) : []),
  ]
  let ambiguous = false
  for (const carrier of [row, ...errors]) {
    const o =
      carrier && typeof carrier === 'object' && !Array.isArray(carrier)
        ? (carrier as Record<string, unknown>)
        : null
    if (
      o !== null &&
      (statusesOf(o).some(s => statusKind(s) === 'unauthenticated' || isDeadCode(s)) ||
        [o.state, o.result, o.outcome, o.code, o.errorCode, o.error_code].some(isDeadCode))
    )
      return 'unauthenticated'
    const refused = rowRefused || (o !== null && names403(o))
    const texts = o === null ? [carrier] : [o.error, o.message, o.detail, o.reason, o.msg]
    for (const text of texts.filter(isDeadCode)) {
      if (!refused || !isReasonPhrase(text)) return 'unauthenticated'
      ambiguous = true
    }
  }
  return ambiguous ? 'refused_or_dead' : 'forbidden'
}
