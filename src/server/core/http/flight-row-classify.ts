/**
 * Structural Flight row shapes (pure, zero I/O). A bare navigation-directive row is an object whose ONLY substantive
 * member is a string that is strictly an absolute `http(s)://` URL or a root-relative `/...` path: its member name is
 * never read (no redirect-key vocabulary), and a bare word (`{"name":"alice"}`) is never resolved as a relative
 * reference, so ordinary data rows keep their data semantics. A mixed row is never a directive, but its navigation
 * members ({@link navigationMembers}) still bound it: an auth-sink member beside other payload is never served data.
 */
import { type AuthDenialKind, authDenialCodeKindOf, wireCodeOf } from './auth-denial-codes.ts'

/** Absent / empty members carry no payload beside the directive (`null`, `''`, `[]`, `{}`). */
function isEmptyMember(value: unknown): boolean {
  if (value === null || value === undefined) return true
  if (typeof value === 'string') return value.trim().length === 0
  if (Array.isArray(value)) return value.length === 0
  return typeof value === 'object' && Object.keys(value).length === 0
}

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

// @syntactic-regex: wire-grammar RFC 9110 §15.5.2 reason phrase of 401 (both spellings), not a semantic wordlist
const HTTP_401_REASON_PHRASES: ReadonlySet<string> = new Set(['UNAUTHORIZED', 'UNAUTHORISED'])

/**
 * Kind of an auth-denial row, over every slot the row classifier reads (its own, or an error member's):
 * `unauthenticated` when any names a dead / absent session: a 401 status (`statusKind`, the classifier's own status
 * grammar), a whole `unauthenticated` table code, or an authentication flag. One such slot wins over any `forbidden`
 * sibling, so a dead-session row never reads as an authorization refusal. One exception: the bare 401 reason phrase
 * in a message / error text slot names no session state, so an explicit 403 status on the same error or on the row
 * around it decides (a status outranks message text, as in the REST reading). Code and status slots never yield.
 */
export function rowDenialKind(
  row: Readonly<Record<string, unknown>>,
  statusKind: (raw: unknown) => AuthDenialKind | null,
): AuthDenialKind {
  if (row.unauthorized === true || row.unauthenticated === true || row.authenticated === false)
    return 'unauthenticated'
  const isDeadCode = (v: unknown): boolean => authDenialCodeKindOf(v) === 'unauthenticated'
  const isDeadText = (v: unknown, refused: boolean): boolean =>
    isDeadCode(v) &&
    !(refused && typeof v === 'string' && HTTP_401_REASON_PHRASES.has(wireCodeOf(v)))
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
  const dead = [row, ...errors].some(carrier => {
    if (!carrier || typeof carrier !== 'object' || Array.isArray(carrier))
      return isDeadText(carrier, rowRefused)
    const o = carrier as Record<string, unknown>
    const refused = rowRefused || names403(o)
    return (
      statusesOf(o).some(s => statusKind(s) === 'unauthenticated' || isDeadCode(s)) ||
      [o.state, o.result, o.outcome, o.code, o.errorCode, o.error_code].some(isDeadCode) ||
      [o.error, o.message, o.detail, o.reason, o.msg].some(v => isDeadText(v, refused))
    )
  })
  return dead ? 'unauthenticated' : 'forbidden'
}
