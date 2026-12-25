import { authDenialCodeKindOf, wireCodeOf } from './auth-denial-codes.ts'

/**
 * Generic (non-auth) failure token, whole or as the trailing `._:-` segment (`error`, `subscribe_failed`, `req:denied`,
 * `INTERNAL_SERVER_ERROR`): the one failure-word grammar the REST envelope `status`, WS frame `type`, and Flight error
 * rows share (re-exported by `protocol/codecs/rest.ts`). Auth denials read the code table, never this token.
 */
export const GENERIC_FAILURE_TOKEN_RE =
  /(?:^|[._:-])(?:error|err|fail(?:ed|ure)?|denied|reject(?:ed)?)$/i

/** True when `token` (a status value, frame `type`, or canonical wire code) is a {@link GENERIC_FAILURE_TOKEN_RE} token. */
export function isGenericFailureToken(token: string): boolean {
  return GENERIC_FAILURE_TOKEN_RE.test(token)
}

// @syntactic-regex: wire-grammar (exact whole `status` / `code` wire tokens of a bare error envelope), not a semantic wordlist
const BARE_FAILURE_CODES: ReadonlySet<string> = new Set([
  'REFUSED',
  'BLOCKED',
  'DISALLOWED',
  'INVALID',
  'NOT_FOUND',
  'NOTFOUND',
  'TIMEOUT',
  'ABORTED',
  'CANCELLED',
  'CANCELED',
])

/**
 * True when `raw` is, as a whole wire code, a failure token of any kind: generic, bare-only, or an auth-denial table code.
 * These are ordinary lifecycle values of a domain record too (`{ id, status: "failed" }`), so a token decides an outcome
 * only on a row that is a bare envelope ({@link isBareEnvelope}).
 */
export function isBareFailureToken(raw: unknown): boolean {
  if (typeof raw !== 'string') return false
  const code = wireCodeOf(raw)
  return (
    isGenericFailureToken(code) ||
    BARE_FAILURE_CODES.has(code) ||
    authDenialCodeKindOf(raw) !== null
  )
}

/** Absent / empty members carry no payload (`null`, `''`, `[]`, `{}`). */
export function isEmptyMember(value: unknown): boolean {
  if (value === null || value === undefined) return true
  if (typeof value === 'string') return value.trim().length === 0
  if (Array.isArray(value)) return value.length === 0
  return typeof value === 'object' && Object.keys(value).length === 0
}

// @syntactic-regex: wire-grammar RFC 9457 §3 JSON error-envelope member names (+ common serializers), separator-folded
const BARE_ENVELOPE_MEMBERS: ReadonlySet<string> = new Set([
  ...['status', 'statuscode', 'httpstatus', 'state', 'result', 'outcome', 'code', 'errorcode'],
  ...['error', 'err', 'errors', 'errormessage', 'errordescription', 'servererror'],
  ...['validationerrors', 'fielderrors', 'formerrors'],
  ...['message', 'msg', 'detail', 'details', 'reason', 'title', 'type', 'instance'],
  ...['success', 'ok', 'data', 'timestamp', 'path', 'requestid', 'traceid', 'correlationid'],
])

/**
 * True when no member outside the error-envelope grammar carries payload. Empty members and boolean flags name no record,
 * so they keep a row bare; any other string, number, object or array member (`id`, `ownerId`, `amount`) makes it a record.
 */
export function isBareEnvelope(row: Readonly<Record<string, unknown>>): boolean {
  return Object.entries(row).every(
    ([name, value]) =>
      typeof value === 'boolean' ||
      isEmptyMember(value) ||
      BARE_ENVELOPE_MEMBERS.has(name.toLowerCase().replaceAll('_', '').replaceAll('-', '')),
  )
}
