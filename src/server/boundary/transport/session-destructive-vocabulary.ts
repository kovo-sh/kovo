/**
 * The ONE session-destructive operation vocabulary shared by the broker path shield (`session-destructive-path.ts`)
 * and the browser `safe_interactive` body-operation guard (`scoped-browser-request-policy.ts`), so the two boundaries
 * can never drift apart (one protecting ownership transfer, the other token rotation).
 *
 * Two families with different method semantics on the broker side:
 *  - session end (logout / signout / logoff, incl. the `-all` variants): destructive on ANY method (`GET /logout`);
 *  - credential / account teardown (token / key rotation, password / MFA reset, account / org / team / workspace
 *    teardown, session deletion, plan cancellation, ownership transfer): destructive on state-changing methods.
 * Paths match whole segments (raw and percent-decoded); operation names / control labels match anywhere in the text.
 */

/** Word separator between the terms of one operation (`log-out`, `log_out`, `logOut`, `Log out`, `log.out`). */
const SEP = '[-_.\\s]?'

const SESSION_END_TERMS = [`(?:log|sign)${SEP}(?:out|off)(?:${SEP}all)?`]

const TEARDOWN_TERMS = [
  `(?:reset|revoke)${SEP}tokens?`,
  `rotate${SEP}(?:keys?|tokens?)`,
  `revoke${SEP}all`,
  `(?:change|reset)${SEP}password`,
  `reset${SEP}(?:mfa|2fa|totp)`,
  `(?:delete|deactivate|close|destroy)${SEP}(?:my${SEP})?(?:account|org(?:ani[sz]ation)?|team|workspace)`,
  `(?:delete|destroy|revoke)${SEP}(?:all${SEP})?sessions?`,
  `cancel${SEP}(?:subscription|plan)`,
  `transfer${SEP}ownership`,
]

const alternation = (terms: readonly string[]): string => `(?:${terms.join('|')})`
/** Whole path segment (terminated by `/`, `.`, `;` or end) naming one of `terms`. */
const segmentRe = (terms: readonly string[]): RegExp =>
  new RegExp(`(?:^|/)${alternation(terms)}(?:[/.;]|$)`, 'i')

const SESSION_END_SEGMENT_RE = segmentRe(SESSION_END_TERMS)
const TEARDOWN_SEGMENT_RE = segmentRe(TEARDOWN_TERMS)
/** A path segment naming the session resource itself (`DELETE /api/session`, `DELETE /sessions/current`). */
const SESSION_RESOURCE_SEGMENT_RE = /(?:^|\/)sessions?(?:[/.;]|$)/i
const OPERATION_TEXT_RE = new RegExp(alternation([...SESSION_END_TERMS, ...TEARDOWN_TERMS]), 'i')

/** RFC 9110 safe methods never rotate a credential; every other method is treated as state-changing. */
const SAFE_METHODS: ReadonlySet<string> = new Set(['GET', 'HEAD', 'OPTIONS', 'TRACE'])

/** Path (query / fragment ignored) tested raw AND percent-decoded so an encoded segment cannot slip past `re`. */
function pathMatches(re: RegExp, pathOrPathAndQuery: string | null | undefined): boolean {
  if (!pathOrPathAndQuery) return false
  const path = pathOrPathAndQuery.split(/[?#]/, 1)[0] ?? ''
  if (re.test(path)) return true
  try {
    return re.test(decodeURIComponent(path))
  } catch {
    // Malformed percent-encoding: the raw path was already checked above.
    return false
  }
}

/** True when the path names a session-end route (logout / signout / logoff, `-all` variants). */
export function isLogoutPath(pathOrPathAndQuery: string | null | undefined): boolean {
  return pathMatches(SESSION_END_SEGMENT_RE, pathOrPathAndQuery)
}

/**
 * True when `method` on the path would destroy the requesting persona's own session or credential: a session-end route
 * on ANY method, `DELETE` on the session resource, or a state-changing request to a teardown route. `method` absent =
 * `GET` (the HTTP default).
 */
export function isSessionDestructiveRequest(
  pathOrPathAndQuery: string | null | undefined,
  method: string | undefined,
): boolean {
  if (isLogoutPath(pathOrPathAndQuery)) return true
  const verb = (method ?? 'GET').toUpperCase()
  if (SAFE_METHODS.has(verb)) return false
  if (verb === 'DELETE' && pathMatches(SESSION_RESOURCE_SEGMENT_RE, pathOrPathAndQuery)) return true
  return pathMatches(TEARDOWN_SEGMENT_RE, pathOrPathAndQuery)
}

/** True when an operation name or control label (never a URL path) names a session-destructive operation. */
export function isSessionDestructiveOperationText(text: string | null | undefined): boolean {
  return Boolean(text) && OPERATION_TEXT_RE.test(text!)
}
