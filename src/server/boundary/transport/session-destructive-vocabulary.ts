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

/**
 * Session-end operations (separator `-` / `_` / `.` / space / none between terms: `log-out`, `logOut`, `Log out`).
 * Every family is matched unanchored on operation text and as a whole path segment by {@link segmentNames}.
 */
const SESSION_END_RE = /(?:log|sign)[-_.\s]?(?:out|off)(?:[-_.\s]?all)?/i
/** The single-session subset of {@link SESSION_END_RE} (no `-all` variant): ends only the requesting session. */
const SESSION_END_ONE_RE = /(?:log|sign)[-_.\s]?(?:out|off)/i
/**
 * Credential / account teardown families, kept narrow (one family per pattern so no single pattern mixes vocabulary):
 * session deletion, token / key / password / MFA rotation, account / org teardown, plan cancellation, ownership transfer.
 */
const TEARDOWN_FAMILIES: readonly RegExp[] = [
  /(?:delete|destroy|revoke)[-_.\s]?(?:all[-_.\s]?)?sessions?/i,
  /(?:reset|revoke)[-_.\s]?tokens?|rotate[-_.\s]?(?:keys?|tokens?)|revoke[-_.\s]?all/i,
  /(?:change|reset)[-_.\s]?password|reset[-_.\s]?(?:mfa|2fa|totp)/i,
  /(?:delete|deactivate|close|destroy)[-_.\s]?(?:my[-_.\s]?)?(?:account|org(?:ani[sz]ation)?|team|workspace)/i,
  /cancel[-_.\s]?(?:subscription|plan)/i,
  /transfer[-_.\s]?ownership/i,
]
/**
 * A credential resource (`/users/{id}/password`, `/api/credentials`): unlike {@link TEARDOWN_FAMILIES} it does not say
 * WHOSE credential it rotates, so it is never session-destructive alone; the broker blocks it on a shared persona
 * session only when the path also names that persona's own attested principal (`persona-self-principal.ts`).
 */
const CREDENTIAL_RESOURCE_RE = /pass(?:word|wd)|credentials?/i
/** The session resource itself (`DELETE /api/session`, `DELETE /sessions/current`). */
const SESSION_RESOURCE_RE = /^sessions?$/i

/**
 * True when some path segment (query / fragment ignored; tested raw AND percent-decoded) is exactly an operation one of
 * `families` names, optionally followed by a `.ext` / `;param` suffix (`/logout.php`, `/logout;jsessionid=..`).
 */
function segmentNames(
  families: readonly RegExp[],
  pathOrPathAndQuery: string | null | undefined,
): boolean {
  if (!pathOrPathAndQuery) return false
  const path = pathOrPathAndQuery.split(/[?#]/, 1)[0] ?? ''
  const whole = (p: string): boolean =>
    p.split('/').some(seg => {
      const head = seg.split(/[.;]/, 1)[0] ?? ''
      return families.some(re => {
        const m = re.exec(head)
        return m !== null && m.index === 0 && m[0].length === head.length
      })
    })
  if (whole(path)) return true
  try {
    return whole(decodeURIComponent(path))
  } catch {
    // Malformed percent-encoding: the raw path was already checked above.
    return false
  }
}

/** RFC 9110 safe methods never rotate a credential; every other method is treated as state-changing. */
const SAFE_METHODS: ReadonlySet<string> = new Set(['GET', 'HEAD', 'OPTIONS', 'TRACE'])

/** True when the path names a session-end route (logout / signout / logoff, `-all` variants). */
export function isLogoutPath(pathOrPathAndQuery: string | null | undefined): boolean {
  return segmentNames([SESSION_END_RE], pathOrPathAndQuery)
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
  if (verb === 'DELETE' && segmentNames([SESSION_RESOURCE_RE], pathOrPathAndQuery)) return true
  return segmentNames(TEARDOWN_FAMILIES, pathOrPathAndQuery)
}

/**
 * True when the request ends ONLY the requesting session (a single-session logout route on any method, or `DELETE` on
 * the session resource), never another session, the account or a credential. A run-isolated persona session (its own
 * minted login) may do this without touching the shared persona session; every other session-destructive operation
 * (`-all` session ends, credential rotation, account teardown) reaches the account itself and stays shielded.
 */
export function isSessionScopedEndRequest(
  pathOrPathAndQuery: string | null | undefined,
  method: string | undefined,
): boolean {
  if (segmentNames([SESSION_END_ONE_RE], pathOrPathAndQuery)) return true
  return (
    (method ?? 'GET').toUpperCase() === 'DELETE' &&
    segmentNames([SESSION_RESOURCE_RE], pathOrPathAndQuery)
  )
}

/** True when some path segment is exactly a credential resource (`password`, `passwd`, `credential(s)`). */
export function namesCredentialResource(pathOrPathAndQuery: string | null | undefined): boolean {
  return segmentNames([CREDENTIAL_RESOURCE_RE], pathOrPathAndQuery)
}

/** True when an operation name or control label (never a URL path) names a session-destructive operation. */
export function isSessionDestructiveOperationText(text: string | null | undefined): boolean {
  return Boolean(text) && [SESSION_END_RE, ...TEARDOWN_FAMILIES].some(re => re.test(text!))
}
