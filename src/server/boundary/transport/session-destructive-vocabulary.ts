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
/** The session resource itself (`DELETE /api/session`, `DELETE /sessions/current`), incl. the `-all` variant. */
const SESSION_RESOURCE_RE = /^sessions?(?:[-_.\s]?all)?$/i
/** The single-session subset of {@link SESSION_RESOURCE_RE} (no `-all` variant). */
const SESSION_RESOURCE_ONE_RE = /^sessions?$/i
/** A bare bulk selector segment (`/accounts/all/sessions`, `/all/sessions/logout`): every session, never one. */
const BULK_SEGMENT_RE = /^all$/i

/** Non-empty path segments per spelling (raw, then percent-decoded when well-formed; query / fragment ignored). */
function segmentSpellings(pathOrPathAndQuery: string | null | undefined): string[][] {
  if (!pathOrPathAndQuery) return []
  const path = pathOrPathAndQuery.split(/[?#]/, 1)[0] ?? ''
  const segments = (p: string): string[] => p.split('/').filter(seg => seg.length > 0)
  try {
    return [segments(path), segments(decodeURIComponent(path))]
  } catch {
    // Malformed percent-encoding: only the raw spelling is judged.
    return [segments(path)]
  }
}

/** A segment's head: the segment stripped of a `.ext` / `;param` suffix (`/logout.php`, `/logout;jsessionid=..`). */
function segmentHead(segment: string): string {
  return segment.split(/[.;]/, 1)[0] ?? ''
}

/** True when `re` matches the whole of `text`. */
function fullMatch(re: RegExp, text: string): boolean {
  const m = re.exec(text)
  return m !== null && m.index === 0 && m[0].length === text.length
}

/**
 * True when some path segment (query / fragment ignored; tested raw AND percent-decoded) is exactly an operation one of
 * `families` names, optionally followed by a `.ext` / `;param` suffix (`/logout.php`, `/logout;jsessionid=..`).
 */
function segmentNames(
  families: readonly RegExp[],
  pathOrPathAndQuery: string | null | undefined,
): boolean {
  return segmentSpellings(pathOrPathAndQuery).some(segments =>
    segments.some(seg => families.some(re => fullMatch(re, segmentHead(seg)))),
  )
}

/**
 * True when the path, judged WHOLE (every segment, before and after the session segment), reaches beyond the
 * requesting session: some segment or adjacent segment pair (`logout/all` judged as `logout-all`) names an `-all`
 * session end, an `-all` session resource, a bare bulk selector or a credential / account teardown, or a `DELETE`
 * ends on the plural sessions collection (`DELETE /users/me/sessions`).
 */
function pathReachesAccount(pathOrPathAndQuery: string | null | undefined, verb: string): boolean {
  const accountWide = (window: string): boolean =>
    (fullMatch(SESSION_END_RE, window) && !fullMatch(SESSION_END_ONE_RE, window)) ||
    (fullMatch(SESSION_RESOURCE_RE, window) && !fullMatch(SESSION_RESOURCE_ONE_RE, window)) ||
    fullMatch(BULK_SEGMENT_RE, window) ||
    TEARDOWN_FAMILIES.some(re => fullMatch(re, window))
  return segmentSpellings(pathOrPathAndQuery).some(segments => {
    const heads = segments.map(segmentHead)
    if (heads.some(accountWide)) return true
    if (heads.slice(1).some((head, i) => accountWide(`${heads[i]}-${head}`))) return true
    const last = heads.at(-1) ?? ''
    // The plural resource with no member after it is the whole collection, not the requesting session.
    return (
      verb === 'DELETE' &&
      fullMatch(SESSION_RESOURCE_ONE_RE, last) &&
      last.toLowerCase().endsWith('s')
    )
  })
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

/** True when the segment head addresses the single session itself: the session resource or a single-session end. */
function addressesOneSession(head: string): boolean {
  return fullMatch(SESSION_RESOURCE_ONE_RE, head) || fullMatch(SESSION_END_ONE_RE, head)
}

/**
 * True when the request's PATH SHAPE ends ONLY the requesting session (a single-session logout route on any method, or
 * `DELETE` on the session resource) and no segment anywhere in the path (prefix or suffix, {@link pathReachesAccount})
 * reaches another session, the account or a credential. The shape alone never proves WHOSE session is ended: the
 * isolated-session exemption also proves every member carrier against host custody (`session-end-carriers.ts`).
 */
export function isSessionScopedEndRequest(
  pathOrPathAndQuery: string | null | undefined,
  method: string | undefined,
): boolean {
  const verb = (method ?? 'GET').toUpperCase()
  const endsOneSession =
    segmentNames([SESSION_END_ONE_RE], pathOrPathAndQuery) ||
    (verb === 'DELETE' && segmentNames([SESSION_RESOURCE_ONE_RE], pathOrPathAndQuery))
  return endsOneSession && !pathReachesAccount(pathOrPathAndQuery, verb)
}

/**
 * One value a session-end path carries, by position: `route` = a segment BEFORE the first session-addressing segment
 * (`/users/<id>/sessions/logout`: a route literal or a principal / session selector), `member` = a segment AFTER it
 * that is not itself session-addressing (`/sessions/<id>`) or any segment's `;param` value. Session-addressing
 * segments themselves carry no value. Every spelling (raw + percent-decoded) contributes its own carriers.
 */
export interface SessionEndPathCarrier {
  readonly position: 'route' | 'member'
  readonly value: string
}

/** Every value carrier of a session-end path ({@link SessionEndPathCarrier}); judged by `session-end-carriers.ts`. */
export function sessionEndPathCarriers(
  pathOrPathAndQuery: string | null | undefined,
): SessionEndPathCarrier[] {
  const out: SessionEndPathCarrier[] = []
  for (const segments of segmentSpellings(pathOrPathAndQuery)) {
    const first = segments.findIndex(seg => addressesOneSession(segmentHead(seg)))
    segments.forEach((seg, i) => {
      const [bare = '', ...params] = seg.split(';')
      for (const param of params)
        out.push({ position: 'member', value: param.slice(param.indexOf('=') + 1) })
      if (addressesOneSession(segmentHead(bare))) return
      out.push({ position: first < 0 || i < first ? 'route' : 'member', value: bare })
    })
  }
  return out
}

/** True when some path segment is exactly a credential resource (`password`, `passwd`, `credential(s)`). */
export function namesCredentialResource(pathOrPathAndQuery: string | null | undefined): boolean {
  return segmentNames([CREDENTIAL_RESOURCE_RE], pathOrPathAndQuery)
}

/** True when an operation name or control label (never a URL path) names a session-destructive operation. */
export function isSessionDestructiveOperationText(text: string | null | undefined): boolean {
  return Boolean(text) && [SESSION_END_RE, ...TEARDOWN_FAMILIES].some(re => re.test(text!))
}
