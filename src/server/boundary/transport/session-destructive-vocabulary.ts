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
import { assertNever } from '../../../shared/run-status.ts'

/**
 * Session-end operations (separator `-` / `_` / `.` / space / none between terms: `log-out`, `logOut`, `Log out`).
 * Matched unanchored on operation text and as a whole path segment by {@link segmentNames}; the `-all` variant
 * (`logout-all`) is the same term behind the structural bulk suffix ({@link splitBulkSuffix}).
 */
const SESSION_END_RE = /(?:log|sign)[-_.\s]?(?:out|off)/i
/**
 * Residual Heuristic (Debt): credential / account teardown families, kept narrow (one family per pattern so no single
 * pattern mixes vocabulary): session deletion, token / key / password / MFA rotation, account / org teardown, plan
 * cancellation, ownership transfer. Kept deliberately until the host carries a rotatable-persona attribute: it is the
 * only pre-wire guard keeping a shared, non-rotatable scan persona's credential alive for the whole run.
 */
const TEARDOWN_FAMILIES: readonly RegExp[] = [
  /(?:delete|destroy|revoke)[-_.\s]?(?:all[-_.\s]?)?sessions?/i,
  /(?:reset|revoke)[-_.\s]?tokens?|rotate[-_.\s]?(?:keys?|tokens?)|revoke[-_.\s]?all/i,
  /(?:change|reset)[-_.\s]?password|reset[-_.\s]?(?:mfa|2fa|totp)/i,
  /(?:delete|deactivate|close|destroy)[-_.\s]?(?:my[-_.\s]?)?(?:account|org(?:ani[sz]ation)?|team|workspace)/i,
  /cancel[-_.\s]?(?:subscription|plan)/i,
  /transfer[-_.\s]?ownership/i,
]
/** The session resource itself (`DELETE /api/session`, `DELETE /sessions/current`); `-all` via the bulk suffix. */
const SESSION_RESOURCE_RE = /^sessions?$/i
/** The bulk selector term: a bare segment (`/accounts/all/sessions`) or a `-all` / `All` suffix (`logout-all`). */
const BULK_TERM = 'all'

/**
 * A segment head (or adjacent-pair window) split at a trailing bulk selector: `bare_selector` = the head IS the
 * selector (`all`); `suffixed` = a term followed by at most one separator (`-` / `_` / `.` / whitespace) and the
 * selector (`logout-all`, `sessionsAll`), `base` being the term; `unsuffixed` = no bulk selector at all.
 */
type BulkSplit =
  | { readonly kind: 'bare_selector' }
  | { readonly kind: 'suffixed'; readonly base: string }
  | { readonly kind: 'unsuffixed' }

/** True for one bulk-suffix separator character: `-` / `_` / `.` or whitespace (the regex `[-_.\s]` class). */
function isTermSeparator(ch: string): boolean {
  return ch === '-' || ch === '_' || ch === '.' || (ch.length > 0 && ch.trim() === '')
}

/** Structural `-all` / `/all` split of one head ({@link BulkSplit}); case-insensitive, no vocabulary beyond `all`. */
function splitBulkSuffix(head: string): BulkSplit {
  const lower = head.toLowerCase()
  if (lower === BULK_TERM) return { kind: 'bare_selector' }
  if (!lower.endsWith(BULK_TERM)) return { kind: 'unsuffixed' }
  const stem = head.slice(0, -BULK_TERM.length)
  return { kind: 'suffixed', base: isTermSeparator(stem.slice(-1)) ? stem.slice(0, -1) : stem }
}

/** True when the head names `term` itself, or `term` behind a bulk suffix (`logout`, `logout-all`). */
function namesTermOrBulk(term: RegExp, head: string): boolean {
  if (fullMatch(term, head)) return true
  const split = splitBulkSuffix(head)
  return split.kind === 'suffixed' && fullMatch(term, split.base)
}

/**
 * True when the head (or adjacent-pair window) is a bulk session selector: a bare `all`, or a session end / session
 * resource behind a bulk suffix (`logout-all`, `sessions_all`): every session, never only the requesting one.
 */
function namesBulkSessionSelector(head: string): boolean {
  const split = splitBulkSuffix(head)
  switch (split.kind) {
    case 'bare_selector':
      return true
    case 'suffixed':
      return fullMatch(SESSION_END_RE, split.base) || fullMatch(SESSION_RESOURCE_RE, split.base)
    case 'unsuffixed':
      return false
    default:
      return assertNever(split, 'BulkSplit')
  }
}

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
 * True when some path segment's head (query / fragment ignored; tested raw AND percent-decoded; `.ext` / `;param`
 * suffix stripped: `/logout.php`, `/logout;jsessionid=..`) satisfies `names`.
 */
function someSegmentHead(
  pathOrPathAndQuery: string | null | undefined,
  names: (head: string) => boolean,
): boolean {
  return segmentSpellings(pathOrPathAndQuery).some(segments =>
    segments.some(seg => names(segmentHead(seg))),
  )
}

/** True when some segment head is exactly one of `families` ({@link someSegmentHead}). */
function segmentNames(
  families: readonly RegExp[],
  pathOrPathAndQuery: string | null | undefined,
): boolean {
  return someSegmentHead(pathOrPathAndQuery, head => families.some(re => fullMatch(re, head)))
}

/**
 * True when the path, judged WHOLE (every segment, before and after the session segment), reaches beyond the
 * requesting session: some segment or adjacent segment pair (`logout/all` judged as `logout-all`) names an `-all`
 * session end, an `-all` session resource, a bare bulk selector or a credential / account teardown, or a `DELETE`
 * ends on the plural sessions collection (`DELETE /users/me/sessions`).
 */
function pathReachesAccount(pathOrPathAndQuery: string | null | undefined, verb: string): boolean {
  const accountWide = (window: string): boolean =>
    namesBulkSessionSelector(window) || TEARDOWN_FAMILIES.some(re => fullMatch(re, window))
  return segmentSpellings(pathOrPathAndQuery).some(segments => {
    const heads = segments.map(segmentHead)
    if (heads.some(accountWide)) return true
    if (heads.slice(1).some((head, i) => accountWide(`${heads[i]}-${head}`))) return true
    const last = heads.at(-1) ?? ''
    // The plural resource with no member after it is the whole collection, not the requesting session.
    return (
      verb === 'DELETE' && fullMatch(SESSION_RESOURCE_RE, last) && last.toLowerCase().endsWith('s')
    )
  })
}

/**
 * The ONE strict RFC 9110 §9.2.1 safe-method set of the persona session shields (this pre-wire vocabulary and the
 * own-principal mutation fence in `persona-self-principal.ts`): a safe method never rotates a credential; every other
 * method is treated as state-changing. `QUERY` is deliberately EXCLUDED (unlike `core/http/method-semantics.ts`
 * `isSafeMethod`): a body-carrying `QUERY` to a teardown route stays blocked before the wire.
 */
// @syntactic-regex: rfc9110-safe-methods-strict
export const SAFE_METHODS: ReadonlySet<string> = new Set(['GET', 'HEAD', 'OPTIONS', 'TRACE'])

/** True when the path names a session-end route (logout / signout / logoff, `-all` variants). */
export function isLogoutPath(pathOrPathAndQuery: string | null | undefined): boolean {
  return someSegmentHead(pathOrPathAndQuery, head => namesTermOrBulk(SESSION_END_RE, head))
}

/**
 * What a request's PATH SHAPE + method would end, judged before the wire:
 *  - `safe`: nothing session-destructive (a safe method to a teardown route, or no session / teardown term at all);
 *  - `single_session_end`: ONLY the requesting session (a single-session logout route on any method, or `DELETE` on
 *    the session resource) and no segment anywhere in the path ({@link pathReachesAccount}) reaches another session,
 *    the account or a credential. The shape alone never proves WHOSE session is ended: the isolated-session exemption
 *    also proves every member carrier against host custody (`session-end-carriers.ts`);
 *  - `account_wide_teardown`: everything else destructive: a `-all` / bulk session end, credential rotation or
 *    account teardown on a state-changing method. Denied on every persona session.
 */
export type SessionDestructiveClassification =
  | { readonly kind: 'safe' }
  | { readonly kind: 'single_session_end' }
  | { readonly kind: 'account_wide_teardown' }

const SAFE: SessionDestructiveClassification = { kind: 'safe' }
const SINGLE_SESSION_END: SessionDestructiveClassification = { kind: 'single_session_end' }
const ACCOUNT_WIDE_TEARDOWN: SessionDestructiveClassification = { kind: 'account_wide_teardown' }

/**
 * The ONE session-destructive judgement ({@link SessionDestructiveClassification}): a session-end route is destructive
 * on ANY method, `DELETE` on the session resource and a state-changing request to a teardown route are destructive.
 * `method` absent = `GET` (the HTTP default).
 */
export function classifySessionDestructiveRequest(
  pathOrPathAndQuery: string | null | undefined,
  method: string | undefined,
): SessionDestructiveClassification {
  const verb = (method ?? 'GET').toUpperCase()
  const deletesSession =
    verb === 'DELETE' &&
    someSegmentHead(pathOrPathAndQuery, head => namesTermOrBulk(SESSION_RESOURCE_RE, head))
  const destructive =
    isLogoutPath(pathOrPathAndQuery) ||
    (!SAFE_METHODS.has(verb) &&
      (deletesSession || segmentNames(TEARDOWN_FAMILIES, pathOrPathAndQuery)))
  if (!destructive) return SAFE
  const endsOneSession =
    segmentNames([SESSION_END_RE], pathOrPathAndQuery) ||
    (verb === 'DELETE' && segmentNames([SESSION_RESOURCE_RE], pathOrPathAndQuery))
  return endsOneSession && !pathReachesAccount(pathOrPathAndQuery, verb)
    ? SINGLE_SESSION_END
    : ACCOUNT_WIDE_TEARDOWN
}

/** True when `method` on the path would destroy the requesting persona's own session or credential (any kind). */
export function isSessionDestructiveRequest(
  pathOrPathAndQuery: string | null | undefined,
  method: string | undefined,
): boolean {
  return classifySessionDestructiveRequest(pathOrPathAndQuery, method).kind !== 'safe'
}

/** True when the request's path shape ends ONLY the requesting session (`single_session_end`). */
export function isSessionScopedEndRequest(
  pathOrPathAndQuery: string | null | undefined,
  method: string | undefined,
): boolean {
  return classifySessionDestructiveRequest(pathOrPathAndQuery, method).kind === 'single_session_end'
}

/** True when the segment head addresses the single session itself: the session resource or a single-session end. */
function addressesOneSession(head: string): boolean {
  return fullMatch(SESSION_RESOURCE_RE, head) || fullMatch(SESSION_END_RE, head)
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

/** True when an operation name or control label (never a URL path) names a session-destructive operation. */
export function isSessionDestructiveOperationText(text: string | null | undefined): boolean {
  return Boolean(text) && [SESSION_END_RE, ...TEARDOWN_FAMILIES].some(re => re.test(text!))
}
