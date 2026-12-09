import type { AdmissionRequest } from './request-admission-types.ts'

/**
 * Single authoritative self-credential lifecycle shield (logout / signout + self-credential rotation).
 *
 * A shared test persona's credential is the scan's custody: an authenticated request that logs it out, rotates /
 * revokes its token or key, changes its password, or deletes its account bricks that persona for every worker for the
 * rest of the run. Passive discovery skips logout paths for personas, and `RequestAdmissionEngine` denies every
 * session-destructive request unless the caller explicitly isolated / opted in (`allowSessionDestructive`, or a
 * deliberate `authMutation` probe) for revocation testing.
 */
const LOGOUT_SEGMENT_RE = /(?:^|\/)(?:log[-_]?out|sign[-_]?out)(?:[/.;]|$)/i
const SELF_CREDENTIAL_ROTATION_SEGMENT_RE =
  /(?:^|\/)(?:reset[-_]?token|revoke[-_]?token|rotate[-_]?(?:key|token)|change[-_]?password|delete[-_]?account)(?:[/.;]|$)/i
/** RFC 9110 safe methods never rotate a credential; every other method is treated as state-changing. */
const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS', 'TRACE'])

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

/** True when the path names a logout / signout route (passive discovery never sends a persona there). */
export function isLogoutPath(pathOrPathAndQuery: string | null | undefined): boolean {
  return pathMatches(LOGOUT_SEGMENT_RE, pathOrPathAndQuery)
}

/**
 * True when `method` on the path would destroy the requesting persona's own credential: logout / signout on ANY method
 * (a `GET /logout` revokes too), or a state-changing request to a self-credential rotation route (reset / revoke /
 * rotate token or key, change password, delete account). `method` absent = `GET` (the HTTP default).
 */
export function isSessionDestructivePath(
  pathOrPathAndQuery: string | null | undefined,
  method: string | undefined,
): boolean {
  if (isLogoutPath(pathOrPathAndQuery)) return true
  if (SAFE_METHODS.has((method ?? 'GET').toUpperCase())) return false
  return pathMatches(SELF_CREDENTIAL_ROTATION_SEGMENT_RE, pathOrPathAndQuery)
}

/**
 * Shared session-destructive predicate: true when a persona-authenticated request (or same-origin redirect hop still
 * carrying persona credentials) would hit a session-destructive route without an explicit isolation / revocation
 * opt-in (`!allowSessionDestructive && !authMutation`). Used by admission (`sessionDestructiveLogoutDenial`) and the
 * H1 redirect follower so neither path can bypass it. A redirect hop without `method` is checked as `GET`.
 */
export function shouldBlockSessionDestructiveLogout(input: {
  readonly hasPersona: boolean
  readonly pathname: string
  readonly method?: string | undefined
  readonly allowSessionDestructive: boolean
  readonly hasAuthMutation: boolean
}): boolean {
  if (!input.hasPersona || input.hasAuthMutation || input.allowSessionDestructive) return false
  return isSessionDestructivePath(input.pathname, input.method)
}

/** Structured admission denial for an unmarked persona-authenticated session-destructive request (null => no denial). */
export function sessionDestructiveLogoutDenial(
  request: Pick<
    AdmissionRequest,
    'kind' | 'method' | 'personaHandle' | 'authMutation' | 'allowSessionDestructive'
  >,
  pathname: string,
): { readonly matchedRule: string; readonly reason: string } | null {
  const kind = request.kind ?? 'http'
  if (kind !== 'http' && kind !== 'http2') return null
  const blocked = shouldBlockSessionDestructiveLogout({
    hasPersona: Boolean(request.personaHandle),
    pathname,
    method: request.method,
    allowSessionDestructive: request.allowSessionDestructive === true,
    hasAuthMutation: Boolean(request.authMutation),
  })
  if (!blocked) return null
  if (isLogoutPath(pathname))
    return {
      matchedRule: 'session_guard:authenticated_logout',
      reason:
        'Authenticated logout/signout requests are blocked to protect the live persona session; ' +
        'use ctx.prove.revocation or ctx.prove.authTakeover for deliberate revocation testing.',
    }
  return {
    matchedRule: 'session_guard:self_credential_rotation',
    reason:
      'Authenticated self-credential rotation (reset/revoke/rotate token or key, change password, ' +
      'delete account) by a shared persona would brick its session for the whole run; use an isolated ' +
      'session or ctx.prove.revocation / ctx.prove.authTakeover for deliberate rotation testing.',
  }
}
