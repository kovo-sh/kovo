import type { AdmissionRequest } from './request-admission-types.ts'
import {
  isLogoutPath,
  isSessionDestructiveRequest,
  isSessionScopedEndRequest,
} from './session-destructive-vocabulary.ts'

/**
 * Single authoritative self-credential lifecycle shield (session end + credential / account teardown) over the shared
 * `session-destructive-vocabulary.ts` the browser `safe_interactive` guard also reads.
 *
 * A shared test persona's credential is the scan's custody: an authenticated request that logs it out, deletes its
 * session, rotates / revokes its token or key, resets its password / MFA, tears down its account / org, cancels its
 * plan or transfers ownership bricks that persona for every worker for the rest of the run. Passive discovery skips
 * logout paths for personas (`isLogoutPath`), and `RequestAdmissionEngine` denies every session-destructive request
 * unless the caller explicitly opted in (`allowSessionDestructive`, or a deliberate `authMutation` probe) or the
 * request rides a run-isolated persona session (`resolveIsolatedSessionKey`, e.g. a `kovo-run --prove` round session)
 * and ends only that session (`isSessionScopedEndRequest`): an isolated session is a separately minted login, so
 * logging it out cannot brick the shared persona, while `-all` session ends, credential rotation and account teardown
 * reach the shared account and stay denied for every session. Admission sees the DECLARED isolation; the exchange
 * stage re-checks the EFFECTIVE isolation after persona resolution (a failed isolated mint falls back to the shared
 * persona headers, which stays denied).
 */
export { isLogoutPath } from './session-destructive-vocabulary.ts'

/**
 * Shared session-destructive predicate: true when a persona-authenticated request (or same-origin redirect hop still
 * carrying persona credentials) would hit a session-destructive route without an explicit revocation opt-in
 * (`!allowSessionDestructive && !authMutation`), unless a run-isolated session ends only itself. Used by admission
 * (`sessionDestructiveLogoutDenial`), the exchange-stage effective-session re-check and the H1 redirect follower so no
 * path can bypass it. A redirect hop without `method` is checked as `GET`.
 */
export function shouldBlockSessionDestructiveLogout(input: {
  readonly hasPersona: boolean
  readonly pathname: string
  readonly method?: string | undefined
  readonly allowSessionDestructive: boolean
  readonly hasAuthMutation: boolean
  /** The request rides a run-isolated persona session (its own minted login), never the shared persona session. */
  readonly isolatedSession: boolean
}): boolean {
  if (!input.hasPersona || input.hasAuthMutation || input.allowSessionDestructive) return false
  if (!isSessionDestructiveRequest(input.pathname, input.method)) return false
  return !(input.isolatedSession && isSessionScopedEndRequest(input.pathname, input.method))
}

/** Host fact for the caller: where session-destructive verification (logout / rotation / revocation) is admitted. */
const ISOLATED_SESSION_HINT =
  'for revocation testing, end a run-isolated persona session instead (a `kovo-run --prove` round session or an ' +
  'explicit isolated `session` label): its separately minted login may single-session logout or DELETE its session.'

/** Structured denial for a shielded persona session-destructive request (null => no denial). */
export function sessionDestructiveLogoutDenial(
  request: Pick<
    AdmissionRequest,
    | 'kind'
    | 'method'
    | 'personaHandle'
    | 'authMutation'
    | 'allowSessionDestructive'
    | 'isolatedPersonaSession'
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
    isolatedSession: request.isolatedPersonaSession === true,
  })
  if (!blocked) return null
  if (isLogoutPath(pathname))
    return {
      matchedRule: 'session_guard:authenticated_logout',
      reason:
        'Authenticated logout/signout requests are blocked on the shared persona session (and `-all` variants on ' +
        `every session) to protect it for every worker; ${ISOLATED_SESSION_HINT}`,
    }
  return {
    matchedRule: 'session_guard:self_credential_rotation',
    reason:
      'Authenticated self-credential rotation or account teardown (session deletion, reset/revoke/rotate token or ' +
      'key, password / MFA reset, account / org teardown, plan cancellation, ownership transfer) would brick the ' +
      `shared persona for the whole run (only session deletion is admitted, from an isolated session); ` +
      ISOLATED_SESSION_HINT,
  }
}
