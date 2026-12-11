import type { AdmissionRequest } from './request-admission-types.ts'
import { isLogoutPath, isSessionDestructiveRequest } from './session-destructive-vocabulary.ts'

/**
 * Single authoritative self-credential lifecycle shield (session end + credential / account teardown) over the shared
 * `session-destructive-vocabulary.ts` the browser `safe_interactive` guard also reads.
 *
 * A shared test persona's credential is the scan's custody: an authenticated request that logs it out, deletes its
 * session, rotates / revokes its token or key, resets its password / MFA, tears down its account / org, cancels its
 * plan or transfers ownership bricks that persona for every worker for the rest of the run. Passive discovery skips
 * logout paths for personas (`isLogoutPath`), and `RequestAdmissionEngine` denies every session-destructive request
 * unless the caller explicitly isolated / opted in (`allowSessionDestructive`, or a deliberate `authMutation` probe)
 * for revocation testing.
 */
export { isLogoutPath } from './session-destructive-vocabulary.ts'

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
  return isSessionDestructiveRequest(input.pathname, input.method)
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
      'Authenticated self-credential rotation or account teardown (session deletion, reset/revoke/rotate token or ' +
      'key, password / MFA reset, account / org teardown, plan cancellation, ownership transfer) by a shared persona ' +
      'would brick its session for the whole run; use an isolated ' +
      'session or ctx.prove.revocation / ctx.prove.authTakeover for deliberate rotation testing.',
  }
}
