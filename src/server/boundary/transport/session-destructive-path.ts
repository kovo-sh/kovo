import { assertNever } from '../../../shared/run-status.ts'
import type { AdmissionRequest } from './request-admission-types.ts'
import {
  type SessionEndCustody,
  type SessionEndRequest,
  sessionEndBodyOf,
  sessionEndCarriersAreOwn,
} from './session-end-carriers.ts'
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
 * and ends only that session: the WHOLE path shape is single-session (`isSessionScopedEndRequest`) and every carrier
 * (path prefix + suffix, query, body, caller headers) is proven against host custody to address only that session
 * (`sessionEndCarriersAreOwn`). An isolated session is a separately minted login, so logging it out cannot brick the
 * shared persona, while `-all` / bulk session ends, sibling-addressed ends, credential rotation and account teardown
 * stay denied for every session. Admission sees only the DECLARED isolation (no minted custody yet) and judges the path
 * shape; the exchange stage re-judges every wire hop with the EFFECTIVE minted custody (a failed isolated mint falls
 * back to the shared persona headers, which stays denied).
 *
 * Credential rotation changes the ACCOUNT credential, not one session: an isolated session shares its persona's
 * password / factor, so rotating from it still bricks the shared persona. The C56 M10a `credential_rotation` step-up
 * effect is admissible only on a dedicated rotatable persona; until the host carries that persona attribute, every
 * scan persona (shared or isolated session) stays denied here.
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
  readonly request: SessionEndRequest
  readonly method?: string | undefined
  readonly allowSessionDestructive: boolean
  readonly hasAuthMutation: boolean
  readonly session: SessionEndCustody
}): boolean {
  if (!input.hasPersona || input.hasAuthMutation || input.allowSessionDestructive) return false
  const { pathAndQuery } = input.request
  if (!isSessionDestructiveRequest(pathAndQuery, input.method)) return false
  if (!isSessionScopedEndRequest(pathAndQuery, input.method)) return true
  switch (input.session.kind) {
    case 'shared':
      return true
    case 'isolated_declared':
      return false // path shape only; every wire hop re-judges the carriers with the minted custody
    case 'isolated_minted':
      return !sessionEndCarriersAreOwn(input.request, input.session)
    default:
      return assertNever(input.session, 'SessionEndCustody')
  }
}

/**
 * Host fact for the caller: an isolated session exists only for a `login` persona. `mintIsolatedPersonaSession`
 * returns null for a static `cookie` / `bearer` / `header` persona (no login flow to replay), and the exchange stage
 * then rides the shared persona session (`SHARED_SESSION_END_CUSTODY`), so a declared isolated session cannot exempt it.
 */
const STATIC_PERSONA_ISOLATION_FACT =
  'Isolated sessions are minted only for `login` personas: a static cookie / bearer / header persona has no login ' +
  'to replay, so a request declaring an isolated session for it falls back to the shared persona session and stays ' +
  'denied here. If this request already declared an isolated session, the persona is static: verify revocation ' +
  'with a `login` persona instead of retrying the same request.'

/** Host fact for the caller: where session-destructive verification (logout / rotation / revocation) is admitted. */
const ISOLATED_SESSION_HINT =
  'for revocation testing, end a run-isolated persona session instead (a `kovo-run --prove` round session or an ' +
  'explicit isolated `session` label): its separately minted login may single-session logout or DELETE its own ' +
  "session. Every query, body and custom-header value (and every member path segment) must be that session's own " +
  'minted id; a sibling session / principal id, a bulk selector or any other value stays denied. ' +
  STATIC_PERSONA_ISOLATION_FACT

/**
 * Structured denial for a shielded persona session-destructive request (null => no denial). `pathAndQuery` is the
 * request target with its query; `headers` / `body` / `multipartParts` are the caller's own carriers; `session` is
 * the session the request rides (admission: shared or declared isolated; exchange: shared or minted isolated).
 */
export function sessionDestructiveLogoutDenial(
  request: Pick<
    AdmissionRequest,
    'kind' | 'method' | 'personaHandle' | 'authMutation' | 'allowSessionDestructive' | 'headers'
  > & {
    readonly body?: string | Buffer | undefined
    readonly multipartParts?: AdmissionRequest['multipartParts']
  },
  pathAndQuery: string,
  session: SessionEndCustody,
): { readonly matchedRule: string; readonly reason: string } | null {
  const kind = request.kind ?? 'http'
  if (kind !== 'http' && kind !== 'http2') return null
  const callerHeaders = request.headers ?? {}
  const blocked = shouldBlockSessionDestructiveLogout({
    hasPersona: Boolean(request.personaHandle),
    request: {
      pathAndQuery,
      body: sessionEndBodyOf(
        request.body,
        callerHeaders,
        (request.multipartParts?.length ?? 0) > 0,
      ),
      callerHeaders,
    },
    method: request.method,
    allowSessionDestructive: request.allowSessionDestructive === true,
    hasAuthMutation: Boolean(request.authMutation),
    session,
  })
  if (!blocked) return null
  if (isLogoutPath(pathAndQuery))
    return {
      matchedRule: 'session_guard:authenticated_logout',
      reason:
        'Authenticated logout/signout requests are blocked on the shared persona session (and `-all`, bulk or sibling-addressed ' +
        `ends on every session) to protect it for every worker; ${ISOLATED_SESSION_HINT}`,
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
