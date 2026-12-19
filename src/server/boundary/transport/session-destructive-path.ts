import { assertNever } from '../../../shared/run-status.ts'
import {
  type AccountCustody,
  ROUND_OWNED_ADMITTED_EVENT,
  SHARED_IMMUTABLE_ACCOUNT,
  UNBOUND_DECLARED_ACCOUNT,
} from './broker-session-generations.ts'
import type { AdmissionRequest } from './request-admission-types.ts'
import {
  carriesRoundOwnedGeneration,
  type GenerationId,
  type IsolatedRevocationCustody,
  isolatedRevocationTarget,
  type SessionEndCustody,
  type SessionEndRequest,
  sessionEndBodyOf,
  sessionEndCarriersAreOwn,
  SHARED_SESSION_END_CUSTODY,
  UNHELD_ISOLATED_REVOCATION,
} from './session-end-carriers.ts'
import {
  classifySessionDestructiveRequest,
  isLogoutPath,
  type SessionDestructiveClassification,
} from './session-destructive-vocabulary.ts'
import { roundLoginProvenanceOf } from './isolated-login-provenance.ts'

/**
 * Single authoritative self-credential lifecycle shield (session end + credential / account teardown) over the shared
 * `session-destructive-vocabulary.ts` the browser `safe_interactive` guard also reads.
 *
 * A shared test persona's credential is the scan's custody: an authenticated request that logs it out, deletes its
 * session, rotates / revokes its token or key, resets its password / MFA, tears down its account / org, cancels its
 * plan or transfers ownership bricks that persona for every worker for the rest of the run. Passive discovery skips
 * logout paths for personas (`isLogoutPath`), and `RequestAdmissionEngine` denies every session-destructive request
 * unless the caller explicitly opted in (`allowSessionDestructive`) or the
 * request rides a run-isolated persona session (`resolveIsolatedSessionKey`, e.g. a `kovo-run --prove` round session)
 * and ends only that session: the WHOLE path shape is single-session (`single_session_end`) and every carrier
 * (path prefix + suffix, query, body, caller headers) is proven against host custody to address only that session
 * (`sessionEndCarriersAreOwn`). An isolated session is a separately minted login, so logging it out cannot brick the
 * shared persona, while `-all` / bulk session ends, sibling-addressed ends, credential rotation and account teardown
 * stay denied for every session. Admission sees only the DECLARED isolation (no minted custody yet) and judges the path
 * shape; the exchange stage re-judges every wire hop with the EFFECTIVE minted custody (a failed isolated mint falls
 * back to the shared persona headers, which stays denied).
 *
 * Credential rotation changes the ACCOUNT credential, not one session: an isolated session shares its persona's
 * password / factor, so rotating from it still bricks the shared persona. The shield is therefore scoped by ACCOUNT
 * custody (`broker-session-generations.ts`): every scan persona session (shared or any isolated login generation) is
 * `shared_immutable` and stays denied here; a hop granted `round_owned_rotatable` on the wire (no persona, no
 * host-custody value on any carrier: a wire-minted account of the round) may end, rotate and tear down freely.
 *
 * C104a E4 isolated revocation (Step 4b pre-send host custody): a cross-principal single-session end from a caller
 * riding NO persona (anonymous or a round-owned account) that targets a round-owned isolated login generation is
 * admitted as `isolated_generation_admitted` ONLY when the hop re-enters its round's live `EXCLUSIVE_PROVE` hold
 * (`IsolatedRevocationCustody` `held`) and every carrier is proven to address exactly that one generation
 * (`isolatedRevocationTarget`). A shared scan persona has no generation, so targeting it stays blocked; account-wide
 * teardown stays blocked for every generation (it shares the persona's account).
 */
export { isLogoutPath } from './session-destructive-vocabulary.ts'

/** One session-shield input: the request carriers, its method, the opt-ins and the session + account it rides. */
export interface SessionGuardInput {
  readonly account: AccountCustody
  readonly request: SessionEndRequest
  readonly method?: string | undefined
  readonly allowSessionDestructive: boolean
  readonly hasAuthMutation: boolean
  readonly session: SessionEndCustody
  /** Pre-send host custody of a cross-principal isolated-generation revocation (module doc, C104a E4). */
  readonly revocation: IsolatedRevocationCustody
}

/**
 * Shield verdict: `admitted` (not destructive, opted in, or an isolated session ending only itself), `blocked`,
 * `round_owned_admitted` (a destructive hop admitted ONLY because its account is `round_owned_rotatable`; the exchange
 * stage records `broker.session_guard.round_owned_admitted`), or `isolated_generation_admitted` (a cross-principal
 * single-session end of the round-owned generation `targetGen` under a held `EXCLUSIVE_PROVE` lease; the exchange stage
 * records `broker.session_guard.isolated_generation_admitted`).
 */
export type SessionGuardOutcome =
  | { readonly kind: 'admitted' }
  | { readonly kind: 'blocked' }
  | {
      readonly kind: 'round_owned_admitted'
      readonly effect: Exclude<SessionDestructiveClassification['kind'], 'safe'>
    }
  | { readonly kind: 'isolated_generation_admitted'; readonly targetGen: GenerationId }

/** Storage event of a cross-principal session end admitted against a round-owned isolated generation (C104a E4). */
export const ISOLATED_GENERATION_ADMITTED_EVENT =
  'broker.session_guard.isolated_generation_admitted'

const ADMITTED: { readonly kind: 'admitted' } = { kind: 'admitted' }
const BLOCKED: { readonly kind: 'blocked' } = { kind: 'blocked' }

/**
 * THE session-destructive shield judgement (module doc): a `shared_immutable` request (or same-origin redirect hop
 * still carrying persona credentials) that would hit a session-destructive route without an explicit revocation opt-in
 * (`!allowSessionDestructive`) is blocked, unless a run-isolated session ends only itself. An `authMutation` probe is
 * NOT an opt-in: a mutated credential the target accepts still ends / rotates / tears down the persona's real session or
 * account, so it is shielded like any shared persona request ({@link judgedSessionCustody}). Used by
 * admission (`sessionDestructiveLogoutDenial`), the exchange-stage effective-session re-check and the H1 redirect
 * follower so no path can bypass it. A redirect hop without `method` is checked as `GET`.
 */
export function sessionGuardOutcome(input: SessionGuardInput): SessionGuardOutcome {
  if (input.allowSessionDestructive) return ADMITTED
  const classification: SessionDestructiveClassification = classifySessionDestructiveRequest(
    input.request.pathAndQuery,
    input.method,
  )
  if (classification.kind === 'safe') return ADMITTED
  switch (input.account.kind) {
    case 'unbound_declared':
      return ADMITTED // no persona at admission; every wire hop re-judges its account against host custody
    case 'round_owned_rotatable': {
      const owned = roundOwnedHopAccountOf(input, input.account)
      switch (owned.kind) {
        case 'round_owned_account':
          return { kind: 'round_owned_admitted', effect: classification.kind }
        case 'shared_principal':
          return BLOCKED // ends / tears down a shared persona's own principal: its account, whatever the caller
        case 'round_owned_generation':
          break // a persona login generation shares the persona's account: judged as `shared_immutable` below
        default:
          return assertNever(owned, 'RoundOwnedHopAccount')
      }
      break
    }
    case 'shared_immutable':
    case 'isolated_generation':
      break // a persona session (an isolated generation shares the persona's account): judged below
    default:
      return assertNever(input.account, 'AccountCustody')
  }
  switch (classification.kind) {
    case 'account_wide_teardown':
      return BLOCKED
    case 'single_session_end':
      if (!shouldBlockSingleSessionEnd(input.request, judgedSessionCustody(input), input.account))
        return ADMITTED
      return isolatedGenerationOutcome(input.request, input.revocation)
    default:
      return assertNever(classification, 'SessionDestructiveClassification')
  }
}

/**
 * The session custody the shield judges. A host-mutated credential (`authMutation`: forged / re-signed / claim-swapped
 * JWT) is not the minted session's own credential, so its carriers can never be proven to end only that session: it is
 * judged as the shared persona session (fail closed). `resolveIsolatedSessionKey` already routes every `authMutation`
 * probe onto the shared persona session; this keeps the shield sound if that routing ever changes.
 */
function judgedSessionCustody(input: SessionGuardInput): SessionEndCustody {
  return input.hasAuthMutation ? SHARED_SESSION_END_CUSTODY : input.session
}

/**
 * Which account a `round_owned_rotatable` hop's carriers address:
 *  - `shared_principal`: the target names a shared scan persona's attested own principal id (`DELETE
 *    /users/<sharedId>/sessions`): whatever the hop authenticates, the effect lands on that persona's account, so every
 *    destructive effect is refused (an anonymous / round-owned caller reaching it is the target's bug, never custody);
 *  - `round_owned_account`: no carrier holds any credential value of the caller round's own isolated login
 *    generations, so the hop authenticates only a wire-minted account of the round: every effect is admitted;
 *  - `round_owned_generation`: a carrier holds a round-owned generation's credential value. A generation is a login of
 *    a scan persona and shares that persona's password / factor / principal, so the hop is judged as
 *    `shared_immutable` (account teardown stays blocked; a single-session end only as an isolated revocation).
 */
type RoundOwnedHopAccount =
  | { readonly kind: 'shared_principal' }
  | { readonly kind: 'round_owned_account' }
  | { readonly kind: 'round_owned_generation' }

function roundOwnedHopAccountOf(
  input: SessionGuardInput,
  account: Extract<AccountCustody, { kind: 'round_owned_rotatable' }>,
): RoundOwnedHopAccount {
  switch (account.sharedPrincipal.kind) {
    case 'addressed':
      return { kind: 'shared_principal' }
    case 'unaddressed':
      break
    default:
      return assertNever(account.sharedPrincipal, 'SharedPrincipalAddress')
  }
  const { revocation } = input
  switch (revocation.kind) {
    case 'unheld':
      // An unheld hop's round generations are already in its host custody (`unboundHopAccountCustody`).
      return { kind: 'round_owned_account' }
    case 'held':
      return carriesRoundOwnedGeneration(input.request, revocation.roundOwnedGenerations)
        ? { kind: 'round_owned_generation' }
        : { kind: 'round_owned_account' }
    default:
      return assertNever(revocation, 'IsolatedRevocationCustody')
  }
}

/** A blocked single-session end, re-judged as a cross-principal isolated-generation revocation (module doc). */
function isolatedGenerationOutcome(
  request: SessionEndRequest,
  revocation: IsolatedRevocationCustody,
): SessionGuardOutcome {
  switch (revocation.kind) {
    case 'unheld':
      return BLOCKED
    case 'held': {
      const targetGen = isolatedRevocationTarget(request, revocation)
      return targetGen === null ? BLOCKED : { kind: 'isolated_generation_admitted', targetGen }
    }
    default:
      return assertNever(revocation, 'IsolatedRevocationCustody')
  }
}

/**
 * True when the shield blocks the request ({@link sessionGuardOutcome}); the H1 redirect follower's projection. A
 * redirect hop never re-enters its caller's lease, so it never holds isolated-revocation custody.
 */
export function shouldBlockSessionDestructiveLogout(
  input: Omit<SessionGuardInput, 'revocation'>,
): boolean {
  return (
    sessionGuardOutcome({ ...input, revocation: UNHELD_ISOLATED_REVOCATION }).kind === 'blocked'
  )
}

/**
 * A structurally single-session end is admitted only from a run-isolated session that ends ITSELF: never on the
 * shared persona session, and on a minted isolated session only when every carrier is proven to be its own (on an
 * `isolated_generation` account, also by its round-isolated login provenance).
 */
function shouldBlockSingleSessionEnd(
  request: SessionEndRequest,
  session: SessionEndCustody,
  account: AccountCustody,
): boolean {
  switch (session.kind) {
    case 'shared':
      return true
    case 'isolated_declared':
      return false // path shape only; every wire hop re-judges the carriers with the minted custody
    case 'isolated_minted':
      return !sessionEndCarriersAreOwn(request, session, roundLoginProvenanceOf(account))
    default:
      return assertNever(session, 'SessionEndCustody')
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

/** Shield decision of one request: a structured denial, or the admitting verdict. */
export type SessionGuardDecision =
  | { readonly kind: 'denied'; readonly matchedRule: string; readonly reason: string }
  | Exclude<SessionGuardOutcome, { readonly kind: 'blocked' }>

/**
 * Record the storage event of an admitting shield verdict that exists only because of its account / generation custody
 * (`round_owned_admitted`, `isolated_generation_admitted`); plain `admitted` / `denied` emit nothing here.
 */
export function recordSessionGuardAdmission(
  emit: (kind: string, message: string, detail: Record<string, unknown>) => void,
  guard: SessionGuardDecision,
  hop: { readonly method: string; readonly url: URL },
): void {
  const at = `${hop.method} ${hop.url.pathname}`
  const base = { method: hop.method, origin: hop.url.origin }
  switch (guard.kind) {
    case 'admitted':
    case 'denied':
      return
    case 'round_owned_admitted':
      return emit(
        ROUND_OWNED_ADMITTED_EVENT,
        `Admitted ${at}: rides a round-owned (wire-minted) account.`,
        { ...base, effect: guard.effect },
      )
    case 'isolated_generation_admitted':
      return emit(
        ISOLATED_GENERATION_ADMITTED_EVENT,
        `Admitted ${at}: ends only the round-owned isolated generation under the held EXCLUSIVE_PROVE lease.`,
        { ...base, targetGen: guard.targetGen },
      )
    default:
      return assertNever(guard, 'SessionGuardDecision')
  }
}

/**
 * Structured denial for a shielded persona session-destructive request (null => no denial): the admission projection
 * of {@link sessionGuardDecision}, whose account is the declared one (a persona => `shared_immutable`, else
 * `unbound_declared`).
 */
export function sessionDestructiveLogoutDenial(
  request: SessionGuardRequest,
  pathAndQuery: string,
  session: SessionEndCustody,
): { readonly matchedRule: string; readonly reason: string } | null {
  const account = request.personaHandle ? SHARED_IMMUTABLE_ACCOUNT : UNBOUND_DECLARED_ACCOUNT
  const revocation = UNHELD_ISOLATED_REVOCATION // admission sees no wire hop; the exchange stage re-judges every hop
  const decision = sessionGuardDecision(request, pathAndQuery, session, account, revocation)
  return decision.kind === 'denied'
    ? { matchedRule: decision.matchedRule, reason: decision.reason }
    : null
}

type SessionGuardRequest = Pick<
  AdmissionRequest,
  'kind' | 'method' | 'personaHandle' | 'authMutation' | 'allowSessionDestructive' | 'headers'
> & {
  readonly body?: string | Buffer | undefined
  readonly multipartParts?: AdmissionRequest['multipartParts']
}

/**
 * Shield decision of one request. `pathAndQuery` is the request target with its query; `headers` / `body` /
 * `multipartParts` are the caller's own carriers; `session` is the session the request rides (admission: shared or
 * declared isolated; exchange: shared or minted isolated); `account` its account custody (exchange: per-hop on-wire);
 * `revocation` its pre-send isolated-revocation custody (exchange only; admission is `unheld`).
 */
export function sessionGuardDecision(
  request: SessionGuardRequest,
  pathAndQuery: string,
  session: SessionEndCustody,
  account: AccountCustody,
  revocation: IsolatedRevocationCustody,
): SessionGuardDecision {
  const kind = request.kind ?? 'http'
  if (kind !== 'http' && kind !== 'http2') return ADMITTED
  const callerHeaders = request.headers ?? {}
  const verdict = sessionGuardOutcome({
    account,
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
    revocation,
  })
  if (verdict.kind !== 'blocked') return verdict
  if (isLogoutPath(pathAndQuery))
    return {
      kind: 'denied',
      matchedRule: 'session_guard:authenticated_logout',
      reason:
        'Authenticated logout/signout requests are blocked on the shared persona session (and `-all`, bulk or sibling-addressed ' +
        `ends on every session) to protect it for every worker; ${ISOLATED_SESSION_HINT}`,
    }
  return {
    kind: 'denied',
    matchedRule: 'session_guard:self_credential_rotation',
    reason:
      'Authenticated self-credential rotation or account teardown (session deletion, reset/revoke/rotate token or ' +
      'key, password / MFA reset, account / org teardown, plan cancellation, ownership transfer) would brick the ' +
      `shared persona for the whole run (only session deletion is admitted, from an isolated session); ` +
      ISOLATED_SESSION_HINT,
  }
}
