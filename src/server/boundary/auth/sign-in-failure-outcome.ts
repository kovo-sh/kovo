/** What becomes of a sign-in that failed: the verdict of a check (`persona-auth-probe.ts`), or an error for callers that know only these. */
import type { PersonaAuthTestOutcome } from '../../../domain.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { PersonaAuthError, type PersonaAuthErrorCode } from './persona-auth-types.ts'
import { describeSessionLivenessRefusal } from './session-liveness-refusal.ts'
import type { NoTurn, SignInFailure } from './sign-in-failure.ts'
import type { SignInObservation } from './sign-in-seen.ts'

interface CheckedSignIn {
  readonly outcome: PersonaAuthTestOutcome
  readonly authHint: string
  readonly signIn: SignInObservation | null
  readonly retryAfterSec: number | null
}

/** What a sign-in that failed says of the account. A captured session has no sign-in to judge: its check ends with words alone. */
export function checkedSignInOf(
  failure: Exclude<SignInFailure, NoTurn>,
  scrub: (message: string) => string,
): CheckedSignIn {
  const said = {
    authHint: scrub(failure.message),
    signIn: failure.observation,
    retryAfterSec: null,
  }
  switch (failure.kind) {
    // The secret never left the host.
    case 'origin_refused':
      return { ...said, outcome: 'refused', signIn: null }
    // A throttled sign-in never judged the credentials: its verdict is the wait the server asked for.
    case 'rate_limited':
      return { ...said, outcome: 'rate_limited', retryAfterSec: failure.retryAfterSec }
    // The form stayed on sign-in, no session was minted, or the login API answered 401/403.
    case 'credentials_refused':
      return { ...said, outcome: 'rejected' }
    // A one-time-code or CAPTCHA step that Kovo may not answer.
    case 'blocked':
      return { ...said, outcome: 'blocked' }
    case 'unreachable':
      // A sign-in without a browser has nothing to show that nobody answered: its check ends with words alone.
      if (failure.observation === null) throw new Error(failure.message)
      return { ...said, outcome: 'failed' }
    case 'headers_unproven':
    case 'not_completed':
      return { ...said, outcome: 'failed' }
    case 'session_ended':
    case 'session_undecided':
      throw new Error(describeSessionLivenessRefusal(failure))
    case 'session_unchecked':
    case 'renewal_held':
      throw new Error(failure.message)
    default:
      return assertNever(failure)
  }
}

function codeOf(failure: SignInFailure): PersonaAuthErrorCode {
  switch (failure.kind) {
    case 'rate_limited':
      return 'RATE_LIMITED'
    case 'credentials_refused':
      return 'INVALID_CREDENTIALS'
    case 'blocked':
      return failure.by === 'captcha' ? 'CAPTCHA_DETECTED' : 'MFA_REQUIRED'
    case 'origin_refused':
      return 'ORIGIN_REFUSED'
    case 'unreachable':
    case 'no_turn':
    case 'headers_unproven':
    case 'not_completed':
    case 'session_ended':
    case 'session_undecided':
    case 'session_unchecked':
    case 'renewal_held':
      return 'AUTH_FAILED'
    default:
      return assertNever(failure)
  }
}

/** The error of a failed sign-in where the auth manager's callers outside only know errors: a run's start, a round's login. */
export const signInError = (failure: SignInFailure): PersonaAuthError =>
  new PersonaAuthError(codeOf(failure), failure.message)
