/**
 * A browser login as at most two sign-ins of the same account. The first one is enough for a cookie, bearer or
 * `Authorization` session, and for headers the stored session already qualified. Otherwise the account signs in once
 * more right away, because a session token changes from one sign-in to the next and a tenant selector does not (which
 * also tells whether cookies no replay could tell from the headers are the session: `session-header-settlement.ts`). The
 * second sign-in cannot ask for a third (`browserLoginStrategy`'s return type), and one that fails is never repeated: a
 * CAPTCHA, a lockout or a one-time link only gets worse with every attempt.
 */
import { setTimeout as sleep } from 'node:timers/promises'
import { KillSwitchTrippedError } from '../../kill-switch.ts'
import type { SignInFactorRun } from './factor-custody.ts'
import type { UnprovenReason } from './issued-session-header-proof.ts'
import { browserLoginStrategy } from './persona-auth-login.ts'
import { DEFAULT_TOTP_STEP_MS, defaultTotpStepAt } from './totp.ts'
import {
  PersonaAuthError,
  PersonaRateLimitedError,
  type AuthenticateResult,
  type CredentialAuthRequest,
  type PersonaAuthStrategyDeps,
} from './persona-auth-types.ts'
import { UnprovenSessionHeadersError, unprovenHeadersMessage } from './session-header-settlement.ts'
import type { SignInEndedWith } from './sign-in-turns.ts'

/** A server takes one code per time step (RFC 6238 §5.2): wait for the next one if this one's was just used. */
async function nextTotpStep(
  deps: PersonaAuthStrategyDeps,
  { signal, tenantId }: CredentialAuthRequest,
  usedStep: number | null,
): Promise<void> {
  const now = Date.now()
  if (usedStep === null || defaultTotpStepAt(now) !== usedStep) return
  const bound = deps.killSwitch.bindSignal(signal ?? new AbortController().signal, tenantId)
  try {
    await sleep((usedStep + 1) * DEFAULT_TOTP_STEP_MS - now, undefined, { signal: bound.signal })
  } catch (error) {
    deps.killSwitch.assertAllowed(tenantId)
    throw bound.signal.reason instanceof Error ? bound.signal.reason : error
  } finally {
    bound.release()
  }
}

/** Sign `request.persona` in, twice when one sign-in cannot tell its session headers from the others. */
export async function runSignInPair(
  deps: PersonaAuthStrategyDeps,
  request: CredentialAuthRequest,
  /** The run whose spent-step record both sign-ins' TOTP codes join (`factor-custody.ts`). */
  factorRun: SignInFactorRun,
  /** Hears of a second sign-in that failed: its error is lost when the session of the first one is enough. */
  endedWith: SignInEndedWith,
): Promise<AuthenticateResult> {
  const outcome = await browserLoginStrategy(deps, request, { kind: 'first' }, factorRun)
  if (outcome.kind === 'signed_in') return outcome.result
  const { first, standing } = outcome
  const { persona, signal } = request
  await nextTotpStep(deps, request, first.usedTotpStep)
  try {
    return (await browserLoginStrategy(deps, request, { kind: 'second', first }, factorRun)).result
  } catch (error) {
    endedWith(error)
    if (error instanceof KillSwitchTrippedError || signal?.aborted) throw error
    // The second sign-in completed: its verdict on the headers is final.
    if (error instanceof UnprovenSessionHeadersError) throw error
    const reason: UnprovenReason = 'second_sign_in_failed'
    console.warn(
      JSON.stringify({
        type: 'auth.session_headers.unproven',
        persona: persona.handle,
        origins: [...first.byOrigin.keys()],
        reason,
      }),
    )
    // The cookies or bearer of the first sign-in are a session without the headers. Its page is gone, though: none is left
    // to use, or to keep open.
    if (standing !== null && request.afterSignIn.kind !== 'use_page') {
      deps.finishSession(persona.sessionPath, standing.session, request.persist)
      return standing.result
    }
    // Throttling says nothing about the account: the caller waits and tries again.
    if (error instanceof PersonaRateLimitedError || !(error instanceof PersonaAuthError))
      throw error
    const loginUrl = request.config.loginUrl || `${request.targetOrigin}/`
    throw new PersonaAuthError(
      'AUTH_FAILED',
      `${unprovenHeadersMessage(loginUrl, [reason])} The second sign-in ended with: ${error.message}`,
      error.observation,
    )
  }
}
