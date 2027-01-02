/**
 * A browser login as at most two sign-ins of the same account. The first one is enough for a cookie, bearer or
 * `Authorization` session, and for headers the stored session already qualified. Otherwise the account signs in once
 * more right away, because a session token changes from one sign-in to the next and a tenant selector does not (which
 * also tells whether cookies no replay could tell from the headers are the session: `session-header-settlement.ts`). The
 * second sign-in cannot ask for a third (`browserLoginStrategy`'s return type), and one that fails is never repeated: a
 * CAPTCHA, a lockout or a one-time link only gets worse with every attempt.
 */
import { setTimeout as sleep } from 'node:timers/promises'
import { assertNever } from '../../../shared/run-status.ts'
import { err, isErr, ok, type Result } from '../../core/fx/result.ts'
import { KillSwitchTrippedError } from '../../kill-switch.ts'
import type { SignInFactorRun } from './factor-custody.ts'
import type { UnprovenReason } from './issued-session-header-proof.ts'
import { browserLoginStrategy } from './persona-auth-login.ts'
import { DEFAULT_TOTP_STEP_MS, defaultTotpStepAt } from './totp.ts'
import {
  PersonaAuthError,
  type AuthenticateResult,
  type CredentialAuthRequest,
  type PersonaAuthStrategyDeps,
} from './persona-auth-types.ts'
import { unprovenHeadersMessage } from './session-header-settlement.ts'
import type { FailedOnPage } from './sign-in-failure.ts'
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

/** What a pair ends with whose second sign-in failed, when nothing else of the first one is a session. */
function pairFailed(second: FailedOnPage, inFull: (message: string) => string): FailedOnPage {
  switch (second.kind) {
    // Throttling says nothing about the account: the caller waits and tries again.
    case 'rate_limited':
    // The second sign-in completed: its verdict on the headers is final.
    case 'headers_unproven':
      return second
    case 'unreachable':
      return { ...second, message: inFull(second.message) }
    // The first sign-in worked with the same credentials: what is missing is the proof of the headers.
    case 'credentials_refused':
    case 'blocked':
    case 'origin_refused':
    case 'not_completed': {
      const { message, observation } = second
      return { kind: 'headers_unproven', message: inFull(message), observation }
    }
    default:
      return assertNever(second)
  }
}

/** Sign `request.persona` in, twice when one sign-in cannot tell its session headers from the others. */
export async function runSignInPair(
  deps: PersonaAuthStrategyDeps,
  request: CredentialAuthRequest,
  /** The run whose spent-step record both sign-ins' TOTP codes join (`factor-custody.ts`). */
  factorRun: SignInFactorRun,
  /** Hears of a second sign-in that failed: its failure is lost when the session of the first one is enough. */
  endedWith: SignInEndedWith,
): Promise<Result<AuthenticateResult, FailedOnPage>> {
  const outcome = await browserLoginStrategy(deps, request, { kind: 'first' }, factorRun)
  if (isErr(outcome)) return outcome
  if (outcome.value.kind === 'signed_in') return ok(outcome.value.result)
  const { first, standing } = outcome.value
  const { persona, signal } = request
  await nextTotpStep(deps, request, first.usedTotpStep)
  const loginUrl = request.config.loginUrl || `${request.targetOrigin}/`
  const reason: UnprovenReason = 'second_sign_in_failed'
  const inFull = (message: string) =>
    `${unprovenHeadersMessage(loginUrl, [reason])} The second sign-in ended with: ${message}`
  /** The cookies or bearer of the first sign-in, when they are a session without the headers. */
  const withoutHeaders = (): AuthenticateResult | null => {
    console.warn(
      JSON.stringify({
        type: 'auth.session_headers.unproven',
        persona: persona.handle,
        origins: [...first.byOrigin.keys()],
        reason,
      }),
    )
    // The page of the first sign-in is gone: none is left to use, or to keep open.
    if (standing === null || request.afterSignIn.kind === 'use_page') return null
    deps.finishSession(persona.sessionPath, standing.session, request.persist)
    return standing.result
  }
  const secondSignIn = () =>
    browserLoginStrategy(deps, request, { kind: 'second', first }, factorRun)
  let second: Awaited<ReturnType<typeof secondSignIn>>
  try {
    second = await secondSignIn()
  } catch (error) {
    // It never got to its page.
    if (error instanceof KillSwitchTrippedError || signal?.aborted) throw error
    const result = withoutHeaders()
    if (result !== null) return ok(result)
    if (!(error instanceof PersonaAuthError)) throw error
    throw new PersonaAuthError('AUTH_FAILED', inFull(error.message))
  }
  if (!isErr(second)) return ok(second.value.result)
  endedWith(second.error)
  if (second.error.kind === 'headers_unproven' || signal?.aborted) return second
  const result = withoutHeaders()
  return result === null ? err(pairFailed(second.error, inFull)) : ok(result)
}
