/**
 * Whether the app refused a retest by the very limit the finding says is missing (`layer: verify`, selection only, never a
 * kernel input). In every other proof a `429` says only that the app did not look at the request.
 */
import type { ProofScriptOutcome } from '../../core/ports/kovo-scan-runtime.ts'
import type { AppStatedLimitsRejectCode } from '../../kernel/oracles/app-stated-limits.ts'

/** HTTP `429 Too Many Requests`. */
export const RATE_LIMITED_STATUS = 429

/** The kernel held the limit before and after the varied request, and that request did not pass it. */
const LIMIT_NOT_LIFTED = 'stated_limit_varied_not_allowed' satisfies AppStatedLimitsRejectCode
/** The app answered one of the password guesses `429`. */
const GUESS_THROTTLED = 'anti_abuse_throttled_429'
/** The guesses passed, and the valid sign-in right after them did not. */
const SIGN_IN_AFTER_GUESSES_FAILED = 'anti_abuse_valid_control_failed'

/** `code` is a request-limit proof's own rejection, and a `429` of the limited operation is what caused it. */
export function isLimitRefusal(
  code: string,
  { timeline = [] }: Pick<ProofScriptOutcome, 'timeline'>,
  probeExchangeId: string | null,
): boolean {
  const at = timeline.findIndex(hop => hop.exchangeId === probeExchangeId)
  const isThrottled = (i: number): boolean => timeline[i]?.status === RATE_LIMITED_STATUS
  switch (code) {
    case LIMIT_NOT_LIFTED:
      // The same proof also lifts a `401` / `403`: there, a `429` on the varied request alone decides nothing.
      return at > 0 && [at - 1, at, at + 1].every(isThrottled)
    case GUESS_THROTTLED:
      return true
    case SIGN_IN_AFTER_GUESSES_FAILED:
      return at >= 0 && isThrottled(at)
    default:
      return false
  }
}
