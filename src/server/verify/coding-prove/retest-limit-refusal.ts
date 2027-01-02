/**
 * Whether the app refused a retest by the very limit the finding says is missing (`layer: verify`, selection only, never a
 * kernel input). In every other proof a `429` says only that the app did not look at the request.
 */
import type {
  ProofScriptOutcome,
  ProofScriptTimelineExchange,
} from '../../core/ports/kovo-scan-runtime.ts'
import type { AppStatedLimitsRejectCode } from '../../kernel/oracles/app-stated-limits.ts'

/** HTTP `429 Too Many Requests`. */
export const RATE_LIMITED_STATUS = 429

/** The kernel held the limit before and after the varied request, and that request did not pass it. */
const LIMIT_NOT_LIFTED = 'stated_limit_varied_not_allowed' satisfies AppStatedLimitsRejectCode
/** A deleted evaluator's code (586ccd4850): the valid sign-in right after the password guesses failed. Nothing emits it. */
const SIGN_IN_AFTER_GUESSES_FAILED = 'anti_abuse_valid_control_failed'

/**
 * The limited request got a `2xx` in this round before its first `429`, for the same account. Without that, somebody else
 * may have used the limit up. `hops`: every request of the limited operation, in order.
 */
export function isRequestLimitReachedHere(
  hops: readonly Pick<ProofScriptTimelineExchange, 'persona' | 'status'>[],
): boolean {
  const first = hops.findIndex(hop => hop.status === RATE_LIMITED_STATUS)
  return hops
    .slice(0, Math.max(0, first))
    .some(
      ({ persona, status }) => persona === hops[first]?.persona && status >= 200 && status <= 299,
    )
}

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
    case SIGN_IN_AFTER_GUESSES_FAILED:
      return at >= 0 && isThrottled(at)
    default:
      return false
  }
}
