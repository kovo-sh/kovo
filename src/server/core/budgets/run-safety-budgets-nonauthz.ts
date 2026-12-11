/**
 * Non-AuthZ proof diagnostic ceilings (split from `run-safety-budgets.ts`, re-exported there).
 *
 * `maxNamedHandles`: eligible non-privileged persona handles named in an `oob_privileged_persona_forbidden`
 * rejection reason. Overflow is never silently clipped: the remainder is counted in `omitted` and rendered
 * as `(+N more)` in the reason so the truncation stays visible in the receipt.
 */
export const OOB_PERSONA_HINT_BUDGETS = Object.freeze({
  maxNamedHandles: 4,
} as const)

/**
 * `anti_abuse_parity` burst floor: the fewest distinct invalid guesses a burst must carry before "no throttle /
 * lockout / challenge observed" means anything. The kernel oracle (`kernel/oracles/anti-abuse-parity.ts`) cannot
 * value-import outside the kernel manifest, so it holds a literal mirror pinned to this value by
 * `tests/auth-custody-facts.test.ts`; a smaller burst is rejected (`insufficient_invalid_burst`), never padded.
 */
export const MIN_DISTINCT_GUESSES = 15

/**
 * Anti-abuse latency-escalation (slow-down defence) detector: a burst whose last-third median latency is at least
 * `tailToHeadMedianRatio` x the first-third median and at least `minTailMedianMs` (with a positive slope) is a
 * deliberate slow-down, so the burst is not evidence of a missing defence. Distinct from the transport circuit
 * breaker's `TARPIT_*` timeout-streak constants (`boundary/transport/origin-budget-breaker.ts`). Kernel mirror pinned
 * like `MIN_DISTINCT_GUESSES`.
 */
export const ANTI_ABUSE_LATENCY_ESCALATION = Object.freeze({
  tailToHeadMedianRatio: 3,
  minTailMedianMs: 400,
} as const)

/**
 * DoS ceiling on the unaligned middle of a token-sequence diff. Defined in the kernel member `core/text/unicode-tokens.ts`
 * (kernel files may value-import only kernel members); re-exported here so the non-authz budget group stays complete.
 */
export { RESPONSE_DIFF_MAX_TOKENS } from '../text/unicode-tokens.ts'

/**
 * Proof-script diagnostic: the response body preview a `kovo.adopt` refusal of a non-2xx / non-JSON source
 * carries (`adopt_unusable_response`). Never silent: the refusal states the full body length beside the clipped preview (`first N of M chars`).
 */
export const ADOPT_RESPONSE_SNIPPET_MAX_CHARS = 160
