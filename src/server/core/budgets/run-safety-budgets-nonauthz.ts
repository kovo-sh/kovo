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
 * C27 W0D zero-dependency archive fixtures (binary ZIP/TAR upload canaries):
 * `maxEntries` / `maxTotalBytes` / `maxEntryBytes` bound one built archive (memory + target parser load);
 * an over-cap archive is never silently clipped — `buildCanaryZip` / `buildCanaryTar` count the dropped
 * entries/bytes in `omitted` and the upload choreography emits them in `verify.upload_browser_exec.evaluated`.
 * `maxNameChars` / `maxPathDepth` bound each relative entry path (no absolute / traversal entries).
 */
export const ARCHIVE_FIXTURE_BUDGETS = Object.freeze({
  maxEntries: 16,
  maxEntryBytes: 128 * 1024,
  maxTotalBytes: 256 * 1024,
  maxNameChars: 200,
  maxPathDepth: 8,
} as const)

/**
 * C27 W0D real Playwright upload→render custody choreography ceilings: bindings/assets observed per run
 * (`maxBindingWitnesses`, evicted witnesses are counted in the emitted event), rendered body chars inspected
 * (`maxRenderBodyChars`) and the per-run sink nonce alphabet/length (`minNonceChars` / `maxNonceChars`).
 * Hitting a bound truncates explicitly in the `verify.upload_browser_exec.evaluated` payload.
 */
export const UPLOAD_BROWSER_CHOREO_BUDGETS = Object.freeze({
  maxAssets: 5,
  maxBindingWitnesses: 64,
  maxRenderBodyChars: 256 * 1024,
  minNonceChars: 22,
  maxNonceChars: 128,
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
 * DoS ceiling on body tokens per side of a control-vs-variant diff (`core/text/response-diff.ts`; bounds Jaccard work
 * on large HTML shells). Never silent: a side over the ceiling sets `truncated: true` on the diff summary.
 */
// kovo-cap: physical:RESPONSE_DIFF_TOKENS — per-side Jaccard token set bound (heap + CPU on large HTML shells).
export const RESPONSE_DIFF_MAX_TOKENS = 1_500
