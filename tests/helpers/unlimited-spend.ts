import { ok, unwrapOrThrow, type Result } from '../../src/server/core/fx/result.ts'
import type { LlmCallOverBudget, LlmSpendMeter } from '../../src/server/core/ports/llm-spend.ts'
import { modelCallErrorOf } from '../../src/server/runtime/llm/provider-core-errors.ts'

/** What the meter granted; a refusal fails the test with its words. */
export const granted = <T>(asked: Result<T, LlmCallOverBudget>): T =>
  unwrapOrThrow(asked, modelCallErrorOf)

/** The money meter of a call that belongs to no stored run: every call fits, nothing is charged. */
export const unlimitedSpend = (): LlmSpendMeter => ({
  prices: { known: new Map(), asking: new Map(), lookupFailed: () => undefined },
  counted: new Map(),
  reserve: async ({ outputTokens }) =>
    ok({
      outputTokens,
      resize: () => ok(undefined),
      sent: () => undefined,
      settle: () => undefined,
      servedBy: () => undefined,
      release: () => undefined,
    }),
})
