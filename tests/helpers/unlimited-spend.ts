import type { LlmSpendMeter } from '../../src/server/core/ports/llm-spend.ts'

/** The money meter of a call that belongs to no stored run: every call fits, nothing is charged. */
export const unlimitedSpend = (): LlmSpendMeter => ({
  prices: { known: new Map(), asking: new Map(), lookupFailed: () => undefined },
  counted: new Map(),
  reserve: async ({ outputTokens }) => ({
    outputTokens,
    resize: () => undefined,
    sent: () => undefined,
    settle: () => undefined,
    release: () => undefined,
  }),
})
