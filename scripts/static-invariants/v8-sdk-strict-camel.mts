/**
 * v8 Bucket 3 canonical surface, migrated from `tests/v8-sdk-strict-camel.test.ts`: `agent-prompts.ts` documents no
 * dead v6/v7 shims (`ctx.httpSend`, `ctx.http2`, `ctx.timing`). The real-repo v8 contamination scan is
 * `scripts/check-v8-contamination.ts` (worker-gate + CI).
 */
import type { RepoInvariant } from '../check-repo-invariants.mts'

const PROMPTS = 'src/server/agent-prompts.ts'
const DEAD_SHIMS = ['ctx.httpSend', 'ctx.http2', 'ctx.timing'] as const

export const invariant: RepoInvariant = {
  id: 'v8-sdk-strict-camel',
  description: 'agent-prompts.ts documents no dead v6/v7 ctx shims',
  check(ctx) {
    const rel = ctx.canonical(PROMPTS)
    const prompts = ctx.read(rel)
    return DEAD_SHIMS.filter(shim => prompts.includes(shim)).map(
      s => `${rel} documents dead shim ${s}`,
    )
  },
  fixtures: {
    clean: { [PROMPTS]: 'await fetch(url)\n' },
    violating: { [PROMPTS]: 'await ctx.httpSend(req)\n' },
  },
}
