/**
 * Retired deferred code-audit suspect chain, migrated from `tests/code-audit-lead-structured-promotion.test.ts`: the
 * dead `greybox-coverage.ts` module stays deleted and no `.ts`/`.mts`/`.tsx` under `src/` or `worker/` imports it.
 */
import type { RepoInvariant } from '../check-repo-invariants.mts'

const MODULE = 'src/server/orchestration/planner/greybox-coverage.ts'
const SOURCE = /\.(?:ts|mts|tsx)$/

export const invariant: RepoInvariant = {
  id: 'code-audit-lead-structured-promotion',
  description: 'the dead greybox-coverage module stays deleted and unreferenced',
  check(ctx) {
    const out: string[] = []
    if (ctx.exists(MODULE)) out.push(`${MODULE} must stay deleted`)
    for (const root of ['src', 'worker'])
      for (const rel of ctx.files(root))
        if (SOURCE.test(rel) && ctx.read(rel).includes('greybox-coverage'))
          out.push(`${rel} references greybox-coverage`)
    return out
  },
  fixtures: {
    clean: {
      'src/server/orchestration/planner/plan.ts': 'export const plan = 1\n',
      'worker/bridge.ts': 'export {}\n',
    },
    violating: {
      [MODULE]: 'export const coverage = 1\n',
      'worker/bridge.ts': 'export {}\n',
      'src/components/Coverage.tsx':
        "import { coverage } from '../server/orchestration/planner/greybox-coverage.ts'\n",
    },
  },
}
