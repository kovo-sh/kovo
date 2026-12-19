/**
 * Deep Audit R2 L08 P0-3, migrated from `tests/run-duration-single-wall-clock.test.ts`: the unwired pause-aware
 * `ActiveClock` is gone (run duration is the single wall-clock path): its module is deleted and no `.ts`/`.mts`
 * under `src/` or `worker/` mentions it.
 */
import type { RepoInvariant } from '../check-repo-invariants.mts'

const MODULE = 'src/server/orchestration/scope/active-clock.ts'
const SOURCE = /\.(?:ts|mts)$/
const MENTION = /active-clock|ActiveClock|AssignmentClock/

export const invariant: RepoInvariant = {
  id: 'run-duration-single-wall-clock',
  description: 'run duration has a single wall-clock path (unwired ActiveClock removed)',
  check(ctx) {
    const out: string[] = []
    if (ctx.exists(MODULE)) out.push(`${MODULE} must stay deleted`)
    for (const root of ['src', 'worker'])
      for (const rel of ctx.files(root))
        if (SOURCE.test(rel) && MENTION.test(ctx.read(rel)))
          out.push(`${rel} references ActiveClock`)
    return out
  },
  fixtures: {
    clean: {
      'src/server/run.ts': 'export const startedAt = Date.now()\n',
      'worker/bridge.ts': 'export {}\n',
    },
    violating: {
      [MODULE]: 'export class ActiveClock {}\n',
      'worker/clock.mts':
        "import { ActiveClock } from '../src/server/orchestration/scope/active-clock.ts'\n",
    },
  },
}
