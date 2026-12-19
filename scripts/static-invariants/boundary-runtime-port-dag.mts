/**
 * Boundary -> runtime/orchestration port inversion (Council 15 Phase 2), static half of
 * `tests/boundary-runtime-port-dag.test.ts` (the registered judge adapter identity and the fail-closed unregistered
 * port stay runtime tests there): the Tier-3 Safety Judge (`approval-judge.ts`) and `canary-broker.ts` import no
 * runtime/orchestration/engine/app module (value or type-only; they reach the provider stack and OOB drains through
 * `core/ports/llm-judge.ts` / `core/ports/oob-drain.ts`), and `core/ports/llm-judge.ts` imports only shared/core.
 */
import type { RepoInvariant } from '../check-repo-invariants.mts'

const JUDGE = 'src/server/boundary/transport/approval-judge.ts'
const CANARY_BROKER = 'src/server/boundary/transport/canary-broker.ts'
const PORT = 'src/server/core/ports/llm-judge.ts'
const UPWARD: ReadonlySet<string> = new Set(['runtime', 'orchestration', 'engine', 'app'])

export const invariant: RepoInvariant = {
  id: 'boundary-runtime-port-dag',
  description:
    'approval-judge / canary-broker import no runtime/orchestration/engine/app; llm-judge port is a leaf',
  check(ctx) {
    const { layerOf } = ctx.layers()
    const out: string[] = []
    for (const file of [JUDGE, CANARY_BROKER, PORT]) {
      const from = layerOf(file)
      if (!from) {
        out.push(`${file} has no layer assignment`)
        continue
      }
      for (const e of ctx.imports(file)) {
        if (!e.resolved || !e.isLocal) continue
        const to = layerOf(e.resolved)
        if (!to || to === from) continue
        const bad = file === PORT ? to !== 'shared' && to !== 'core' : UPWARD.has(to)
        if (bad) out.push(`${file} -> ${e.resolved} (${to})`)
      }
    }
    return out
  },
  fixtures: {
    clean: {
      [JUDGE]:
        "import { llmJudgePort } from '../../core/ports/llm-judge.ts'\nexport const j = llmJudgePort\n",
      [CANARY_BROKER]:
        "import { oobDrainPort } from '../../core/ports/oob-drain.ts'\nexport const b = oobDrainPort\n",
      'src/server/core/ports/oob-drain.ts': 'export const oobDrainPort = 1\n',
      [PORT]:
        "import type { S } from '../../../shared/s.ts'\nexport const llmJudgePort = 1\nexport type P = S\n",
      'src/shared/s.ts': 'export type S = 1\n',
    },
    violating: {
      [JUDGE]: "import type { P } from '../../runtime/llm/provider.ts'\nexport type J = P\n",
      'src/server/runtime/llm/provider.ts': 'export type P = 1\n',
      [CANARY_BROKER]:
        "import { drain } from '../../orchestration/drain.ts'\nexport const b = drain\n",
      'src/server/orchestration/drain.ts': 'export const drain = 1\n',
      [PORT]:
        "import { judge } from '../boundary/transport/approval-judge.ts'\nexport const llmJudgePort = judge\n",
    },
  },
}
