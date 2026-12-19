/**
 * v8 Queue #27 (Defect #3 from #391), migrated from `tests/v8-q27-fix-sdk-ergo.test.ts`: the documented recipes in
 * `agent-prompts.ts` use valid derived-secret kinds (no invalid `signing_material`) and pass an object to
 * `prove_composite`. The real-repo v8 contamination scan is `scripts/check-v8-contamination.ts` (worker-gate + CI).
 */
import type { RepoInvariant } from '../check-repo-invariants.mts'

const PROMPTS = 'src/server/agent-prompts.ts'

export const invariant: RepoInvariant = {
  id: 'v8-q27-fix-sdk-ergo',
  description:
    'agent-prompts recipes use valid derived-secret kinds and object-form prove_composite',
  check(ctx) {
    const rel = ctx.canonical(PROMPTS)
    const prompts = ctx.read(rel)
    const out: string[] = []
    if (prompts.includes('signing_material'))
      out.push(`${rel} must not reference invalid kind signing_material`)
    if (prompts.includes('prove_composite(replayMode='))
      out.push(`${rel} must pass object to prove_composite`)
    return out
  },
  fixtures: {
    clean: { [PROMPTS]: "prove_composite({ replayMode: 'strict' })\n" },
    violating: { [PROMPTS]: "kind: 'signing_material'\nprove_composite(replayMode='strict')\n" },
  },
}
