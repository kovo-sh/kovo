/**
 * Wave A #1 prompt stage-agnostic contract, migrated from `tests/wavea-skills-kovo.test.ts`: `agent-prompts.ts` has no
 * hardcoded 4-stage count boilerplate and `exec-dispatch.ts` never tells workers to submit a DeclarativeReplaySpec.
 */
import type { RepoInvariant } from '../check-repo-invariants.mts'

const PROMPTS = 'src/server/agent-prompts.ts'
const DISPATCH = 'src/server/exec-dispatch.ts'
const PROMPT_BANS = ['Stage 1 -> Stage 2 -> Stage 3 -> Stage 4', 'Stages 2-4', 'Hops 2-4'] as const
const DISPATCH_BANS = ['submit a DeclarativeReplaySpec'] as const

export const invariant: RepoInvariant = {
  id: 'wavea-skills-kovo',
  description:
    'agent-prompts.ts / exec-dispatch.ts carry no 4-stage boilerplate or DeclarativeReplaySpec directive',
  check(ctx) {
    const out: string[] = []
    for (const [logical, bans] of [
      [PROMPTS, PROMPT_BANS],
      [DISPATCH, DISPATCH_BANS],
    ] as const) {
      const rel = ctx.canonical(logical)
      const text = ctx.read(rel)
      for (const ban of bans) if (text.includes(ban)) out.push(`${rel} contains '${ban}'`)
    }
    return out
  },
  fixtures: {
    clean: { [PROMPTS]: 'Follow the evidence.\n', [DISPATCH]: 'Report the finding.\n' },
    violating: {
      [PROMPTS]: 'Hops 2-4 follow.\n',
      [DISPATCH]: 'Then submit a DeclarativeReplaySpec.\n',
    },
  },
}
