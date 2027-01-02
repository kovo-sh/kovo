/**
 * One declared candidate through the production `OpenGoal` loop, for tests that own the judge: the first pass settles
 * `initial`, every later pass settles `rejudge()` (the shape `settleRound` gives a declared oracle).
 */
import type { AutoArmerPlan } from '../../src/server/verify/coding-prove/choreography/arm-plan.ts'
import {
  type DischargerTable,
  type DischargerTactic,
  runOpenGoalTactics,
  type TacticLoopEnd,
} from '../../src/server/verify/coding-prove/choreography/spine.ts'
import type { RoundExecutionResult } from '../../src/server/verify/coding-prove/prove-round-state.ts'

export async function runDeclaredLoop(input: {
  readonly initial: RoundExecutionResult
  readonly plan: AutoArmerPlan
  readonly tactics: DischargerTable
  readonly rejudge: () => Promise<RoundExecutionResult>
  readonly onCounter: (name: string) => void
}): Promise<{
  readonly result: RoundExecutionResult
  readonly end: TacticLoopEnd
  readonly discharged: readonly DischargerTactic[]
}> {
  const { plan, tactics, rejudge, onCounter } = input
  let passes = 0
  const { settled, end, discharged } = await runOpenGoalTactics({
    scope: 'coding_prove.opengoal',
    pass: async () => {
      const result = (passes += 1) === 1 ? input.initial : await rejudge()
      return { out: result, candidates: [{ candidateKey: 'declared', result, plan, tactics }] }
    },
    onCounter,
  })
  return { result: settled.out, end, discharged }
}
