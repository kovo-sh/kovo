/**
 * Settles a recorded round exactly as `settleRound` dispatches a declared oracle: its resolved plan's one generated arm
 * settlement, after the host's real preparation step.
 */
import { RECORDED_ROLES } from '../../src/server/verify/coding-prove/choreography/universal-set.ts'
import type { ProofScriptInput } from '../../src/server/core/ports/kovo-scan-runtime.ts'
import { resolveAutoArmerPlan } from '../../src/server/verify/coding-prove/choreography/arm-plan.ts'
import { settlePreparedArm } from '../../src/server/verify/coding-prove/prepared-arm-settlement.ts'
import type { ProveHostCore } from '../../src/server/verify/coding-prove/prove-host-core.ts'
import type {
  RoundExecutionResult,
  RoundState,
} from '../../src/server/verify/coding-prove/prove-round-state.ts'

export async function settlePrepared(
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
  /** What happens to the round between its preparation and its judgement. */
  beforeJudged: () => void = () => undefined,
): Promise<RoundExecutionResult> {
  const plan = resolveAutoArmerPlan(input, () => undefined)
  if (plan.kind !== 'resolved') throw new Error(`${input.oracle} has no settlement arm`)
  const ctx = { core, state, input, usedPlaintexts: new Set<string>(), plan }
  return settlePreparedArm(ctx, exchanges => {
    beforeJudged()
    return RECORDED_ROLES(exchanges)
  })
}
