/**
 * Settles a recorded round exactly as `settleRound` dispatches a declared oracle: its resolved plan's one generated arm
 * settlement, after the host's real preparation step.
 */
import type { ProofScriptInput } from '../../src/server/core/ports/kovo-scan-runtime.ts'
import { resolveAutoArmerPlan } from '../../src/server/verify/coding-prove/auto-armer/plan.ts'
import { GENERATED_ARM_SETTLEMENTS } from '../../src/server/verify/coding-prove/oracles/generated-oracle-settlements.ts'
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
): Promise<RoundExecutionResult> {
  const plan = resolveAutoArmerPlan(input, () => undefined)
  if (plan.kind !== 'resolved') throw new Error(`${input.oracle} has no settlement arm`)
  return settlePreparedArm(GENERATED_ARM_SETTLEMENTS[plan.route.settlement], {
    core,
    state,
    input,
    usedPlaintexts: new Set(),
    priorKernelConfirmations: new Set(),
    plan,
  })
}
