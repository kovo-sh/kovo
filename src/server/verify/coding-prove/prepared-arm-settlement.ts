/**
 * Settles one resolved arm (`layer: verify`): the host's preparation step (`preparations/<name>.ts`, discovered into
 * `GENERATED_ARM_PREPARATIONS`) puts every request the arm's kernel input still needs on the wire, then its custody
 * builder (`projector/builders/<name>.ts`) reads one finished transcript and can neither send nor wait.
 */
import type { SettlementArm } from './auto-armer/types.ts'
import type { ArmSettlementTable, RouteSettlementContext } from './oracle-module-contract.ts'
import { GENERATED_ARM_PREPARATIONS } from './oracles/generated-oracle-settlements.ts'
import { settleTerminalRound } from './oracles/terminal.settle.ts'
import type { RoundExecutionResult } from './prove-round-state.ts'

/** Prepare a resolved arm's round on the wire, then settle it through the arm's one settlement. */
export async function settlePreparedArm(
  settle: ArmSettlementTable[SettlementArm],
  ctx: RouteSettlementContext,
): Promise<RoundExecutionResult> {
  const prepared = (await GENERATED_ARM_PREPARATIONS[ctx.plan.route.settlement]?.(ctx)) ?? {
    kind: 'transcript',
  }
  return prepared.kind === 'terminal'
    ? settleTerminalRound(ctx.core, ctx.state, ctx.input)
    : settle({ ...ctx, prepared })
}
