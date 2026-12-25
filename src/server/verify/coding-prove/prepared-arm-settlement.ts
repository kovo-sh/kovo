/**
 * Settles one resolved arm (`layer: verify`): the host's preparation step (`preparations/<name>.ts`, discovered into
 * `GENERATED_ARM_PREPARATIONS`) puts every request the arm's kernel input still needs on the wire, then its custody
 * builder (`projector/builders/<name>.ts`) reads one finished transcript, sealed after the last of those sends
 * (`prove-round-envelope.ts`), and can neither send nor wait. A preparation may
 * instead name the arm that judges the round: the terminal one ({@link settleTerminalArm}), or the tenancy read kernel.
 */
import type { SettlementArm } from './auto-armer/types.ts'
import type {
  ArmSettlementTable,
  ProjectorSettlementContext,
  RouteSettlementContext,
} from './oracle-module-contract.ts'
import { GENERATED_ARM_PREPARATIONS } from './oracles/generated-oracle-settlements.ts'
import { prepare as prepareTerminal } from './preparations/terminal.ts'
import { settle as settleTerminal } from './projector/builders/terminal.ts'
import { prepareMissingAuthenticationRead } from './prove-missing-auth-read-settlement.ts'
import { RECORDED_ROLES, type RoleOverlay } from './prove-candidate-role-slots.ts'
import { judgeSealedRound } from './projector/sealed-settlement.ts'
import { sealRoundEnvelope } from './prove-round-envelope.ts'
import type { RoundExecutionResult } from './prove-round-state.ts'

/**
 * Prepare and settle a terminal round: an unrouted oracle's, or one its own arm does not judge. The sealed transcript is
 * judged under `roles` (a v8 candidate's kernel role slots; the round's own exchanges stay as recorded).
 */
export async function settleTerminalArm(
  ctx: ProjectorSettlementContext,
  roles: RoleOverlay,
): Promise<RoundExecutionResult> {
  const prepared = await prepareTerminal(ctx)
  const sealed = sealRoundEnvelope(ctx.core, ctx.state)
  const envelope = { ...sealed, exchanges: roles(sealed.exchanges) }
  return settleTerminal({ ...ctx, prepared, envelope })
}

/** Prepare a resolved arm's round on the wire, then settle it through the arm's one settlement. */
export async function settlePreparedArm(
  settle: ArmSettlementTable[SettlementArm],
  ctx: RouteSettlementContext,
): Promise<RoundExecutionResult> {
  const prepared = (await GENERATED_ARM_PREPARATIONS[ctx.plan.route.settlement]?.(ctx)) ?? {
    kind: 'transcript',
  }
  switch (prepared.kind) {
    case 'terminal':
      return settleTerminalArm(ctx, RECORDED_ROLES)
    case 'tenancy_read':
      return judgeSealedRound(ctx.core, await prepareMissingAuthenticationRead(ctx))
    default:
      return settle({ ...ctx, prepared, envelope: sealRoundEnvelope(ctx.core, ctx.state) })
  }
}
