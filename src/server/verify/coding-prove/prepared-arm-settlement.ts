/**
 * Settles one resolved arm (`layer: verify`) through its lifecycle: the host's preparation step (`preparations/<name>.ts`,
 * discovered into `GENERATED_ARM_PREPARATIONS`) puts every request the arm's kernel input still needs on the wire and
 * readies the arm's evidence, then its custody builder (`projector/builders/<name>.ts`) reads that evidence and one
 * finished transcript, sealed after the last of those sends (`prove-round-envelope.ts`), and can neither send nor wait.
 * A preparation may instead hand the round to the terminal arm ({@link settleTerminalArm}).
 */
import type { SettlementArm } from './choreography/arm-plan.ts'
import type { RoleOverlay } from './choreography/universal-set.ts'
import type {
  ArmEvidence,
  ArmLifecycle,
  ProjectorSettlementContext,
  RouteSettlementContext,
} from './oracle-module-contract.ts'
import {
  GENERATED_ARM_PREPARATIONS,
  GENERATED_ARM_SETTLEMENTS,
} from './oracles/generated-oracle-settlements.ts'
import { prepareTerminalRound } from './preparations/terminal.ts'
import { settle as settleTerminal } from './projector/builders/terminal.ts'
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
  const prepared = await prepareTerminalRound(ctx)
  const sealed = sealRoundEnvelope(ctx.core, ctx.state)
  const envelope = { ...sealed, exchanges: roles(sealed.exchanges) }
  return settleTerminal({ ...ctx, prepared, envelope })
}

/** One arm's preparation beside the builder that reads its evidence (the two generated indexes agree per arm, or tsc fails). */
const lifecycleOf = <A extends SettlementArm>(arm: A): ArmLifecycle<ArmEvidence[A]> => ({
  prepare: GENERATED_ARM_PREPARATIONS[arm],
  settle: GENERATED_ARM_SETTLEMENTS[arm],
})

async function runLifecycle<E>(
  { prepare, settle }: ArmLifecycle<E>,
  ctx: RouteSettlementContext,
  roles: RoleOverlay,
): Promise<RoundExecutionResult> {
  const { core, state } = ctx
  const prepared = await prepare(ctx)
  if (prepared.kind === 'terminal')
    return settleTerminalArm({ core, state, input: prepared.armed.input }, roles)
  const sealed = sealRoundEnvelope(core, state)
  const envelope = { ...sealed, exchanges: roles(sealed.exchanges) }
  return settle({ ...ctx, prepared: prepared.evidence, envelope })
}

/** Prepare a resolved plan's round on the wire, then settle it under `roles` through its arm's one settlement. */
export function settlePreparedArm(
  ctx: RouteSettlementContext,
  roles: RoleOverlay,
): Promise<RoundExecutionResult> {
  return runLifecycle(lifecycleOf(ctx.plan.route.settlement), ctx, roles)
}
