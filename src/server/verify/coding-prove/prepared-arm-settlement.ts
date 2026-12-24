/**
 * The host's preparation step before an arm settles (`layer: verify`): every request a projector-settled arm's kernel
 * input still needs (an anonymous replay, a third-tenant control, the dose trials) goes on the wire HERE, so its custody
 * builder (`projector/builders/<name>.ts`) reads one finished transcript and can neither send nor wait. An arm with no
 * entry below settles the round as it was recorded.
 */
import type { SettlementArm } from './auto-armer/types.ts'
import type {
  ArmSettlementTable,
  PreparedRound,
  RouteSettlementContext,
} from './oracle-module-contract.ts'
import { prepareSensitiveDisclosureVariant } from './oracles/sensitive-disclosure.variant.ts'
import { settleTerminalRound } from './oracles/terminal.settle.ts'
import { isMultiStepAuthRound } from './projector/builders/auth-state-machine.ts'
import { fieldScopeAnonProbeOf } from './projector/builders/field-scope-rls.ts'
import { replayExchange } from './prove-control-replay.ts'
import { armPlannedAnonReplay } from './prove-neg-control-planner.ts'
import { effectiveRoundSignal } from './prove-round-lifecycle.ts'
import type { RoundExecutionResult } from './prove-round-state.ts'
import { settlementPhaseRemainingMs } from './prove-settlement-clock.ts'
import { collectTimingDoseTrials } from './prove-timing-dose-settlement.ts'

/** A round its arm settles, or one the arm's oracle does not judge: the terminal settlement's. */
type Preparation = PreparedRound | { readonly kind: 'terminal' }

const TRANSCRIPT: PreparedRound = { kind: 'transcript' }

const PREPARATIONS: Readonly<
  Partial<Record<SettlementArm, (ctx: RouteSettlementContext) => Promise<Preparation>>>
> = {
  // A legacy single-hop `control` + `probe` auth-contract round has no state machine to judge.
  auth_state_machine: async ctx => (isMultiStepAuthRound(ctx) ? TRANSCRIPT : { kind: 'terminal' }),
  field_scope_rls: async ctx => {
    const disclosure = await prepareSensitiveDisclosureVariant(ctx)
    if (disclosure !== null) return disclosure
    const probe = fieldScopeAnonProbeOf(ctx)
    if (probe !== null) await armPlannedAnonReplay(ctx.core, ctx.state, ctx.input, probe)
    return TRANSCRIPT
  },
  // The trials ride the round's own broker inside the settlement phase's remaining budget.
  timing_dose: async ({ core, state }) => ({
    kind: 'timing_dose',
    collection: await collectTimingDoseTrials(
      state,
      (src, swaps) => replayExchange(core, state, src, swaps),
      settlementPhaseRemainingMs(effectiveRoundSignal(state.signal)),
      core.onCounter,
    ),
  }),
}

/** Prepare a resolved arm's round on the wire, then settle it through the arm's one settlement. */
export async function settlePreparedArm(
  settle: ArmSettlementTable[SettlementArm],
  ctx: RouteSettlementContext,
): Promise<RoundExecutionResult> {
  const prepared = (await PREPARATIONS[ctx.plan.route.settlement]?.(ctx)) ?? TRANSCRIPT
  return prepared.kind === 'terminal'
    ? settleTerminalRound(ctx.core, ctx.state, ctx.input)
    : settle({ ...ctx, prepared })
}
