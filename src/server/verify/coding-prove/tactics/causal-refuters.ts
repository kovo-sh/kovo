/**
 * Eager refuter arms (`layer: verify`; host sends only, never a verdict input). A refuter fetches the wire fact that
 * would VETO a claim: the owner's view of the probe's exact read (a designed per-viewer projection), the prober's own
 * listing or source read (a catalog the prober was already entitled to). It is sent before the kernel's first verdict,
 * always. It can never be a lazy {@link DischargerTactic}: the tactic loop halts at the first confirmation, so a veto
 * left to it would never be asked for and a clean twin would confirm.
 */
import type { CausalArm, CounterSink, RoundSettlementIntent } from '../prove-arm-plan.ts'
import {
  type ArmDispatch,
  type ArmRoundTranscript,
  runArmSandwich,
  type SandwichArmOutcome,
} from '../prove-arm-sandwich.ts'
import type { DischargerTactic } from '../opengoal-tactic-engine.ts'

/** The demands whose answer only ever vetoes (closed). */
export type RefuterArmCode = 'owner_probe_readback' | 'prober_listing' | 'prober_source_read'

/** One eager veto arm (a discharger arm is a `tsc` error here). */
export interface RefuterArm extends CausalArm {
  readonly code: RefuterArmCode
  readonly placement: 'post_probe'
}

/** Compile-time pin: no refuter is ever a tactic the lazy loop may discharge. */
type PinNever<T extends never> = T
type RefutersAreNeverTactics = PinNever<Extract<RefuterArmCode, DischargerTactic>>

/** Send every refuter arm the claim demands, in order, before the settlement's first verdict. */
export async function runEagerRefuters(
  round: ArmRoundTranscript,
  plan: {
    readonly intent: RoundSettlementIntent
    readonly arms: readonly RefuterArm[]
    readonly onCounter: CounterSink
  },
  dispatch: ArmDispatch<CausalArm>,
): Promise<readonly SandwichArmOutcome<RefuterArm>[]> {
  const outcomes = await runArmSandwich(round, plan, dispatch)
  const sent = outcomes.filter(o => o.kind === 'dispatched').length
  if (sent > 0) plan.onCounter('coding_prove.refuters.eager_sent', sent)
  return outcomes
}
