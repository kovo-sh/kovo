/** Host preparation of `timing_dose` (`layer: verify`): the dose trials, inside the settlement phase's remaining budget. */
import type { ArmPrepare } from '../oracle-module-contract.ts'
import { replayExchange } from '../prove-control-replay.ts'
import { effectiveRoundSignal } from '../prove-round-lifecycle.ts'
import { settlementPhaseRemainingMs } from '../prove-settlement-clock.ts'
import {
  collectTimingDoseTrials,
  type TimingDoseCollection,
} from '../prove-timing-dose-settlement.ts'

/** The trials ride the round's own broker. */
export const prepare: ArmPrepare<TimingDoseCollection> = async ({ core, state }) => ({
  kind: 'ready',
  evidence: await collectTimingDoseTrials(
    state,
    (src, swaps) => replayExchange(core, state, src, swaps),
    settlementPhaseRemainingMs(effectiveRoundSignal(state.signal)),
    core.onCounter,
  ),
})
