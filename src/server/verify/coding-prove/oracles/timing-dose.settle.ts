/**
 * `timing_dose` route settlement (`layer: verify`): the dose-response kernel input (`prove-timing-dose-settlement.ts`),
 * its host replays sent through the round's own broker (`replayExchange`) inside the settlement phase's remaining
 * budget (`prove-settlement-clock.ts`).
 */
import type { RouteSettle } from '../oracle-module-contract.ts'
import { replayExchange } from '../prove-control-replay.ts'
import { effectiveRoundSignal } from '../prove-round-lifecycle.ts'
import { settlementPhaseRemainingMs } from '../prove-settlement-clock.ts'
import { settleTimingDose } from '../prove-timing-dose-settlement.ts'

export const settle: RouteSettle = async ({ core, state, input }) =>
  settleTimingDose(
    state,
    input,
    (src, swaps) => replayExchange(core, state, src, swaps),
    settlementPhaseRemainingMs(effectiveRoundSignal(state.signal)),
    core.onCounter,
  )
