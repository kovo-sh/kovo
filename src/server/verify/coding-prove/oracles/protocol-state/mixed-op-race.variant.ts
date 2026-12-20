/**
 * `protocol_state` variant `mixed_op_race` (`layer: verify`): the mixed-operation race shape
 * (`prove-protocol-race-settlement.ts`) over host-timed arms; a kernel confirmation must still meet the causal
 * `single_winner` obligation (`mixed-op-race-causal.obligation.ts`, PGT-E5).
 */
import { shapeMixedOpRace } from '../../prove-protocol-race-settlement.ts'
import {
  NO_DIFF_HOOKS,
  type ProtocolVariant,
  raceOutcome,
  timedArmOf,
} from '../../prove-protocol-state-contracts.ts'
import { mixedOpRaceCausalObligation } from './mixed-op-race-causal.obligation.ts'

export const variant: ProtocolVariant = {
  shape: (core, state) =>
    raceOutcome(shapeMixedOpRace(core, state, ex => timedArmOf(core, state, ex))),
  vetoConfirmed: mixedOpRaceCausalObligation,
  diffHooks: NO_DIFF_HOOKS,
}
