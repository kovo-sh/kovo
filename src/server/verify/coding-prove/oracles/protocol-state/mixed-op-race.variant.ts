/**
 * `protocol_state` variant `mixed_op_race` (`layer: verify`): the mixed-operation race shape
 * (`prove-protocol-race-settlement.ts`) over host-timed arms; a kernel confirmation of a single-winner round must still
 * meet the causal `single_winner` obligation (`mixedOpRaceCausalVeto`, PGT-E5).
 */
import { mixedOpRaceCausalVeto } from '../../prove-causal-veto.ts'
import { shapeMixedOpRace } from '../../prove-protocol-race-settlement.ts'
import {
  NO_DIFF_HOOKS,
  type ProtocolVariant,
  raceOutcome,
  timedArmOf,
} from '../../prove-protocol-state-contracts.ts'

export const variant: ProtocolVariant = {
  shape: (core, state) =>
    raceOutcome(shapeMixedOpRace(core, state, ex => timedArmOf(core, state, ex))),
  vetoConfirmed: mixedOpRaceCausalVeto,
  diffHooks: NO_DIFF_HOOKS,
}
