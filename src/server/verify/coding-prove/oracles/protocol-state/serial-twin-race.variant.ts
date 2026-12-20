/**
 * `protocol_state` variant `serial_twin_race` (`layer: verify`): the serial-twin race shape
 * (`prove-protocol-race-settlement.ts`) over the round's `statePath` param, mapped onto its classified reject codes.
 */
import { shapeSerialTwinRace } from '../../prove-protocol-race-settlement.ts'
import {
  NO_CONFIRMED_VETO,
  NO_DIFF_HOOKS,
  pathArg,
  type ProtocolVariant,
  raceOutcome,
} from '../../prove-protocol-state-contracts.ts'

export const variant: ProtocolVariant = {
  shape: (core, state) =>
    raceOutcome(shapeSerialTwinRace(core, state, () => pathArg(state, 'statePath'))),
  vetoConfirmed: NO_CONFIRMED_VETO,
  diffHooks: NO_DIFF_HOOKS,
}
