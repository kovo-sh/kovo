/**
 * `protocol_state` variant `prerequisite_omission` (`layer: verify`): the three sibling fresh-state runs
 * (`prove-prerequisite-producer.ts`) over host-timed arms; the refusal terminal and the denied prerequisite replay are
 * host-derived by request-fold matching against the control run.
 */
import { shapePrerequisiteOmission } from '../../prove-prerequisite-producer.ts'
import {
  NO_CONFIRMED_VETO,
  NO_DIFF_HOOKS,
  type ProtocolVariant,
  timedArmOf,
} from '../../prove-protocol-state-contracts.ts'

export const variant: ProtocolVariant = {
  shape: (core, state) => shapePrerequisiteOmission(core, state, ex => timedArmOf(core, state, ex)),
  vetoConfirmed: NO_CONFIRMED_VETO,
  diffHooks: NO_DIFF_HOOKS,
}
