/**
 * `protocol_state` variant `credential_redemption` (`layer: verify`): the C104a session-lifecycle shape
 * (`prove-protocol-session-lifecycle.ts`) over host-timed arms, the writer persona's declared privilege and the
 * sub-oracle's registry contract (each arm is its role's causal receipt).
 */
import { personaInfoOf } from '../../prove-host-core.ts'
import { declaredPersonaPrivilege } from '../../prove-persona-privilege.ts'
import { shapeSessionLifecycle } from '../../prove-protocol-session-lifecycle.ts'
import {
  contractOf,
  NO_CONFIRMED_VETO,
  NO_DIFF_HOOKS,
  pathArg,
  type ProtocolVariant,
  timedArmOf,
} from '../../prove-protocol-state-contracts.ts'

export const variant: ProtocolVariant = {
  shape: (core, state) =>
    shapeSessionLifecycle('credential_redemption', {
      contract: contractOf('credential_redemption'),
      armOf: ex => timedArmOf(core, state, ex),
      exchanges: state.exchanges,
      privilegeOf: persona => declaredPersonaPrivilege(personaInfoOf(core, persona)),
      pathParam: key => pathArg(state, key),
      custody: {
        runId: core.runId,
        round: state.round,
        evidence: core.evidence,
        roundExchanges: state.exchanges,
      },
    }),
  vetoConfirmed: NO_CONFIRMED_VETO,
  diffHooks: NO_DIFF_HOOKS,
}
