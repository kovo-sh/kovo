/**
 * `protocol_state` variant `forced_session_invalidation` (`layer: verify`): the C104a session-lifecycle shape
 * (`prove-protocol-session-lifecycle.ts`) over host-timed arms, the writer persona's declared privilege and the
 * sub-oracle's registry contract (each arm is its role's causal receipt). A tag-free `kovo.probe` round's ordered
 * bystander `controlAfter` replay is the host's (`prove-protocol-state-diff-synthesis.ts`).
 */
import { personaInfoOf } from '../../prove-host-core.ts'
import { declaredPersonaPrivilege } from '../../prove-persona-privilege.ts'
import { shapeSessionLifecycle } from '../../prove-protocol-session-lifecycle.ts'
import {
  contractOf,
  NO_CONFIRMED_VETO,
  pathArg,
  type ProtocolVariant,
  timedArmOf,
} from '../../prove-protocol-state-contracts.ts'

export const variant: ProtocolVariant = {
  shape: (core, state) =>
    shapeSessionLifecycle('forced_session_invalidation', {
      contract: contractOf('forced_session_invalidation'),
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
}
