/**
 * `protocol_state` variant `forced_session_invalidation` (`layer: verify`): the C104a session-lifecycle shape
 * (`prove-protocol-session-lifecycle.ts`) over host-timed arms, the writer persona's declared privilege and the
 * sub-oracle's registry contract (each arm is its role's causal receipt). A tag-free `kovo.diff` round's ordered
 * bystander `controlAfter` replay is the host's (`prove-protocol-state-diff-synthesis.ts`).
 */
import { personaInfoOf } from '../../prove-host-core.ts'
import { declaredPersonaPrivilege } from '../../prove-persona-privilege.ts'
import { shapeSessionLifecycle } from '../../prove-protocol-session-lifecycle.ts'
import { armOrderedControlAfter } from '../../prove-protocol-state-diff-synthesis.ts'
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
  // Tag-free `kovo.diff` (control = bystander alive read, observe = victim reads): Hook 2 sends the ordered
  // `controlAfter` replay strictly after `victimAfter`.
  diffHooks: {
    afterControl: NO_DIFF_HOOKS.afterControl,
    beforeSettle: (core, state) =>
      armOrderedControlAfter(core, state, contractOf('forced_session_invalidation')),
  },
}
