/**
 * `protocol_state` variant `credential_redemption` (`layer: verify`): the C104a session-lifecycle shape
 * (`prove-protocol-session-lifecycle.ts`) over host-timed arms, the writer persona's declared privilege and the
 * sub-oracle's registry contract (each arm is its role's causal receipt). A tag-free `kovo.diff` round's control is
 * the own-credential `ownProbe`; its pre-probe controls are the host's (`prove-protocol-state-diff-synthesis.ts`), and its
 * untagged leak / redemption arms are wire-derived from that `ownProbe` (`redemptionLineageOf`).
 */
import { personaInfoOf } from '../../prove-host-core.ts'
import { declaredPersonaPrivilege } from '../../prove-persona-privilege.ts'
import { shapeSessionLifecycle } from '../../prove-protocol-session-lifecycle.ts'
import { armRedemptionControls } from '../../prove-protocol-state-diff-synthesis.ts'
import {
  contractOf,
  NO_CONFIRMED_VETO,
  NO_DIFF_HOOKS,
  pathArg,
  ProtocolParamError,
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
  // Hook 1: the `kovo.diff` control is the own-credential `ownProbe`; the host's pre-probe controls follow it.
  diffHooks: {
    afterControl: (core, state, control) => {
      let declared: readonly string[] | null
      try {
        declared = pathArg(state, 'secretLeafPath')
      } catch (err) {
        if (!(err instanceof ProtocolParamError)) throw err
        declared = null
      }
      return armRedemptionControls(
        core,
        state,
        contractOf('credential_redemption'),
        control,
        declared,
        ex => timedArmOf(core, state, ex),
      )
    },
    beforeSettle: NO_DIFF_HOOKS.beforeSettle,
  },
}
