/**
 * `protocol_state` variant `step_up_bypass` (`layer: verify`): the step-up shapes of
 * `prove-protocol-step-up-settlement.ts` over the round's `effect` / `statePath` params; a malformed param fails
 * closed as a `ProtocolParamError` before the kernel runs. Every step-up role (`STEP_UP_ROLES`: the contract arms, the
 * `session_elevation` login-stage roles and the `factor_removal` jar-consequence roles) first resolves to its causal
 * receipt (`causalRoleReceipts`), and the shaper cites only those receipts: an ambiguous role binding, or a role whose
 * earliest binding in host order (`seq`) is not its receipt (a preparation request bound before it), is a named gap,
 * never a guess. A tag-free `kovo.diff` round reads its `control` arm as `wrongFactor`; an unbound `unauthControl` is
 * the host's (`prove-protocol-state-diff-synthesis.ts`).
 */
import { causalRoleReceiptGap, causalRoleReceipts } from '../../prove-exchange-views.ts'
import { firstRoleArm } from '../../prove-oracle-routing.ts'
import {
  contractOf,
  NO_CONFIRMED_VETO,
  NO_DIFF_HOOKS,
  pathArg,
  ProtocolParamError,
  type ProtocolVariant,
  stringParam,
} from '../../prove-protocol-state-contracts.ts'
import { armRoleAnonReplay } from '../../prove-protocol-state-diff-synthesis.ts'
import { shapeStepUp, STEP_UP_ROLES } from '../../prove-protocol-step-up-settlement.ts'

export const variant: ProtocolVariant = {
  shape: (core, state) => {
    const contract = contractOf('step_up_bypass')
    const roles = [...new Set([...contract.chronologyGroups.flat(), ...STEP_UP_ROLES])]
    const receipts = causalRoleReceipts(state.exchanges, [contract], roles)
    if (receipts.kind === 'refused') return causalRoleReceiptGap(receipts)
    // A role's earliest binding in sealed host order (`seq`), never the array position: permutation invariant.
    const hostOrder = [...state.exchanges].sort((a, b) => a.seq - b.seq)
    const stale = roles.find(r => receipts.receiptOf(r) !== firstRoleArm(hostOrder, [contract], r))
    if (stale !== undefined) {
      const gap =
        `slot ${stale} binds a preparation request before its receipt; bind only the arm's one request ` +
        '(move preparation into setup)'
      return { gap, reasonCode: 'missing_protocol_state_custody', subGap: null }
    }
    return shapeStepUp(core, state, {
      effect: stringParam(state, 'effect'),
      statePath: () => pathArg(state, 'statePath'),
      identityPath: () => pathArg(state, 'identityPath'),
      contract,
      receiptOf: receipts.receiptOf,
      malformed: (subGap, message) => {
        throw new ProtocolParamError(subGap, message)
      },
    })
  },
  vetoConfirmed: NO_CONFIRMED_VETO,
  // Hook 1: an unbound `unauthControl` is the host's isolated anonymous replay of the `kovo.diff` wrong-factor
  // control, sent right after it and before the first `observe` (the kernel orders every control before beforeRead).
  diffHooks: {
    afterControl: (core, state, control) =>
      armRoleAnonReplay(core, state, contractOf('step_up_bypass'), control, 'unauthControl'),
    beforeSettle: NO_DIFF_HOOKS.beforeSettle,
  },
}
