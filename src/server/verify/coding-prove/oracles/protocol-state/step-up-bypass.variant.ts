/**
 * `protocol_state` variant `step_up_bypass` (`layer: verify`): the step-up shapes of
 * `prove-protocol-step-up-settlement.ts` over the round's `effect` / `statePath` params; a malformed param fails
 * closed as a `ProtocolParamError` before the kernel runs. Every contract role first resolves to its causal receipt
 * (`causalRoleReceipts`): an ambiguous role binding, or a role whose earliest binding is not its receipt (the step-up
 * shaper cites a role's earliest binding), is a named gap, never a guess.
 */
import { causalRoleReceiptGap, causalRoleReceipts } from '../../prove-exchange-views.ts'
import {
  contractOf,
  firstRoleOf,
  NO_CONFIRMED_VETO,
  pathArg,
  ProtocolParamError,
  type ProtocolVariant,
  stringParam,
} from '../../prove-protocol-state-contracts.ts'
import { shapeStepUp } from '../../prove-protocol-step-up-settlement.ts'

export const variant: ProtocolVariant = {
  shape: (core, state) => {
    const contract = contractOf('step_up_bypass')
    const roles = contract.chronologyGroups.flat()
    const receipts = causalRoleReceipts(state.exchanges, [contract], roles)
    if (receipts.kind === 'refused') return causalRoleReceiptGap(receipts)
    const earliest = firstRoleOf(state, 'step_up_bypass')
    const stale = roles.find(r => receipts.receiptOf(r) !== earliest(r))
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
      malformed: (subGap, message) => {
        throw new ProtocolParamError(subGap, message)
      },
    })
  },
  vetoConfirmed: NO_CONFIRMED_VETO,
}
