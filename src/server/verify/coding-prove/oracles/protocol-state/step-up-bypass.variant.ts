/**
 * `protocol_state` variant `step_up_bypass` (`layer: verify`): the step-up shapes of
 * `prove-protocol-step-up-settlement.ts` over the round's `effect` / `statePath` params; a malformed param fails
 * closed as a `ProtocolParamError` before the kernel runs.
 */
import {
  contractOf,
  NO_CONFIRMED_VETO,
  pathArg,
  ProtocolParamError,
  type ProtocolVariant,
  stringParam,
} from '../../prove-protocol-state-contracts.ts'
import { shapeStepUp } from '../../prove-protocol-step-up-settlement.ts'

export const variant: ProtocolVariant = {
  shape: (core, state) =>
    shapeStepUp(core, state, {
      effect: stringParam(state, 'effect'),
      statePath: () => pathArg(state, 'statePath'),
      contract: contractOf('step_up_bypass'),
      malformed: (subGap, message) => {
        throw new ProtocolParamError(subGap, message)
      },
    }),
  vetoConfirmed: NO_CONFIRMED_VETO,
}
