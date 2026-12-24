/** Host preparation of `auth_state_machine` (`layer: verify`): sends nothing, routes a round with no state machine away. */
import type { ArmPrepare } from '../oracle-module-contract.ts'
import { isMultiStepAuthRound } from '../projector/builders/auth-state-machine.ts'

/** A legacy single-hop `control` + `probe` auth-contract round has no state machine to judge. */
export const prepare: ArmPrepare = async ctx => ({
  kind: isMultiStepAuthRound(ctx) ? 'transcript' : 'terminal',
})
