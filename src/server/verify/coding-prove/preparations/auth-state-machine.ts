/**
 * Host preparation of `auth_state_machine` (`layer: verify`). A multi-step or `identity_binding` round is its whole kernel
 * input as recorded. A legacy single-hop `control` + `probe` round has no state machine to judge: it is an `auth_bypass`
 * claim, so the host first sends the causal arms that kernel reads (`prove-auth-contract-arms.ts`), whichever settlement
 * follows. The terminal receipt rule settles it, unless it sent a host canary, a witness no receipt carries.
 */
import type { ArmPrepare } from '../oracle-module-contract.ts'
import type { AuthRoundEvidence } from '../projector/builders/auth-state-machine.ts'
import { ensureAuthContractCausalArms } from '../prove-auth-contract-arms.ts'
import { roundMintedCanaries } from '../prove-fact-exchange-views.ts'
import { isMultiStepAuthRound } from '../prove-round-claim.ts'

export const prepare: ArmPrepare<AuthRoundEvidence> = async ctx => {
  if (isMultiStepAuthRound(ctx)) return { kind: 'ready', evidence: { kind: 'transcript' } }
  const armed = await ensureAuthContractCausalArms(ctx.core, ctx.state, ctx.input)
  return roundMintedCanaries(ctx.state).length > 0
    ? { kind: 'ready', evidence: { kind: 'single_hop', armed } }
    : { kind: 'terminal', armed }
}
