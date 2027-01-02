/**
 * The claim a judged or rejected round is sealed under (`layer: verify`, pure): the one rule of the capsule of a directly
 * called kernel (`projector/recorded-round-capture.ts`) and of a round the host rejected (`prove-host-gap.ts`).
 */
import type { ProofScriptInput } from '../../core/ports/kovo-scan-runtime.ts'
import { effectiveProveArgs } from './prove-explicit-bindings.ts'
import { isIdentityBindingCall } from './prove-identity-binding-settlement.ts'
import { oracleModeContractsOf, resolveOracleRoute, roleArmOf } from './prove-oracle-routing.ts'
import type { RoundState } from './prove-round-state.ts'

/**
 * Whether the round carries multi-step state-machine signals (`baseline` / `afterRead` tags, the `state_transition` /
 * `denied_transition_readback` mode, or `flawedParameter`) or names the `identity_binding` mode; any other round is a
 * legacy single-hop `control` + `probe` auth-contract script.
 */
export function isMultiStepAuthRound(ctx: {
  readonly state: RoundState
  readonly input: ProofScriptInput
}): boolean {
  if (isIdentityBindingCall(ctx.input)) return true
  const { mode } = ctx.input
  if (mode === 'state_transition' || mode === 'denied_transition_readback') return true
  const contracts = oracleModeContractsOf(ctx.input.oracle, mode)
  const bound = (role: string) => roleArmOf(ctx.state.exchanges, contracts, role).kind !== 'none'
  return (
    typeof effectiveProveArgs(ctx.state.bindings)['flawedParameter'] === 'string' ||
    bound('baseline') ||
    bound('afterRead')
  )
}

/**
 * The oracle the round's claim is sealed under when `called` rejected it. A single-hop round of a route that declares
 * `singleHopSealedAs` claims that oracle; any other route claims the identity its own kernel capsules carry:
 * a gap under the route name would open a lead whose operation that kernel already refuted.
 */
export function roundClaimOf(state: RoundState, input: ProofScriptInput, called: string): string {
  const route = resolveOracleRoute(called)
  if (route === null) return called
  const { singleHopSealedAs } = route.spec
  if (singleHopSealedAs !== undefined && !isMultiStepAuthRound({ state, input }))
    return singleHopSealedAs
  return route.spec.sealedAs
}
