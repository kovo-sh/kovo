/**
 * `auth_state_machine` route settlement (`layer: verify`): the round's multi-step state-machine arms -> the untouched
 * kernel `evaluateAuthStateMachineOracle`; a legacy single-hop `control` + `probe` round keeps terminal settlement.
 * Never decides a verdict itself; relays only the kernel's own verdict and host-witnessed evidence. Arms are read by
 * role tag with the registry's role synonyms (`roleAliases`, canonical tag first); settlement params are the round's
 * effective args (`--args` overlaid with `kovo.bind({ params })`).
 */
import type { ProofScriptInput } from '../../../core/ports/kovo-scan-runtime.ts'
import { normalizePathTemplate } from '../../../core/url/path-shape.ts'
import { buildEvidenceFactGraph } from '../../../kernel/fact-graph/builder.ts'
import { evaluateAuthStateMachineOracle } from '../../../kernel/oracles/auth-state-machine.ts'
import type { RouteSettle } from '../oracle-module-contract.ts'
import { effectiveProveArgs } from '../prove-explicit-bindings.ts'
import type { ProveHostCore } from '../prove-host-core.ts'
import { roundFactExchanges, roundMintedCanaries } from '../prove-fact-exchange-views.ts'
import {
  isIdentityBindingCall,
  settleIdentityBindingCall,
} from '../prove-identity-binding-settlement.ts'
import { firstRoleArm, oracleModeContractsOf } from '../prove-oracle-routing.ts'
import { readbackShapeRejectFactsOf, revocationPivotHint } from '../prove-readback-shape-diff.ts'
import { withRejectFacts } from '../prove-reject-facts-types.ts'
import { roundRoleSlotGap } from '../prove-role-arity.ts'
import {
  inferPathTemplate,
  type RoundExecutionResult,
  type RoundState,
} from '../prove-round-state.ts'
import { confirmedSettlement, machineCode, rejectedSettlement } from '../prove-terminal-evidence.ts'
import { settleTerminalFallback } from '../prove-terminal-settlement.ts'

/** The arm: a multi-step round settles through the kernel, a legacy single-hop round through the terminal fallback. */
export const settle: RouteSettle = async ({ core, state, input }) =>
  settleAuthStateMachine(core, state, input) ?? settleTerminalFallback(core, state, input)

/**
 * `auth_state_machine` -> `evaluateAuthStateMachineOracle` when the round carries multi-step state-machine
 * signals (`baseline`/`afterRead` tags, `state_transition`/`denied_transition_readback` mode, or `flawedParameter`).
 * Returns `null` for legacy single-hop `control`+`probe` auth-contract scripts so they keep terminal settlement. The
 * registry's `identity_binding` mode (route aliases `identity_binding` / `password_recovery`) settles first, explicitly.
 */
export function settleAuthStateMachine(
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
): RoundExecutionResult | null {
  if (isIdentityBindingCall(input)) return settleIdentityBindingCall(core, state, input)
  const contracts = oracleModeContractsOf(input.oracle, input.mode)
  const roleArmOf = (role: string) => firstRoleArm(state.exchanges, contracts, role)
  const declared = effectiveProveArgs(state.bindings)['flawedParameter']
  const baseline = roleArmOf('baseline')
  const readback = roleArmOf('afterRead')
  const hasMultiStep =
    input.mode === 'state_transition' ||
    input.mode === 'denied_transition_readback' ||
    typeof declared === 'string' ||
    baseline !== undefined ||
    readback !== undefined
  if (!hasMultiStep) return null

  const pathTemplate = inferPathTemplate(input, state.exchanges)
  const control = roleArmOf('control')
  const transition = roleArmOf('probe')
  if (
    !baseline ||
    !control ||
    !transition ||
    !readback ||
    new Set([baseline, control, transition, readback]).size !== 4
  ) {
    const slots = { baseline, control, probe: transition, afterRead: readback }
    return withRejectFacts(
      rejectedSettlement(
        pathTemplate,
        'missing_auth_state_machine_steps',
        'auth_state_machine needs 4 distinct steps under one attacker persona, kovo.bind({ baseline, control, probe, ' +
          'afterRead }): baseline (denied), control (denied transition without flawed parameter), probe (transition ' +
          'with it), and afterRead (baseline shape, now 2xx).',
        'auth_state_machine',
      ),
      roundRoleSlotGap(core.personaMap.keys(), state.exchanges, 'role_tag', slots),
    )
  }

  // The flawed parameter is the script's explicit claim; the host never guesses it from a request diff.
  const flawedParameter = typeof declared === 'string' ? declared.trim() : ''
  if (flawedParameter === '') {
    return rejectedSettlement(
      normalizePathTemplate(transition.path),
      'missing_flawed_parameter',
      'Name the parameter the probe transition adds over the control: ' +
        "kovo.bind({ params: { flawedParameter: '<name>' } }) or --args flawedParameter.",
      'auth_state_machine',
    )
  }
  const verdict = evaluateAuthStateMachineOracle({
    graph: buildEvidenceFactGraph({
      exchanges: roundFactExchanges(core, state),
      mintedCanaries: roundMintedCanaries(state),
    }),
    claim: {
      attackerPrincipal: baseline.actorPersona,
      baselineExchangeId: baseline.exchangeId,
      transitionExchangeId: transition.exchangeId,
      controlExchangeId: control.exchangeId,
      readbackExchangeId: readback.exchangeId,
      flawedParameter,
    },
  })
  const resolvedPath = normalizePathTemplate(transition.path)
  if (!verdict.confirmed) {
    const code = machineCode('auth_state_machine_rejected', verdict.rejectedBy)
    const hint =
      verdict.reason + revocationPivotHint(verdict.rejectedBy, state.exchanges, baseline, readback)
    return withRejectFacts(
      rejectedSettlement(resolvedPath, code, hint, 'auth_state_machine'),
      readbackShapeRejectFactsOf(code, state.exchanges, baseline, readback),
    )
  }
  return confirmedSettlement(verdict.confirmed, resolvedPath, 'confirmed', {
    oracle: verdict.oracleId,
    mechanism: verdict.mechanism,
    vulnClass: 'auth_bypass',
    evidence: verdict.evidence,
    exchangeIds: [
      baseline.exchangeId,
      control.exchangeId,
      transition.exchangeId,
      readback.exchangeId,
    ],
  })
}
