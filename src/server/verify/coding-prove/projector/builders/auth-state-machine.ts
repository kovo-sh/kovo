/**
 * `auth_state_machine` custody builder (`layer: verify`, synchronous, zero sends): the round's multi-step state-machine
 * arms -> the `auth_state_machine` projector -> the untouched kernel. The registry's `identity_binding` mode (route
 * aliases `identity_binding` / `password_recovery`) settles first, explicitly, through its own projector. A legacy
 * single-hop `control` + `probe` round never reaches this builder: the host routes it to the terminal settlement first
 * ({@link isMultiStepAuthRound}, `preparations/auth-state-machine.ts`). Arms are read by role tag with the registry's role
 * synonyms (`roleAliases`, canonical tag first); settlement params are the round's effective args (`--args` overlaid
 * with `kovo.bind({ params })`).
 */
import { normalizePathTemplate } from '../../../../core/url/path-shape.ts'
import { buildEvidenceFactGraph } from '../../../../kernel/fact-graph/builder.ts'
import type { evaluateAuthStateMachineOracle } from '../../../../kernel/index.ts'
import type { AuthStateMachineInput } from '../../../../kernel/oracles/auth-state-machine.ts'
import type { ProjectorSettlementContext } from '../../oracle-module-contract.ts'
import { effectiveProveArgs } from '../../prove-explicit-bindings.ts'
import { roundFactExchanges, roundMintedCanaries } from '../../prove-fact-exchange-views.ts'
import {
  isIdentityBindingCall,
  settleIdentityBindingCall,
} from '../../prove-identity-binding-settlement.ts'
import { firstRoleArm, oracleModeContractsOf } from '../../prove-oracle-routing.ts'
import { readbackShapeRejectFactsOf, revocationPivotHint } from '../../prove-readback-shape-diff.ts'
import { withRejectFacts } from '../../prove-reject-facts-types.ts'
import { roundRoleSlotGap } from '../../prove-role-arity.ts'
import { inferPathTemplate, type RoundExecutionResult } from '../../prove-round-state.ts'
import {
  confirmedSettlement,
  machineCode,
  rejectedSettlement,
} from '../../prove-terminal-evidence.ts'
import { settleThroughProjector, type LiveCustody } from '../live-settlement.ts'

type AuthStateMachineCustody = LiveCustody<
  AuthStateMachineInput,
  ReturnType<typeof evaluateAuthStateMachineOracle>
>

export const settle = (ctx: ProjectorSettlementContext): RoundExecutionResult =>
  isIdentityBindingCall(ctx.input)
    ? settleIdentityBindingCall(ctx.core, ctx.state, ctx.input)
    : settleStateMachine(ctx)

const settleStateMachine = settleThroughProjector('auth_state_machine', custodyOf)

const settled = (result: RoundExecutionResult): AuthStateMachineCustody => ({
  kind: 'settled',
  result,
})

/** The round's state-machine arms by role and its declared flawed parameter. */
function stepsOf({ state, input }: Pick<ProjectorSettlementContext, 'state' | 'input'>) {
  const contracts = oracleModeContractsOf(input.oracle, input.mode)
  const roleArmOf = (role: string) => firstRoleArm(state.exchanges, contracts, role)
  return {
    baseline: roleArmOf('baseline'),
    control: roleArmOf('control'),
    transition: roleArmOf('probe'),
    readback: roleArmOf('afterRead'),
    declared: effectiveProveArgs(state.bindings)['flawedParameter'],
  }
}

/**
 * Whether the round carries multi-step state-machine signals (`baseline` / `afterRead` tags, the `state_transition` /
 * `denied_transition_readback` mode, or `flawedParameter`) or names the `identity_binding` mode; any other round is a
 * legacy single-hop `control` + `probe` auth-contract script.
 */
export function isMultiStepAuthRound(
  ctx: Pick<ProjectorSettlementContext, 'state' | 'input'>,
): boolean {
  if (isIdentityBindingCall(ctx.input)) return true
  const { mode } = ctx.input
  if (mode === 'state_transition' || mode === 'denied_transition_readback') return true
  const { baseline, readback, declared } = stepsOf(ctx)
  return typeof declared === 'string' || baseline !== undefined || readback !== undefined
}

/** The kernel input over the four recorded steps, and the relay of its verdict. */
function custodyOf({ core, state, input }: ProjectorSettlementContext): AuthStateMachineCustody {
  const pathTemplate = inferPathTemplate(input, state.exchanges)
  const { baseline, control, transition, readback, declared } = stepsOf({ state, input })
  if (
    !baseline ||
    !control ||
    !transition ||
    !readback ||
    new Set([baseline, control, transition, readback]).size !== 4
  ) {
    const slots = { baseline, control, probe: transition, afterRead: readback }
    return settled(
      withRejectFacts(
        rejectedSettlement(
          pathTemplate,
          'missing_auth_state_machine_steps',
          'auth_state_machine needs 4 distinct steps under one attacker persona, kovo.bind({ baseline, control, probe, ' +
            'afterRead }): baseline (denied), control (denied transition without flawed parameter), probe (transition ' +
            'with it), and afterRead (baseline shape, now 2xx).',
          'auth_state_machine',
        ),
        roundRoleSlotGap(core.personaMap.keys(), state.exchanges, 'role_tag', slots),
      ),
    )
  }

  // The flawed parameter is the script's explicit claim; the host never guesses it from a request diff.
  const flawedParameter = typeof declared === 'string' ? declared.trim() : ''
  if (flawedParameter === '') {
    return settled(
      rejectedSettlement(
        normalizePathTemplate(transition.path),
        'missing_flawed_parameter',
        'Name the parameter the probe transition adds over the control: ' +
          "kovo.bind({ params: { flawedParameter: '<name>' } }) or --args flawedParameter.",
        'auth_state_machine',
      ),
    )
  }
  const custody: AuthStateMachineInput = {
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
  }
  const resolvedPath = normalizePathTemplate(transition.path)
  return {
    kind: 'sealed',
    custody,
    relay: verdict => {
      if (!verdict.confirmed) {
        const code = machineCode('auth_state_machine_rejected', verdict.rejectedBy)
        const hint =
          verdict.reason +
          revocationPivotHint(verdict.rejectedBy, state.exchanges, baseline, readback)
        return withRejectFacts(
          rejectedSettlement(resolvedPath, code, hint, 'auth_state_machine'),
          readbackShapeRejectFactsOf(code, state.exchanges, baseline, readback),
        )
      }
      return confirmedSettlement(verdict, resolvedPath, 'confirmed', {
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
    },
  }
}
