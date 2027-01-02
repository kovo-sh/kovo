/**
 * `auth_state_machine` custody builder (`layer: verify`, synchronous, zero sends): the round's multi-step state-machine
 * arms -> the untouched kernel, through `judgeKernelWithKis`. The registry's `identity_binding` mode (route
 * alias `identity_binding`) settles first, explicitly, through its own projector. A legacy
 * single-hop `control` + `probe` round ({@link isMultiStepAuthRound}) reaches this builder only when it sent a host canary,
 * and settles as the `auth_bypass` round it is, over that canary (`projector/auth-bypass-settlement.ts`); the preparation
 * (`preparations/auth-state-machine.ts`) sends its host arms and hands every other one to the terminal settlement. Arms are read by role tag with the
 * registry's role synonyms (`roleAliases`; a step bound to several exchanges is an `ambiguous_role_slot` gap); settlement
 * params are the round's effective args (`--args` overlaid with `kovo.bind({ params })`).
 */
import { normalizePathTemplate } from '../../../../core/url/path-shape.ts'
import { evaluateAuthStateMachineOracle } from '../../../../kernel/index.ts'
import { assertNever } from '../../../../run-status.ts'
import type {
  PreparedSettlementContext,
  ProjectorSettle,
  TranscriptRound,
  ProjectorSettlementContext,
} from '../../oracle-module-contract.ts'
import type { ArmedAuthContract } from '../../prove-auth-contract-arms.ts'
import { effectiveProveArgs } from '../../prove-explicit-bindings.ts'
import {
  isIdentityBindingCall,
  settleIdentityBindingCall,
} from '../../prove-identity-binding-settlement.ts'
import { oracleModeContractsOf, roleArmOf, soleRoleArms } from '../../prove-oracle-routing.ts'
import { readbackShapeRejectFactsOf } from '../../prove-readback-shape-diff.ts'
import { withRejectFacts } from '../../prove-reject-facts-types.ts'
import { roundRoleSlotGap } from '../../prove-role-arity.ts'
import { inferPathTemplate, type RoundExecutionResult } from '../../prove-round-state.ts'
import {
  confirmedSettlement,
  machineCode,
  rejectedSettlement,
} from '../../prove-terminal-evidence.ts'
import { settleAuthBypassRound } from '../auth-bypass-settlement.ts'
import { judgeKernelWithKis } from '../kernel-kis-judge.ts'
import { captureRecordedRound } from '../recorded-round-capture.ts'
import {
  authStateMachineCallOf,
  authStateMachineInputOf,
  authStateMachineResultOf,
  type AuthStateMachineRound,
} from '../../../replay/kis-recorded-call-capsules.ts'

/** The round as recorded (`transcript`: its multi-step arms), or a single hop with its host causal arms sent. */
export type AuthRoundEvidence =
  | TranscriptRound
  | { readonly kind: 'single_hop'; readonly armed: ArmedAuthContract }
type AuthRoundContext = PreparedSettlementContext<AuthRoundEvidence>

export const settle: ProjectorSettle<AuthRoundEvidence> = ctx => {
  const { core, state, input, prepared, envelope } = ctx
  switch (prepared.kind) {
    case 'transcript':
      return isIdentityBindingCall(input)
        ? settleIdentityBindingCall(core, state, input)
        : settleStateMachine(ctx)
    case 'single_hop':
      return settleAuthBypassRound(core, state, envelope, prepared.armed)
    default:
      return assertNever(prepared, 'AuthRoundEvidence')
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
  const contracts = oracleModeContractsOf(ctx.input.oracle, mode)
  const bound = (role: string) => roleArmOf(ctx.state.exchanges, contracts, role).kind !== 'none'
  return (
    typeof effectiveProveArgs(ctx.state.bindings)['flawedParameter'] === 'string' ||
    bound('baseline') ||
    bound('afterRead')
  )
}

/** How a transition whose readback was itself a write shows what it gained. */
const AUTHORITY_READBACK_RECIPE =
  "Next move: make the baseline and the afterRead one same read that only the gained authority opens: kovo.control('baseline', " +
  'read) refused, then kovo.probe(transition, { after: read }) answered 2xx. For a credential takeover, let read be a GET ' +
  'of the account the issued or changed credential signs in to, sent as the attacker.'

/** The kernel input over the four recorded steps -> the untouched kernel -> its verdict, relayed. */
function settleStateMachine({
  core,
  state,
  input,
  envelope,
}: AuthRoundContext): RoundExecutionResult {
  const pathTemplate = inferPathTemplate(input, state)
  const steps = soleRoleArms(state.exchanges, oracleModeContractsOf(input.oracle, input.mode), [
    'baseline',
    'control',
    'probe',
    'afterRead',
  ])
  if (steps.kind === 'ambiguous')
    return rejectedSettlement(pathTemplate, steps.code, steps.why, 'auth_state_machine')
  const { baseline, control, probe: transition, afterRead: readback } = steps.arms
  const declared = effectiveProveArgs(state.bindings)['flawedParameter']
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
        'auth_state_machine needs 4 distinct steps under one attacker persona: ' +
          "kovo.control('baseline', fn) (denied), kovo.control(fn) (denied transition without flawed parameter), " +
          'kovo.probe(fn, { after: fn }) (transition with it, then the afterRead: baseline shape, now 2xx).',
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
      'Name the parameter the probe transition (kovo.probe) adds over the control (kovo.control): ' +
        "params: { flawedParameter: '<name>' } on kovo.probe or --args flawedParameter.",
      'auth_state_machine',
    )
  }
  const round: AuthStateMachineRound = {
    exchanges: envelope.factExchanges,
    mintedCanaries: envelope.mintedCanaries,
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
  const { verdict } = judgeKernelWithKis(core, {
    family: 'auth_state_machine',
    evaluate: () => evaluateAuthStateMachineOracle(authStateMachineInputOf(round)),
    veto: () => null,
    capture: judged =>
      captureRecordedRound(core, state, {
        oracle: input.oracle,
        mode: input.mode,
        probeId: transition.exchangeId,
        stands: judged.kind === 'standing',
        call: () => authStateMachineCallOf(round),
        result: authStateMachineResultOf(judged.verdict),
      }),
  })
  if (!verdict.confirmed) {
    const code = machineCode('auth_state_machine_rejected', verdict.rejectedBy)
    return withRejectFacts(
      rejectedSettlement(
        resolvedPath,
        code,
        code === 'readback_not_read'
          ? `${verdict.reason}. ${AUTHORITY_READBACK_RECIPE}`
          : verdict.reason,
        'auth_state_machine',
      ),
      readbackShapeRejectFactsOf(code, state.exchanges, baseline, readback),
    )
  }
  return confirmedSettlement(verdict, resolvedPath, 'confirmed', {
    oracle: verdict.oracleId,
    mechanism: verdict.mechanism,
    vulnClass: 'auth_bypass',
    evidence: verdict.evidence,
    decidingExchangeId: transition.exchangeId,
    exchangeIds: [
      baseline.exchangeId,
      control.exchangeId,
      transition.exchangeId,
      readback.exchangeId,
    ],
  })
}
