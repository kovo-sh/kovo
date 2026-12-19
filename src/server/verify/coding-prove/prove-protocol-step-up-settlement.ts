/**
 * Prove-host `step_up_bypass` settlement shaping (`layer: verify`) behind `oracles/protocol-state/step-up-bypass.variant.ts`:
 * one exhaustive switch over every kernel step-up effect. In-session effects shape the 5-arm request through the shared
 * custody adapter (`stepUpBypassCustodyRequest`, host-attested factor twin); login-stage effects (`session_elevation`,
 * `credential_rotation`) fail closed up front with a named custody gap. The caller owns param parsing and error typing
 * (`StepUpSettlementParams`), so a malformed / absent `effect` keeps its original fail-closed position.
 */
import type {
  CredentialRotationInput,
  StepUpFactorBypassInput,
} from '../../kernel/oracles/protocol-state.ts'
import { assertNever } from '../../run-status.ts'
import {
  stepUpBypassCustodyRequest,
  type NonAuthzCustodyRequest,
} from '../inline/non-authz-dispatch.ts'
import { STEP_UP_FACTOR_TWIN_GAP } from '../inline/step-up-factor-twin.ts'
import { credentialFingerprintOf, personaInfoOf, type ProveHostCore } from './prove-host-core.ts'
import { evidenceFactLog } from './prove-host-ports.ts'
import { firstRoleArm } from './prove-oracle-routing.ts'
import { CROSS_OP_FACTOR_GUARD_GAP, CROSS_OP_GUARD_ROLE } from './prove-protocol-state-contracts.ts'
import type { RecordedProveExchange as RecordedRoundExchange } from './prove-rejection-diagnostics.ts'
import type { ResolvedProtocolCustodySubGap } from './prove-reject-facts-types.ts'
import { armTargetMismatchOf, type ProtocolParamSubGap } from './prove-protocol-state-witness.ts'
import type { RoundState } from './prove-round-state.ts'
import type { OracleModeSpec } from './oracle-spec-registry.ts'

/** The round's `step_up_bypass` params and contract, as the protocol-state settlement parses them. */
export interface StepUpSettlementParams {
  /** Raw `effect` param (`''` = absent). */
  readonly effect: string
  /** `statePath` param, parsed only once every arm is recorded (throws the caller's malformed-param error). */
  readonly statePath: () => readonly string[]
  /** The `step_up_bypass` registry contract (role synonyms, arm order). */
  readonly contract: OracleModeSpec
  /** Throws the caller's malformed-param error for `effect`. */
  readonly malformed: (subGap: ProtocolParamSubGap, message: string) => never
}

/** A shaped kernel request, a host-named choreography gap, or `null` (no recording fact log or arm). */
export type StepUpShape =
  | {
      readonly request: NonAuthzCustodyRequest
      readonly cited: readonly (RecordedRoundExchange | undefined)[]
      readonly vulnClass: string
    }
  | {
      readonly gap: string
      readonly reasonCode: string
      readonly subGap: ResolvedProtocolCustodySubGap | null
    }
  | null

type InSessionStepUpEffect = Exclude<StepUpFactorBypassInput['effect'], 'session_elevation'>
/** Every `step_up_bypass` effect the kernel judges (`evaluateStepUpFactorBypass`), as one closed settlement union. */
type StepUpEffect = StepUpFactorBypassInput['effect'] | CredentialRotationInput['effect']

const STEP_UP_EFFECTS = [
  'factor_removal',
  'resource_deletion',
  'secret_rotation',
  'identity_rebind',
  'session_elevation',
  'credential_rotation',
] as const satisfies readonly StepUpEffect[]

/**
 * Login-stage elevation needs the credential the factor-less PROBE login minted, bound to the principal it resolves to.
 * The host attests credential identity per persona (`credentialFingerprintOf`), and a `persona_login` generation
 * (`<persona>#g<n>`) rides a credential the broker's own vault login minted, not the probe: crediting it would pass the
 * kernel's freshness invariant on a clean twin whose factor-less login only reaches a pending second factor. Settlement
 * refuses the effect up front instead of shaping an input the kernel would mis-credit (pmr-da5088bd3bea).
 */
const LOGIN_SESSION_CUSTODY_GAP =
  "effect 'session_elevation' is not settleable: the host attests credential identity per persona (and per " +
  'persona_login vault generation), not the session a factor-less probe login mints, so it cannot prove the after ' +
  'readback rides a probe-minted credential'

/**
 * C56 M10a rotation needs recorded anonymous login twins (original / old-credential replay / canary-credential twin)
 * whose responses the host attests as minting a session for the probe principal, plus a host-minted `passwordCanary`.
 * `persona_login` mints are broker-internal (no recorded request body to twin) and no password-canary mint exists, so
 * settlement refuses the effect up front rather than shaping unattested login arms.
 */
const ROTATION_LOGIN_CUSTODY_GAP =
  "effect 'credential_rotation' is not settleable: the host attests no session minted by a recorded anonymous " +
  'login exchange and mints no passwordCanary, so the original / old / new credential login twins are unattested'

/** Step-up arms in the shaper's slot order (wrong factor, anonymous control, before, factorless probe, after). */
const STEP_UP_ARMS = ['wrongFactor', 'unauthControl', 'beforeRead', 'probe', 'afterRead'] as const

/** Step-up factor bypass: an exhaustive switch over the kernel's effects (login-stage effects fail closed up front). */
export function shapeStepUp(
  core: ProveHostCore,
  state: RoundState,
  params: StepUpSettlementParams,
): StepUpShape {
  const raw = params.effect
  // An absent effect is diagnosed only once every arm is recorded, so a round naming the wrong sibling oracle keeps its
  // missing-arm / sibling-class hint; an explicit unrecognised effect is malformed up front.
  if (raw === '') return shapeInSessionStepUp(core, state, params, { kind: 'absent' })
  const effect = STEP_UP_EFFECTS.find(e => e === raw)
  if (effect === undefined) return malformedStepUpEffect(params, raw)
  switch (effect) {
    case 'factor_removal':
    case 'resource_deletion':
    case 'secret_rotation':
    case 'identity_rebind':
      return shapeInSessionStepUp(core, state, params, { kind: 'known', effect })
    case 'session_elevation':
      return {
        reasonCode: 'missing_protocol_state_custody',
        gap: LOGIN_SESSION_CUSTODY_GAP,
        subGap: null,
      }
    case 'credential_rotation':
      return {
        reasonCode: 'missing_protocol_state_custody',
        gap: ROTATION_LOGIN_CUSTODY_GAP,
        subGap: null,
      }
    default:
      return assertNever(effect, 'step_up_bypass effect')
  }
}

/** The `effect` param as the in-session shaper sees it: a kernel effect, or absent (malformed once arms are complete). */
type StepUpEffectParam =
  | { readonly kind: 'known'; readonly effect: InSessionStepUpEffect }
  | { readonly kind: 'absent' }

const malformedStepUpEffect = (params: StepUpSettlementParams, raw: string): never =>
  params.malformed(
    { gap: raw === '' ? 'param_missing' : 'param_malformed', name: 'effect' },
    `effect ${JSON.stringify(raw)}: expected one of [${STEP_UP_EFFECTS.join(', ')}]`,
  )

/** In-session step-up over the run fact log's host-recorded exchanges (`null` = no recording fact log or arm). */
function shapeInSessionStepUp(
  core: ProveHostCore,
  state: RoundState,
  params: StepUpSettlementParams,
  param: StepUpEffectParam,
): StepUpShape {
  const factLog = evidenceFactLog(core.evidence)
  if (!factLog) return null
  const factOf = (ex: RecordedRoundExchange) => {
    const fact = factLog.getExchange(ex.exchangeId)
    if (!fact) return null
    const authed = personaInfoOf(core, ex.actorPersona).authenticated
    return { ...fact, actor: authed ? ex.actorPersona : null }
  }
  const contract = [params.contract]
  const arms = STEP_UP_ARMS.map(role => firstRoleArm(state.exchanges, contract, role))
  const facts = arms.map(ex => (ex ? factOf(ex) : null))
  const [wrong, unauth, before, probe, after] = facts
  if (!arms[0] && state.exchanges.some(ex => ex.roleTag === CROSS_OP_GUARD_ROLE)) {
    const subGap = { gap: 'role_arm_missing', role: STEP_UP_ARMS[0] } as const
    return { reasonCode: 'missing_protocol_state_custody', gap: CROSS_OP_FACTOR_GUARD_GAP, subGap }
  }
  if (!wrong || !unauth || !before || !probe || !after) return null
  if (param.kind === 'absent') return malformedStepUpEffect(params, '')
  const request = stepUpBypassCustodyRequest({
    effect: param.effect,
    statePath: params.statePath(),
    wrongFactorControl: wrong,
    unauthControl: unauth,
    beforeStateReadback: before,
    factorlessProbe: probe,
    afterStateReadback: after,
    transcript: state.exchanges.flatMap(ex => factOf(ex) ?? []),
    credentialFingerprintOf: p => (p === null ? null : credentialFingerprintOf(core, p)),
  })
  if (request === null) {
    const subGap = armTargetMismatchOf(contract[0]!, state.exchanges, STEP_UP_ARMS[0])
    return { reasonCode: 'missing_protocol_state_custody', gap: STEP_UP_FACTOR_TWIN_GAP, subGap }
  }
  return { request, cited: arms, vulnClass: 'auth_bypass' }
}
