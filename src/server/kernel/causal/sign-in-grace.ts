/**
 * Was the app asking this session for a code when the probe ran without one? (`layer: kernel` k2; pure, sync, zero-I/O.)
 *
 * Many apps ask for no code in the first minutes after a sign-in, and the user of a scan has always just signed in. That
 * explanation is ruled out by another action that the same session sent without a code before the probe, and that was
 * refused because a code is required. Such a grace time only runs out, so an app that asked before the probe was still
 * asking when the probe ran. A later refusal would not show that.
 */
import { carriesBrokerCutMark } from '../../core/http/stream-horizon.ts'
import type { ProtocolStateSealExchange } from '../evidence-view/types.ts'
import {
  armIdentitiesAdmit,
  armIdentityOfRecord,
  type RecordedArmIdentity,
} from '../support/arm-identity-relation.ts'
import {
  bindEvidence,
  operationBindingSuffix,
  type EvidenceBindingRequirement,
} from '../support/evidence-binding.ts'
import { namedChallengeOf } from '../support/factor-challenge.ts'
import { cleanStr } from '../support/host-exchange-witness.ts'
import { sealedControlAccepted, type ArmsView } from '../support/protocol-state-arms-view.ts'
import { foldStatus } from '../support/typed-outcome.ts'
import { rule, type ControlAnswer, type Finding, type Ruling } from './ruled-out.ts'

interface Arm extends ProtocolStateSealExchange {
  readonly principalId?: unknown
  readonly credentialFingerprint?: unknown
  readonly armIdentity?: RecordedArmIdentity | undefined
  readonly stepUpFactor?: string | undefined
  readonly attestedFactorHeaders?: readonly string[] | undefined
  readonly attestedFactorFields?: readonly string[] | undefined
}

/** The round beside the control, and the oracle's own readings of an arm. */
interface Round<X> {
  readonly wrong: X
  readonly probe: X
  readonly isDenied: (x: X) => boolean
  readonly operation: (probe: X, control: X) => EvidenceBindingRequirement
}

/** The name of the factor: the one header or body field that the wrong-code request adds to the probe. */
function factorNameOf(wrong: Arm): string | null {
  const [header] = wrong.attestedFactorHeaders ?? []
  const field = wrong.attestedFactorFields?.[0]?.split('/').at(-1)
  return header ?? field?.replaceAll('~1', '/').replaceAll('~0', '~') ?? null
}

function answerOf<X extends Arm>(control: X | null | undefined, av: ArmsView<X>): ControlAnswer<X> {
  if (!control) return { kind: 'not_sent', why: 'not_recorded' }
  if (control.status === null) return { kind: 'lost', why: 'no_answer' }
  const body = av.response(control)
  const isCut = body.kind === 'absent' && body.reason === 'envelope_truncated'
  if (isCut || carriesBrokerCutMark(control.responseHeaders))
    return { kind: 'lost', why: 'body_cut' }
  const { kind } = foldStatus(control.status)
  if (kind === 'redirect') return { kind: 'lost', why: 'redirected' }
  if (kind === 'throttled' || kind === 'error' || kind === 'ambiguous')
    return { kind: 'lost', why: 'unusable_status' }
  return { kind: 'answered', exchange: control }
}

/** The same session: one user, one credential, and the same credentials on the wire of both requests. */
const isSameSession = (a: Arm, b: Arm): boolean =>
  cleanStr(a.principalId) !== '' &&
  cleanStr(a.principalId) === cleanStr(b.principalId) &&
  cleanStr(a.credentialFingerprint) === cleanStr(b.credentialFingerprint) &&
  armIdentitiesAdmit(
    armIdentityOfRecord(a.armIdentity),
    armIdentityOfRecord(b.armIdentity),
    'same_principal',
  )

/** `inside_sign_in_grace`: the app asked nobody for a code yet, because the user had just signed in. */
export function ruleSignInGrace<X extends Arm>(
  control: X | null | undefined,
  { wrong, probe, isDenied, operation }: Round<X>,
  av: ArmsView<X>,
): Ruling<'inside_sign_in_grace'> {
  const judge = (x: X): Finding => {
    const origin = {
      dimension: 'origin',
      claim: probe.origin ?? null,
      citation: x.origin ?? null,
    } as const
    // Another decoded operation of the same app; one that cannot be read is not known to be another.
    const isAnotherAction =
      bindEvidence([origin]).bound &&
      operationBindingSuffix(bindEvidence([operation(probe, x)])) === 'operation_unbound'
    const isComparable =
      x.stepUpFactor === 'omitted' && isSameSession(x, probe) && av.precedes(x, probe)
    if (!isComparable || !isAnotherAction) return 'unclear'
    if (sealedControlAccepted(x, av)) return 'explains'
    const factor = factorNameOf(wrong)
    const isAsked =
      factor !== null &&
      isDenied(x) &&
      namedChallengeOf(x.responseHeaders, probe.responseHeaders, factor) !== null
    return isAsked ? 'excludes' : 'unclear'
  }
  return rule('inside_sign_in_grace', answerOf(control, av), judge)
}
