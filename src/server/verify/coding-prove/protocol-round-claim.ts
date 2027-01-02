/**
 * Which `protocol_state` route a universal `kovo-run --prove` round claims (`layer: verify`, pure). Each such route's
 * `canSettle` compares its own name with {@link protocolClaimOf}, so a round is one route's alone. It only picks what the
 * untouched kernel judges.
 */
import { assertNever } from '../../../shared/run-status.ts'
import { isUnauthenticatedPersonaId } from '../../core/auth/unauthenticated-persona.ts'
import { jwsIn } from '../../kernel/support/jwt-wire-carrier.ts'
import { hostHopOf } from './prove-host-hop.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import {
  minted,
  soleArm,
  unwitnessed,
  witnessedOnly,
  type SealedRoundFacts,
} from './prove-sealed-round-facts.ts'

/** The routes a universal round can claim through its `protocol_state` witness or its host-run twins. */
type ProtocolClaim =
  | 'jwt_oauth_bypass'
  | 'csrf_bypass'
  | 'serial_twin_race'
  | 'mixed_op_race'
  | 'authority_twin_mass_assign'
  | 'step_up_bypass'
  | 'prerequisite_omission'

/**
 * What the sealed facts of a round show of a protocol proof:
 *   - `not_protocol`: the round neither declares `protocol_state` alone nor ran twins that stand without it;
 *   - `unshaped`: it declares `protocol_state`, and its facts show none of the shapes below. No route claims it;
 *   - `readback_race` / `effect_race` / `prerequisite_runs`: host-run twins, or the slots and params of script-run ones;
 *   - `guarded_effect` / `authority_write`: the param only that route's kernel reads;
 *   - `forged_token`: an anonymous probe that carries a JWS, or a user's probe whose JWT the broker changed;
 *   - `signed_in_write`: a signed-in account's probe that writes (by its decoded operation, or by the canary it carries).
 */
export type ProtocolRoundShape =
  | { readonly kind: 'not_protocol' }
  | { readonly kind: 'unshaped' }
  | { readonly kind: 'readback_race' }
  | { readonly kind: 'effect_race' }
  | { readonly kind: 'prerequisite_runs' }
  | { readonly kind: 'guarded_effect' }
  | { readonly kind: 'authority_write' }
  | { readonly kind: 'forged_token' }
  | { readonly kind: 'signed_in_write' }

/** The shape of the round's host twin custody (`null`: the host ran no twins). */
function twinShapeOf(f: SealedRoundFacts): ProtocolRoundShape | null {
  switch (f.twinKind) {
    case 'none':
      return null
    case 'race':
      return { kind: f.readbackSerialRace ? 'readback_race' : 'effect_race' }
    case 'race_mutual':
      return { kind: 'effect_race' }
    case 'prerequisite':
      return { kind: 'prerequisite_runs' }
    default:
      return assertNever(f.twinKind, 'ProveTwinKind')
  }
}

/** The request of a probe, recorded or about to be sent. */
type ProbeRequest = Pick<
  RecordedProveExchange,
  'actorPersona' | 'pathAndQuery' | 'requestHeaders' | 'requestBody' | 'usedHandles'
>

/** A probe as its shape is read: its request, whether that decodes as a read, and whether the broker changes its JWT. */
interface ProtocolProbe extends ProbeRequest {
  readonly isRead: boolean
  readonly hasForgedJws: boolean
}

/** What the round itself declared and minted, beside its probe. */
type LabelledRound = Pick<SealedRoundFacts, 'paramNames' | 'boundSlots' | 'mints'>

/** Whether the request carries a compact JWS, in its target, a header or its body's wire text (the JWT kernel reads no other). */
const carriesJws = (ex: ProbeRequest): boolean =>
  [ex.pathAndQuery, ...Object.values(ex.requestHeaders), ex.requestBody ?? ''].some(
    text => jwsIn(text).length > 0,
  )

/** The round's one recorded probe (`null`: none, or several). */
function recordedProbeOf(f: SealedRoundFacts): ProtocolProbe | null {
  const probe = soleArm(f, 'probe')
  if (probe === null || f.probe.kind !== 'one') return null
  const hasForgedJws = Boolean(hostHopOf(probe)?.derivedJws)
  return { ...probe, isRead: f.probe.read, hasForgedJws }
}

/** The shape the round's one probe shows by who sends it and what it carries. */
function probeShapeOf(
  { mints }: Pick<LabelledRound, 'mints'>,
  probe: ProtocolProbe | null,
): ProtocolRoundShape {
  if (probe === null) return { kind: 'unshaped' }
  if (probe.hasForgedJws) return { kind: 'forged_token' }
  if (isUnauthenticatedPersonaId(probe.actorPersona))
    return { kind: carriesJws(probe) ? 'forged_token' : 'unshaped' }
  // A GET that changes state decodes as a read: the canary it carries names the write.
  const carriesCanary = probe.usedHandles.some(h => mints.get(h)?.kind === 'mutationCanary')
  return { kind: !probe.isRead || carriesCanary ? 'signed_in_write' : 'unshaped' }
}

/** The shape of a labelled round the host ran no twins for: each param below is read by that one route's kernel alone. */
function labelledShapeOf(f: LabelledRound, probe: ProtocolProbe | null): ProtocolRoundShape {
  const { paramNames, boundSlots } = f
  if (paramNames.has('effect')) return { kind: 'guarded_effect' }
  if (paramNames.has('benignFieldPath')) return { kind: 'authority_write' }
  if (paramNames.has('invariant')) return { kind: 'effect_race' }
  if (paramNames.has('leafPath')) return { kind: 'prerequisite_runs' }
  if (boundSlots.has('parallel') && boundSlots.has('serial')) return { kind: 'readback_race' }
  return probeShapeOf(f, probe)
}

/**
 * Whether a `protocol_state` round claims `csrf_bypass` with the probe it is about to send: the rule
 * {@link protocolRoundShapeOf} reads once it is recorded, over what the round declared so far.
 */
export const claimsForgedRequest = (f: LabelledRound, probe: ProtocolProbe): boolean =>
  labelledShapeOf(f, probe).kind === 'signed_in_write'

/**
 * The round's one {@link ProtocolRoundShape}. An unlabelled round has one only through twins the host ran; its `race` twins
 * also need a host `mutationCanary` effect witness, or to have run in place, serial twin first (a canary-free race on two
 * forks is the numeric-leaf shape of `economic_conservation`).
 */
export function protocolRoundShapeOf(f: SealedRoundFacts): ProtocolRoundShape {
  const twins = twinShapeOf(f)
  if (witnessedOnly(f, 'protocol_state')) return twins ?? labelledShapeOf(f, recordedProbeOf(f))
  const stands =
    unwitnessed(f) && (f.twinKind !== 'race' || minted(f, 'mutationCanary') || f.serialFirstRace)
  return (stands ? twins : null) ?? { kind: 'not_protocol' }
}

/** The one route the round claims (`null`: none). */
export function protocolClaimOf(f: SealedRoundFacts): ProtocolClaim | null {
  const shape = protocolRoundShapeOf(f)
  switch (shape.kind) {
    case 'not_protocol':
    case 'unshaped':
      return null
    case 'readback_race':
      return 'serial_twin_race'
    case 'effect_race':
      return 'mixed_op_race'
    case 'prerequisite_runs':
      return 'prerequisite_omission'
    case 'guarded_effect':
      return 'step_up_bypass'
    case 'authority_write':
      return 'authority_twin_mass_assign'
    case 'forged_token':
      return 'jwt_oauth_bypass'
    case 'signed_in_write':
      return 'csrf_bypass'
    default:
      return assertNever(shape, 'ProtocolRoundShape')
  }
}
