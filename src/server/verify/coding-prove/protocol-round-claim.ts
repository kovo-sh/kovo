/**
 * Which `protocol_state` route a universal `kovo-run --prove` round claims (`layer: verify`, pure). Each such route's
 * `canSettle` compares its own name with {@link protocolClaimOf}, so a round is one route's alone. It only picks what the
 * untouched kernel judges.
 */
import { assertNever } from '../../../shared/run-status.ts'
import {
  minted,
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

/** The route the round's host twin custody settles through (`null`: the host ran no twins). */
function twinClaimOf(f: SealedRoundFacts): ProtocolClaim | null {
  switch (f.twinKind) {
    case 'none':
      return null
    case 'race':
      return f.readbackSerialRace ? 'serial_twin_race' : 'mixed_op_race'
    case 'race_mutual':
      return 'mixed_op_race'
    case 'prerequisite':
      return 'prerequisite_omission'
    default:
      return assertNever(f.twinKind, 'ProveTwinKind')
  }
}

/**
 * The route the params and slots of a labelled round name: each param below belongs to that one route. CSRF has no param of
 * its own, so a labelled round that names no other route is read as one: the label keeps the round away from every other
 * family, and the kernel refuses whatever is no CSRF proof.
 */
function namedClaimOf({ paramNames, boundSlots }: SealedRoundFacts): ProtocolClaim {
  if (paramNames.has('effect')) return 'step_up_bypass'
  if (paramNames.has('tamperKind')) return 'jwt_oauth_bypass'
  if (paramNames.has('benignFieldPath')) return 'authority_twin_mass_assign'
  if (paramNames.has('invariant')) return 'mixed_op_race'
  if (paramNames.has('leafPath')) return 'prerequisite_omission'
  return boundSlots.has('parallel') && boundSlots.has('serial') ? 'serial_twin_race' : 'csrf_bypass'
}

/**
 * The one route the round claims (`null`: none). A round labelled `protocol_state` always claims one. An unlabelled round
 * does only through twins the host ran; its `race` twins also need a host `mutationCanary` effect witness, or to have run
 * in place, serial twin first (a canary-free race on two forks is the numeric-leaf shape of `economic_conservation`).
 */
export function protocolClaimOf(f: SealedRoundFacts): ProtocolClaim | null {
  const twins = twinClaimOf(f)
  if (witnessedOnly(f, 'protocol_state')) return twins ?? namedClaimOf(f)
  if (!unwitnessed(f)) return null
  return f.twinKind !== 'race' || minted(f, 'mutationCanary') || f.serialFirstRace ? twins : null
}
