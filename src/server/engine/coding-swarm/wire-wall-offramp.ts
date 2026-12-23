/**
 * The `$0` synchronous wire-wall reading of one just-sealed rejected capsule: no further HTTP replay can add the fact
 * Tier 1 is missing, and the capsule as sealed already passes the same lead lattice (`selectWireLeads`) and wire gate
 * (`checkTier2WireGate`) the run-close judged pass applies. Pure over the sealed capsule; it confirms nothing, spends no
 * model call and never changes the verdict. The run-wide scans (authority flips, sibling denials) stay with run close.
 */
import type { ProofScriptOutcome, ProofWireWall } from '../../core/ports/kovo-scan-runtime-proof.ts'
import { selectWireLeads } from '../../verify/leads/lead-admission.ts'
import {
  decodedRequestOf,
  isAnonymousKisFact,
  isAuthDenial,
  sameOperationFactsOf,
} from '../../verify/policy-corroboration/wire-facts.ts'
import { checkTier2WireGate } from '../../verify/policy-corroboration/wire-gate.ts'
import {
  kisOracleIdentityOf,
  type KernelInputSnapshotV1,
  type KisFact,
} from '../../verify/replay/kernel-input-snapshot.ts'

/** Which wall a reject code names on this probe; `null`: the round is still missing a fact another replay can record. */
function wallKindOf(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
  admitClass: string,
): ProofWireWall['wall'] | null {
  switch (snapshot.reasonCode) {
    // The lattice admits these as `structural_block` only for a premise-verified RBAC write with no state delta.
    case 'missing_state_readback':
    case 'missing_readback_field':
      return admitClass === 'structural_block' ? 'readbackless_204' : null
    case 'markup_readback_unbound':
      return admitClass === 'structural_block' ? 'markup_readback' : null
    // A read whose handler never refuses a role puts no role line on the wire. A write's missing premise is one the
    // host can still witness, so it stays an open rejection.
    case 'missing_role_restriction_premise':
      return kisOracleIdentityOf(snapshot) !== 'explore_unproved' &&
        decodedRequestOf(probe).isReadOperation
        ? 'silent_role_voter'
        : null
    default:
      return null
  }
}

/** The wall a rejected capsule was sealed at, with its measured anonymous refusal; `null` when any fact is missing. */
export function evaluateWireWallOfframp(
  snapshot: KernelInputSnapshotV1,
  kisId: string,
): ProofWireWall | null {
  if (snapshot.outcome !== 'rejected') return null
  const probe = snapshot.facts.find(f => f.exchangeId === snapshot.claims.probe)
  const [lead] = selectWireLeads({ rows: [{ id: kisId, snapshot }], confirmed: [] }).leads
  if (probe === undefined || lead === undefined) return null
  const wall = wallKindOf(snapshot, probe, lead.admitClass)
  const anon = sameOperationFactsOf(snapshot, probe).find(
    f => f.path === probe.path && isAnonymousKisFact(snapshot, f) && isAuthDenial(f.status),
  )
  if (wall === null || anon === undefined) return null
  return checkTier2WireGate(snapshot, 'not_observed').ok
    ? { wall, reasonCode: lead.reasonCode, anonStatus: anon.status, kisId }
    : null
}

/** The settled rejection carrying its wire wall, when the sealed capsule is the one this verdict reports. */
export function withWireWall(
  settled: ProofScriptOutcome,
  wireWall: ProofWireWall | null,
  bump: (name: string) => void,
): ProofScriptOutcome {
  if (settled.confirmed || wireWall === null || settled.reasonCode !== wireWall.reasonCode)
    return settled
  bump('coding_prove.offramp.tier15_queued')
  return { ...settled, wireWall }
}
