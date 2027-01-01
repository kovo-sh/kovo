/**
 * Which of a prover's own leads one of its proofs sealed for the policy review. The host attests the claims it sealed
 * (`sealedClaims`), so a proof that names no single oracle (`universal`) settles the leads on exactly those claims, and a lead
 * on another flaw of the same route (a missing sign-in, a stored script) stays with its holder.
 */
import { sealedClaimsOf } from '../../core/coverage/prove-outcome-classifier.ts'
import {
  oracleRefSettles,
  parseOracleRef,
  routesOfLabel,
} from '../../verify/coding-prove/prove-oracle-routing.ts'
import type { BoardLeadRow, ObservedProof } from './board-lead-lifecycle.ts'

/** Every name one claim goes by: its own, and the route and sealed name of each route it speaks for. */
const claimNamesOf = (oracle: string): readonly string[] => [
  oracle.trim().toLowerCase(),
  ...routesOfLabel(oracle).flatMap(r => [r.canonical, r.spec.sealedAs]),
]

/** Whether `outcome`, a proof sealed for the policy review, sealed the claim a lead names as `oracle`. */
function sealsClaimOf(outcome: ObservedProof): (oracle: string) => boolean {
  const claims = sealedClaimsOf(outcome)
  if (claims !== null) {
    const sealed = new Set(claims.flatMap(claimNamesOf))
    return oracle => claimNamesOf(oracle).some(name => sealed.has(name))
  }
  // A proof recorded before the host named the claims it sealed speaks for its own oracle alone.
  const proved = outcome.oracle === undefined ? null : parseOracleRef(outcome.oracle)
  return oracle => proved !== null && oracleRefSettles(parseOracleRef(oracle), proved)
}

/**
 * The leads of `onRoute` (those on the proof's own operation) that `workerId`'s sealed proof is of. `named`: held by it, or
 * posted by it and still open, on a claim the proof sealed. `unnamed`: held by it and naming no oracle; two of those are two
 * hypotheses the host cannot tell apart. A lead on one named input is about that input, which a sealed effect does not say.
 */
export function leadsSealedBy(
  onRoute: readonly BoardLeadRow[],
  workerId: string,
  outcome: ObservedProof,
): { readonly named: readonly BoardLeadRow[]; readonly unnamed: readonly BoardLeadRow[] } {
  const seals = sealsClaimOf(outcome)
  const isHeld = ({ state }: BoardLeadRow) =>
    state.kind === 'claimed' && state.workerId === workerId
  const isOwn = (row: BoardLeadRow) =>
    isHeld(row) || (row.state.kind === 'open' && row.lead.workerId === workerId)
  const wide = onRoute.filter(({ lead }) => lead.input.kind !== 'named')
  return {
    named: wide.filter(row => row.lead.oracle !== null && isOwn(row) && seals(row.lead.oracle)),
    unnamed: wide.filter(row => row.lead.oracle === null && isHeld(row)),
  }
}
