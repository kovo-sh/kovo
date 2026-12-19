/**
 * Pure kernel support (PGI W0-5): the prior-run grant epoch veto shared by the C59 `self_role_grant` and
 * `resource_scoped_rbac` cores. The host's origin state-epoch ledger hands the kernel every principal whose wire-served
 * grant on the origin was never verified restored, as an ordered `PriorGrantEpochFact[]` (host open order) citing the
 * exchange whose served grant opened the epoch. Sync, zero-I/O; a malformed or unordered ledger is malformed input.
 */

/** One open prior-run grant epoch: `principal`'s grant served by `grantExchangeId`, opened `openOrdinal`-th in the run. */
export type PriorGrantEpochFact = Readonly<{
  principal: string
  grantExchangeId: string
  openOrdinal: number
}>

const isFact = (e: unknown): e is PriorGrantEpochFact => {
  if (e === null || typeof e !== 'object') return false
  const f = e as Record<string, unknown>
  return (
    typeof f['principal'] === 'string' &&
    f['principal'].trim().length > 0 &&
    typeof f['grantExchangeId'] === 'string' &&
    f['grantExchangeId'].length > 0 &&
    Number.isSafeInteger(f['openOrdinal'])
  )
}

/** Every fact is well formed and the list is strictly ascending in host open order (one fact per epoch). */
export function priorGrantEpochsWellFormed(
  facts: unknown,
): facts is readonly PriorGrantEpochFact[] {
  if (!Array.isArray(facts) || !facts.every(isFact)) return false
  return facts.every((f, n) => n === 0 || facts[n - 1]!.openOrdinal < f.openOrdinal)
}

/** The first (host-ordered) open epoch of any of `principals` (trimmed, case-folded), or `null`. */
export function priorGrantEpochVeto(
  facts: readonly PriorGrantEpochFact[],
  principals: readonly string[],
): PriorGrantEpochFact | null {
  const norm = (s: string): string => s.trim().toLowerCase()
  const named = new Set(principals.map(norm))
  return facts.find(f => named.has(norm(f.principal))) ?? null
}

/** The veto's reason, citing the grant exchange (`: run-wide grant <id>` parity with the tenancy citations). */
export const priorGrantEpochReason = (f: PriorGrantEpochFact): string =>
  `prior_run_grant_veto: run-wide grant ${f.grantExchangeId}`
