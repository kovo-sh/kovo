/**
 * The canonical collection pair's route twin (`isCanonicalUnfilteredCollectionRead`; the secondary-FK oracle reaches it
 * through its injected `isCanonicalPair` for the principal_a baseline), moved verbatim out of `tenancy-secondary-fk.ts` and
 * then out of the frozen `tenancy-visibility-helpers.ts`. Pure and synchronous.
 */
import type { FactExchange } from '../fact-graph/types.ts'

/**
 * `baseF` reads the parent collection `anchorF` read: the same operation, or the same REST method and path with exactly
 * the principal_b tenant's path segment(s) swapped for principal_a's (moved verbatim from `tenancy-secondary-fk.ts`; the
 * canary's canonical collection pair reads it).
 */
export function sameParentCollection(
  anchorF: FactExchange,
  baseF: FactExchange,
  victimT: string,
  attackerT: string,
): boolean {
  if (baseF.operationKey === anchorF.operationKey) return true
  if (baseF.transport !== 'rest' || anchorF.transport !== 'rest' || baseF.method !== anchorF.method)
    return false
  const aSegs = (anchorF.pathAndQuery.split(/[?#]/)[0] ?? '')
    .split('/')
    .filter(Boolean)
    .map(s => s.toLowerCase())
  const bSegs = (baseF.pathAndQuery.split(/[?#]/)[0] ?? '')
    .split('/')
    .filter(Boolean)
    .map(s => s.toLowerCase())
  if (aSegs.length === 0 || aSegs.length !== bSegs.length) return false
  let swapped = false
  for (let i = 0; i < aSegs.length; i += 1) {
    if (aSegs[i] === bSegs[i]) continue
    if (aSegs[i] === victimT && bSegs[i] === attackerT) {
      swapped = true
      continue
    }
    return false
  }
  return swapped
}
