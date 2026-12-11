import { normalizeCwe } from '../../src/finding-keys.ts'
import { dedupeCweFamiliesFor, isConcreteCwe } from '../../src/vuln-taxonomy.ts'

/**
 * Test oracle: true iff two concrete CWEs are identical or share a derived taxonomy dedupe family. False when
 * either CWE is unlisted/non-concrete or their families are disjoint. Production dedupe reads `dedupeCweFamiliesFor` directly.
 */
export function cweFamiliesIntersect(
  cweA: string | null | undefined,
  cweB: string | null | undefined,
): boolean {
  if (!cweA || !cweB) return false
  const normA = normalizeCwe(cweA)
  const normB = normalizeCwe(cweB)
  if (!isConcreteCwe(normA) || !isConcreteCwe(normB)) return false
  if (normA === normB) return true
  const famsA = dedupeCweFamiliesFor(normA)
  const famsB = dedupeCweFamiliesFor(normB)
  return Boolean(famsA && famsB && [...famsA].some(fam => famsB.has(fam)))
}
