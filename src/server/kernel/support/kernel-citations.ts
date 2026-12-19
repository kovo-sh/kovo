/**
 * C108-W0 typed reject citations (pure k2 leaf): the one helper every tenancy / RBAC reject uses to name the exchange it
 * cites. Moved verbatim out of `oracles/tenancy-prior-grant-scope.ts` so host consumers and the C95 replacements never
 * import a legacy oracle for it. Imports only the `primitives/obligation-types.ts` types, so it adds no member to the
 * kernel file SCC.
 */
import type { KernelCitationRole, KernelCitations } from '../primitives/index.ts'

/** C74 M2 / C78-W1A: the one canonical typed reject citation (`primitives/obligation-types.ts`), re-exported here. */
export type { KernelCitationRole, KernelCitations } from '../primitives/index.ts'
/** The typed citation of the exchange `id` a reject names (`undefined` when it names none). */
export function citationOf(
  role: KernelCitationRole,
  id: string | null | undefined,
  scope?: 'in_window' | 'run_wide',
): KernelCitations | undefined {
  if (!id) return undefined
  return scope ? { exchangeIds: [id], scope, role } : { exchangeIds: [id], role }
}
