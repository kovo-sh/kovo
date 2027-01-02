/**
 * Dedup subject and policy types shared by the `RootViolationEdge` quotient (`./root-violation-edge.ts`). Origin
 * equivalence is delegated to the D2=B `OriginPolicy` (`./origin-policy.ts`).
 */
import type { OriginPolicy } from './origin-policy.ts'
import type { BlastRadiusImpact } from './root-violation-edge.ts'

export { createOriginPolicy, DEFAULT_ORIGIN_POLICY } from './origin-policy.ts'
export type { OriginAliasDeclarations, OriginAliasRule, OriginEquivalence, OriginEquivalenceReason, OriginPolicy } from './origin-policy.ts'

export interface DedupSubject {
  /** Primary origin of the finding / proof. */
  readonly origin: string | null | undefined
  /** Terminal endpoint, as `/path` or `METHOD /path`; absent, the receipt's terminal hop names it. */
  readonly endpoint?: string | null
  // Optional structural fields consumed only by the root-violation quotient.
  readonly findingId?: string | null
  readonly cwe?: string | null
  readonly vulnClass?: string | null
  readonly terminalOracleFamily?: string | null
  readonly severity?: 'informational' | 'low' | 'medium' | 'high' | 'critical' | null
  /** Raw composite proof receipt (hops + causal edges + terminal impact). */
  readonly compositeReceipt?: unknown
  /** Host-resolved persona per composite hop id (`evidence.hopActors`); the root hop's entry anchors `sourcePrincipal`. */
  readonly hopActors?: Readonly<Record<string, string | null>> | null
  readonly blastRadius?: readonly BlastRadiusImpact[] | null
}

export interface DedupPolicy {
  readonly origin: OriginPolicy
}
