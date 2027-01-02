/** Shared type declarations for the canonical vulnerability-class taxonomy (`src/vuln-taxonomy.ts`). Browser-safe. */
import type { OwaspCategory } from './domain.ts'

export const UNCLASSIFIED_TAXONOMY_KEY = 'unclassified' as const
export type TaxonomyCategory = OwaspCategory | typeof UNCLASSIFIED_TAXONOMY_KEY

/**
 * What a post-loop review of a class argues: who may run the operation (`access_control`), or a defect in how the code
 * treats its input or state (`not_access_control`).
 */
export type TaxonomyReviewScope = 'access_control' | 'not_access_control'

export interface VulnTaxonomyEntry {
  readonly id: string
  readonly aliases: readonly string[]
  readonly canonicalCwe: string
  readonly cweFamily: readonly string[]
  /** Canonical semantic dedupe family key derived directly into `DEDUPE_CWE_FAMILIES_BY_CWE`. */
  readonly dedupeFamily: string
  /**
   * The review scope of every name of this class that no oracle route and no terminal contract decides. Authorization,
   * authentication and disclosure classes are `access_control`: their review must cite the restriction it says is broken.
   */
  readonly reviewScope: TaxonomyReviewScope
  readonly owaspCategory: OwaspCategory
  readonly label: string
  /** What is wrong and what it means for the app, for a reader who knows no security terms. Heads the finding in a report. */
  readonly plainTitle: string
  readonly impact: string
  readonly remediation: string
}

export interface ReceiptCweFamily {
  readonly cwe: string
  readonly family: readonly string[]
  readonly category: TaxonomyCategory
  readonly unclassified: boolean
}

export interface VulnProofAttribution {
  readonly label: string
  readonly cwe: string
  readonly category: TaxonomyCategory
  readonly unclassified: boolean
  readonly impact: string
  readonly remediation: string
}

export interface DedupeFamilyException {
  readonly entryId: string
  readonly cwe: string
  readonly reason: string
}
