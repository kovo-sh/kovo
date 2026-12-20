/** Shared type declarations for the canonical vulnerability-class taxonomy (`src/vuln-taxonomy.ts`). Browser-safe. */
import type { OwaspCategory } from './domain.ts'

export const UNCLASSIFIED_TAXONOMY_KEY = 'unclassified' as const
export type TaxonomyCategory = OwaspCategory | typeof UNCLASSIFIED_TAXONOMY_KEY

export interface VulnTaxonomyEntry {
  readonly id: string
  readonly aliases: readonly string[]
  readonly canonicalCwe: string
  readonly cweFamily: readonly string[]
  /** Canonical semantic dedupe family key derived directly into `DEDUPE_CWE_FAMILIES_BY_CWE`. */
  readonly dedupeFamily: string
  readonly owaspCategory: OwaspCategory
  readonly label: string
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
