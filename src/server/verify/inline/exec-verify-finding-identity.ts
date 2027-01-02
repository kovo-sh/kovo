/** Attribution of an agent script proof, for the report. */
import { attributionFromTaxonomy, type TaxonomyCategory } from '../../../vuln-taxonomy.ts'

/**
 * Confirmation attribution for an agent script proof: reporting vocabulary derived directly from
 * `src/vuln-taxonomy.ts` (`R3-11`). Only labels/CWE/copy — never a verification input. Unknown
 * classes map visibly to `'unclassified'` instead of silently reporting `CWE-200`.
 */
export function agentProofAttribution(vulnClass: string): {
  label: string
  cwe: string
  category: TaxonomyCategory
  unclassified: boolean
  impact: string
  remediation: string
} {
  return attributionFromTaxonomy(vulnClass)
}
