/**
 * Which registered defect class the cited source of a conviction shows, when it is not the class its lead came in as (an
 * injection found through a cross-tenant read). The reviewer may propose one, and it counts only beside an executable line of
 * a span the host resolved at the intake commit. Without that the lead keeps its own class. The host checks the citation; that
 * the line shows this very defect is the reviewer's claim. It names the class a CWE is exported from and decides no verdict
 * but one: no proposal and an unknown one leave a conviction standing, unless it is on the actor's own record
 * (`own-record-defect.ts`).
 *
 * Pure; neutral by construction: it imports no tier file.
 */
import { lookupVulnTaxonomy, VULN_TAXONOMY } from '../../../vuln-taxonomy.ts'
import { settledClassOf } from '../judged-lead-class.ts'
import type { DefenseAttorneyReply } from './reviewer-reply.ts'
import type { SpanVerification } from './span-attestor.ts'
import { citesTellingLine } from './span-claim-quotes.ts'

/** Every class `submit_verdict` offers: the taxonomy's own ids. */
export const CITED_DEFECT_CLASSES: readonly string[] = VULN_TAXONOMY.map(entry => entry.id)

/** The taxonomy id of the class one `submit_verdict` call proposes; `undefined`: it named none, or none the taxonomy knows. */
export const citedDefectClassOf = (raw: unknown): string | undefined =>
  typeof raw === 'string' ? lookupVulnTaxonomy(settledClassOf(raw))?.id : undefined

/** The class the host exports for a conviction: only one proposed beside a cited executable line that says anything. */
export const verifiedCitedDefectClassOf = (
  { citedDefectClass }: Pick<DefenseAttorneyReply, 'citedDefectClass'>,
  checks: readonly SpanVerification[],
): string | undefined => (citesTellingLine(checks) ? citedDefectClass : undefined)
