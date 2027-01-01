/**
 * Which registered defect class the cited source of a conviction shows, when it is not the class its lead came in as (an
 * injection found through a cross-tenant read). The reviewer may propose one, and it counts only when the independent
 * span-claim check copied out the line that shows it and the host finds that quote in the executable text of a span it
 * resolved at the intake commit. Without that the lead keeps its own class. It names the class a CWE is exported from and
 * decides no verdict but one: no proposal, an unknown one, no quote, a wrong quote and one of a single word all leave a
 * conviction standing, unless it is on the actor's own record (`own-record-defect.ts`).
 *
 * Pure; neutral by construction: it imports no tier file.
 */
import { lookupVulnTaxonomy, VULN_TAXONOMY } from '../../../vuln-taxonomy.ts'
import { settledClassOf } from '../judged-lead-class.ts'
import type { DefenseAttorneyReply } from './reviewer-reply.ts'
import type { SpanVerification } from './span-attestor.ts'
import type { SpanClaimFinding } from './span-claim-check.ts'
import { quotesMoreThanOneWord, unheldQuoteOf } from './span-claim-quotes.ts'

/** Every class `submit_verdict` offers: the taxonomy's own ids. */
export const CITED_DEFECT_CLASSES: readonly string[] = VULN_TAXONOMY.map(entry => entry.id)

/** The key a `consistent` report may add when it was asked about a cited defect class. */
export const CITED_DEFECT_QUOTE_KEY = 'citedDefectQuote'

/** The taxonomy id of the class one `submit_verdict` call proposes; `undefined`: it named none, or none the taxonomy knows. */
export const citedDefectClassOf = (raw: unknown): string | undefined =>
  typeof raw === 'string' ? lookupVulnTaxonomy(settledClassOf(raw))?.id : undefined

/**
 * The check's extra question, in the message of a conviction that proposes a class alone. `isLoadBearing`: the conviction
 * rests on that class, and `own-record-defect.ts` states what the report owes.
 */
export const citedDefectQuestionOf = (citedDefectClass: string, isLoadBearing = false): string => `\
DEFECT CLASS: citedDefectClass claims that the CITED SPANS themselves show this defect: \
${lookupVulnTaxonomy(citedDefectClass)?.label ?? citedDefectClass}.${isLoadBearing ? '' : OPTIONAL_DEFECT_QUOTE}`

const OPTIONAL_DEFECT_QUOTE = `
It names the defect and never bears on your verdict: do not list it as contradicted or not established. Settle the verdict on
the other CLAIMS first. If it is consistent, and executable lines of the CITED SPANS show that very defect on the path the probe
exercised, also copy into ${CITED_DEFECT_QUOTE_KEY} the exact bytes of the one line that shows it best: a consistent report may add
this key. Leave it out when they show another defect, only a missing access check, or too little to tell.`

/**
 * The class the host attests for a conviction: only one proposed, quoted in more than one word, and held by a cited
 * executable line.
 */
export function verifiedCitedDefectClassOf(
  { citedDefectClass }: Pick<DefenseAttorneyReply, 'citedDefectClass'>,
  checks: readonly SpanVerification[],
  spanClaim: SpanClaimFinding,
): string | undefined {
  if (citedDefectClass === undefined || spanClaim.kind !== 'consistent') return undefined
  const { citedDefectQuote } = spanClaim
  if (citedDefectQuote === undefined || !quotesMoreThanOneWord(citedDefectQuote)) return undefined
  const executable = checks.flatMap(c => (c.kind === 'verified' ? [c.executableText] : []))
  return unheldQuoteOf([citedDefectQuote], executable) === null ? citedDefectClass : undefined
}
