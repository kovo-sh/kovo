/**
 * The explicit span-claim check of an offline replay or a scripted attorney, where no model client exists. A review argues
 * a sealed effect, so its claims are taken as `consistent` and the settled verdict stays a deterministic function of the
 * recorded reply. A quote the report owes is taken from the lines the reply cited, so a reply that cites none earns none.
 */
import {
  owedQuotesOf,
  type SpanClaimCheck,
  type SpanClaimCheckInput,
  type SpanClaimFinding,
} from '../../src/server/verify/policy-corroboration/span-claim-check.ts'
import { quotesMoreThanOneWord } from '../../src/server/verify/policy-corroboration/span-claim-quotes.ts'

/** The first line of the cited code that a quote may be. */
export const quotableLineOf = (texts: readonly string[]): string | undefined =>
  texts.flatMap(text => text.split('\n')).find(quotesMoreThanOneWord)

export function scriptedConsistentOf(input: SpanClaimCheckInput): SpanClaimFinding {
  if (input.kind !== 'conviction') return { kind: 'consistent' }
  const owed = owedQuotesOf(input)
  const quote = quotableLineOf(input.citedSpans.map(s => s.text))
  return {
    kind: 'consistent',
    ...(owed.disclosedData && quote !== undefined ? { disclosedDataQuote: quote } : {}),
    ...(owed.ownRecordDefect && quote !== undefined ? { citedDefectQuote: quote } : {}),
  }
}

export const SCRIPTED_SPAN_CLAIMS: SpanClaimCheck = {
  verify: async input => scriptedConsistentOf(input),
}
