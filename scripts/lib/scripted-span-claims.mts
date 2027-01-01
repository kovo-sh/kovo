/**
 * The explicit span-claim check of an offline replay or a scripted attorney, where no model client exists. A review argues
 * a sealed effect, so its claims are taken as `consistent` and the settled verdict stays a deterministic function of the
 * recorded reply.
 */
import type {
  SpanClaimCheck,
  SpanClaimFinding,
} from '../../src/server/verify/policy-corroboration/span-claim-check.ts'
import { quotesMoreThanOneWord } from '../../src/server/verify/policy-corroboration/span-claim-quotes.ts'

/** The first line of the cited code that a quote may be. */
const quotableLineOf = (texts: readonly string[]): string | undefined =>
  texts.flatMap(text => text.split('\n')).find(quotesMoreThanOneWord)

/** `consistent` with the quote of restricted data that a conviction on a read may owe. */
export const consistentWithQuoteOf = (texts: readonly string[]): SpanClaimFinding => {
  const disclosedDataQuote = quotableLineOf(texts)
  return {
    kind: 'consistent',
    ...(disclosedDataQuote === undefined ? {} : { disclosedDataQuote }),
  }
}

export const SCRIPTED_SPAN_CLAIMS: SpanClaimCheck = {
  verify: async () => ({ kind: 'consistent' }),
}

/**
 * The same for the recall graders, which a base commit runs on a candidate's `src`: a conviction also carries a quote from
 * the lines its reply cited, which a `src` that owes one reads and an older one ignores. A reply that cites none earns none.
 */
export const QUOTING_SPAN_CLAIMS: SpanClaimCheck = {
  verify: async input =>
    input.kind === 'conviction'
      ? consistentWithQuoteOf(input.citedSpans.map(s => s.text))
      : { kind: 'consistent' },
}
