/**
 * Whether a contradiction the span-claim check reports quotes the evidence. The check also reads the reviewer's own prose
 * (`violationCase`, `steelmanDefense`), so it can quote that prose, or a line nobody recorded, against the reviewer. A quote
 * counts only when a cited span or the recorded probe holds it.
 */
import { probeJsonOf } from './span-claim-probe-fit.ts'
import type { SpanClaimCheckInput } from './span-claim-check.ts'
import {
  ATTRIBUTE_OR_COMMENT_MARK,
  MASKED_SOURCE_MARK,
  STRING_LITERAL_MARK,
} from './span-attestor.ts'

/** Where a quote may come from. Stated to the check when its report is refused, and it favors no verdict. */
export const QUOTE_SOURCE_RULE = `\
copy every opposingQuote verbatim from one place in the CITED SPANS or the PROBE, never from CLAIMS (such as \
steelmanDefense)`

/**
 * The texts a report may quote: each cited span as shown, and the recorded probe, as its JSON and as the plain text of each
 * string in it (a body's line breaks are escaped in the JSON). Never the reviewer's prose.
 */
export function quotableTextsOf({
  review,
  citedSpans,
}: Pick<SpanClaimCheckInput, 'review' | 'citedSpans'>): readonly string[] {
  const texts = [...citedSpans.map(span => span.text), probeJsonOf(review.probe)]
  const collect = (value: unknown): void => {
    if (typeof value === 'string') texts.push(value)
    else if (value !== null && typeof value === 'object') Object.values(value).forEach(collect)
  }
  collect(review.probe)
  return texts
}

/** The host's own tags on a shown line: no part of the source. */
const HOST_MARKS = [MASKED_SOURCE_MARK, ATTRIBUTE_OR_COMMENT_MARK, STRING_LITERAL_MARK]

// @syntactic-regex: lexer `JSON.stringify` — white space, and the backslash of a JSON string escape
const SPACING_OR_ESCAPE_RE = /[\s\\]+/g
// @syntactic-regex: lexer `spanClaimUserMessageOf` — the `12| ` that message puts before each cited line
const SHOWN_LINE_NUMBER_RE = /^[ \t]*\d+\|/gm

/** `text` without what a faithful copy may change: the host's tags, white space and the backslashes of JSON escapes. */
const comparable = (text: string): string =>
  HOST_MARKS.reduce((rest, mark) => rest.replaceAll(mark, ''), text).replace(
    SPACING_OR_ESCAPE_RE,
    '',
  )

/** A quote without the line numbers the check's message shows. */
const withoutLineNumbers = (quote: string): string => quote.replace(SHOWN_LINE_NUMBER_RE, '')

/** The first of `quotes` that none of `texts` holds, or `null`. A quote with no text of its own is held by none. */
export function unheldQuoteOf(quotes: readonly string[], texts: readonly string[]): string | null {
  const held = texts.map(comparable)
  const isHeld = (quote: string): boolean =>
    [quote, withoutLineNumbers(quote)]
      .map(comparable)
      .some(wanted => wanted !== '' && held.some(text => text.includes(wanted)))
  return quotes.find(quote => !isHeld(quote)) ?? null
}
