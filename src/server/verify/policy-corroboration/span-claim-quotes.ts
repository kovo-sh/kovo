/**
 * Whether a contradiction the span-claim check reports quotes the evidence. The check also reads the reviewer's own prose
 * (`violationCase`, `steelmanDefense`), so it can quote that prose, or a line nobody recorded, against the reviewer. A quote
 * counts only when a cited span or the recorded probe holds it.
 */
import type { SpanClaimSpan } from './span-claim-check.ts'
import {
  ATTRIBUTE_OR_COMMENT_MARK,
  MASKED_SOURCE_MARK,
  STRING_LITERAL_MARK,
} from './span-attestor.ts'

/** Where a quote may come from. Stated to the check when its report is refused, and it favors no verdict. */
export const QUOTE_SOURCE_RULE = `\
copy every opposingQuote verbatim from one place in the CITED SPANS, the PROBE or what a read returned, never from CLAIMS \
(such as steelmanDefense)`

const isRecord = (v: unknown): v is Record<string, unknown> =>
  v !== null && typeof v === 'object' && !Array.isArray(v)

/** The unbroken stretches a shortened body shows: an excerpt that starts where the text before it ends continues it. */
function shownStretchesOf({ text, citedExcerpts }: Record<string, unknown>): readonly string[] {
  if (typeof text !== 'string' || !Array.isArray(citedExcerpts)) return []
  const stretches = [{ end: text.length, text }]
  for (const excerpt of citedExcerpts as readonly { offset: number; text: string }[]) {
    const last = stretches.at(-1)!
    const end = excerpt.offset + excerpt.text.length
    if (excerpt.offset === last.end)
      stretches[stretches.length - 1] = { end, text: last.text + excerpt.text }
    else stretches.push({ end, text: excerpt.text })
  }
  return stretches.map(stretch => stretch.text)
}

/**
 * The texts a report may quote: each cited span as shown, and the probe exactly as the check was shown it (`probeJson`), as
 * its JSON and as the plain text of each string in it (a body's line breaks are escaped in the JSON). Never the reviewer's
 * prose, and never a part of a body the host left out: the check cannot have read it there.
 */
export function quotableTextsOf(
  citedSpans: readonly SpanClaimSpan[],
  probeJson: string,
): readonly string[] {
  const texts = [...citedSpans.map(span => span.text), probeJson]
  const collect = (value: unknown): void => {
    if (typeof value === 'string') texts.push(value)
    else if (Array.isArray(value)) value.forEach(collect)
    else if (isRecord(value)) {
      texts.push(...shownStretchesOf(value))
      Object.values(value).forEach(collect)
    }
  }
  collect(JSON.parse(probeJson))
  return texts
}

/** The host's own tags on a shown line: no part of the source. */
const HOST_MARKS = [MASKED_SOURCE_MARK, ATTRIBUTE_OR_COMMENT_MARK, STRING_LITERAL_MARK]

/** `text` without what a faithful copy may change: the host's tags, white space and the backslashes of JSON escapes. */
function comparable(text: string): string {
  const untagged = HOST_MARKS.reduce((rest, mark) => rest.replaceAll(mark, ''), text)
  // @syntactic-regex: lexer `JSON.stringify` — white space, and the backslash of a JSON string escape
  return untagged.replace(/[\s\\]+/g, '')
}

/** A quote without the line numbers the check's message shows. */
function withoutLineNumbers(quote: string): string {
  // @syntactic-regex: lexer `spanClaimUserMessageOf` — the `12| ` that message puts before each cited line
  return quote.replace(/^[ \t]*\d+\|/gm, '')
}

/** The first of `quotes` that none of `texts` holds, or `null`. A quote with no text of its own is held by none. */
export function unheldQuoteOf(quotes: readonly string[], texts: readonly string[]): string | null {
  const held = texts.map(comparable)
  const isHeld = (quote: string): boolean =>
    [quote, withoutLineNumbers(quote)]
      .map(comparable)
      .some(wanted => wanted !== '' && held.some(text => text.includes(wanted)))
  return quotes.find(quote => !isHeld(quote)) ?? null
}
