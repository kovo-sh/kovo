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
  type SpanVerification,
  type VerifiedPolicyDisclaimerSpan,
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
  // Iterative: a recorded body nests as deep as the target made it.
  const stack: unknown[] = [JSON.parse(probeJson)]
  while (stack.length > 0) {
    const value = stack.pop()
    if (typeof value === 'string') texts.push(value)
    else if (value !== null && typeof value === 'object') {
      if (isRecord(value)) for (const stretch of shownStretchesOf(value)) texts.push(stretch)
      for (const child of Object.values(value).reverse()) stack.push(child)
    }
  }
  return texts
}

/** The host's own tags on a shown line: no part of the source. */
const HOST_MARKS = [MASKED_SOURCE_MARK, ATTRIBUTE_OR_COMMENT_MARK, STRING_LITERAL_MARK]

const withoutHostMarks = (text: string): string =>
  HOST_MARKS.reduce((rest, mark) => rest.replaceAll(mark, ''), text)

/** `text` without what a faithful copy may change: the host's tags, white space and the backslashes of JSON escapes. */
function comparable(text: string): string {
  // @syntactic-regex: lexer `JSON.stringify` — white space, and the backslash of a JSON string escape
  return withoutHostMarks(text).replace(/[\s\\]+/g, '')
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

/** Fewer words than this name no actor or boundary, so they quote nothing in particular. */
const POLICY_QUOTE_MIN_WORDS = 3

/** Unicode word segmentation: it also finds the words of a script that puts no spaces between them. */
const WORDS = new Intl.Segmenter('und', { granularity: 'word' })

const wordCountOf = (text: string): number =>
  [...WORDS.segment(text)].filter(segment => segment.isWordLike).length

/**
 * Whether a source quote relates two words of its own, as `eval(input)` does. A lone bracket, letter or name (`db.query` is
 * one word) stands in almost any source, so finding it there shows nothing. The host's line numbers and tags are no words.
 */
export const quotesMoreThanOneWord = (quote: string): boolean =>
  wordCountOf(withoutHostMarks(withoutLineNumbers(quote))) > 1

/** Whether one line of `texts` says anything: blank lines, brackets and lone names show nothing. */
export const holdsTellingLine = (texts: readonly string[]): boolean =>
  texts.some(text => text.split('\n').some(quotesMoreThanOneWord))

/** Whether the cited spans the host resolved at the intake commit hold an executable line that says anything. */
export const citesTellingLine = (checks: readonly SpanVerification[]): boolean =>
  holdsTellingLine(checks.flatMap(c => (c.kind === 'verified' ? [c.executableText] : [])))

export type PolicyBoundaryQuoteCheck =
  | { readonly kind: 'verified'; readonly span: VerifiedPolicyDisclaimerSpan }
  | { readonly kind: 'decode_failed'; readonly detail: string }

/** Whether `text` holds `quote` as whole words: `authorized access` is no quote of `unauthorized access`. */
function holdsWholeWords(text: string, quote: string): boolean {
  const edges = new Set([...WORDS.segment(text)].map(({ index }) => index)).add(text.length)
  for (let at = text.indexOf(quote); at >= 0; at = text.indexOf(quote, at + 1))
    if (edges.has(at) && edges.has(at + quote.length)) return true
  return false
}

/**
 * The policy span that holds `quote` verbatim (line wrapping aside). Only `policySpans` can hold it, never the probe or
 * cited code; a quote of too few words, or one no single span holds, fails closed as an unreadable report.
 */
export function verifyPolicyBoundaryQuote(
  quote: string,
  policySpans: readonly VerifiedPolicyDisclaimerSpan[],
): PolicyBoundaryQuoteCheck {
  const unwrapped = (text: string): string => text.trim().split(/\s+/).join(' ')
  const wanted = unwrapped(quote)
  const words = wordCountOf(wanted)
  if (words < POLICY_QUOTE_MIN_WORDS)
    return {
      kind: 'decode_failed',
      detail: `the policy quote has ${words} words; it needs at least ${POLICY_QUOTE_MIN_WORDS}`,
    }
  const span = policySpans.find(({ text }) => holdsWholeWords(unwrapped(text), wanted))
  return span === undefined
    ? { kind: 'decode_failed', detail: 'no cited policy span holds the policy quote verbatim' }
    : { kind: 'verified', span }
}
