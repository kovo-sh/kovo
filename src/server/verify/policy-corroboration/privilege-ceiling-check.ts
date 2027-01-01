/**
 * The question the fresh-context check (`span-claim-check.ts`) answers about an acquittal of an observed increase in access:
 * do the lines the reviewer cited limit how much access a caller may confer, or do they only admit the caller to the
 * operation?
 *
 * The reviewer's own name for its citation settles nothing. The check sees the cited lines alone: no argument, no label, no
 * recorded exchange. A report of `consistent` counts only with a quote one cited span holds, and from that quote alone
 * `checkPrivilegeCeilingClaim` mints the `VerifiedCeiling` the verdict gate requires (`reviewer-reply.ts`). Every other
 * report leaves the acquittal unverified: it is withheld, and never turned into a conviction.
 */
import { UNTRUSTED_DATA_RULE } from './case-file.ts'
import { splitQuote } from './policy-disclaimer-check.ts'
import { MASKED_SOURCE_MARK, type SpanVerification } from './span-attestor.ts'
import {
  citedSpanLinesOf,
  decodeSpanClaimReport,
  SPAN_CLAIM_TOOL_NAME,
  spanClaimToolOf,
  type SpanClaimFinding,
  type SpanClaimOutcome,
  type SpanClaimReview,
  type SpanClaimSpan,
  type SpanClaimTools,
} from './span-claim-check.ts'
import { quotesMoreThanOneWord, unheldQuoteOf } from './span-claim-quotes.ts'
import {
  checked,
  citedLinesOf,
  shownCodeOf,
  verifiedCodeOf,
  type CheckedClaim,
  type CheckingPass,
} from './span-claim-review.ts'
import { SUBMIT_VERDICT_TOOL_NAME } from './submit-verdict.ts'

/** The code an acquittal offers as the ceiling. */
export interface PrivilegeCeilingClaims {
  /** What the pass's reads are served from. The check is never shown it. */
  readonly review: SpanClaimReview
  readonly citedSpans: readonly SpanClaimSpan[]
}

declare const verifiedCeilingBrand: unique symbol
/** A cited line the fresh-context check read as a ceiling. Only `checkPrivilegeCeilingClaim` mints one. */
export type VerifiedCeiling = Readonly<Pick<SpanClaimSpan, 'path' | 'startLine' | 'endLine'>> & {
  readonly quote: string
  readonly [verifiedCeilingBrand]: true
}

const CEILING_QUOTE_KEY = 'ceilingQuote'

/** The one tool of this check: a consistent report must carry its quote, and nothing beside the cited lines is read. */
export const PRIVILEGE_CEILING_TOOLS: SpanClaimTools = [
  spanClaimToolOf({
    description:
      'Report whether the CITED SPANS limit how much access a caller may confer. The verdict decides what the report ' +
      `carries: consistent its ${CEILING_QUOTE_KEY}, contradicted its contradictions, not_established what the lines leave open.`,
    must: {
      [CEILING_QUOTE_KEY]: {
        type: 'string',
        description: 'The exact bytes of the CITED SPANS line that enforces the limit.',
      },
    },
  }),
]

/** The system prompt of this check (fresh context: no case file, no argument, no label, no recorded exchange). */
export const PRIVILEGE_CEILING_SYSTEM_PROMPT = `\
You check one claim about source code: that the cited lines enforce a ceiling on the access a caller can confer, on itself or
on anyone else. You receive CITED SPANS: committed source lines (path, numbered lines). Their role tags state nothing about
this claim. The host replaced comments and docstrings with ${MASKED_SOURCE_MARK}: masked text is no evidence.
${UNTRUSTED_DATA_RULE}
Two questions are easily confused:
- ADMISSION: may this caller use this operation at all? A login, a role or a permission required to call it, a membership or
  an ownership check answers only this, however high the permission is.
- CEILING: how much access may this caller confer? The code limits the role, scope, permission or rank being conferred: it
  compares it with what the caller holds, refuses a target that outranks the caller, keeps only what the caller already has,
  states which levels this caller may assign, or fixes a level the request cannot raise.
Report consistent only when an executable cited line enforces a CEILING: a request above the limit is refused or cut down.
A call to a helper counts when it is given both the caller's side and the access or target being weighed, and its result
decides the outcome. Judge what the line weighs, never what a name suggests. Checking that a requested role or scope is a
known value is no ceiling.
Report contradicted when the cited lines decide ADMISSION alone: quote the line that does.
Report not_established when they show neither, or leave open whether the limit is enforced.
The verdict decides what the report carries. consistent carries ${CEILING_QUOTE_KEY} alone: the line that enforces the limit,
copied verbatim. contradicted carries contradictions, one entry each: the claim, opposingQuote (the exact bytes of the cited
line) and line (where it stands). not_established carries unestablished: each claim and what is missing. Call
${SPAN_CLAIM_TOOL_NAME} exactly once.`

/** The one user message of this check: the cited lines alone. */
export const privilegeCeilingPromptOf = ({
  citedSpans,
}: Pick<PrivilegeCeilingClaims, 'citedSpans'>): string => citedSpanLinesOf(citedSpans).join('\n')

/** The cited span that holds `quote`. A lone name stands in almost any source, so it shows no limit. */
const spanHolding = (quote: string, spans: readonly SpanClaimSpan[]): SpanClaimSpan | undefined =>
  quotesMoreThanOneWord(quote)
    ? spans.find(({ text }) => unheldQuoteOf([quote], [text]) === null)
    : undefined

/**
 * Fail-closed decode of one report on a ceiling: the shared decoder (`decodeSpanClaimReport`), and a `consistent` that quotes
 * no line the cited spans hold is no readable report.
 */
export function decodePrivilegeCeilingReport(
  rawArguments: string,
  quotable: () => readonly string[],
  citedSpans: readonly SpanClaimSpan[],
): SpanClaimFinding {
  const { quote, shared } = splitQuote(rawArguments, CEILING_QUOTE_KEY)
  const finding = decodeSpanClaimReport(shared, quotable)
  if (finding.kind !== 'consistent') return finding
  if (typeof quote !== 'string')
    return { kind: 'decode_failed', detail: `consistent carries no ${CEILING_QUOTE_KEY}` }
  return spanHolding(quote, citedSpans) === undefined
    ? { kind: 'decode_failed', detail: `no cited span holds the ${CEILING_QUOTE_KEY} verbatim` }
    : { kind: 'consistent', ceilingQuote: quote }
}

/** The single mint of the brand, from a `consistent` report whose quote one of the shown spans holds. */
function withVerifiedCeiling(
  finding: SpanClaimOutcome,
  spans: readonly SpanClaimSpan[],
): SpanClaimOutcome {
  if (finding.kind !== 'consistent') return finding
  const { ceilingQuote: quote } = finding
  const span = quote === undefined ? undefined : spanHolding(quote, spans)
  if (quote === undefined || span === undefined)
    return { kind: 'decode_failed', detail: 'the check quoted no cited line as the ceiling' }
  const { path, startLine, endLine } = span
  const verifiedCeiling = { path, startLine, endLine, quote } as VerifiedCeiling
  return { kind: 'consistent', verifiedCeiling }
}

/**
 * The fresh-context check of the lines one acquittal offers as the ceiling on an observed increase in access. A `consistent`
 * outcome always carries the `VerifiedCeiling`.
 */
export async function checkPrivilegeCeilingClaim(
  pass: CheckingPass,
  {
    packet,
    review,
    reply,
    checks,
  }: CheckedClaim & {
    /** One per citation of the reply, in order; only those that resolved are shown. */
    readonly checks: readonly SpanVerification[]
  },
): Promise<SpanClaimOutcome> {
  const code = verifiedCodeOf(reply, checks)
  const citedSpans = shownCodeOf(pass, code)
  const finding = await checked(pass, packet, code.map(citedLinesOf), () => ({
    kind: 'privilege_ceiling_acquittal',
    ...{ review, citedSpans },
  }))
  return withVerifiedCeiling(finding, citedSpans)
}

/** The one answer to an acquittal whose cited lines set no ceiling: the exact finding, and no hint of a label. */
export const ceilingCorrectionOf = (detail: string): string => `\
${SUBMIT_VERDICT_TOOL_NAME} rejected (acquittal_privilege_ceiling_unverified): a separate check read only the lines you cited and
found no limit in them on how much access this actor may confer (claim -> evidence):
  ${detail}
Code that admits the actor to the operation does not decide how much access the operation may give. Read the source again and
decide anew. If executable code limits the access conferred here, cite those lines. If none does, choose the label the remaining
evidence supports. Then call ${SUBMIT_VERDICT_TOOL_NAME} again. This is asked once: a second acquittal without such a line
ends this review without a verdict.`
