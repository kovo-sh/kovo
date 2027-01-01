/**
 * The report tool of a span-claim check (`span-claim-check.ts`) and the quotes one report may add or must carry.
 * Each quote is asked about in the check's own message, only where the conviction claims or owes it.
 */
import type { EffectDataClass } from '../../../shared/cvss-v31.ts'
import { CITED_DEFECT_QUOTE_KEY } from './cited-defect-class.ts'
import { SENSITIVE_QUOTE_KEY } from './effect-data-class.ts'
import { FACT_CHECK_READ_TOOLS } from './fact-check-tools.ts'
import { DISCLOSED_DATA_QUOTE_KEY } from './read-impact.ts'

export const SPAN_CLAIM_TOOL_NAME = 'report_span_check'
const VERDICTS = ['consistent', 'contradicted', 'not_established'] as const
type SpanClaimVerdict = (typeof VERDICTS)[number]

/** `items` of a list that is never empty: a variant that lists nothing is another variant. */
const listOf = (description: string, fields: Readonly<Record<string, string>>) => ({
  type: 'array',
  minItems: 1,
  description,
  items: {
    type: 'object',
    properties: Object.fromEntries(
      Object.entries(fields).map(([name, means]) => [name, { type: 'string', description: means }]),
    ),
    required: Object.keys(fields),
    additionalProperties: false,
  },
})

interface QuoteProperty {
  readonly type: 'string'
  readonly description: string
}

/** One variant of the report: its `verdict` tag and what that verdict carries, if anything. */
const variantOf = (
  verdict: SpanClaimVerdict,
  carries: Readonly<Record<string, ReturnType<typeof listOf> | QuoteProperty>>,
  mayAdd: Readonly<Record<string, QuoteProperty>> = {},
) => ({
  type: 'object',
  properties: { verdict: { type: 'string', enum: [verdict] }, ...carries, ...mayAdd },
  required: ['verdict', ...Object.keys(carries)],
  additionalProperties: false,
})

/**
 * Provider-neutral tool schema (the `{ name, description, parameters }` shape the attorney's tools use). The arguments are
 * one union tagged by `verdict`: only `contradicted` can list contradictions, and it lists at least one.
 */
export const spanClaimToolOf = ({
  must = {},
  may = {},
  description = 'Report whether the CLAIMS contradict the CITED SPANS, or the PROBE when one is given. The verdict decides what the ' +
    'report carries: consistent carries nothing else, contradicted its contradictions, not_established the claims left open.',
}: {
  /** What a consistent report carries, and what it may add. */
  readonly must?: Readonly<Record<string, QuoteProperty>>
  readonly may?: Readonly<Record<string, QuoteProperty>>
  readonly description?: string
}) =>
  Object.freeze({
    name: SPAN_CLAIM_TOOL_NAME,
    description,
    parameters: {
      type: 'object',
      // The root names the tag as well: without it the live model sometimes filed an empty object.
      properties: { verdict: { type: 'string', enum: [...VERDICTS] } },
      required: ['verdict'],
      anyOf: [
        variantOf('consistent', must, may),
        variantOf('contradicted', {
          contradictions: listOf('Every factual contradiction, one entry each.', {
            claim: 'The claim, quoted.',
            opposingQuote: 'The exact bytes of the cited line or the PROBE that refute it.',
            line: 'Where that quote stands: path:line of a cited line, or the exchangeId or field of the PROBE.',
          }),
        }),
        variantOf('not_established', {
          unestablished: listOf(
            'Every claim the evidence neither shows nor refutes, one entry each.',
            {
              claim: 'The claim, quoted.',
              evidence: 'What is missing.',
            },
          ),
        }),
      ],
    },
  })

export const SPAN_CLAIM_TOOL = spanClaimToolOf({})

/** Every tool the check of a conviction is offered. */
export const SPAN_CLAIM_TOOLS = [SPAN_CLAIM_TOOL, ...FACT_CHECK_READ_TOOLS] as const
/** What one check is offered: its report, and the reads its question allows. */
export type SpanClaimTools = readonly [
  ReturnType<typeof spanClaimToolOf>,
  ...(typeof FACT_CHECK_READ_TOOLS)[number][],
]

const SENSITIVE_QUOTE: Readonly<Record<string, QuoteProperty>> = {
  [SENSITIVE_QUOTE_KEY]: {
    type: 'string',
    description:
      'Only as DATA CLASS asks: the exact bytes of one CITED SPANS line that names a sensitive field.',
  },
}
const CITED_DEFECT_QUOTE: Readonly<Record<string, QuoteProperty>> = {
  [CITED_DEFECT_QUOTE_KEY]: {
    type: 'string',
    description:
      'Only as DEFECT CLASS asks: the exact bytes of one CITED SPANS line that shows the defect.',
  },
}

const DISCLOSED_DATA_QUOTE: Readonly<Record<string, QuoteProperty>> = {
  [DISCLOSED_DATA_QUOTE_KEY]: {
    type: 'string',
    description:
      "As READ IMPACT asks: the exact bytes of the PROBE's response body, or of one CITED SPANS line, that show restricted data.",
  },
}

/** The quotes a conviction's `consistent` report must carry, beside those its claims only let it add. */
export interface OwedQuotes {
  readonly disclosedData: boolean
  readonly ownRecordDefect: boolean
}
export const NO_OWED_QUOTES: OwedQuotes = { disclosedData: false, ownRecordDefect: false }

const OWED_DESCRIPTION =
  'Report whether the CLAIMS contradict the CITED SPANS, or the PROBE when one is given. The verdict decides what the ' +
  'report carries: consistent carries the quotes it requires, contradicted its contradictions, not_established the claims left open.'

/**
 * The tools of one check: only a `sensitive` claim, or a proposed defect class, lets a consistent report add its quote, and
 * only an owed quote is required of it.
 */
export const spanClaimToolsOf = (
  claimed: EffectDataClass,
  citedDefectClass?: string,
  owed: OwedQuotes = NO_OWED_QUOTES,
): SpanClaimTools => {
  const must = {
    ...(owed.disclosedData ? DISCLOSED_DATA_QUOTE : {}),
    ...(owed.ownRecordDefect ? CITED_DEFECT_QUOTE : {}),
  }
  const may = {
    ...(claimed === 'sensitive' ? SENSITIVE_QUOTE : {}),
    ...(citedDefectClass === undefined || owed.ownRecordDefect ? {} : CITED_DEFECT_QUOTE),
  }
  if (Object.keys(must).length > 0)
    return [spanClaimToolOf({ must, may, description: OWED_DESCRIPTION }), ...FACT_CHECK_READ_TOOLS]
  return Object.keys(may).length === 0
    ? SPAN_CLAIM_TOOLS
    : [spanClaimToolOf({ may }), ...FACT_CHECK_READ_TOOLS]
}
