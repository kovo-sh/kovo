/** The report tool of a span-claim check (`span-claim-check.ts`) and the one quote its `consistent` report must carry. */
import { FACT_CHECK_READ_TOOLS } from './fact-check-tools.ts'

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
) => ({
  type: 'object',
  properties: { verdict: { type: 'string', enum: [verdict] }, ...carries },
  required: ['verdict', ...Object.keys(carries)],
  additionalProperties: false,
})

/**
 * Provider-neutral tool schema (the `{ name, description, parameters }` shape the attorney's tools use). The arguments are
 * one union tagged by `verdict`: only `contradicted` can list contradictions, and it lists at least one.
 */
export const spanClaimToolOf = ({
  must,
  description,
}: {
  /** What a consistent report carries. */
  readonly must: Readonly<Record<string, QuoteProperty>>
  readonly description: string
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
        variantOf('consistent', must),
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

/** What one check is offered: its report, and the reads its question allows. */
export type SpanClaimTools = readonly [
  ReturnType<typeof spanClaimToolOf>,
  ...(typeof FACT_CHECK_READ_TOOLS)[number][],
]
