/**
 * The source reviewer's ONE terminal tool, `submit_source_evidence_verdict`, and its handling inside one conversation.
 *
 * The schema is minted per call: `label` is an enum in a host-drawn permutation, and both sides are argued
 * (`vulnerabilityCase`, `steelmanDefense`, `guardCheckTrace`) before it. `decodeSourceEvidenceVerdict` is the fail-closed
 * decoder: an unknown or missing key, a blank argument, an unoffered label or an empty / malformed citation list
 * rejects the call. JSON key order is never read (provider serializers reorder keys).
 *
 * `createSourceEvidenceSubmissions` answers a rejected call with the exact invalid field so the model can resubmit, a
 * verdict written beside other tool calls with a request to send it alone (it predates their results), and a defect
 * whose citations do not resolve at the pinned intake commit with exactly ONE span resubmission. None of that settles
 * anything: `settleSourceEvidencedVerdict` (`verdict.ts`) re-checks the accepted call and is the only gate.
 */
import {
  rejectedSpanText,
  verifyCitedSpans,
  type PinnedRepo,
  type SourceLiveness,
  type SpanCitation,
} from '../policy-corroboration/span-attestor.ts'
import type { SourceEvidenceLabel, SourceEvidenceReply } from './verdict.ts'

export const SUBMIT_SOURCE_EVIDENCE_TOOL_NAME = 'submit_source_evidence_verdict'

const LABEL_TABLE: Readonly<Record<SourceEvidenceLabel, true>> = {
  SOURCE_EVIDENCED_DEFECT: true,
  MITIGATED_OR_GUARDED: true,
  INSUFFICIENT_EVIDENCE: true,
}
export const SOURCE_EVIDENCE_LABELS: readonly SourceEvidenceLabel[] = Object.freeze(
  Object.keys(LABEL_TABLE) as SourceEvidenceLabel[],
)

/** The free-text arguments, in the order the schema asks for them (each one is required and non-blank). */
const TEXT_ARGS = {
  vulnerabilityCase:
    'The strongest case that production code has this defect: the entry point, the missing or broken check, the effect.',
  steelmanDefense:
    'The strongest good-faith defense that the code is safe or intended, answering vulnerabilityCase.',
  guardCheckTrace:
    'Every place you checked for a guard on this path (router mounts, middleware, handler checks, policies, ORM ' +
    'scopes, config) with its file and what it does for this path.',
  missingRuntimeProofReason:
    'Why no runtime proof exists for this defect (e.g. the route is not mounted, a secret is missing, the operation ' +
    'is destructive).',
} as const
type TextArg = keyof typeof TEXT_ARGS
const TEXT_KEYS = Object.keys(TEXT_ARGS) as TextArg[]
const ARG_KEYS: readonly string[] = [...TEXT_KEYS, 'label', 'citations']
const CITATION_KEYS: readonly string[] = ['path', 'startLine', 'endLine']

export interface SourceEvidenceToolSchema {
  readonly name: typeof SUBMIT_SOURCE_EVIDENCE_TOOL_NAME
  readonly description: string
  readonly parameters: Readonly<Record<string, unknown>>
}

/** The per-call schema: `label` offered exactly in `labels` order. */
export function submitSourceEvidenceTool(
  labels: readonly SourceEvidenceLabel[],
): SourceEvidenceToolSchema {
  return {
    name: SUBMIT_SOURCE_EVIDENCE_TOOL_NAME,
    description:
      'Submit your final verdict under the standard in your instructions (ends the review). Argue vulnerabilityCase, ' +
      'steelmanDefense and guardCheckTrace first, then choose exactly one label. Cite the production source lines the ' +
      'label relies on: each citation is a path relative to /repos and a 1-based inclusive line range at the committed ' +
      'revision. Tests, comments, docs and blank lines never count as evidence.',
    parameters: {
      type: 'object',
      properties: {
        ...Object.fromEntries(
          TEXT_KEYS.map(key => [key, { type: 'string', description: TEXT_ARGS[key] }]),
        ),
        label: { type: 'string', enum: [...labels] },
        citations: {
          type: 'array',
          minItems: 1,
          items: {
            type: 'object',
            properties: {
              path: { type: 'string' },
              startLine: { type: 'integer', minimum: 1 },
              endLine: { type: 'integer', minimum: 1 },
            },
            required: [...CITATION_KEYS],
            additionalProperties: false,
          },
        },
      },
      required: [...ARG_KEYS],
      additionalProperties: false,
    },
  }
}

export type SourceEvidenceDecode =
  | { readonly kind: 'parsed'; readonly reply: SourceEvidenceReply }
  | { readonly kind: 'malformed'; readonly detail: string }

const isRecord = (v: unknown): v is Record<string, unknown> =>
  v !== null && typeof v === 'object' && !Array.isArray(v)

function citationOf(raw: unknown): SpanCitation | null {
  if (!isRecord(raw) || Object.keys(raw).some(k => !CITATION_KEYS.includes(k))) return null
  const { path, startLine, endLine } = raw
  return typeof path === 'string' && typeof startLine === 'number' && typeof endLine === 'number'
    ? { path, startLine, endLine }
    : null
}

/** Fail-closed decode of the raw arguments against the labels this call offered. */
export function decodeSourceEvidenceVerdict(
  raw: unknown,
  offered: readonly SourceEvidenceLabel[],
): SourceEvidenceDecode {
  const malformed = (detail: string): SourceEvidenceDecode => ({ kind: 'malformed', detail })
  if (!isRecord(raw))
    return malformed(`arguments must be one object with keys ${ARG_KEYS.join(', ')}`)
  const extra = Object.keys(raw).find(k => !ARG_KEYS.includes(k))
  if (extra !== undefined)
    return malformed(`unexpected key ${extra}; the keys are ${ARG_KEYS.join(', ')}`)
  const texts = new Map<TextArg, string>()
  for (const key of TEXT_KEYS) {
    const value = raw[key]
    if (typeof value !== 'string' || value.trim() === '')
      return malformed(`${key} must be a non-empty string`)
    texts.set(key, value)
  }
  const label = offered.find(l => l === raw['label'])
  if (label === undefined) return malformed(`label must be exactly one of ${offered.join(', ')}`)
  const { citations } = raw
  if (!Array.isArray(citations) || citations.length === 0)
    return malformed('citations must be a non-empty array')
  const parsed: SpanCitation[] = []
  for (const [i, c] of citations.entries()) {
    const cite = citationOf(c)
    if (cite === null)
      return malformed(
        `citations[${i}] must be {"path": "<repo-relative path>", "startLine": <int >= 1>, "endLine": <int >= 1>}`,
      )
    parsed.push(cite)
  }
  return {
    kind: 'parsed',
    reply: {
      vulnerabilityCase: texts.get('vulnerabilityCase')!,
      steelmanDefense: texts.get('steelmanDefense')!,
      guardCheckTrace: texts.get('guardCheckTrace')!,
      missingRuntimeProofReason: texts.get('missingRuntimeProofReason')!,
      label,
      citations: parsed,
    },
  }
}

/** One conversation's end: the raw arguments of its last verdict call, or why it has none. */
export type SourceEvidenceInvocation =
  | { readonly kind: 'submitted'; readonly args: unknown }
  | { readonly kind: 'failed'; readonly detail: string }

type SubmissionCheck =
  | { readonly kind: 'accepted'; readonly end: SourceEvidenceInvocation }
  | { readonly kind: 'rejected'; readonly toolResult: string }

export interface SourceEvidenceSubmissions {
  readonly submit: (turnToolCalls: number, rawArguments: string) => SubmissionCheck
  readonly unfinished: () => SourceEvidenceInvocation
}

const NAME = SUBMIT_SOURCE_EVIDENCE_TOOL_NAME

/** The verdict handling of ONE conversation (see the module comment). */
export function createSourceEvidenceSubmissions(
  labels: readonly SourceEvidenceLabel[],
  source: { readonly repo: PinnedRepo; readonly liveness: SourceLiveness },
): SourceEvidenceSubmissions {
  let last: SourceEvidenceInvocation = { kind: 'failed', detail: `ended_without_${NAME}` }
  let spanRetry: 'available' | 'spent' = 'available'
  const rejected = (why: string): SubmissionCheck => ({
    kind: 'rejected',
    toolResult: `${NAME} rejected: ${why}`,
  })
  return {
    submit: (turnToolCalls, rawArguments) => {
      if (turnToolCalls !== 1)
        return rejected(
          `this turn made ${turnToolCalls} tool calls, so the verdict was written before their results. Read them, ` +
            `then call ${NAME} as the only tool call of a turn.`,
        )
      let args: unknown
      try {
        args = JSON.parse(rawArguments)
      } catch (err) {
        last = { kind: 'failed', detail: `arguments not JSON: ${(err as Error).message}` }
        return rejected(`${last.detail}. Send one JSON object and call ${NAME} again.`)
      }
      last = { kind: 'submitted', args }
      const decoded = decodeSourceEvidenceVerdict(args, labels)
      if (decoded.kind === 'malformed')
        return rejected(`${decoded.detail}. Fix it and call ${NAME} again.`)
      const { label, citations } = decoded.reply
      if (label === 'SOURCE_EVIDENCED_DEFECT' && spanRetry === 'available') {
        const bad = verifyCitedSpans(source.liveness, source.repo, citations).flatMap(c =>
          c.kind === 'rejected' ? [rejectedSpanText(c)] : [],
        )
        if (bad.length > 0) {
          spanRetry = 'spent'
          return rejected(
            [
              `${bad.length} of ${citations.length} cited spans did not resolve at the intake commit:`,
              ...bad.map(line => `  ${line}`),
              `Re-read the cited files, then call ${NAME} again with every citation corrected or removed. This is the ` +
                'only span resubmission: if any citation still fails to resolve, the verdict is discarded.',
            ].join('\n'),
          )
        }
      }
      return { kind: 'accepted', end: last }
    },
    unfinished: () => last,
  }
}
