/**
 * Run timeline, post-loop review: what a reviewer concluded and how Kovo checked it. The verdicts a reviewer gave (and
 * those sent back for correction), the second model's fact check, and where each lead came from.
 * `post-loop-review.ts` writes these records under the close's attempt; `post-loop-review-page.ts` reads them.
 *
 * `lead_origins` is for the team only: it is written straight to the timeline and never handed to a review pass.
 */
import { z } from 'zod'
import { assertNever } from '../../shared/run-status.ts'
import { stepErrorSchema } from './step-record.ts'

const count = z.number().int().nonnegative()
/** Epoch milliseconds, and a monotonic duration: a wall-clock jump never bends a bar. */
export const timed = { startedAt: z.number(), durationMs: z.number().nonnegative() }
/** One brief: `packetSha256` names it in every record, because one board post can be argued as two cases. */
export const packetFields = { packetSha256: z.string(), leadId: z.string() }
export const bare = <K extends string>(kind: K) => z.strictObject({ kind: z.literal(kind) })
export const failed = z.strictObject({ kind: z.literal('failed'), error: stepErrorSchema })

/** A reviewer turn's row in its transcript. No key may be called `sessionId`: the event redactor blanks it. */
export const transcriptSchema = z.strictObject({
  file: z.string(),
  branch: z.string(),
  index: count,
})
export type TranscriptRow = z.infer<typeof transcriptSchema>

/** What one served model call cost. */
export const servedFields = {
  kind: z.literal('served'),
  model: z.string(),
  finishReason: z.string().nullable(),
  inputTokens: count,
  cachedInputTokens: count,
  outputTokens: count,
  costUsd: z.number().nonnegative(),
}

const spanFields = { path: z.string(), startLine: z.number(), endLine: z.number() }
const roledFields = { ...spanFields, role: z.string() }
const citedLinesSchema = z.strictObject(roledFields)
export type CitedLines = z.infer<typeof citedLinesSchema>

/** Whether the lines exist in the frozen source; null when Kovo has no check of them. */
const check = z
  .discriminatedUnion('kind', [
    bare('verified'),
    z.strictObject({ kind: z.literal('rejected'), reason: z.string() }),
  ])
  .nullable()

const argumentFields = {
  reasoning: z.string(),
  citations: z.array(z.strictObject({ ...spanFields, check })),
}
/** The verdict as `submit_verdict` states it (`reviewer-reply.ts#ReviewerStatement`). */
const verdictSchema = z.discriminatedUnion('verdict', [
  z.strictObject({
    verdict: z.literal('violation'),
    violationConfidence: z.enum(['high', 'medium']),
    ...argumentFields,
  }),
  z.strictObject({ verdict: z.literal('intentionally_open'), ...argumentFields }),
  z.strictObject({ verdict: z.literal('inconclusive'), ...argumentFields }),
])
export type VerdictCard = z.infer<typeof verdictSchema>

/** Never written any more: how the verdicts of runs recorded under the four flat levels (`VERDICT_CONFIDENCES`) still read. */
const levelledVerdictSchema = z.strictObject({
  confidence: z.enum(['high', 'medium', 'low', 'open']),
  ...argumentFields,
})

/** Never written any more: how the verdicts of runs recorded before confidence levels still read. */
const labelledVerdictSchema = z.strictObject({
  label: z.string(),
  violationCase: z.string(),
  steelmanDefense: z.string(),
  facts: z.record(z.string(), z.string()),
  citations: z.array(z.strictObject({ ...roledFields, check })),
})
const recordedVerdictSchema = z.union([verdictSchema, levelledVerdictSchema, labelledVerdictSchema])
export type RecordedVerdict = z.infer<typeof recordedVerdictSchema>

/** What a reviewer concluded. `other`: a label this reader does not know. */
export type ReviewConclusion = 'violation' | 'no_violation' | 'not_enough_evidence' | 'other'

/** What a level says: `medium` and `low` settle nothing (`reviewer-reply.ts#surfacedConfidenceOf`). */
function conclusionOfLevel(
  level: z.infer<typeof levelledVerdictSchema>['confidence'],
): ReviewConclusion {
  switch (level) {
    case 'high':
      return 'violation'
    case 'open':
      return 'no_violation'
    case 'medium':
    case 'low':
      return 'not_enough_evidence'
    default:
      return assertNever(level, 'recorded confidence')
  }
}

/** A label is free text in the record: one this reader does not know is `other`. */
function conclusionOfLabel(label: string): ReviewConclusion {
  switch (label) {
    case 'EXPLICIT_RESTRICTION_VIOLATED':
      return 'violation'
    case 'INTENTIONALLY_OPEN_OR_UNSPECIFIED':
      return 'no_violation'
    case 'INSUFFICIENT_EVIDENCE':
      return 'not_enough_evidence'
    default:
      return 'other'
  }
}

/** What the page says of a recorded answer, whichever of the three shapes it was recorded in. */
export function reviewConclusionOf(recorded: RecordedVerdict): ReviewConclusion {
  if ('label' in recorded) return conclusionOfLabel(recorded.label)
  if ('confidence' in recorded) return conclusionOfLevel(recorded.confidence)
  switch (recorded.verdict) {
    case 'violation':
      return conclusionOfLevel(recorded.violationConfidence)
    case 'intentionally_open':
      return 'no_violation'
    case 'inconclusive':
      return 'not_enough_evidence'
    default:
      return assertNever(recorded, 'RecordedVerdict')
  }
}

const sentBackSchema = z.strictObject({
  at: z.number(),
  /** The turn that submitted it, and the call within: the transcript holds the arguments. */
  transcript: transcriptSchema,
  callId: z.string(),
  /** What Kovo answered. */
  reason: z.string(),
})
export type SentBackVerdict = z.infer<typeof sentBackSchema>

export const factCheckSchema = z.discriminatedUnion('kind', [
  /**
   * `sensitiveQuote`, `citedDefectQuote`, `disclosedDataQuote`: never written any more, and kept so that the records of runs
   * whose convictions were checked still read;
   * `disclaimedBoundaryQuote`: the policy text it copied out for an acquittal that claims a disclaimer;
   * `ceilingQuote`: the cited line it copied out as the limit on the access a caller may confer. Every other check leaves them
   * out.
   */
  z.strictObject({
    kind: z.literal('consistent'),
    sensitiveQuote: z.string().optional(),
    citedDefectQuote: z.string().optional(),
    disclosedDataQuote: z.string().optional(),
    disclaimedBoundaryQuote: z.string().optional(),
    ceilingQuote: z.string().optional(),
  }),
  z.strictObject({ kind: z.literal('contradicted'), detail: z.string() }),
  z.strictObject({ kind: z.literal('not_established'), detail: z.string() }),
  z.strictObject({ kind: z.literal('decode_failed'), detail: z.string() }),
  /** Never written any more: how runs recorded under the older kinds still read. */
  z.strictObject({ kind: z.literal('self_inconsistent'), detail: z.string() }),
  z.strictObject({ kind: z.literal('unverifiable'), detail: z.string() }),
])
export type FactCheck = z.infer<typeof factCheckSchema>

/** One read the check made before this call: the tool call, and the result it was sent. */
const factCheckReadSchema = z.strictObject({
  name: z.string(),
  arguments: z.string(),
  ok: z.boolean(),
  result: z.string(),
})
export type FactCheckReadRecord = Readonly<z.infer<typeof factCheckReadSchema>>
/** `reads`: every read so far, oldest first. Left out of a call that follows none, as in every older run. */
const promptSchema = z.strictObject({
  system: z.string(),
  user: z.string(),
  reads: z.array(factCheckReadSchema).nonempty().optional(),
})
export type FactCheckPrompt = Readonly<z.infer<typeof promptSchema>>
const answerSchema = z.discriminatedUnion('kind', [
  z.strictObject({
    ...servedFields,
    text: z.string(),
    thinking: z.string().nullable(),
    toolCalls: z.array(z.strictObject({ name: z.string(), arguments: z.string() })),
  }),
  failed,
])
export type FactCheckAnswer = z.infer<typeof answerSchema>

const leadOriginSchema = z.strictObject({
  leadId: z.string(),
  /** Null when nothing recorded names the agent. */
  agent: z.string().nullable(),
  from: z.discriminatedUnion('kind', [
    /** Rejected proof attempts, as `attempts_checked` names them; the first is the lead's own. */
    z.strictObject({
      kind: z.literal('rejected_attempts'),
      kisSnapshotIds: z.array(z.string()).nonempty(),
    }),
    /** A recorded request that no proof attempt covers. */
    z.strictObject({ kind: z.literal('recorded_request'), exchangeId: z.string() }),
    bare('board_post'),
  ]),
})
export type LeadOrigin = z.infer<typeof leadOriginSchema>

export const VERDICT_RECORDS = [
  z.strictObject({
    kind: z.literal('verdict_sent_back'),
    ...packetFields,
    ...sentBackSchema.shape,
  }),
  z.strictObject({
    kind: z.literal('verdict_given'),
    ...packetFields,
    at: z.number(),
    verdict: recordedVerdictSchema,
  }),
  z.strictObject({
    kind: z.literal('fact_check_opened'),
    ...packetFields,
    startedAt: z.number(),
    citations: z.array(citedLinesSchema),
  }),
  /** Written before the call, and once for a prompt that is sent again unchanged. */
  z.strictObject({
    kind: z.literal('fact_check_asked'),
    ...packetFields,
    at: z.number(),
    prompt: promptSchema,
  }),
  z.strictObject({
    kind: z.literal('fact_check_answered'),
    ...packetFields,
    ...timed,
    answer: answerSchema,
  }),
  z.strictObject({
    kind: z.literal('fact_check_ended'),
    ...packetFields,
    ...timed,
    outcome: z.discriminatedUnion('kind', [...factCheckSchema.options, failed]),
  }),
  z.strictObject({
    kind: z.literal('lead_origins'),
    at: z.number(),
    leads: z.array(leadOriginSchema),
  }),
] as const

/** A model reply, as far as the timeline reads it. */
export interface FactCheckReply {
  readonly text: string
  readonly thinking?: string
  readonly toolCalls: readonly {
    readonly function: { readonly name: string; readonly arguments: string }
  }[]
  readonly finishReason: string | null
  readonly model: string
  readonly usage: {
    readonly inputTokens: number
    readonly cachedInputTokens: number
    readonly outputTokens: number
    readonly costUsd: number
  }
}

/** Watches one model call of a fact check: calls `run` once, at once, and returns its own promise. */
export type FactCheckWatch = <T extends FactCheckReply>(
  prompt: FactCheckPrompt,
  run: () => Promise<T>,
) => Promise<T>
export const UNWATCHED_FACT_CHECK: FactCheckWatch = (_prompt, run) => run()

export const answerOf = (reply: FactCheckReply): FactCheckAnswer => {
  const { inputTokens, cachedInputTokens, outputTokens, costUsd } = reply.usage
  return {
    ...{ kind: 'served', model: reply.model, finishReason: reply.finishReason },
    ...{ inputTokens, cachedInputTokens, outputTokens, costUsd },
    ...{ text: reply.text, thinking: reply.thinking ?? null },
    toolCalls: reply.toolCalls.map(({ function: { name, arguments: args } }) => ({
      ...{ name, arguments: args },
    })),
  }
}

/**
 * The agent a board lead's row names. The host posts every lead under its own handle and writes the agent into the
 * first line: `[board_lead w1 (prover) @ area]` (`bindSwarmLeadPersistence`).
 */
export function posterOf(body: string | undefined): string | null {
  const opening = '[board_lead '
  if (body === undefined || !body.startsWith(opening)) return null
  const end = body.indexOf(' @ ')
  return end < 0 ? null : body.slice(opening.length, end)
}
