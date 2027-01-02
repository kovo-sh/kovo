/**
 * What one tool call of the continuous loop did, as typed facts the host already holds: its result (what came out of it,
 * apart from whether Kovo managed to run it) and the detail its own page shows. No fact is read back from rendered text.
 */
import { z } from 'zod'
import { stepErrorSchema, type StepError } from './step-record.ts'

const count = z.number().int().nonnegative()

/** A text kept in the run's scratch folder, as the run-file viewer names it. */
export const savedFileSchema = z.strictObject({ path: z.string(), bytes: count })
export type SavedFile = z.infer<typeof savedFileSchema>

/** The host's or the kernel's own reason code, and what the verdict rests on. */
export const rejectedSchema = z.strictObject({
  kind: z.literal('rejected'),
  reasonCode: z.string(),
  witness: z.strictObject({
    /** The host's structured witness; `none` when it attached none. */
    kind: z.string(),
    round: z.union([z.literal(1), z.literal(2)]),
    /** The settlement stage that rejected it. */
    stage: z.string().nullable(),
  }),
})

export const callResultSchema = z.discriminatedUnion('kind', [
  /** `scored` is false when the board already held a confirmation on the same evidence. */
  z.strictObject({
    kind: z.literal('confirmed'),
    receiptId: z.string(),
    scored: z.boolean(),
    /** Every further claim the same proof confirmed, each under its own receipt. Older records name none. */
    alsoConfirmed: z
      .array(z.strictObject({ oracle: z.string(), receiptId: z.string(), scored: z.boolean() }))
      .readonly()
      .default([]),
  }),
  rejectedSchema,
  z.strictObject({ kind: z.literal('refused'), reason: z.string() }),
  z.strictObject({ kind: z.literal('held_back'), reason: z.string() }),
  z.strictObject({ kind: z.literal('exit'), code: z.number().int() }),
  z.strictObject({ kind: z.literal('finished') }),
  z.strictObject({ kind: z.literal('started'), agentId: z.string() }),
  /** Only in older records, like `withdrawn`: a spawn that waited for a slot. */
  z.strictObject({ kind: z.literal('queued'), agentId: z.string() }),
  /** What a wait brought the Root. */
  z.strictObject({ kind: z.literal('delivered'), reports: count, openLeads: count }),
  z.strictObject({ kind: z.literal('message_sent'), agentId: z.string(), seq: count }),
  z.strictObject({ kind: z.literal('stop_requested'), agentId: z.string() }),
  /** Only in older records: a queued finder that never started. */
  z.strictObject({ kind: z.literal('withdrawn'), agentId: z.string() }),
  z.strictObject({ kind: z.literal('accepted'), disposition: z.string() }),
])
/** What came out of a tool call. A rejected proof or a non-zero exit is a result, not a failed step. */
export type LoopStepResult = z.infer<typeof callResultSchema>

const requestSchema = z.strictObject({
  exchangeId: z.string(),
  persona: z.string(),
  method: z.string(),
  path: z.string(),
  status: z.number().int(),
})
export type CallRequest = z.infer<typeof requestSchema>

const proofRequestsSchema = z.discriminatedUnion('kind', [
  z.strictObject({
    kind: z.literal('recorded'),
    round1: z.array(requestSchema).readonly(),
    round2: z.array(requestSchema).readonly(),
  }),
  /** The agent ran several proofs at once, and nothing says which of them sent a request. */
  z.strictObject({ kind: z.literal('proofs_overlapped') }),
])
export type ProofRequests = z.infer<typeof proofRequestsSchema>

const leadMoveSchema = z.strictObject({
  kind: z.enum([
    'posted',
    'claimed',
    'reopened',
    'acquitted',
    'reproduced_unadmitted',
    'routed',
    'confirmed',
    'policy_sealed',
  ]),
  seq: count,
  route: z.string().nullable(),
})
/** What a call did to one lead of the board. */
export type LeadMove = z.infer<typeof leadMoveSchema>

export const heldLeadSchema = z.strictObject({ seq: count, route: z.string().nullable() })
/** A board lead left unsettled: by the agent that held it, or by the whole loop. */
export type HeldLead = z.infer<typeof heldLeadSchema>

const callDetailSchema = z.discriminatedUnion('kind', [
  z.strictObject({ kind: z.literal('shell') }),
  z.strictObject({
    kind: z.literal('probe'),
    /** `r<N>`, as the agent cites it. */
    roundId: z.string(),
    script: savedFileSchema.nullable(),
    requests: z.array(requestSchema).readonly(),
    /** The lines themselves are part of the call's output. */
    consoleLines: count,
  }),
  z.strictObject({
    kind: z.literal('proof'),
    /** `p<N>`, as the agent cites it. */
    proofId: z.string(),
    script: savedFileSchema.nullable(),
    oracle: z.string(),
    mode: z.string().nullable(),
    target: z.string().nullable(),
    requests: proofRequestsSchema,
    leads: z.array(leadMoveSchema).readonly(),
  }),
  z.strictObject({ kind: z.literal('role_facts') }),
  z.strictObject({
    kind: z.literal('leads_board'),
    leads: z.array(leadMoveSchema).readonly(),
  }),
  z.strictObject({ kind: z.literal('code_graph') }),
])
export type CallDetail = z.infer<typeof callDetailSchema>

export const callFactsSchema = z.strictObject({
  /** Null when the call was refused before the host knew what it was, and for the Root's control tools. */
  detail: callDetailSchema.nullable(),
  /**
   * Of a call made inside a shell command, which no transcript row holds; null otherwise. `stdin` is null when it gave
   * none, or when `detail` names it as the script.
   */
  relayed: z
    .strictObject({ stdin: savedFileSchema.nullable(), output: savedFileSchema.nullable() })
    .nullable(),
})
export type RecordedCallFacts = z.infer<typeof callFactsSchema>

const callEndSchema = z.discriminatedUnion('kind', [
  z.strictObject({ kind: z.literal('result'), result: callResultSchema }),
  /** Kovo could not run it to an answer: the script crashed, or the host or the sandbox failed. */
  z.strictObject({ kind: z.literal('failed'), error: stepErrorSchema }),
])
export type CallEnd = z.infer<typeof callEndSchema>

/** What the agent reads back from a call. */
export interface CallOutput {
  readonly exitCode: number
  readonly text: string
}

export const failedWith = (
  name: string,
  message: string,
  code: StepError['code'] = null,
): CallEnd => ({
  ...{ kind: 'failed', error: { name, code, message } },
})

/** The exit codes every host builtin shares (`KOVO_RUN_EXIT`). */
const EXIT = { ok: 0, refused: 2, hostError: 3 } as const

function endOf(detail: CallDetail | null, { exitCode, text }: CallOutput): CallEnd {
  const result = (what: LoopStepResult): CallEnd => ({ kind: 'result', result: what })
  if (detail?.kind === 'shell') return result({ kind: 'exit', code: exitCode })
  if (exitCode === EXIT.ok) return result({ kind: 'finished' })
  if (exitCode === EXIT.refused) return result({ kind: 'refused', reason: text })
  if (exitCode === EXIT.hostError) return failedWith('HostError', text)
  return result({ kind: 'exit', code: exitCode })
}

/**
 * Collects one call's facts while the engine serves it. Each reader runs at once, and one that throws loses only what it
 * would have said: the call never notices.
 */
export class CallFacts {
  detail: CallDetail | null = null
  /** Readers that threw. */
  lost = 0
  private end: CallEnd | null = null

  describe(read: () => CallDetail): void {
    this.reading(() => void (this.detail = read()))
  }

  /** Only for an end the exit code does not say. */
  settle(read: () => CallEnd): void {
    this.reading(() => void (this.end = read()))
  }

  endWith(output: CallOutput): CallEnd {
    return this.end ?? endOf(this.detail, output)
  }

  private reading(read: () => void): void {
    try {
      read()
    } catch {
      this.lost += 1 // counted with the attempt's lost trace writes
    }
  }
}
