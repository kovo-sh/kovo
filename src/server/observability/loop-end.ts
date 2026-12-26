/**
 * Run timeline, continuous loop, its last step "End the loop": why the loop stopped, the sub-agents that were still
 * working, the proof attempts that were still running, and what was saved. `loop-end-reader.ts` reads it back.
 *
 * Like the rest of the loop's recorder it only observes: it is synchronous, adds no await to the teardown, and a trace
 * write that fails is counted, never thrown. A record names agents by ID, and counts the untested endpoints: the run's
 * surface checkpoint has the list.
 */
import { randomUUID } from 'node:crypto'
import { z } from 'zod'
import { heldLeadSchema, rejectedSchema, type HeldLead } from './loop-call-facts.ts'
import { cleanTexts, describeError, stepErrorSchema, TEXT_WITHHELD } from './step-record.ts'

export const END_STARTED_EVENT = 'timeline.loop_end_started'
export const END_ENDED_EVENT = 'timeline.loop_end_ended'

const count = z.number().int().nonnegative()

const stopReasonSchema = z.enum([
  'finished',
  'deadline',
  'budget',
  'target_unreachable',
  /** Cancelled from outside the loop. */
  'run_stopped',
  /** The provider kept answering the Root with nothing. */
  'empty_replies',
  'error',
])
export type LoopStopReason = z.infer<typeof stopReasonSchema>

const verdictSchema = z.discriminatedUnion('kind', [
  z.strictObject({ kind: z.literal('confirmed'), receiptId: z.string() }),
  rejectedSchema,
  /** The script crashed, or was cut off before it had a verdict. */
  z.strictObject({ kind: z.literal('failed'), error: stepErrorSchema }),
])
export type ProofVerdict = z.infer<typeof verdictSchema>

const proofSchema = z.strictObject({
  agentId: z.string(),
  oracle: z.string(),
  target: z.string().nullable(),
  verdict: verdictSchema,
})
type SettledProof = z.infer<typeof proofSchema>

const detailSchema = z.discriminatedUnion('kind', [
  z.strictObject({ kind: z.literal('stop_reason_recorded'), reason: stopReasonSchema }),
  /** Every sub-agent at work when the loop stopped. */
  z.strictObject({
    kind: z.literal('remaining_agents_stopped'),
    agentIds: z.array(z.string()).readonly(),
  }),
  /** Every proof attempt running when the loop stopped. */
  z.strictObject({
    kind: z.literal('open_proofs_settled'),
    proofs: z.array(proofSchema).readonly(),
  }),
  z.strictObject({
    kind: z.literal('results_saved'),
    /** Null when the engine never said. */
    unsettled: z.array(heldLeadSchema).readonly().nullable(),
    /** Null when the list was not saved. */
    untestedCount: count.nullable(),
  }),
])
export type LoopEndDetail = z.infer<typeof detailSchema>

/** In the order the page lists them: the first three start together. */
const stepKindSchema = z.enum([
  'stop_reason_recorded',
  'remaining_agents_stopped',
  'open_proofs_settled',
  'results_saved',
] satisfies LoopEndDetail['kind'][])
export type LoopEndStepKind = z.infer<typeof stepKindSchema>
export const END_STEP_KINDS: readonly LoopEndStepKind[] = stepKindSchema.options

export function endStepName(kind: LoopEndStepKind): string {
  switch (kind) {
    case 'stop_reason_recorded':
      return 'record why it stopped'
    case 'remaining_agents_stopped':
      return 'stop the remaining agents'
    case 'open_proofs_settled':
      return 'settle open proof attempts'
    case 'results_saved':
      return 'save the results'
  }
}

const stepFields = {
  v: z.literal(1),
  stepId: z.string(),
  attemptId: z.string(),
  /** Epoch milliseconds. */
  startedAt: z.number(),
}
export const endStartedSchema = z.strictObject({
  ...stepFields,
  kind: stepKindSchema,
})
/** Repeats the start record, so a lost start write never loses the outcome. */
export const endEndedSchema = z.strictObject({
  ...stepFields,
  /** Monotonic. */
  durationMs: z.number().nonnegative(),
  detail: detailSchema,
  /** Set when the step failed; `detail` still says what is known. */
  error: stepErrorSchema.nullable(),
  lostWrites: count,
})
export type EndStartedRecord = z.infer<typeof endStartedSchema>
export type EndEndedRecord = z.infer<typeof endEndedSchema>

/** A proof attempt that is still running. */
export interface OpenProof extends Omit<SettledProof, 'verdict'> {
  /** Rejects when the attempt threw. */
  readonly settled: Promise<Pick<SettledProof, 'target' | 'verdict'>>
}

/** What became of the run's list of endpoints. */
export type SavedResults =
  | { readonly kind: 'saved'; readonly untestedCount: number }
  /** The run has no store to save it in. */
  | { readonly kind: 'unbound' }
  | { readonly kind: 'failed'; readonly error: unknown }

/** The teardown's hooks, in the order it reaches them. */
export interface LoopEnd {
  /** The loop is over, and its teardown starts. Only the first call counts. */
  began(facts: {
    /** Removes the run's known secrets. */
    readonly scrub: (text: string) => string
    readonly openProofs: () => readonly OpenProof[]
  }): void
  /** Called once nothing left of the teardown can change the reason. */
  stopReason(facts: {
    readonly reason: LoopStopReason
    /** What the run failed with. */
    readonly failure: { readonly error: unknown } | null
    /** Leads no agent settled. */
    readonly unsettled: () => readonly HeldLead[]
  }): void
  /** Runs `save` at once. */
  results(save: () => SavedResults): void
}

type Instant = { readonly wall: number; readonly monotonic: number }

/** The attempt's one record writer. */
export interface LoopEndWriter {
  readonly attemptId: string
  readonly lost: number
  now(): Instant
  noteLost(count: number): void
  /** Never throws. */
  write(record: () => [kind: string, message: string, detail: Record<string, unknown>]): boolean
}

interface OpenStep {
  readonly started: EndStartedRecord
  readonly from: number
}

export class LoopEndRecorder implements LoopEnd {
  private readonly writer: LoopEndWriter
  private readonly workingAgents: () => readonly string[]
  /** Null until the loop is over. */
  private scrub: ((text: string) => string) | null = null
  private reasonStep: OpenStep | null = null
  private agents: { readonly step: OpenStep; readonly ids: readonly string[] } | null = null
  private readonly stillWorking = new Set<string>()
  private unsettled: readonly HeldLead[] | null = null

  /** `workingAgents`: the sub-agents running now. */
  constructor(writer: LoopEndWriter, workingAgents: () => readonly string[]) {
    this.writer = writer
    this.workingAgents = workingAgents
  }

  began({ scrub, openProofs }: Parameters<LoopEnd['began']>[0]): void {
    if (this.scrub !== null) return
    this.scrub = scrub
    const at = this.writer.now()
    const ids = this.workingAgents()
    const proofs = this.read(openProofs) ?? []
    this.reasonStep = this.start('stop_reason_recorded', at)
    this.agents = { step: this.start('remaining_agents_stopped', at), ids }
    for (const id of ids) this.stillWorking.add(id)
    this.endAgentsOnceIdle()
    this.settle(this.start('open_proofs_settled', at), proofs)
  }

  /** A sub-agent stopped. */
  agentStopped(agentId: string): void {
    if (this.stillWorking.delete(agentId)) this.endAgentsOnceIdle()
  }

  stopReason({ reason, failure, unsettled }: Parameters<LoopEnd['stopReason']>[0]): void {
    this.unsettled ??= this.read(unsettled)
    const step = this.reasonStep
    if (step === null) return
    this.reasonStep = null
    // A moment, not work: only its record had to wait for the teardown.
    this.end(step, 0, { kind: 'stop_reason_recorded', reason }, failure)
  }

  results(save: () => SavedResults): void {
    if (this.scrub === null) return void save()
    const step = this.start('results_saved', this.writer.now())
    const saved = save()
    const untestedCount = saved.kind === 'saved' ? saved.untestedCount : null
    const { unsettled } = this
    const failure = saved.kind === 'failed' ? { error: saved.error } : null
    this.end(step, this.since(step), { kind: 'results_saved', unsettled, untestedCount }, failure)
  }

  private endAgentsOnceIdle(): void {
    if (this.agents === null || this.stillWorking.size > 0) return
    const { step, ids: agentIds } = this.agents
    this.agents = null
    this.end(step, this.since(step), { kind: 'remaining_agents_stopped', agentIds }, null)
  }

  /** Watches the open attempts on the side: whoever started one still handles its outcome. */
  private settle(step: OpenStep, open: readonly OpenProof[]): void {
    const kind = 'open_proofs_settled'
    if (!open.length) return this.end(step, this.since(step), { kind, proofs: [] }, null)
    void Promise.allSettled(open.map(({ settled }) => settled)).then(outcomes => {
      const proofs = open.map(({ agentId, oracle, target }, index): SettledProof => {
        const outcome = outcomes[index]!
        if (outcome.status === 'fulfilled') return { agentId, oracle, ...outcome.value }
        const error = describeError(outcome.reason, this.clean)
        return { agentId, oracle, target, verdict: { kind: 'failed', error } }
      })
      this.end(step, this.since(step), { kind, proofs }, null)
    })
  }

  private start(kind: LoopEndStepKind, { wall, monotonic }: Instant): OpenStep {
    const { attemptId } = this.writer
    const started = { v: 1, stepId: randomUUID(), attemptId, startedAt: wall, kind } as const
    this.writer.write(() => [END_STARTED_EVENT, `${labelOf(kind)}: started`, started])
    return { started, from: monotonic }
  }

  private end(
    { started: { kind, ...step } }: OpenStep,
    durationMs: number,
    detail: LoopEndDetail,
    failure: { readonly error: unknown } | null,
  ): void {
    this.writer.write(() => {
      const error = failure && describeError(failure.error, this.clean)
      const cleaned = cleanDetail(detail, this.clean)
      const lostWrites = this.writer.lost
      const ended: EndEndedRecord = { ...step, durationMs, detail: cleaned, error, lostWrites }
      return [END_ENDED_EVENT, `${labelOf(kind)}: ${error ? 'failed' : 'succeeded'}`, ended]
    })
  }

  private since({ from }: OpenStep): number {
    return Math.max(0, this.writer.now().monotonic - from)
  }

  /** Null, and counted, when the facts could not be read. */
  private read<T>(facts: () => T): T | null {
    try {
      return facts()
    } catch {
      this.writer.noteLost(1)
      return null
    }
  }

  private readonly clean = (text: string): string => {
    try {
      return this.scrub === null ? TEXT_WITHHELD : this.scrub(text)
    } catch {
      return TEXT_WITHHELD
    }
  }
}

const labelOf = (kind: LoopEndStepKind): string => `End the loop, ${endStepName(kind)}`

/** Only leads and proofs hold recorded text. */
export function cleanDetail(detail: LoopEndDetail, clean: (text: string) => string): LoopEndDetail {
  switch (detail.kind) {
    case 'stop_reason_recorded':
    case 'remaining_agents_stopped':
      return detail
    case 'open_proofs_settled':
      return {
        ...detail,
        proofs: detail.proofs.map(({ agentId, ...proof }) => ({
          agentId,
          ...cleanTexts(proof, clean),
        })),
      }
    case 'results_saved':
      return { ...detail, unsettled: cleanTexts(detail.unsettled, clean) }
  }
}
