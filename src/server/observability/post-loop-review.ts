/**
 * Run timeline, post-loop review, the steps after the leads are chosen: disconnecting from the target, preparing the
 * review, and one row per reviewed lead. `post-loop-timeline.ts` owns the close they belong to and its attempt.
 *
 * The recorder only observes. It returns the traced call's own value or promise, adds nothing to any model message, and
 * counts (never throws) a failed trace write. A review's result is decided from what the host settled and from the error
 * it caught, never from the name of another event. Every text goes through the close's `scrub`.
 *
 * A reviewer's conversation is saved once, in its own durable transcript (`reviewer-conversation.ts`); a `review_turn`
 * record holds the transcript row's address and what Kovo said, never a copy of the reply.
 */
import { randomUUID } from 'node:crypto'
import { z } from 'zod'
import type { HostRuntime } from '../core/fx/host-runtime.ts'
import {
  describeError,
  stepErrorSchema,
  TEXT_WITHHELD,
  type RunTimelineEvent,
  type RunTimelineSink,
} from './step-record.ts'

export const REVIEW_EVENT = 'timeline.post_loop_review'

const count = z.number().int().nonnegative()
/** Epoch milliseconds, and a monotonic duration: a wall-clock jump never bends a bar. */
const timed = { startedAt: z.number(), durationMs: z.number().nonnegative() }
const failed = z.strictObject({ kind: z.literal('failed'), error: stepErrorSchema })
const bare = <K extends string>(kind: K) => z.strictObject({ kind: z.literal(kind) })

/** In the order the close runs them. */
const DISCONNECT_STEPS = [
  { key: 'release_world_state', name: "release the run's sessions" },
  { key: 'dispose_clones', name: 'close the persona copies' },
  { key: 'stop_refreshers', name: 'stop the login refreshers' },
  { key: 'release_forks', name: 'close the copies of the target' },
] as const
export type DisconnectStep = (typeof DISCONNECT_STEPS)[number]['key']
export const isDisconnectStep = (step: string): step is DisconnectStep =>
  DISCONNECT_STEPS.some(({ key }) => key === step)

const reasoned = <K extends string>(kind: K) =>
  z.strictObject({ kind: z.literal(kind), reason: z.string(), detail: z.string().nullable() })
const errored = <K extends string>(kind: K) =>
  z.strictObject({ kind: z.literal(kind), error: stepErrorSchema })

const settledSchema = z.discriminatedUnion('kind', [
  bare('flaw_seen_live'),
  /** The source shows the flaw; nothing recorded live does. */
  bare('flaw_source_only'),
  bare('no_violation'),
  bare('not_enough_evidence'),
  reasoned('verdict_dropped'),
  reasoned('skipped'),
  reasoned('failed_unusable_reply'),
])
/** What a review settled on its own. A review the host could not finish has an error instead. */
export type SettledReview = z.infer<typeof settledSchema>
const resultSchema = z.discriminatedUnion('kind', [
  ...settledSchema.options,
  errored('failed_budget'),
  errored('failed_model'),
  errored('failed_host'),
  /** The review's time limit ended it. */
  bare('failed_timeout'),
  /** The run was stopped or taken over during the review. */
  bare('interrupted'),
])
type ReviewResult = z.infer<typeof resultSchema>
/** Why the host could not finish a review, read off the error it caught. */
export type ReviewFailureKind =
  | 'failed_budget'
  | 'failed_model'
  | 'failed_host'
  | 'failed_timeout'
  | 'interrupted'

const factCheckSchema = z.discriminatedUnion('kind', [
  bare('consistent'),
  z.strictObject({ kind: z.literal('contradicted'), detail: z.string() }),
  z.strictObject({ kind: z.literal('unverifiable'), detail: z.string() }),
])
type FactCheck = z.infer<typeof factCheckSchema>

const plannedLeadSchema = z.strictObject({
  /** The stored lead or the board post. */
  leadId: z.string(),
  source: z.enum(['stored_lead', 'board_post']),
  operation: z.string().nullable(),
  origin: z.string().nullable(),
  vulnClass: z.string().nullable(),
  decision: z.discriminatedUnion('kind', [
    z.strictObject({
      kind: z.literal('reviewed'),
      review: z.enum(['sealed_effect', 'source_only']),
      packetSha256: z.string(),
    }),
    reasoned('skipped'),
    /** Asks the same question as another lead, whose review answers it. */
    z.strictObject({ kind: z.literal('merged'), into: z.string() }),
  ]),
})
export type PlannedLead = z.infer<typeof plannedLeadSchema>

/** One brief: `packetSha256` names it in every record, because one board post can be argued as two cases. */
const packetFields = { packetSha256: z.string(), leadId: z.string() }
export interface ReviewPacket {
  readonly packetSha256: string
  readonly leadId: string
}
export interface ReviewPlan {
  readonly leads: readonly PlannedLead[]
  /** The two opening messages of each reviewer. */
  readonly cases: readonly (ReviewPacket & {
    readonly system: string
    readonly caseFile: string
  })[]
}

/** A reviewer turn's row in its transcript. No key may be called `sessionId`: the event redactor blanks it. */
const transcriptSchema = z.strictObject({ file: z.string(), branch: z.string(), index: count })
const servedSchema = z.strictObject({
  kind: z.literal('served'),
  model: z.string(),
  finishReason: z.string().nullable(),
  toolCallCount: count,
  inputTokens: count,
  cachedInputTokens: count,
  outputTokens: count,
  costUsd: z.number().nonnegative(),
})
const turnFields = {
  ...packetFields,
  ...timed,
  transcript: transcriptSchema,
  /** What Kovo added since the previous model call, after the case file. */
  hostMessages: z.array(z.string()),
}
interface ReviewTurn extends ReviewPacket {
  readonly startedAt: number
  readonly durationMs: number
  readonly transcript: z.infer<typeof transcriptSchema>
  readonly hostMessages: readonly string[]
  readonly outcome:
    | z.infer<typeof servedSchema>
    | { readonly kind: 'threw'; readonly error: unknown }
}

const reviewersSchema = z.strictObject({
  model: z.string(),
  /** Reviewers at work at once. */
  lanes: count,
  maxWallMs: z.number(),
  deadlineMs: z.number(),
  budget: z.strictObject({
    limitUsd: z.number(),
    spentUsd: z.number(),
    remainingUsd: z.number(),
  }),
})
type ReviewersReady = z.infer<typeof reviewersSchema>

const graphSchema = z.discriminatedUnion('kind', [
  z.strictObject({ kind: z.literal('built'), fileCount: count, parseErrorFileCount: count }),
  z.strictObject({ kind: z.literal('failed'), reason: z.string() }),
  /** The reviewers started before it was ready. */
  bare('not_ready'),
])
export type ReviewCodeGraph = z.infer<typeof graphSchema>

const skipFacts = z.record(
  z.string(),
  z.union([z.string(), z.number(), z.boolean(), z.null(), z.undefined()]),
)

const bodySchema = z.discriminatedUnion('kind', [
  z.strictObject({
    kind: z.literal('disconnect_step'),
    step: z.enum(DISCONNECT_STEPS.map(({ key }) => key)),
    ...timed,
    outcome: z.discriminatedUnion('kind', [
      bare('succeeded'),
      failed,
      /** Another session owns the run, so its refreshers were left alone. */
      bare('left_to_run_owner'),
    ]),
  }),
  z.strictObject({
    kind: z.literal('source_pinned'),
    ...timed,
    outcome: z.discriminatedUnion('kind', [
      z.strictObject({
        kind: z.literal('pinned'),
        commit: z.string(),
        store: z.enum(['repo_git', 'intake_snapshot']),
      }),
      z.strictObject({ kind: z.literal('unpinned'), detail: z.string() }),
      failed,
    ]),
  }),
  z.strictObject({
    kind: z.literal('review_skipped'),
    at: z.number(),
    reason: z.string(),
    facts: skipFacts,
  }),
  z.strictObject({
    kind: z.literal('reviewers_ready'),
    at: z.number(),
    reviewers: reviewersSchema,
  }),
  z.strictObject({ kind: z.literal('code_graph'), ...timed, outcome: graphSchema }),
  z.strictObject({ kind: z.literal('leads_planned'), ...timed, leads: z.array(plannedLeadSchema) }),
  z.strictObject({
    kind: z.literal('case_files_written'),
    at: z.number(),
    /** Each different system prompt once; `cases[].system` is its index. */
    systems: z.array(z.string()),
    cases: z.array(z.strictObject({ ...packetFields, system: count, caseFile: z.string() })),
  }),
  z.strictObject({ kind: z.literal('review_opened'), ...packetFields, startedAt: z.number() }),
  z.strictObject({
    kind: z.literal('review_turn'),
    ...turnFields,
    outcome: z.discriminatedUnion('kind', [servedSchema, failed]),
  }),
  z.strictObject({
    kind: z.literal('review_settled'),
    ...packetFields,
    timing: z.discriminatedUnion('kind', [
      z.strictObject({ kind: z.literal('ran'), ...timed }),
      z.strictObject({ kind: z.literal('never_opened'), at: z.number() }),
    ]),
    result: resultSchema,
    /** Null: no flaw reached the check. */
    factCheck: factCheckSchema.nullable(),
  }),
  z.strictObject({
    kind: z.literal('review_ended'),
    at: z.number(),
    outcome: z.discriminatedUnion('kind', [bare('completed'), failed]),
  }),
])
type ReviewBody = z.infer<typeof bodySchema>
type BodyOf<K extends ReviewBody['kind']> = Extract<ReviewBody, { kind: K }>

const recordSchema = z.strictObject({
  v: z.literal(1),
  attemptId: z.string(),
  body: bodySchema,
  /** Trace writes this close had lost by the time of this record. */
  lostWrites: count,
})

// --- Recording ---------------------------------------------------------------------------------------------------

export type Clean = (text: string) => string
type Clock = Pick<HostRuntime, 'wallNow' | 'monotonicNow'>

/** `value` with every text cleaned, tags aside. A text that cannot be cleaned is withheld. */
export function cleanTexts<T>(value: T, clean: Clean): T {
  const walk = (node: unknown): unknown => {
    if (typeof node === 'string') {
      try {
        return clean(node)
      } catch {
        return TEXT_WITHHELD
      }
    }
    if (Array.isArray(node)) return node.map(walk)
    if (node === null || typeof node !== 'object') return node
    return Object.fromEntries(
      Object.entries(node).map(([key, item]) => [
        key,
        key === 'kind' || key === 'disposition' ? item : walk(item),
      ]),
    )
  }
  return walk(value) as T
}

/** The trace writes of one close, under its one attempt ID. */
export class CloseTrace {
  readonly attemptId = randomUUID()
  readonly clock: Clock
  readonly scrub: Clean
  private lostWrites = 0
  private readonly sink: RunTimelineSink
  private readonly runId: string

  constructor(sink: RunTimelineSink, runId: string, clock: Clock, scrub: Clean) {
    this.sink = sink
    this.runId = runId
    this.clock = clock
    this.scrub = scrub
  }

  /** `recordOf` runs inside the guard: a record that cannot be built is a lost write too. */
  write(kind: string, recordOf: () => readonly [message: string, record: object]): void {
    try {
      const [message, record] = recordOf()
      const { attemptId, lostWrites } = this
      this.sink.event(this.runId, kind, message, { v: 1, attemptId, ...record, lostWrites })
    } catch {
      this.lost()
    }
  }

  /** Reported by this close's next record; a trace write never fails the run. */
  lost(): void {
    this.lostWrites += 1
  }

  /** Starts a clock; the result reads it. */
  timer(): () => { readonly startedAt: number; readonly durationMs: number } {
    const startedAt = this.clock.wallNow()
    const from = this.clock.monotonicNow()
    return () => ({ startedAt, durationMs: Math.max(0, this.clock.monotonicNow() - from) })
  }
}

type PinnedSource =
  | {
      readonly kind: 'pinned'
      readonly repo: {
        readonly intakeHeadSha: string
        readonly store: 'repo_git' | 'intake_snapshot'
      }
    }
  | { readonly kind: 'unpinned'; readonly detail: string }

/** How one review left the pass. */
export type ReviewEnd =
  | { readonly kind: 'settled'; readonly result: SettledReview }
  /** The host failed: the error is the one `threw` reported. */
  | { readonly kind: 'faulted' }
  /** The pass was aborted first; `reason` is its signal's. */
  | { readonly kind: 'aborted'; readonly reason: unknown }

/** The hooks of one review pass. Each `run` is called once, at once, and its own value or promise is returned. */
export interface ReviewTimeline {
  /** The transcript the pass's conversations are saved in; null saves none. */
  readonly transcriptFile: string | null
  pinning<T extends PinnedSource>(run: () => Promise<T>): Promise<T>
  /** The whole review does not run. */
  skipped(reason: string, facts: Readonly<Record<string, unknown>>): void
  reviewersReady(facts: () => ReviewersReady): void
  codeGraph(run: () => Promise<void>, outcomeOf: () => ReviewCodeGraph): Promise<void>
  planning<T>(run: () => T, planOf: (value: T) => ReviewPlan): T
  opened(packet: ReviewPacket): void
  turn(turn: ReviewTurn): void
  /** The host error that is about to fault this review. */
  threw(packet: ReviewPacket, error: unknown): void
  factChecked(packet: ReviewPacket, finding: FactCheck): void
  settled(packet: ReviewPacket, end: ReviewEnd): void
  /** The pass is over; `fault` when it broke as a whole. */
  ended(fault: { readonly error: unknown } | null): void
  /** A part of a conversation could not be saved. */
  lostWrite(): void
}

/** For a review outside a recorded close. */
export const UNRECORDED_REVIEW: ReviewTimeline = {
  transcriptFile: null,
  pinning: run => run(),
  skipped: () => {},
  reviewersReady: () => {},
  codeGraph: run => run(),
  planning: run => run(),
  opened: () => {},
  turn: () => {},
  threw: () => {},
  factChecked: () => {},
  settled: () => {},
  ended: () => {},
  lostWrite: () => {},
}

interface OpenReview {
  readonly took: ReturnType<CloseTrace['timer']>
  threw: { readonly error: unknown } | null
  factCheck: FactCheck | null
}

export class PostLoopReviewRecorder implements ReviewTimeline {
  private readonly trace: CloseTrace
  private readonly failureOf: (error: unknown) => ReviewFailureKind
  /** The reviews under way, by packet. */
  private readonly open = new Map<string, OpenReview>()

  constructor(trace: CloseTrace, failureOf: (error: unknown) => ReviewFailureKind) {
    this.trace = trace
    this.failureOf = failureOf
  }

  get transcriptFile(): string {
    return this.trace.attemptId
  }

  /** Starts the clock of one closing step; the result records how it ended. */
  disconnecting(
    step: DisconnectStep,
  ): (
    end:
      | { readonly kind: 'succeeded' | 'left_to_run_owner' }
      | { readonly kind: 'threw'; readonly error: unknown },
  ) => void {
    const took = this.trace.timer()
    return end => {
      const times = took()
      this.write(() => ({
        ...{ kind: 'disconnect_step', step, ...times },
        outcome: end.kind === 'threw' ? this.failedBy(end.error) : { kind: end.kind },
      }))
    }
  }

  pinning<T extends PinnedSource>(run: () => Promise<T>): Promise<T> {
    const took = this.trace.timer()
    const end = (outcomeOf: () => BodyOf<'source_pinned'>['outcome']): void => {
      const times = took()
      this.write(() => ({ kind: 'source_pinned', ...times, outcome: outcomeOf() }))
    }
    return observed(run, {
      settled: pin =>
        end(() =>
          pin.kind === 'pinned'
            ? { kind: 'pinned', commit: pin.repo.intakeHeadSha, store: pin.repo.store }
            : { kind: 'unpinned', detail: pin.detail },
        ),
      failed: error => end(() => this.failedBy(error)),
    })
  }

  skipped(reason: string, facts: Readonly<Record<string, unknown>>): void {
    this.write(() => ({
      ...{ kind: 'review_skipped', at: this.now(), reason },
      facts: skipFacts.parse(facts),
    }))
  }

  reviewersReady(facts: () => ReviewersReady): void {
    this.write(() => ({ kind: 'reviewers_ready', at: this.now(), reviewers: facts() }))
  }

  codeGraph(run: () => Promise<void>, outcomeOf: () => ReviewCodeGraph): Promise<void> {
    const took = this.trace.timer()
    const end = (outcome: () => ReviewCodeGraph): void => {
      const times = took()
      this.write(() => ({ kind: 'code_graph', ...times, outcome: outcome() }))
    }
    return observed(run, {
      settled: () => end(outcomeOf),
      failed: error =>
        end(() => ({ kind: 'failed', reason: describeError(error, this.trace.scrub).message })),
    })
  }

  planning<T>(run: () => T, planOf: (value: T) => ReviewPlan): T {
    const took = this.trace.timer()
    const value = run() // a fault here ends the pass, which records it
    const times = took()
    let plan: ReviewPlan
    try {
      plan = planOf(value)
    } catch {
      this.trace.lost()
      return value
    }
    this.write(() => ({ kind: 'leads_planned', ...times, leads: [...plan.leads] }))
    this.write(() => {
      const systems = [...new Set(plan.cases.map(({ system }) => system))]
      const cases = plan.cases.map(({ packetSha256, leadId, system, caseFile }) => ({
        ...{ packetSha256, leadId, system: systems.indexOf(system), caseFile },
      }))
      return { kind: 'case_files_written', at: this.now(), systems, cases }
    })
    return value
  }

  opened({ packetSha256, leadId }: ReviewPacket): void {
    const took = this.trace.timer()
    this.open.set(packetSha256, { took, threw: null, factCheck: null })
    const { startedAt } = took()
    this.write(() => ({ kind: 'review_opened', packetSha256, leadId, startedAt }))
  }

  turn({ outcome, hostMessages, ...turn }: ReviewTurn): void {
    this.write(() => ({
      ...{ kind: 'review_turn', ...turn, hostMessages: [...hostMessages] },
      outcome: outcome.kind === 'threw' ? this.failedBy(outcome.error) : outcome,
    }))
  }

  threw({ packetSha256 }: ReviewPacket, error: unknown): void {
    const review = this.open.get(packetSha256)
    if (review) review.threw = { error }
  }

  factChecked({ packetSha256 }: ReviewPacket, finding: FactCheck): void {
    const review = this.open.get(packetSha256)
    if (review) review.factCheck = finding
  }

  settled({ packetSha256, leadId }: ReviewPacket, end: ReviewEnd): void {
    const review = this.open.get(packetSha256)
    this.open.delete(packetSha256)
    const ran = review?.took()
    this.write(() => ({
      ...{ kind: 'review_settled', packetSha256, leadId },
      timing: ran ? { kind: 'ran', ...ran } : { kind: 'never_opened', at: this.now() },
      result: this.resultOf(end, review?.threw ?? null),
      factCheck: review?.factCheck ?? null,
    }))
  }

  ended(fault: { readonly error: unknown } | null): void {
    this.open.clear()
    this.write(() => ({
      ...{ kind: 'review_ended', at: this.now() },
      outcome: fault === null ? { kind: 'completed' } : this.failedBy(fault.error),
    }))
  }

  lostWrite(): void {
    this.trace.lost()
  }

  private resultOf(end: ReviewEnd, threw: OpenReview['threw']): ReviewResult {
    switch (end.kind) {
      case 'settled':
        return end.result
      case 'aborted':
        return this.failureOf(end.reason) === 'failed_timeout'
          ? { kind: 'failed_timeout' }
          : { kind: 'interrupted' }
      case 'faulted': {
        const error = threw === null ? new Error('The host error was not recorded.') : threw.error
        const kind = this.failureOf(error)
        return kind === 'failed_timeout' || kind === 'interrupted'
          ? { kind }
          : { kind, error: describeError(error, this.trace.scrub) }
      }
    }
  }

  private failedBy(error: unknown) {
    return { kind: 'failed', error: describeError(error, this.trace.scrub) } as const
  }

  private now(): number {
    return this.trace.clock.wallNow()
  }

  private write(bodyOf: () => ReviewBody): void {
    this.trace.write(REVIEW_EVENT, () => {
      const body = cleanTexts(bodyOf(), this.trace.scrub)
      return [`post-loop review: ${body.kind.replaceAll('_', ' ')}`, { body }]
    })
  }
}

/** Watches the promise on the side: the caller keeps the original, so its rejection stays the caller's to handle. */
function observed<T>(
  run: () => Promise<T>,
  on: { readonly settled: (value: T) => void; readonly failed: (error: unknown) => void },
): Promise<T> {
  const result = run()
  void result.then(on.settled, on.failed)
  return result
}

// --- Reading -----------------------------------------------------------------------------------------------------

type StepState =
  | { readonly kind: 'succeeded' }
  | { readonly kind: 'failed'; readonly why: string }
  | { readonly kind: 'not_run'; readonly why: string }
  /** No record: the close was stopped, taken over or cut off before it (or is not there yet). */
  | { readonly kind: 'not_reached' }

interface PassStep {
  readonly name: string
  readonly state: StepState
  readonly startedAt: number | null
  readonly durationMs: number | null
}

/** One lead of the plan. No lead is left out: a skipped or merged one is a row with its reason. */
interface LeadReviewRow extends Omit<PlannedLead, 'decision'> {
  readonly packetSha256: string | null
  readonly result:
    | ReviewResult
    | { readonly kind: 'merged'; readonly into: string }
    | { readonly kind: 'not_reached' | 'did_not_finish' }
  readonly startedAt: number | null
  readonly durationMs: number | null
  readonly factCheck: FactCheck | null
  /** Where each turn of the reviewer's conversation is saved, oldest first. */
  readonly turns: readonly z.infer<typeof transcriptSchema>[]
}

/** One close and its review. A resumed run closes again, and that pass has its own rows. */
export interface PostLoopPass {
  readonly attemptId: string
  readonly disconnect: readonly PassStep[]
  readonly prepare: readonly PassStep[]
  /** Set when the whole review was skipped. */
  readonly skipped: Pick<BodyOf<'review_skipped'>, 'reason' | 'facts'> | null
  readonly reviewers: ReviewersReady | null
  readonly review: StepState
  readonly leads: readonly LeadReviewRow[]
}

const NOT_REACHED = { kind: 'not_reached' } as const
const instant = (at: number) => ({ startedAt: at, durationMs: 0 })
const timesOf = ({ startedAt, durationMs }: { startedAt: number; durationMs: number }) => ({
  ...{ startedAt, durationMs },
})
const unreached = (name: string): PassStep => ({
  ...{ name, state: NOT_REACHED, startedAt: null, durationMs: null },
})

type Bodies = readonly ReviewBody[]
const allOf = <K extends ReviewBody['kind']>(bodies: Bodies, kind: K): BodyOf<K>[] =>
  bodies.filter((body): body is BodyOf<K> => body.kind === kind)
const lastOf = <K extends ReviewBody['kind']>(bodies: Bodies, kind: K): BodyOf<K> | undefined =>
  allOf(bodies, kind).at(-1)

function disconnectRow(
  bodies: Bodies,
  { key, name }: (typeof DISCONNECT_STEPS)[number],
): PassStep {
  const body = allOf(bodies, 'disconnect_step').findLast(candidate => candidate.step === key)
  if (!body) return unreached(name)
  const { outcome } = body
  const state: StepState =
    outcome.kind === 'failed'
      ? { kind: 'failed', why: outcome.error.message }
      : outcome.kind === 'succeeded'
        ? { kind: 'succeeded' }
        : { kind: 'not_run', why: 'another session owns the run' }
  return { name, state, ...timesOf(body) }
}

function sourceRow(bodies: Bodies): PassStep {
  const name = 'freeze the source code'
  const body = lastOf(bodies, 'source_pinned')
  if (!body) return unreached(name)
  const { outcome } = body
  const state: StepState =
    outcome.kind === 'pinned'
      ? { kind: 'succeeded' }
      : { kind: 'failed', why: outcome.kind === 'failed' ? outcome.error.message : outcome.detail }
  return { name, state, ...timesOf(body) }
}

function graphRow(bodies: Bodies): PassStep {
  const name = "build the reviewers' code graph"
  const body = lastOf(bodies, 'code_graph')
  if (!body) return unreached(name)
  const { outcome } = body
  const state: StepState =
    outcome.kind === 'built'
      ? { kind: 'succeeded' }
      : { kind: 'failed', why: outcome.kind === 'failed' ? outcome.reason : 'not ready in time' }
  return { name, state, ...timesOf(body) }
}

function prepareRows(bodies: Bodies): PassStep[] {
  const done = (name: string, times: { startedAt: number; durationMs: number } | null): PassStep =>
    times === null ? unreached(name) : { name, state: { kind: 'succeeded' }, ...times }
  const ready = lastOf(bodies, 'reviewers_ready')
  const planned = lastOf(bodies, 'leads_planned')
  const written = lastOf(bodies, 'case_files_written')
  return [
    sourceRow(bodies),
    done('set up the reviewers', ready ? instant(ready.at) : null),
    graphRow(bodies),
    done('decide what each lead gets', planned ? timesOf(planned) : null),
    done('write the case files', written ? instant(written.at) : null),
  ]
}

function leadRows(bodies: Bodies): LeadReviewRow[] {
  const settled = new Map(allOf(bodies, 'review_settled').map(body => [body.packetSha256, body]))
  const opened = new Map(allOf(bodies, 'review_opened').map(body => [body.packetSha256, body]))
  const turns = Map.groupBy(allOf(bodies, 'review_turn'), turn => turn.packetSha256)
  return (lastOf(bodies, 'leads_planned')?.leads ?? []).map(({ decision, ...lead }) => {
    const untimed = { startedAt: null, durationMs: null, factCheck: null, turns: [] }
    if (decision.kind !== 'reviewed')
      return { ...lead, packetSha256: null, result: decision, ...untimed }
    const { packetSha256 } = decision
    const end = settled.get(packetSha256)
    const startedAt = opened.get(packetSha256)?.startedAt ?? null
    return {
      ...{ ...lead, packetSha256 },
      result: end?.result ?? { kind: startedAt === null ? 'not_reached' : 'did_not_finish' },
      ...(end?.timing.kind === 'ran' ? timesOf(end.timing) : { startedAt, durationMs: null }),
      factCheck: end?.factCheck ?? null,
      turns: (turns.get(packetSha256) ?? []).map(turn => turn.transcript),
    }
  })
}

const isFailure = ({ result: { kind } }: LeadReviewRow): boolean =>
  kind.startsWith('failed_') || kind === 'interrupted' || kind === 'did_not_finish'

function reviewState(bodies: Bodies, leads: readonly LeadReviewRow[]): StepState {
  const skipped = lastOf(bodies, 'review_skipped')
  if (skipped) return { kind: 'not_run', why: skipped.reason }
  const ended = lastOf(bodies, 'review_ended')
  if (ended?.outcome.kind === 'failed') return { kind: 'failed', why: ended.outcome.error.message }
  const failures = leads.filter(isFailure).length
  if (failures > 0) return { kind: 'failed', why: `${failures} of ${leads.length} not reviewed` }
  return ended ? { kind: 'succeeded' } : NOT_REACHED
}

/** Every close that recorded one of these steps, oldest first. `clean` redacts once more before a record is served. */
export function buildPostLoopPasses(
  events: readonly RunTimelineEvent[],
  clean: Clean,
): {
  readonly passes: readonly PostLoopPass[]
  readonly lostByAttempt: ReadonlyMap<string, number>
  readonly unreadableRecords: number
} {
  const attempts = new Map<string, ReviewBody[]>()
  const lostByAttempt = new Map<string, number>()
  let unreadableRecords = 0
  for (const event of events) {
    if (event.kind !== REVIEW_EVENT) continue
    const parsed = recordSchema.safeParse(event.detail)
    if (!parsed.success) {
      unreadableRecords += 1
      continue
    }
    const { attemptId, body, lostWrites } = parsed.data
    const bodies = attempts.get(attemptId) ?? []
    attempts.set(attemptId, bodies)
    bodies.push(body)
    lostByAttempt.set(attemptId, Math.max(lostByAttempt.get(attemptId) ?? 0, lostWrites))
  }
  const passes = [...attempts].map(([attemptId, bodies]): PostLoopPass => {
    const leads = leadRows(bodies)
    const skipped = lastOf(bodies, 'review_skipped')
    const pass: PostLoopPass = {
      attemptId,
      disconnect: DISCONNECT_STEPS.map(step => disconnectRow(bodies, step)),
      prepare: prepareRows(bodies),
      skipped: skipped ? { reason: skipped.reason, facts: skipped.facts } : null,
      reviewers: lastOf(bodies, 'reviewers_ready')?.reviewers ?? null,
      review: reviewState(bodies, leads),
      leads,
    }
    return cleanTexts(pass, clean)
  })
  return { passes, lostByAttempt, unreadableRecords }
}
