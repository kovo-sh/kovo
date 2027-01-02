/**
 * Run timeline, post-loop review. This file records its first step, how the close chose the leads to review (what the run
 * covered, every rejected proof attempt, the leads saved, the leads agents posted); `post-loop-review.ts` records steps
 * 2 to 4 and `post-loop-results.ts` the last one, under the same attempt.
 *
 * The recorder only observes: it is synchronous, returns the traced call's own value, rethrows its error, and counts
 * (never throws) a failed trace write. Each step is one record, written when the step ends: the close runs them without
 * yielding, so nobody could see one running. Every recorded text goes through the caller's `scrub`; what cannot be
 * redacted is withheld.
 */
import { randomUUID } from 'node:crypto'
import { z } from 'zod'
import type { HostRuntime } from '../core/fx/host-runtime.ts'
import { buildPassStepPage, type PostLoopPassStepPage } from './post-loop-pass-page.ts'
import { buildPostLoopPasses, type PostLoopPass } from './post-loop-passes.ts'
import {
  cleanTexts,
  CloseTrace,
  PostLoopReviewRecorder,
  REVIEW_EVENT,
  type Clean,
  type ReviewFailureKind,
} from './post-loop-review.ts'
import {
  buildPostLoopResults,
  buildResultPage,
  PostLoopResultsRecorder,
  RESULTS_EVENT,
  rollUpPhase,
  type PostLoopResultPage,
  type PostLoopResults,
  type PostLoopSpan,
} from './post-loop-results.ts'
import { NO_TRANSCRIPTS, type ReviewTurnKindOf } from './post-loop-review-pieces.ts'
import { buildReviewPage, type PostLoopReviewPage } from './post-loop-review-page.ts'
import { posterOf } from './post-loop-verdict-records.ts'
import {
  describeError,
  NOT_RECORDED,
  stepErrorSchema,
  type AtomicState,
  type NotRecorded,
  type RunTimelineEvent,
  type RunTimelineSink,
} from './step-record.ts'

const STEP_EVENT = 'timeline.post_loop_step'
export const POST_LOOP_EVENT_KINDS: readonly string[] = [STEP_EVENT, REVIEW_EVENT, RESULTS_EVENT]

const count = z.number().int().nonnegative()

const targetSchema = z.strictObject({
  origin: z.string(),
  responses: count,
  timeouts: count,
  throttled: count,
  tarpitExempt: count,
  recoveries: count,
  quarantined: z.boolean(),
})
const attemptFields = {
  kisSnapshotId: z.string(),
  oracle: z.string(),
  reasonCode: z.string(),
  /** Null when the attempt's probe names no operation the host can bind. */
  origin: z.string().nullable(),
  operationKey: z.string().nullable(),
  probeExchangeId: z.string().nullable(),
}
const attemptSchema = z.discriminatedUnion('disposition', [
  z.strictObject({ ...attemptFields, disposition: z.literal('kept') }),
  /** A further witness of a kept lead. */
  z.strictObject({ ...attemptFields, disposition: z.literal('alternate') }),
  z.strictObject({
    ...attemptFields,
    disposition: z.literal('dropped'),
    dropReason: z.string(),
    /** The reject code no registry knows, when that is the reason. */
    unregisteredCode: z.string().nullable(),
  }),
])
const leadSchema = z.strictObject({
  operationKey: z.string(),
  origin: z.string(),
  oracle: z.string(),
  admitClass: z.string().nullable(),
  rejectCode: z.string().nullable(),
  kisSnapshotId: z.string().nullable(),
})
type SavedLead = z.infer<typeof leadSchema>

const detailSchema = z.discriminatedUnion('kind', [
  z.strictObject({
    kind: z.literal('coverage_recorded'),
    saved: z.boolean(),
    targets: z.array(targetSchema),
  }),
  z.strictObject({
    kind: z.literal('attempts_checked'),
    evaluated: count,
    decisions: z.discriminatedUnion('kind', [
      z.strictObject({ kind: z.literal('decided'), attempts: z.array(attemptSchema) }),
      /** An unreadable attempt may hide a refutation, so none was kept and no decision stands. */
      z.strictObject({ kind: z.literal('unreadable'), unreadableSnapshots: count }),
    ]),
  }),
  z.strictObject({
    kind: z.literal('leads_saved'),
    result: z.discriminatedUnion('kind', [
      z.strictObject({
        kind: z.literal('saved'),
        /** Open leads after the save. */
        openCount: count,
        changes: z.discriminatedUnion('kind', [
          z.strictObject({
            kind: z.literal('compared'),
            added: z.array(leadSchema),
            withdrawn: z.array(leadSchema),
          }),
          /** The leads saved before could not be read. */
          z.strictObject({ kind: z.literal('not_compared') }),
        ]),
      }),
      z.strictObject({ kind: z.literal('selection_unreadable'), unreadableSnapshots: count }),
      z.strictObject({ kind: z.literal('persist_failed'), admitted: count }),
      z.strictObject({ kind: z.literal('settle_faulted') }),
    ]),
  }),
  z.strictObject({
    kind: z.literal('board_leads_collected'),
    leads: z.array(
      z.strictObject({
        /** Null when the post does not name its agent. */
        postedBy: z.string().nullable(),
        area: z.string(),
        origin: z.string().nullable(),
        route: z.string().nullable(),
        oracle: z.string().nullable(),
        text: z.string(),
      }),
    ),
  }),
])
export type PostLoopStepDetail = z.infer<typeof detailSchema>
type PostLoopAtomicKind = PostLoopStepDetail['kind']

const CHOOSE_LEADS = { key: 'choose_leads', name: 'Choose the leads to review' } as const
/** In the order the close runs them. */
const ATOMIC_STEPS = {
  coverage_recorded: { name: 'record what the run covered' },
  attempts_checked: { name: 'check every rejected proof attempt' },
  leads_saved: { name: 'save the leads' },
  board_leads_collected: { name: 'collect the leads agents posted' },
} as const satisfies Record<PostLoopAtomicKind, { readonly name: string }>
const ATOMIC_KINDS = Object.keys(ATOMIC_STEPS) as [PostLoopAtomicKind, ...PostLoopAtomicKind[]]

const outcomeSchema = z.discriminatedUnion('kind', [
  z.strictObject({ kind: z.literal('succeeded'), detail: detailSchema }),
  z.strictObject({
    kind: z.literal('failed'),
    error: stepErrorSchema,
    detail: detailSchema.nullable(),
  }),
])
type StepOutcome = z.infer<typeof outcomeSchema>

const recordSchema = z.strictObject({
  v: z.literal(1),
  stepId: z.string(),
  attemptId: z.string(),
  kind: z.enum(ATOMIC_KINDS),
  /** Epoch milliseconds. */
  startedAt: z.number(),
  /** Monotonic, so a wall-clock jump never bends a bar. */
  durationMs: z.number().nonnegative(),
  outcome: outcomeSchema,
  /** Trace writes this close had lost by the time of this record. */
  lostWrites: count,
})
type StepRecord = z.infer<typeof recordSchema>

// --- Recording ---------------------------------------------------------------------------------------------------

type TargetStats = z.infer<typeof targetSchema>
/** The close's sealed selection, as far as the timeline reads it. */
interface CheckedAttempts {
  readonly evaluated: number
  readonly unreadable: number
  /** `decisions` is absent when an unreadable attempt failed the selection closed. */
  readonly selection: { readonly decisions?: readonly z.infer<typeof attemptSchema>[] }
}
interface StoredLead extends SavedLead {
  readonly id: string
  readonly operatorDisposition: string
}
type SettledLeads =
  | { readonly kind: 'reconciled'; readonly leads: readonly StoredLead[] }
  | { readonly kind: 'selection_unreadable'; readonly unreadableSnapshots: number }
  | { readonly kind: 'persist_failed'; readonly admitted: number }
  | { readonly kind: 'settle_faulted' }
interface BoardLeads {
  readonly leads: readonly {
    readonly id: string
    readonly area: string
    readonly origin: string | null
    readonly route: string | null
    readonly routePath: string | null
    readonly oracle: string | null
    readonly text: string
  }[]
  /** The board rows behind them: only these name the agent. */
  readonly posts: readonly { readonly id: string; readonly body: string }[]
}

/** The hooks of the close's lead settlement. */
export interface LeadSettlementTimeline {
  /** Runs `check` and returns its own value; its error is rethrown. */
  attempts<T extends CheckedAttempts>(check: () => T): T
  /** A read made for the timeline alone: null when it failed, or when nothing is recorded. */
  peek<T>(read: () => T): T | null
  /** Starts the clock of saving the leads. `before`: the run's leads as they were (null: unknown). */
  savingLeads(): (
    settled: SettledLeads,
    before: readonly StoredLead[] | null,
    error: unknown,
  ) => void
}

/** For a settlement outside a recorded close. */
export const UNRECORDED_SETTLEMENT: LeadSettlementTimeline = {
  attempts: check => check(),
  peek: () => null,
  savingLeads: () => () => {},
}

/** One close of one run. A resumed run closes again and opens another, so its rows never overwrite these. */
export class PostLoopStepAttempt implements LeadSettlementTimeline {
  private readonly writes: CloseTrace

  /** `scrub` removes the run's known secrets from text before it reaches the event writer. */
  constructor(
    sink: RunTimelineSink,
    runId: string,
    clock: Pick<HostRuntime, 'wallNow' | 'monotonicNow'>,
    scrub: Clean,
  ) {
    this.writes = new CloseTrace(sink, runId, clock, scrub)
  }

  /** The recorder of this close's later steps. `failureOf` names what a caught host error means for a review. */
  review(failureOf: (error: unknown) => ReviewFailureKind): PostLoopReviewRecorder {
    return new PostLoopReviewRecorder(this.writes, failureOf)
  }

  /** The recorder of this close's last step. */
  results(): PostLoopResultsRecorder {
    return new PostLoopResultsRecorder(this.writes)
  }

  /** Runs `save`; its error is rethrown. */
  coverage(save: () => void, targets: () => readonly TargetStats[]): void {
    this.trace('coverage_recorded', save, saved => ({
      kind: 'coverage_recorded',
      saved: saved.ok,
      targets: targets().map(target => ({
        origin: target.origin,
        responses: target.responses,
        timeouts: target.timeouts,
        throttled: target.throttled,
        tarpitExempt: target.tarpitExempt,
        recoveries: target.recoveries,
        quarantined: target.quarantined,
      })),
    }))
  }

  attempts<T extends CheckedAttempts>(check: () => T): T {
    return this.trace('attempts_checked', check, checked => {
      if (!checked.ok) return null
      const { evaluated, unreadable, selection } = checked.value
      return {
        kind: 'attempts_checked',
        evaluated,
        decisions: selection.decisions
          ? { kind: 'decided', attempts: [...selection.decisions] }
          : { kind: 'unreadable', unreadableSnapshots: unreadable },
      }
    })
  }

  peek<T>(read: () => T): T | null {
    try {
      return read()
    } catch {
      return null // the record then says that it could not compare
    }
  }

  savingLeads(): ReturnType<LeadSettlementTimeline['savingLeads']> {
    const end = this.begin('leads_saved')
    return (settled, before, error) =>
      end(() => {
        const detail = { kind: 'leads_saved', result: saveResultOf(settled, before) } as const
        if (settled.kind === 'reconciled') return { kind: 'succeeded', detail }
        const fault =
          settled.kind === 'selection_unreadable'
            ? new Error('A saved attempt could not be read, so no lead was saved.')
            : error
        return { kind: 'failed', error: describeError(fault, this.writes.scrub), detail }
      })
  }

  /** Observe-only: a failed `read` is recorded and goes no further. */
  boardLeads(read: () => BoardLeads): void {
    try {
      this.trace('board_leads_collected', read, collected => {
        if (!collected.ok) return null
        const { leads, posts } = collected.value
        const bodies = new Map(posts.map(post => [post.id, post.body]))
        return {
          kind: 'board_leads_collected',
          leads: leads.map(({ id, area, origin, route, routePath, oracle, text }) => ({
            ...{ postedBy: posterOf(bodies.get(id)), area, origin },
            ...{ route: route ?? routePath, oracle, text },
          })),
        }
      })
    } catch {
      // `trace` recorded the error; the review reads the board again itself.
    }
  }

  private trace<T>(
    kind: PostLoopAtomicKind,
    run: () => T,
    detailOf: (
      result: { readonly ok: true; readonly value: T } | { readonly ok: false },
    ) => PostLoopStepDetail | null,
  ): T {
    const end = this.begin(kind)
    let value: T
    try {
      value = run()
    } catch (error) {
      end(() => ({
        kind: 'failed',
        error: describeError(error, this.writes.scrub),
        detail: detailOf({ ok: false }),
      }))
      throw error
    }
    end(() => ({ kind: 'succeeded', detail: detailOf({ ok: true, value })! }))
    return value
  }

  private begin(kind: PostLoopAtomicKind): (outcomeOf: () => StepOutcome) => void {
    const took = this.writes.timer()
    return outcomeOf => {
      const times = took()
      this.writes.write(STEP_EVENT, () => {
        const outcome = cleanTexts(outcomeOf(), this.writes.scrub)
        const record = { stepId: randomUUID(), kind, ...times, outcome }
        return [`${ATOMIC_STEPS[kind].name}: ${outcome.kind}`, record]
      })
    }
  }
}

type SaveResult = Extract<PostLoopStepDetail, { kind: 'leads_saved' }>['result']
function saveResultOf(settled: SettledLeads, before: readonly StoredLead[] | null): SaveResult {
  switch (settled.kind) {
    case 'reconciled': {
      const { leads } = settled
      const openCount = leads.length
      if (before === null) return { kind: 'saved', openCount, changes: { kind: 'not_compared' } }
      const known = new Set(before.map(lead => lead.id))
      const open = new Set(leads.map(lead => lead.id))
      const added = leads.filter(lead => !known.has(lead.id)).map(savedLeadOf)
      // A lead the operator already settled is never withdrawn.
      const withdrawn = before
        .filter(lead => lead.operatorDisposition === 'open' && !open.has(lead.id))
        .map(savedLeadOf)
      return { kind: 'saved', openCount, changes: { kind: 'compared', added, withdrawn } }
    }
    case 'selection_unreadable':
      return { kind: settled.kind, unreadableSnapshots: settled.unreadableSnapshots }
    case 'persist_failed':
      return { kind: settled.kind, admitted: settled.admitted }
    case 'settle_faulted':
      return { kind: settled.kind }
  }
}

const savedLeadOf = (lead: StoredLead): SavedLead => ({
  ...{ operationKey: lead.operationKey, origin: lead.origin, oracle: lead.oracle },
  ...{ admitClass: lead.admitClass, rejectCode: lead.rejectCode },
  kisSnapshotId: lead.kisSnapshotId,
})

// --- Reading -----------------------------------------------------------------------------------------------------

interface PostLoopAtomicRow {
  readonly stepId: string
  /** The close that recorded it: a resumed run has several. */
  readonly attemptId: string
  readonly kind: PostLoopAtomicKind
  readonly name: string
  readonly startedAt: number
  readonly state: Extract<AtomicState, { kind: 'succeeded' | 'failed' }>
}

/** What one close says of its first and last step. A resumed run closes again, and each close is shown apart. */
interface PostLoopClose {
  readonly attemptId: string
  /** Still under way. */
  readonly live: boolean
  readonly chosen: PostLoopSpan | NotRecorded
  readonly results: PostLoopSpan | NotRecorded
}

export interface PostLoopPhase {
  readonly kind: 'post_loop'
  readonly key: 'post_loop_review'
  readonly name: 'Tier 2 policy reviewer'
  /** Over all five steps. */
  readonly state: PostLoopSpan | NotRecorded
  readonly steps: readonly {
    readonly key: (typeof CHOOSE_LEADS)['key']
    readonly name: string
    readonly state: PostLoopSpan | NotRecorded
    readonly steps: readonly PostLoopAtomicRow[]
  }[]
  /** Steps 2 to 4 of each close. */
  readonly passes: readonly PostLoopPass[]
  /** The last step. Its rows name their close. */
  readonly results: PostLoopResults
  /** Every close that recorded anything, oldest first. */
  readonly closes: readonly PostLoopClose[]
}

export interface PostLoopStepPage {
  readonly phase: 'post_loop_review'
  readonly row: PostLoopAtomicRow
  readonly parent: { readonly key: (typeof CHOOSE_LEADS)['key']; readonly name: string }
  /** Null when the step failed with nothing more to show. */
  readonly detail: PostLoopStepDetail | null
}

function readRecords(events: readonly RunTimelineEvent[]) {
  const records: StepRecord[] = []
  const lostByAttempt = new Map<string, number>()
  let unreadableRecords = 0
  for (const event of events) {
    if (event.kind !== STEP_EVENT) continue
    const parsed = recordSchema.safeParse(event.detail)
    if (!parsed.success) {
      unreadableRecords += 1
      continue
    }
    const record = parsed.data
    records.push(record)
    const lost = Math.max(lostByAttempt.get(record.attemptId) ?? 0, record.lostWrites)
    lostByAttempt.set(record.attemptId, lost)
  }
  return { records, lostByAttempt, unreadableRecords }
}

function rowOf(record: StepRecord, clean: Clean): PostLoopAtomicRow {
  const { stepId, attemptId, kind, startedAt, durationMs, outcome } = record
  return {
    ...{ stepId, attemptId, kind, name: ATOMIC_STEPS[kind].name, startedAt },
    state:
      outcome.kind === 'succeeded'
        ? { kind: 'succeeded', durationMs }
        : { kind: 'failed', durationMs, error: cleanTexts(outcome.error, clean) },
  }
}

/** The step's span. Its latest close must have recorded all four atomic steps before it reads as a success. */
function spanOf(rows: readonly PostLoopAtomicRow[]): PostLoopSpan | NotRecorded {
  const latest = rows.at(-1)?.attemptId
  if (latest === undefined) return NOT_RECORDED
  const recorded = new Set(rows.filter(row => row.attemptId === latest).map(row => row.kind))
  return {
    kind: 'recorded',
    outcome: rows.some(row => row.state.kind === 'failed')
      ? 'failed'
      : recorded.size < ATOMIC_KINDS.length
        ? 'partially_recorded'
        : 'succeeded',
    startedAt: Math.min(...rows.map(row => row.startedAt)),
    endedAt: Math.max(...rows.map(row => row.startedAt + row.state.durationMs)),
  }
}

const closeRecordSchema = z.looseObject({ attemptId: z.string() })
/**
 * The close that is still under way: the run is executing, and its newest record is one of a close that has not settled
 * the run yet.
 */
function liveCloseOf(events: readonly RunTimelineEvent[], runIsExecuting: boolean): string | null {
  const last = events.at(-1)
  if (!runIsExecuting || (last?.kind !== STEP_EVENT && last?.kind !== REVIEW_EVENT)) return null
  return closeRecordSchema.safeParse(last.detail).data?.attemptId ?? null
}

/** The phase and its steps. `clean` redacts what a record holds once more before it is served. */
export function buildPostLoopPhase(
  events: readonly RunTimelineEvent[],
  clean: Clean,
  runIsExecuting = false,
  kindOf: ReviewTurnKindOf = NO_TRANSCRIPTS,
): {
  readonly phase: PostLoopPhase
  readonly lostWrites: number
  readonly unreadableRecords: number
} {
  const { records, lostByAttempt, unreadableRecords } = readRecords(events)
  const liveAttempt = liveCloseOf(events, runIsExecuting)
  const later = buildPostLoopPasses(events, clean, liveAttempt, kindOf)
  const results = buildPostLoopResults(events, clean)
  // Every kind of record carries the one running count of its close.
  for (const [attemptId, lost] of [...later.lostByAttempt, ...results.lostByAttempt])
    lostByAttempt.set(attemptId, Math.max(lostByAttempt.get(attemptId) ?? 0, lost))
  const steps = records
    .map(record => rowOf(record, clean))
    .sort((a, b) => a.startedAt - b.startedAt)
  const state = spanOf(steps)
  const startOf = (attemptId: string): number =>
    Math.min(
      ...[...steps, ...results.step.steps]
        .filter(row => row.attemptId === attemptId)
        .map(row => row.startedAt),
      ...later.passes
        .filter(pass => pass.attemptId === attemptId)
        .flatMap(({ disconnect, prepare }) => [...disconnect, ...prepare])
        .flatMap(row => row.startedAt ?? []),
    )
  const attemptIds = new Set(
    [...steps, ...later.passes, ...results.step.steps].map(({ attemptId }) => attemptId),
  )
  const closes = [...attemptIds]
    .map(attemptId => ({ attemptId, from: startOf(attemptId) }))
    .sort((a, b) => (a.from === b.from ? 0 : a.from - b.from))
    .map(({ attemptId }) => ({
      ...{ attemptId, live: attemptId === liveAttempt },
      chosen: spanOf(steps.filter(row => row.attemptId === attemptId)),
      results: results.stateIn(attemptId),
    }))
  return {
    phase: {
      ...{ kind: 'post_loop', key: 'post_loop_review', name: 'Tier 2 policy reviewer' },
      state: rollUpPhase({ state, steps }, later.passes, results, liveAttempt !== null),
      steps: [{ ...CHOOSE_LEADS, state, steps }],
      ...{ passes: later.passes, results: results.step, closes },
    },
    lostWrites: [...lostByAttempt.values()].reduce((sum, lost) => sum + lost, 0),
    unreadableRecords: unreadableRecords + later.unreadableRecords + results.unreadableRecords,
  }
}

/**
 * One atomic step with its full detail, or one lead's review when `stepId` is its row's `reviewId`. Null when the
 * post-loop review recorded neither.
 */
export function buildPostLoopStepPage(
  events: readonly RunTimelineEvent[],
  stepId: string,
  clean: Clean,
  runIsExecuting = false,
): PostLoopStepPage | PostLoopResultPage | PostLoopPassStepPage | PostLoopReviewPage | null {
  const record = readRecords(events).records.find(candidate => candidate.stepId === stepId)
  if (!record)
    return (
      buildResultPage(events, stepId, clean) ??
      buildPassStepPage(events, stepId, clean) ??
      buildReviewPage(events, stepId, clean, liveCloseOf(events, runIsExecuting))
    )
  return {
    phase: 'post_loop_review',
    row: rowOf(record, clean),
    parent: CHOOSE_LEADS,
    detail: cleanTexts(record.outcome.detail, clean),
  }
}
