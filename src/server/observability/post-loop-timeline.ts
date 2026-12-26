/**
 * Run timeline, post-loop review. Only its first step is recorded so far: how the close chose the leads to review (what
 * the run covered, every rejected proof attempt, the leads saved, the leads agents posted).
 *
 * The recorder only observes: it is synchronous, returns the traced call's own value, rethrows its error, and counts
 * (never throws) a failed trace write. Each step is one record, written when the step ends: the close runs them without
 * yielding, so nobody could see one running. Every recorded text goes through the caller's `scrub`; what cannot be
 * redacted is withheld.
 */
import { randomUUID } from 'node:crypto'
import { z } from 'zod'
import type { HostRuntime } from '../core/fx/host-runtime.ts'
import {
  describeError,
  NOT_RECORDED,
  stepErrorSchema,
  TEXT_WITHHELD,
  type AtomicState,
  type NotRecorded,
  type RunTimelineEvent,
  type RunTimelineSink,
} from './step-record.ts'

const STEP_EVENT = 'timeline.post_loop_step'
export const POST_LOOP_EVENT_KINDS: readonly string[] = [STEP_EVENT]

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

type Clean = (text: string) => string

/** `value` with every text cleaned, tags aside. A text that cannot be cleaned is withheld. */
function cleanTexts<T>(value: T, clean: Clean): T {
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
  private readonly attemptId = randomUUID()
  private lostWrites = 0
  private readonly sink: RunTimelineSink
  private readonly runId: string
  private readonly clock: Pick<HostRuntime, 'wallNow' | 'monotonicNow'>
  private readonly scrub: Clean

  /** `scrub` removes the run's known secrets from text before it reaches the event writer. */
  constructor(
    sink: RunTimelineSink,
    runId: string,
    clock: Pick<HostRuntime, 'wallNow' | 'monotonicNow'>,
    scrub: Clean,
  ) {
    this.sink = sink
    this.runId = runId
    this.clock = clock
    this.scrub = scrub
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
        return { kind: 'failed', error: describeError(fault, this.scrub), detail }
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
        error: describeError(error, this.scrub),
        detail: detailOf({ ok: false }),
      }))
      throw error
    }
    end(() => ({ kind: 'succeeded', detail: detailOf({ ok: true, value })! }))
    return value
  }

  private begin(kind: PostLoopAtomicKind): (outcomeOf: () => StepOutcome) => void {
    const startedAt = this.clock.wallNow()
    const from = this.clock.monotonicNow()
    return outcomeOf => {
      const durationMs = Math.max(0, this.clock.monotonicNow() - from)
      try {
        const outcome = cleanTexts(outcomeOf(), this.scrub)
        const { attemptId, lostWrites } = this
        const record: StepRecord = {
          ...{ v: 1, stepId: randomUUID(), attemptId, kind },
          ...{ startedAt, durationMs, outcome, lostWrites },
        }
        this.sink.event(
          this.runId,
          STEP_EVENT,
          `${ATOMIC_STEPS[kind].name}: ${outcome.kind}`,
          record,
        )
      } catch {
        this.lostWrites += 1 // reported by this close's next record; a trace write never fails the run
      }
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

/**
 * The agent a board lead's row names. The host posts every lead under its own handle and writes the agent into the
 * first line: `[board_lead w1 (prover) @ area]` (`bindSwarmLeadPersistence`).
 */
function posterOf(body: string | undefined): string | null {
  const opening = '[board_lead '
  if (body === undefined || !body.startsWith(opening)) return null
  const end = body.indexOf(' @ ')
  return end < 0 ? null : body.slice(opening.length, end)
}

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

interface PostLoopSpan {
  readonly kind: 'recorded'
  /** `partially_recorded`: nothing recorded failed, but something left no record, so success is not claimed. */
  readonly outcome: 'succeeded' | 'failed' | 'partially_recorded'
  readonly startedAt: number
  readonly endedAt: number
}

export interface PostLoopPhase {
  readonly kind: 'post_loop'
  readonly key: 'post_loop_review'
  readonly name: 'Post-loop review'
  readonly state: PostLoopSpan | NotRecorded
  readonly steps: readonly {
    readonly key: (typeof CHOOSE_LEADS)['key']
    readonly name: string
    readonly state: PostLoopSpan | NotRecorded
    readonly steps: readonly PostLoopAtomicRow[]
  }[]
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
  const lostWrites = [...lostByAttempt.values()].reduce((sum, lost) => sum + lost, 0)
  return { records, lostWrites, unreadableRecords }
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

/** The phase and its steps. `clean` redacts what a record holds once more before it is served. */
export function buildPostLoopPhase(
  events: readonly RunTimelineEvent[],
  clean: Clean,
): {
  readonly phase: PostLoopPhase
  readonly lostWrites: number
  readonly unreadableRecords: number
} {
  const { records, lostWrites, unreadableRecords } = readRecords(events)
  const steps = records
    .map(record => rowOf(record, clean))
    .sort((a, b) => a.startedAt - b.startedAt)
  const state = spanOf(steps)
  return {
    phase: {
      ...{ kind: 'post_loop', key: 'post_loop_review', name: 'Post-loop review' },
      // The review itself leaves no record yet, so the phase never reads as a success.
      state:
        state.kind === 'recorded' && state.outcome === 'succeeded'
          ? { ...state, outcome: 'partially_recorded' }
          : state,
      steps: [{ ...CHOOSE_LEADS, state, steps }],
    },
    ...{ lostWrites, unreadableRecords },
  }
}

/** One atomic step with its full detail, or null when the post-loop review recorded no such step. */
export function buildPostLoopStepPage(
  events: readonly RunTimelineEvent[],
  stepId: string,
  clean: Clean,
): PostLoopStepPage | null {
  const record = readRecords(events).records.find(candidate => candidate.stepId === stepId)
  if (!record) return null
  return {
    phase: 'post_loop_review',
    row: rowOf(record, clean),
    parent: CHOOSE_LEADS,
    detail: cleanTexts(record.outcome.detail, clean),
  }
}
