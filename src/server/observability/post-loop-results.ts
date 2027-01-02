/**
 * Run timeline, post-loop review, its last step "Write the results": the run's final status, its report, and the files a
 * command-line scan exports. `post-loop-timeline.ts` owns the close the first two belong to; a scan exports after the
 * close ended, so an export belongs to the close recorded before it.
 *
 * The recorder only observes. It is synchronous, returns the traced call's own value, rethrows its error, and counts
 * (never throws) a failed trace write. The status and the report share one transaction, so their records are written
 * once it is over: a rollback never takes them with it, and they say what it undid.
 */
import { randomUUID } from 'node:crypto'
import { z } from 'zod'
import { isSqliteBusyError } from '../core/result/stage-result.ts'
import type { PostLoopPass } from './post-loop-passes.ts'
import { cleanTexts, type Clean, type CloseTrace } from './post-loop-review.ts'
import { bare, failed, timed } from './post-loop-verdict-records.ts'
import {
  describeError,
  NOT_RECORDED,
  stepErrorSchema,
  type AtomicState,
  type NotRecorded,
  type RunTimelineEvent,
} from './step-record.ts'

export const RESULTS_EVENT = 'timeline.post_loop_results'

const count = z.number().int().nonnegative()

/** In the order a scan writes them. */
const artifactSchema = z.enum(['markdown', 'sarif', 'leads', 'summary'])
export type ExportArtifact = z.infer<typeof artifactSchema>

const contentsSchema = z.discriminatedUnion('kind', [
  z.strictObject({
    kind: z.literal('counted'),
    /** Findings the loop proved, as saved: before duplicates of one flaw are folded for reading. */
    findingCount: count,
    /** Leads a reviewer reported. They are advice, and never among the findings. */
    reviewedLeadCount: count,
  }),
  bare('not_counted'),
])
type ReportContents = z.infer<typeof contentsSchema>

/** `filename` has no directory: a path would name the operator's home. */
const fileSchema = z.strictObject({ filename: z.string(), bytes: count })
type ExportedFile = z.infer<typeof fileSchema>

const bodySchema = z.discriminatedUnion('kind', [
  z.strictObject({
    kind: z.literal('status_set'),
    ...timed,
    /** How the session says it ended, in its own words. */
    reason: z.string(),
    /** Why its turns stopped. Null when it ran no sweep. */
    terminationReason: z.string().nullable(),
    outcome: z.discriminatedUnion('kind', [
      z.strictObject({ kind: z.literal('settled'), status: z.string() }),
      /** `status` is the one the run already had. */
      z.strictObject({ kind: z.literal('superseded'), status: z.string() }),
      z.strictObject({ kind: z.literal('already_left_running'), status: z.string() }),
      bare('none_requested'),
      failed,
      /** The status was set, then undone with the report that could not be saved. */
      z.strictObject({ kind: z.literal('rolled_back'), error: stepErrorSchema }),
    ]),
    /** Every closing step that had failed before this one, those of the earlier steps included. */
    stepsFailed: z.array(z.string()),
  }),
  z.strictObject({
    kind: z.literal('report_written'),
    ...timed,
    partial: z.boolean(),
    /** Set when the report was written without its coverage summary, because building that failed. */
    coverageSummaryError: stepErrorSchema.nullable(),
    outcome: z.discriminatedUnion('kind', [
      z.strictObject({
        kind: z.literal('written'),
        reportId: z.string(),
        contents: contentsSchema,
      }),
      failed,
    ]),
  }),
  z.strictObject({
    kind: z.literal('file_exported'),
    ...timed,
    artifact: artifactSchema,
    outcome: z.discriminatedUnion('kind', [
      z.strictObject({ kind: z.literal('written'), file: fileSchema }),
      /** The run has no report to render. */
      bare('no_report'),
      z.strictObject({
        kind: z.literal('failed'),
        error: stepErrorSchema,
        /** Null: it failed before there was anything to write. */
        file: fileSchema.nullable(),
      }),
    ]),
  }),
])
export type PostLoopResultDetail = z.infer<typeof bodySchema>
type DetailOf<K extends PostLoopResultDetail['kind']> = Extract<PostLoopResultDetail, { kind: K }>

const recordSchema = z.strictObject({
  v: z.literal(1),
  attemptId: z.string(),
  stepId: z.string(),
  body: bodySchema,
  /** Trace writes this close (or this export) had lost by the time of this record. */
  lostWrites: count,
})

// --- Recording ---------------------------------------------------------------------------------------------------

/** What became of the run row. */
export type StatusSettlement = Extract<
  DetailOf<'status_set'>['outcome'],
  { kind: 'settled' | 'superseded' | 'already_left_running' | 'none_requested' }
>
export interface SettlementFacts {
  readonly reason: string
  readonly terminationReason: string | null
  readonly stepsFailed: readonly string[]
}
export interface ReportFacts {
  readonly coverageSummaryFault: { readonly error: unknown } | null
  /** A read made for the timeline alone, once the report is saved. */
  contentsOf(reportId: string): Omit<Extract<ReportContents, { kind: 'counted' }>, 'kind'>
}
/** Runs the one write of the report. `settled`: what became of the run row, in the same transaction. */
export type WriteReport = (settled: StatusSettlement, partial: boolean, write: () => string) => void

type Times = ReturnType<ReturnType<CloseTrace['timer']>>
interface ReportTry {
  readonly settled: StatusSettlement
  readonly partial: boolean
  readonly times: Times
}
type ReportEnd =
  | { readonly kind: 'none' }
  | (ReportTry & { readonly kind: 'written'; readonly reportId: string })
  | (ReportTry & { readonly kind: 'threw' })

export class PostLoopResultsRecorder {
  private readonly trace: CloseTrace

  constructor(trace: CloseTrace) {
    this.trace = trace
  }

  /**
   * Runs `settle`, the whole transaction, which writes its report through the `WriteReport` it is given. Returns the ID of
   * that report; null: it wrote none.
   */
  settling(
    facts: SettlementFacts,
    report: ReportFacts,
    settle: (writeReport: WriteReport) => StatusSettlement,
  ): string | null {
    const statusTook = this.trace.timer()
    let statusTimes: Times | null = null
    let end: ReportEnd = { kind: 'none' }
    // Read through a call: TypeScript does not see the assignments the callback makes.
    const reportEnd = (): ReportEnd => end
    const writeReport: WriteReport = (row, partial, write) => {
      statusTimes = statusTook()
      const took = this.trace.timer()
      try {
        const reportId = write()
        end = { kind: 'written', settled: row, partial, times: took(), reportId }
      } catch (error) {
        end = { kind: 'threw', settled: row, partial, times: took() }
        throw error
      }
    }
    let settled: StatusSettlement
    try {
      settled = settle(writeReport)
    } catch (error) {
      const times = statusTimes ?? statusTook()
      const tried = reportEnd()
      this.writeFailure(error, () => {
        // A run that had ended before keeps its status: only one set here was undone.
        if (tried.kind !== 'none' && tried.settled.kind !== 'settled')
          return this.statusBody(facts, times, tried.settled)
        const kind = tried.kind === 'none' ? 'failed' : 'rolled_back'
        return this.statusBody(facts, times, { kind, error: this.described(error) })
      })
      // Also a report that was written: the transaction took it back.
      if (tried.kind !== 'none')
        this.writeFailure(error, () =>
          this.reportBody(report, tried, { kind: 'failed', error: this.described(error) }),
        )
      throw error
    }
    const times = statusTimes ?? statusTook()
    this.write(() => this.statusBody(facts, times, settled))
    const written = reportEnd()
    if (written.kind !== 'written') return null
    const { reportId } = written
    const outcome = { kind: 'written', reportId, contents: contentsOf(report, reportId) } as const
    this.write(() => this.reportBody(report, written, outcome))
    return reportId
  }

  /** The session ended without a status of its own: the run row is not its to settle. */
  noStatusRequested(facts: SettlementFacts): void {
    const times = this.trace.timer()()
    this.write(() => this.statusBody(facts, times, { kind: 'none_requested' }))
  }

  /** Runs `write`, which names its file through `writing` as soon as the content is there. */
  exporting<T>(artifact: ExportArtifact, write: (writing: (file: ExportedFile) => void) => T): T {
    const took = this.trace.timer()
    let file: ExportedFile | null = null
    let value: T
    try {
      value = write(named => {
        file = named
      })
    } catch (error) {
      const times = took()
      this.writeFailure(error, () => ({
        ...{ kind: 'file_exported', ...times, artifact },
        outcome: { kind: 'failed', error: this.described(error), file: this.cleaned(file) },
      }))
      throw error
    }
    const times = took()
    this.write(() => {
      if (file === null) throw new Error('The export named no file.')
      const outcome = { kind: 'written', file: this.cleaned(file) } as const
      return { kind: 'file_exported', ...times, artifact, outcome }
    })
    return value
  }

  /** The Markdown file renders the report, and the run has none. */
  noReportToExport(): void {
    const times = this.trace.timer()()
    this.write(() => ({
      ...{ kind: 'file_exported', ...times, artifact: 'markdown', outcome: { kind: 'no_report' } },
    }))
  }

  private statusBody(
    { reason, terminationReason, stepsFailed }: SettlementFacts,
    times: Times,
    outcome: DetailOf<'status_set'>['outcome'],
  ): PostLoopResultDetail {
    const texts = this.cleaned({ reason, terminationReason })
    return { kind: 'status_set', ...times, ...texts, outcome, stepsFailed: [...stepsFailed] }
  }

  private reportBody(
    { coverageSummaryFault: fault }: ReportFacts,
    { partial, times }: ReportTry,
    outcome: DetailOf<'report_written'>['outcome'],
  ): PostLoopResultDetail {
    const coverageSummaryError = fault && this.described(fault.error)
    return { kind: 'report_written', ...times, partial, coverageSummaryError, outcome }
  }

  private cleaned<T>(texts: T): T {
    return cleanTexts(texts, this.trace.scrub)
  }

  private described(error: unknown) {
    return describeError(error, this.trace.scrub)
  }

  /** A locked store would hold each further write for its whole busy timeout, so the record is given up at once. */
  private writeFailure(error: unknown, bodyOf: () => PostLoopResultDetail): void {
    if (isSqliteBusyError(error)) this.trace.lost()
    else this.write(bodyOf)
  }

  private write(bodyOf: () => PostLoopResultDetail): void {
    this.trace.write(RESULTS_EVENT, () => {
      const body = bodyOf()
      return [`${nameOf(body)}: ${body.outcome.kind}`, { stepId: randomUUID(), body }]
    })
  }
}

function contentsOf(report: ReportFacts, reportId: string): ReportContents {
  try {
    return { kind: 'counted', ...report.contentsOf(reportId) }
  } catch {
    return { kind: 'not_counted' } // the record says so; the report itself is saved
  }
}

// --- Reading -----------------------------------------------------------------------------------------------------

/** `partially_recorded`: nothing recorded failed, but something left no record, so success is not claimed. */
export interface PostLoopSpan {
  readonly kind: 'recorded'
  readonly outcome: 'running' | 'succeeded' | 'failed' | 'partially_recorded'
  readonly startedAt: number
  readonly endedAt: number
}

const WRITE_RESULTS = { key: 'write_results', name: 'Write the results' } as const

interface PostLoopResultRow {
  readonly stepId: string
  /** The close it belongs to: a resumed run has several. */
  readonly attemptId: string
  readonly kind: PostLoopResultDetail['kind']
  readonly name: string
  readonly startedAt: number
  readonly state:
    | Extract<AtomicState, { kind: 'succeeded' | 'failed' }>
    | { readonly kind: 'not_run'; readonly durationMs: number; readonly why: string }
}

export interface PostLoopResults {
  readonly key: (typeof WRITE_RESULTS)['key']
  readonly name: string
  readonly state: PostLoopSpan | NotRecorded
  readonly steps: readonly PostLoopResultRow[]
}

export interface PostLoopResultPage {
  readonly phase: 'post_loop_review'
  readonly row: PostLoopResultRow
  readonly parent: typeof WRITE_RESULTS
  readonly detail: PostLoopResultDetail
}

function nameOf(body: PostLoopResultDetail): string {
  switch (body.kind) {
    case 'status_set':
      return "set the run's final status"
    case 'report_written':
      return 'write the report'
    case 'file_exported':
      return exportNameOf(body.artifact)
  }
}

function exportNameOf(artifact: ExportArtifact): string {
  switch (artifact) {
    case 'markdown':
      return 'export the Markdown report'
    case 'sarif':
      return 'export the SARIF file'
    case 'leads':
      return 'export the reviewed leads'
    case 'summary':
      return 'export the summary'
  }
}

function stateOf({ durationMs, outcome }: PostLoopResultDetail): PostLoopResultRow['state'] {
  const notRun = (why: string) => ({ kind: 'not_run', durationMs, why }) as const
  switch (outcome.kind) {
    case 'settled':
    case 'written':
      return { kind: 'succeeded', durationMs }
    case 'failed':
    case 'rolled_back':
      return { kind: 'failed', durationMs, error: outcome.error }
    case 'superseded':
      return notRun('a newer session owns the run')
    case 'already_left_running':
      return notRun(`the run was already ${outcome.status}`)
    case 'none_requested':
      return notRun('the session ended without a status to set')
    case 'no_report':
      return notRun('the run has no report')
  }
}

interface StoredResult {
  readonly stepId: string
  readonly attemptId: string
  readonly body: PostLoopResultDetail
}

function readResults(events: readonly RunTimelineEvent[]) {
  const results: StoredResult[] = []
  const lostByAttempt = new Map<string, number>()
  let unreadableRecords = 0
  /** The close whose records came last. Every post-loop record of a close names its attempt. */
  let lastClose: string | null = null
  for (const { kind, detail } of events) {
    if (kind !== RESULTS_EVENT) {
      const close = closeRecordSchema.safeParse(detail)
      if (kind.startsWith('timeline.post_loop_') && close.success) lastClose = close.data.attemptId
      continue
    }
    const parsed = recordSchema.safeParse(detail)
    if (!parsed.success) {
      unreadableRecords += 1
      continue
    }
    const { stepId, attemptId: writer, body, lostWrites } = parsed.data
    lostByAttempt.set(writer, Math.max(lostByAttempt.get(writer) ?? 0, lostWrites))
    if (body.kind !== 'file_exported') lastClose = writer
    results.push({ stepId, attemptId: lastClose ?? writer, body })
  }
  return { results, lostByAttempt, unreadableRecords }
}
const closeRecordSchema = z.looseObject({ attemptId: z.string() })

function rowOf({ stepId, attemptId, body }: StoredResult, clean: Clean): PostLoopResultRow {
  const state = stateOf(body)
  return {
    ...{ stepId, attemptId, kind: body.kind, name: nameOf(body), startedAt: body.startedAt },
    state: state.kind === 'failed' ? { ...state, error: cleanTexts(state.error, clean) } : state,
  }
}

/** Whether one close recorded all it had to write. Only a command-line scan exports files, and then all of them. */
function isComplete(bodies: readonly PostLoopResultDetail[]): boolean {
  const exported = new Set(
    bodies.flatMap(body => (body.kind === 'file_exported' ? [body.artifact] : [])),
  )
  return (
    bodies.some(body => body.kind === 'status_set') &&
    bodies.some(body => body.kind === 'report_written') &&
    (exported.size === 0 || exported.size === artifactSchema.options.length)
  )
}

/** The step over every close, and the closes in which any closing step had failed. */
export function buildPostLoopResults(
  events: readonly RunTimelineEvent[],
  clean: Clean,
): {
  readonly step: PostLoopResults
  /** The step within one close. */
  readonly stateIn: (attemptId: string) => PostLoopResults['state']
  readonly closeStepFailed: boolean
  readonly lostByAttempt: ReadonlyMap<string, number>
  readonly unreadableRecords: number
} {
  const { results, lostByAttempt, unreadableRecords } = readResults(events)
  const steps = results.map(result => rowOf(result, clean))
  const latest = results.at(-1)?.attemptId
  /** Over `rows`; complete when the close `attemptId` is. */
  const stateOver = (rows: readonly PostLoopResultRow[], attemptId: string | undefined) => {
    const own = results.filter(result => result.attemptId === attemptId)
    const failure = rows.some(({ state }) => state.kind === 'failed')
    const complete = isComplete(own.map(({ body }) => body))
    return spanOver(
      rows.map(({ startedAt, state: { durationMs } }) => ({ startedAt, durationMs })),
      failure ? 'failed' : complete ? 'succeeded' : 'partially_recorded',
    )
  }
  const state = stateOver(steps, latest)
  return {
    step: { ...WRITE_RESULTS, state, steps },
    stateIn: attemptId =>
      stateOver(
        steps.filter(row => row.attemptId === attemptId),
        attemptId,
      ),
    closeStepFailed: results.some(
      ({ body }) => body.kind === 'status_set' && body.stepsFailed.length > 0,
    ),
    ...{ lostByAttempt, unreadableRecords },
  }
}

export function buildResultPage(
  events: readonly RunTimelineEvent[],
  stepId: string,
  clean: Clean,
): PostLoopResultPage | null {
  const result = readResults(events).results.find(candidate => candidate.stepId === stepId)
  if (!result) return null
  return {
    ...{ phase: 'post_loop_review', row: rowOf(result, clean), parent: WRITE_RESULTS },
    detail: cleanTexts(result.body, clean),
  }
}

interface Timed {
  readonly startedAt: number | null
  readonly durationMs: number | null
}
/** From the first start to the last end. A review that never ended counts from its start. */
function spanOver(
  items: readonly Timed[],
  outcome: PostLoopSpan['outcome'],
): PostLoopSpan | NotRecorded {
  let from = Infinity
  let to = -Infinity
  for (const { startedAt, durationMs } of items) {
    if (startedAt === null) continue
    from = Math.min(from, startedAt)
    to = Math.max(to, startedAt + (durationMs ?? 0))
  }
  if (from === Infinity) return NOT_RECORDED
  return { kind: 'recorded', outcome, startedAt: from, endedAt: to }
}

type PassStep = PostLoopPass['disconnect'][number]
const reached = ({ state }: PassStep): boolean => state.kind !== 'not_reached'
const hasFailed = ({ state }: Pick<PassStep, 'state'>): boolean => state.kind === 'failed'

/** Steps 2 to 4 of one close. A graph nobody asked for is no gap: it is built for the first reviewer's workspace. */
const passIsComplete = ({ disconnect, prepare, skipped, review }: PostLoopPass): boolean =>
  disconnect.every(reached) &&
  (skipped !== null ||
    (review.kind === 'succeeded' &&
      prepare.every(step => step.key === 'code_graph' || reached(step))))

/**
 * The whole phase over its five steps. Any failure of any close marks it, however many leads went well. It succeeds only
 * when the latest close left a record of every step.
 */
export function rollUpPhase(
  chosen: { readonly state: PostLoopSpan | NotRecorded; readonly steps: readonly PostLoopRow[] },
  passes: readonly PostLoopPass[],
  {
    step: results,
    closeStepFailed,
  }: Pick<ReturnType<typeof buildPostLoopResults>, 'step' | 'closeStepFailed'>,
  isLive: boolean,
): PostLoopSpan | NotRecorded {
  const outcomes = [chosen, results].map(({ state }) =>
    state.kind === 'recorded' ? state.outcome : null,
  )
  const passSteps = passes.flatMap(({ disconnect, prepare }) => [...disconnect, ...prepare])
  const failure =
    closeStepFailed ||
    outcomes.includes('failed') ||
    passSteps.some(hasFailed) ||
    passes.some(({ review }) => review.kind === 'failed')
  const last = passes.at(-1)
  const complete =
    last !== undefined &&
    passIsComplete(last) &&
    outcomes.every(outcome => outcome === 'succeeded') &&
    [chosen, results].every(({ steps }) => steps.at(-1)?.attemptId === last.attemptId)
  return spanOver(
    [
      ...[...chosen.steps, ...results.steps].map(row => ({
        ...{ startedAt: row.startedAt, durationMs: row.state.durationMs },
      })),
      ...passSteps,
      ...passes.flatMap(({ leads }) => leads),
    ],
    failure ? 'failed' : isLive ? 'running' : complete ? 'succeeded' : 'partially_recorded',
  )
}
type PostLoopRow = Pick<PostLoopResultRow, 'attemptId' | 'startedAt'> & {
  readonly state: { readonly durationMs: number }
}
