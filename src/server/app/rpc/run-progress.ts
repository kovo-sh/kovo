/**
 * Where a run stands, for the dashboard, `kovo runs`, `kovo wait` and `kovo status`: the parts of a scan with the time each took and
 * the limit of the one at work. All of it is read from what the run recorded, on this server's clock; what was not recorded is null.
 */
import { and, asc, eq, gt, inArray, isNull, or, sql } from 'drizzle-orm'
import type { Phase, RunStatus } from '../../../domain.ts'
import { assertNever, isTerminalRunStatus } from '../../../shared/run-status.ts'
import type { SwarmStopReason } from '../../engine/coding-swarm/types.ts'
import { TIER2_JUDGED_EVENT } from '../../orchestration/run-session-judged.ts'
import * as tables from '../../storage/schema.ts'
import type { Store } from '../../store.ts'

/** In the order a scan goes through them. */
const PARTS = ['discovery', 'main', 'judging', 'report'] as const
type RunPart = (typeof PARTS)[number]

export type RunPartProgress =
  | { readonly kind: 'ahead' }
  /** `limitMs`: `tookMs` when the part ends at the latest. */
  | { readonly kind: 'at_work'; readonly tookMs: number | null; readonly limitMs: number | null }
  /** Begun and not finished, and nothing works on it: the run is paused, stopped or failed. */
  | { readonly kind: 'halted'; readonly tookMs: number | null }
  | { readonly kind: 'ended'; readonly tookMs: number | null }
  | { readonly kind: 'skipped' }

export interface RunProgress {
  readonly parts: Readonly<Record<RunPart, RunPartProgress>>
  /** The possible findings nobody has judged yet, while the judging goes on. */
  readonly toJudge: number | null
}

const EVENT_KINDS = [
  'discovery.consented',
  'discovery.complete',
  'discovery.subdomains_started',
  'discovery.subdomains_discovered',
  'scope.approved',
  'run.wall_clock_budget',
  'v9.option7.provider_stall_credit',
  'v9.option7.completed',
  'v9.option7.failed',
  'run.session.superseded',
  'run.paused',
  'run.budget_paused',
  'run.kill_switch_paused',
  'persona.auth_failed',
  'lab.address_refused',
  'run.resumed',
  'budget.raised',
  TIER2_JUDGED_EVENT.started,
  TIER2_JUDGED_EVENT.settled,
  TIER2_JUDGED_EVENT.failed,
  TIER2_JUDGED_EVENT.skipped,
  'report.partial',
  'report.complete',
] as const

interface ProgressEvent {
  readonly id: number
  readonly kind: (typeof EVENT_KINDS)[number]
  readonly detail: Readonly<Record<string, unknown>>
  readonly createdAt: number
}

/** The `stopReason` of an engine whose run was aborted under it: its main part did not end, whoever aborted it. */
const CUT_OFF: SwarmStopReason = 'upstream_aborted'

const numberOf = (value: unknown): number | null =>
  typeof value === 'number' && Number.isFinite(value) ? value : null

/** Reads the run's events in order: which part it is at, and how long each was at work. */
class PartClock {
  /** The part at work, since when. */
  at: { readonly part: RunPart; readonly since: number } | null = null
  /** The part the run is at, at work or not. */
  standing: RunPart = 'discovery'
  /** The time of each part that has begun; null: a pause of unknown length lies in it. */
  readonly took: Partial<Record<RunPart, number | null>> = {}
  mainFailed = false
  mainCutOff = false
  judgingSkipped = false
  reported = false
  mainLimitMs: number | null = null
  creditedMs = 0
  judging: {
    readonly eventId: number
    readonly leads: number | null
    readonly deadlineMs: number | null
  } | null = null

  private halt(now: number): void {
    if (this.at === null) return
    const { part, since } = this.at
    const before = this.took[part]
    if (typeof before === 'number') this.took[part] = before + Math.max(0, now - since)
    this.at = null
  }

  private begin(part: RunPart, now: number): void {
    this.halt(now)
    if (this.took[part] === undefined) this.took[part] = 0
    this.at = { part, since: now }
    this.standing = part
  }

  private beginMain(now: number): void {
    this.begin('main', now)
    this.mainFailed = false
    this.mainCutOff = false
    this.creditedMs = 0
    this.judging = null
  }

  private resume(now: number): void {
    if (this.took.main === undefined) return
    // Still at work by the record: nothing says when the pause began.
    if (this.at !== null) this.took[this.at.part] = null
    this.beginMain(now)
  }

  /** The session closed or paused before a review began: it is the main part that is not finished. */
  private stopHere(now: number): void {
    this.halt(now)
    if (this.standing === 'judging' && this.judging === null) this.standing = 'main'
  }

  read({ id, kind, detail, createdAt: now }: ProgressEvent): void {
    const at = this.at?.part
    switch (kind) {
      case 'discovery.consented':
      case 'discovery.subdomains_started':
        if (this.took.main === undefined) this.begin('discovery', now)
        return
      case 'discovery.complete':
      case 'discovery.subdomains_discovered':
        if (at !== 'discovery') return
        this.halt(now)
        this.standing = 'main'
        return
      case 'scope.approved':
        // A change of the scope during the main part goes on with it, and a paused run stays paused.
        if (at === 'judging' || at === 'discovery' || this.took.main === undefined)
          this.beginMain(now)
        return
      case 'run.session.superseded':
        if (at !== undefined || this.mainCutOff) this.beginMain(now)
        return
      case 'run.wall_clock_budget':
        this.mainLimitMs = numberOf(detail['maxDurationMs'])
        return
      case 'v9.option7.provider_stall_credit':
        this.creditedMs = numberOf(detail['totalCreditedMs']) ?? this.creditedMs
        return
      case 'v9.option7.completed':
      case 'v9.option7.failed':
        // A session that unwinds after a pause ends nothing.
        if (at !== 'main') return
        if (detail['stopReason'] === CUT_OFF) {
          this.mainCutOff = true
          return this.halt(now)
        }
        this.mainFailed = kind === 'v9.option7.failed'
        this.begin('judging', now)
        return
      case 'run.resumed':
        return this.resume(now)
      case 'budget.raised':
        if (detail['resumed'] === true) this.resume(now)
        return
      case TIER2_JUDGED_EVENT.started:
        if (at !== 'judging') return
        this.judging = {
          eventId: id,
          leads: numberOf(detail['leads']),
          deadlineMs: numberOf(detail['deadlineMs']),
        }
        return
      case TIER2_JUDGED_EVENT.settled:
      case TIER2_JUDGED_EVENT.failed:
      case TIER2_JUDGED_EVENT.skipped:
        if (at !== 'judging') return
        this.judgingSkipped = kind === TIER2_JUDGED_EVENT.skipped && this.judging === null
        this.begin('report', now)
        return
      case 'run.paused':
      case 'run.budget_paused':
      case 'run.kill_switch_paused':
      case 'persona.auth_failed':
      case 'lab.address_refused':
        return this.stopHere(now)
      case 'report.partial':
      case 'report.complete':
        this.reported = true
        return this.stopHere(now)
      default:
        return assertNever(kind, 'event of a run')
    }
  }
}

/** `sessionStartedAt`: when the session of the main part that is at work opened, from which its limit counts. */
function limitOf(clock: PartClock, sessionStartedAt: number | null): number | null {
  if (clock.at === null) return null
  const { part, since } = clock.at
  const before = clock.took[part] ?? null
  const endsBy =
    part === 'judging'
      ? (clock.judging?.deadlineMs ?? null)
      : part === 'main' && sessionStartedAt !== null && clock.mainLimitMs !== null
        ? sessionStartedAt + clock.mainLimitMs + clock.creditedMs
        : null
  return before === null || endsBy === null ? null : before + endsBy - since
}

function partProgress(
  clock: PartClock,
  part: RunPart,
  status: RunStatus,
  sessionStartedAt: number | null,
  now: number,
): RunPartProgress {
  const isOver = isTerminalRunStatus(status)
  const took = clock.took[part]
  const isAtWork = clock.at?.part === part
  // An end that was not recorded leaves the time of the part unknown.
  const tookMs =
    took === undefined || (isAtWork && status !== 'running' && status !== 'waiting') ? null : took
  if (part === 'judging' && clock.judgingSkipped && clock.standing === 'report')
    return { kind: 'skipped' }
  if (part === 'main' && clock.mainFailed && status === 'failed') return { kind: 'halted', tookMs }
  // Also for the runs an earlier version stored as `complete` when its server stopped.
  if (part === 'main' && clock.mainCutOff && isOver) return { kind: 'halted', tookMs }
  if (part === 'report' && isOver && clock.reported) return { kind: 'ended', tookMs }
  if (status === 'complete')
    return took === undefined ? { kind: 'skipped' } : { kind: 'ended', tookMs }
  const distance = PARTS.indexOf(part) - PARTS.indexOf(clock.standing)
  if (distance > 0 || (distance === 0 && took === undefined)) return { kind: 'ahead' }
  if (distance < 0) return took === undefined ? { kind: 'skipped' } : { kind: 'ended', tookMs }
  if (!isAtWork || (status !== 'running' && status !== 'waiting')) return { kind: 'halted', tookMs }
  const since = clock.at?.since ?? now
  const spent = tookMs === null ? null : tookMs + Math.max(0, now - since)
  return { kind: 'at_work', tookMs: spent, limitMs: limitOf(clock, sessionStartedAt) }
}

/** How many leads of the review that is at work have no verdict and no abstention yet. */
function toJudgeOf(db: Store, runId: string, clock: PartClock): number | null {
  if (clock.at?.part !== 'judging' || clock.judging === null || clock.judging.leads === null)
    return null
  const { events, policyCorroboratedAssessments: a, verificationLeads: l } = tables
  const standing = db.db
    .select({ leadId: a.leadId })
    .from(a)
    .innerJoin(l, and(eq(l.id, a.leadId), eq(l.runId, a.runId)))
    .where(and(eq(a.runId, runId), isNull(l.supersededByFindingId)))
  const row = db.db
    .select({ judged: sql<number>`count(DISTINCT json_extract(${events.detail}, '$.leadId'))` })
    .from(events)
    .where(
      and(
        eq(events.runId, runId),
        inArray(events.kind, [TIER2_JUDGED_EVENT.leadJudged, TIER2_JUDGED_EVENT.leadAbstained]),
        or(
          gt(events.id, clock.judging.eventId),
          // The scan stored this verdict before the judging began, and it stands.
          and(
            eq(events.kind, TIER2_JUDGED_EVENT.leadJudged),
            inArray(sql`json_extract(${events.detail}, '$.leadId')`, standing),
          ),
        ),
      ),
    )
    .get()
  return Math.max(0, clock.judging.leads - Number(row?.judged ?? 0))
}

/**
 * The progress of `run`, and the phase it is in: the stored one, except that a run whose main part is over is judged
 * (`verification`) before anything settles its row.
 */
export function readRunProgress(
  db: Store,
  run: { readonly id: string; readonly phase: Phase; readonly status: RunStatus },
  assignments: readonly { readonly phase: string; readonly createdAt: number }[],
  now = Date.now(),
): { readonly phase: Phase; readonly progress: RunProgress } {
  const { events } = tables
  const clock = new PartClock()
  const recorded = db.db
    .select({
      id: events.id,
      kind: events.kind,
      detail: events.detail,
      createdAt: events.createdAt,
    })
    .from(events)
    .where(and(eq(events.runId, run.id), inArray(events.kind, [...EVENT_KINDS])))
    .orderBy(asc(events.id))
    .all()
  // The query asks for these kinds only.
  for (const { kind, ...event } of recorded)
    clock.read({ ...event, kind: kind as ProgressEvent['kind'] })
  const { at } = clock
  // The session's own worker is the first one of the main part; the others are written at its close.
  const opened = assignments.flatMap(({ phase, createdAt }) =>
    phase === 'investigation' && at?.part === 'main' && createdAt >= at.since ? [createdAt] : [],
  )
  const sessionStartedAt = opened.length === 0 ? null : Math.min(...opened)
  const partOf = (part: RunPart) => partProgress(clock, part, run.status, sessionStartedAt, now)
  const isMainOver = at?.part === 'judging' || at?.part === 'report'
  const isJudged = run.status === 'running' && run.phase === 'investigation' && isMainOver
  return {
    phase: isJudged ? 'verification' : run.phase,
    progress: {
      parts: {
        ...{ discovery: partOf('discovery'), main: partOf('main') },
        ...{ judging: partOf('judging'), report: partOf('report') },
      },
      toJudge: run.status === 'running' ? toJudgeOf(db, run.id, clock) : null,
    },
  }
}
