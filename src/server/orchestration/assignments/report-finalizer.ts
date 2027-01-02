/**
 * The one path that finalizes a verified run's report (`layer: orchestration`).
 *
 * A run with no pending out-of-band subscription is finalized synchronously. One with pending subscriptions first waits
 * a bounded grace for late callbacks, holding an `OobDrainCoordinator` lease so a stop or delete cancels the wait; a wait
 * that ends with subscriptions still pending, or that hit a relay / storage fault, writes a PARTIAL report naming the gap.
 */
import { eq } from 'drizzle-orm'
import { pollUntil, SYSTEM_POLL_CLOCK, type PollClock } from '../../core/async/poll-until.ts'
import { isDeletedRunRaceError, type OobDrainCoordinator } from '../../core/ports/oob-drain.ts'
import { isSqliteBusyError } from '../../core/result/stage-result.ts'
import { hiddenText, type HiddenText } from '../../core/redact/hidden-text.ts'
import { reports } from '../../storage/schema.ts'
import type { Assignment, Run, Store } from '../../store.ts'

/** Bounded grace the report waits for late async callbacks (a background worker can call back 15-30 s later). */
const OOB_DRAIN_GRACE_MS = 45_000
/** How often the drain promotes pending subscriptions while it waits. */
const OOB_DRAIN_POLL_MS = 1_000

export interface OobDrainRelay {
  promoteLate(options: { runId: string; now: number }): unknown[]
  pending(runId?: string): unknown[]
}

export interface OobDrainError {
  phase: 'preflight_pending' | 'promote_late' | 'pending_check' | 'drain'
  message: string
  code?: string
  at: number
}

/**
 * DA2-L08 P0-2: how the bounded drain ended. `timed_out` means subscriptions were still pending when the
 * grace window closed, so the final report must carry an explicit coverage gap instead of reading complete.
 */
export type OobDrainOutcome =
  | { kind: 'drained' }
  | { kind: 'timed_out'; remainingSubscriptions: number }

export type OobDrainResult = OobDrainMetrics & OobDrainOutcome

/** Classify a drain by the pending subscriptions left when it stopped. */
export function oobDrainOutcome(remaining: number): OobDrainOutcome {
  return remaining > 0
    ? { kind: 'timed_out', remainingSubscriptions: remaining }
    : { kind: 'drained' }
}

/** Explicit report coverage gap for a drain that stopped with subscriptions still pending. */
export function buildOobDrainTimeoutGap(
  result: OobDrainMetrics & { remainingSubscriptions: number },
): string {
  const n = result.remainingSubscriptions
  const subs = `${n} subscription${n === 1 ? '' : 's'}`
  return (
    `OOB callback drain stopped after ${result.oobDrainMs} ms with ${subs} still pending; ` +
    'async OOB callbacks arriving after finalization are not covered by this report.'
  )
}

export interface OobDrainMetrics {
  oobDrainMs: number
  promotedLate: number
  remaining: number
  /** The first relay/SQLite error of each phase observed during the drain (omitted when healthy). */
  errors?: OobDrainError[]
  /** True when relay/SQLite failures prevented verifying or promoting pending OOB callbacks. */
  degraded?: boolean
  /** Explicit report coverage gap line when `degraded` is true. */
  coverageGap?: string
}

export interface OobDrainOptions {
  graceMs?: number
  pollMs?: number
  /** Injected clock (fake-clock tests); defaults to the system clock. */
  clock?: PollClock
}

function formatDrainError(
  phase: OobDrainError['phase'],
  error: unknown,
  at: number,
): OobDrainError {
  const err =
    error && typeof error === 'object' ? (error as { message?: unknown; code?: unknown }) : null
  const rawMessage =
    typeof err?.message === 'string' && err.message.trim()
      ? err.message.trim()
      : typeof error === 'string' && error.trim()
        ? error.trim()
        : String(error)
  const code = typeof err?.code === 'string' && err.code.trim() ? err.code.trim() : undefined
  return {
    phase,
    message: rawMessage.slice(0, 300),
    ...(code ? { code } : {}),
    at,
  }
}

/** Build an explicit report coverage gap line for relay/SQLite errors during pre-report OOB drain. */
export function buildOobDrainCoverageGap(errors: readonly OobDrainError[]): string {
  const phases = [...new Set(errors.map(e => e.phase))].join(', ') || 'drain'
  const first = errors[0]
  const codeSuffix = first?.code ? ` [${first.code}]` : ''
  const detail = first?.message ? `: ${first.message}` : ''
  const count = `${errors.length} relay/storage error${errors.length === 1 ? '' : 's'}`
  return (
    `OOB callback drain degraded (${count} during ${phases}${codeSuffix})${detail}; ` +
    'late async OOB callbacks could not be verified before finalizing.'
  )
}

/** What the last relay read found. `promoteOk` is independent of the count: a failed promotion can still be counted. */
type RelayRead =
  | { readonly kind: 'counted'; readonly remaining: number; readonly promoteOk: boolean }
  /** The pending check failed: `remaining` is the count of the last read that worked, 0 when none did. */
  | { readonly kind: 'unreadable'; readonly remaining: number }

/** Promote late callbacks within a bounded grace window (cut short by `signal`) and report the drained metrics. */
export async function drainPendingOob(
  relay: OobDrainRelay,
  runId: string,
  signal: AbortSignal,
  options: OobDrainOptions = {},
): Promise<OobDrainResult> {
  const clock = options.clock ?? SYSTEM_POLL_CLOCK
  const started = clock.now()
  const errors = new Map<OobDrainError['phase'], OobDrainError>()
  let promotedLate = 0
  let last: RelayRead = { kind: 'counted', remaining: 0, promoteOk: true }
  /** Runs one relay call: a deleted run rethrows, any other fault is recorded (first per phase). */
  const attempt = (phase: OobDrainError['phase'], call: () => void): boolean => {
    try {
      call()
      return true
    } catch (error) {
      if (isDeletedRunRaceError(error)) throw error
      if (!errors.has(phase)) {
        errors.set(phase, formatDrainError(phase, error, clock.now()))
        console.error('[kovo] OOB drain', phase, 'failed for run', runId, error)
      }
      return false
    }
  }
  const { value: final } = await pollUntil<RelayRead>({
    read: () => {
      const promoteOk = attempt('promote_late', () => {
        promotedLate += relay.promoteLate({ runId, now: clock.now() }).length
      })
      const counted = attempt('pending_check', () => {
        last = { kind: 'counted', remaining: relay.pending(runId).length, promoteOk }
      })
      if (!counted) last = { kind: 'unreadable', remaining: last.remaining }
      return last
    },
    // An unreadable relay ends the wait: more polling cannot tell what is still pending.
    done: read => read.kind === 'unreadable' || read.remaining === 0,
    intervalMs: options.pollMs ?? OOB_DRAIN_POLL_MS,
    deadlineMs: started + (options.graceMs ?? OOB_DRAIN_GRACE_MS),
    signal,
    clock,
  })
  const metrics = {
    ...oobDrainOutcome(final.remaining),
    oobDrainMs: Math.max(0, clock.now() - started),
    promotedLate,
    remaining: final.remaining,
  }
  if (errors.size === 0) return metrics
  const recorded = [...errors.values()]
  const degraded = final.kind === 'unreadable' || !final.promoteOk || final.remaining > 0
  return {
    ...metrics,
    errors: recorded,
    ...(degraded ? { degraded, coverageGap: buildOobDrainCoverageGap(recorded) } : {}),
  }
}

/** A drain that could not run at all: `remaining` subscriptions unverified, recorded as an explicit coverage gap. */
function failedDrain(
  phase: OobDrainError['phase'],
  error: unknown,
  remaining: number,
): OobDrainResult {
  const errors = [formatDrainError(phase, error, Date.now())]
  return {
    ...oobDrainOutcome(remaining),
    ...{ oobDrainMs: 0, promotedLate: 0, remaining, errors },
    ...{ degraded: true, coverageGap: buildOobDrainCoverageGap(errors) },
  }
}

/** Minimal store surface needed to finalize a verification report. */
export interface FinalizeStore {
  run(id: string): Run
  transaction<T>(fn: () => T, options?: { behavior?: string }): T
  setStatus(run: Run, status: Run['status']): void
  writeReport(run: Run, partial: boolean): string
  message(runId: string, threadId: string, role: 'kovo', content: HiddenText): unknown
  /** Required: failed verification workers must always surface as partial-report gaps. */
  workerList(runId: string): Assignment[]
  db: Store['db']
}

export interface FinalizeHost {
  storage: FinalizeStore
  relay: OobDrainRelay
  /** Which runs are waiting on the bounded drain (single-flight), and how a stop / delete cancels one. */
  coordinator: OobDrainCoordinator
  /** Last drain outcome per run, surfaced in report meta. */
  lastDrain: Map<string, OobDrainResult>
  drain: (runId: string, signal: AbortSignal) => Promise<OobDrainResult>
  /** Structured task spawner (`RunActor.spawn`): `started: false` when the run's actor takes no new work. */
  spawn: (
    label: string,
    fn: (signal: AbortSignal) => Promise<void>,
  ) => { readonly started: boolean }
  /** Fired after a committed final report (sync or async). */
  onFinalized: (runId: string) => void
}

/** Build explicit report gap lines for failed verification workers in the current goal revision (`H-27`). */
export function collectVerificationFailureGaps(
  workers: readonly Assignment[],
  goalRevision: number,
): string[] {
  const gaps: string[] = []
  for (const w of workers) {
    if (w.phase !== 'verification' || w.goalRevision !== goalRevision || w.status !== 'failed')
      continue
    const attempts = w.attempt > 0 ? ` after ${w.attempt} attempt${w.attempt === 1 ? '' : 's'}` : ''
    const detail = (w.outcome ?? '').trim() || 'verification worker failed before completion'
    gaps.push(`Verification worker failed${attempts} (${w.title}): ${detail}`)
  }
  return gaps
}

/**
 * Single-flight finalize: drain pending async OOB subscriptions first when any exist, then write
 * the complete report exactly once. Never waits when nothing is pending.
 */
export function scheduleFinalReport(host: FinalizeHost, run: Run): void {
  if (host.coordinator.isFinalizing(run.id)) return
  let pending: number
  try {
    pending = host.relay.pending(run.id).length
  } catch (error) {
    if (isDeletedRunRaceError(error)) {
      host.lastDrain.delete(run.id)
      return
    }
    reportFinalizeError(run, error)
    host.lastDrain.set(run.id, failedDrain('preflight_pending', error, 0))
    settleFinalReport(host, run)
    return
  }
  if (pending === 0) {
    settleFinalReport(host, run)
    return
  }
  const lease = host.coordinator.begin(run.id)
  const task = host.spawn('oob-final-report', async taskSignal => {
    using _held = lease
    const signal = AbortSignal.any([taskSignal, lease.signal])
    try {
      host.lastDrain.set(run.id, await host.drain(run.id, signal))
    } catch (error) {
      if (isDeletedRunRaceError(error)) {
        host.lastDrain.delete(run.id)
        return
      }
      // Surface unexpected drain failures as an explicit coverage gap rather than silently finalizing clean.
      host.lastDrain.set(run.id, failedDrain('drain', error, pending))
      reportFinalizeError(run, error)
    }
    if (!signal.aborted) settleFinalReport(host, run)
  })
  if (!task.started) lease[Symbol.dispose]()
}

/**
 * The one settle path for every finalize branch (nothing pending, preflight failure, async drain). A committed report
 * fires `onFinalized`. A commit failure (rolled back) is surfaced and never escapes into the caller (on the sync
 * branches that caller is the wake loop's timer). A transient lock (`SQLITE_BUSY`/`SQLITE_LOCKED`) leaves the run in
 * verification so the next wake retries the finalize; any other non-deleted-run failure records the run `failed`.
 */
function settleFinalReport(host: FinalizeHost, run: Run): void {
  let committed = false
  try {
    commitFinalReport(host, run)
    committed = true
    host.onFinalized(run.id)
  } catch (error) {
    if (isDeletedRunRaceError(error)) {
      host.lastDrain.delete(run.id)
      return
    }
    reportFinalizeError(run, error)
    if (committed || isSqliteBusyError(error)) return
    recordFinalReportFailure(host, run)
  }
}

/** Settle a run whose final report could not be written as `failed`, with a coordinator message saying so. */
function recordFinalReportFailure(host: FinalizeHost, run: Run): void {
  try {
    host.storage.transaction(
      () => {
        const current = host.storage.run(run.id)
        if (current.status !== 'running' || current.phase !== 'verification') return
        host.storage.setStatus(current, 'failed')
        host.storage.message(
          current.id,
          current.coordinatorId,
          'kovo',
          hiddenText`Verification finished, but the final report could not be written. The run was marked failed.`,
        )
      },
      { behavior: 'immediate' },
    )
  } catch (error) {
    if (isDeletedRunRaceError(error)) {
      host.lastDrain.delete(run.id)
      return
    }
    // The run stays in verification; the next wake re-enters this settle path.
    reportFinalizeError(
      run,
      new Error(`Could not record final report failure for run ${run.id}.`, { cause: error }),
    )
  }
}

function reportFinalizeError(run: Run, error: unknown): void {
  console.error('[kovo] OOB report finalization failed for run', run.id, error)
}

export function commitFinalReport(host: FinalizeHost, run: Run): void {
  try {
    host.storage.transaction(
      () => {
        let current: Run
        try {
          current = host.storage.run(run.id)
        } catch (error) {
          if (isDeletedRunRaceError(error)) {
            host.lastDrain.delete(run.id)
            return
          }
          throw error
        }
        if (current.status !== 'running' || current.phase !== 'verification') return
        const failureGaps = collectVerificationFailureGaps(
          host.storage.workerList(current.id),
          current.goalRevision,
        )
        const drain = host.lastDrain.get(current.id)
        const drainGaps: string[] = []
        if (drain?.degraded) {
          drainGaps.push(
            drain.coverageGap ??
              buildOobDrainCoverageGap(
                drain.errors ?? [
                  {
                    phase: 'drain',
                    message: 'OOB relay drain reported degraded state',
                    at: Date.now(),
                  },
                ],
              ),
          )
        }
        if (drain?.kind === 'timed_out') drainGaps.push(buildOobDrainTimeoutGap(drain))
        const allGaps = [...failureGaps, ...drainGaps]
        const partial = allGaps.length > 0
        host.storage.setStatus(current, 'complete')
        const reportId = host.storage.writeReport(host.storage.run(current.id), partial)
        if (partial) {
          try {
            const row = host.storage.db.select().from(reports).where(eq(reports.id, reportId)).get()
            if (row && row.body) {
              const existing = Array.isArray(row.body.gaps) ? row.body.gaps : []
              const mergedGaps = [...existing]
              for (const line of allGaps) {
                if (!mergedGaps.includes(line)) mergedGaps.push(line)
              }
              host.storage.db
                .update(reports)
                .set({ body: { ...row.body, gaps: mergedGaps } })
                .where(eq(reports.id, reportId))
                .run()
            }
          } catch {
            /* best-effort gap merge */
          }
        }
        const drainNote =
          drain && drain.promotedLate > 0
            ? hiddenText` ${drain.promotedLate} late async callback(s) were promoted before finalizing.`
            : hiddenText``
        const degradedNote =
          drainGaps.length > 0
            ? hiddenText` OOB callback drain was degraded or stopped with pending callbacks; recorded an explicit coverage gap.`
            : hiddenText``
        const summary = partial
          ? failureGaps.length > 0
            ? hiddenText`Verification finished with ${failureGaps.length} failed verification ${
                failureGaps.length === 1 ? hiddenText`worker` : hiddenText`workers`
              }. A partial report is ready.${drainNote}${degradedNote}`
            : hiddenText`Verification finished with an OOB drain coverage gap. A partial report is ready.${drainNote}${degradedNote}`
          : hiddenText`Verification finished. The complete report is ready.${drainNote}`
        host.storage.message(current.id, current.coordinatorId, 'kovo', summary)
      },
      { behavior: 'immediate' },
    )
  } catch (error) {
    if (isDeletedRunRaceError(error)) {
      host.lastDrain.delete(run.id)
      return
    }
    throw error
  }
}
