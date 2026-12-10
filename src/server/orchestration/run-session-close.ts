/**
 * The ONE close path of the shared `RunSession` (`run-session.ts`), for BOTH turn sources: world state, persona clones,
 * refreshers, worker row, live claim, origin coverage, threat model, sweep coverage, seeded steps and run status, plus
 * the `seam.breaker.observed` / `seam.frontier.persisted` / `seam.session.closed` counters. `closeUnsettledRun` is
 * `Execution`'s backstop for a session that ended without settling its run row.
 */
import { type LiveRunGraph, type LiveRunSessionClose } from '../engine/live-adapters.ts'
import type { AutorizeAnomalyDossier } from '../engine/autorize-dossier.ts'
import {
  persistV9ThreatModel,
  recordV9OriginCoverage,
  settleV9SeededSteps,
  V9_SWEEP_COVERAGE_CATEGORY,
  type V9CandidateOutcome,
  type V9CoverageLedger,
} from '../engine/live-seam-helpers.ts'
import { assertNever } from '../../shared/run-status.ts'
import { isKernelRefutation } from '../verify/leads/reject-lattice.ts'
import { releaseV9RunWorldState } from '../engine/run-world-state.ts'
import type { RunCoverageSummary } from '../../domain.ts'
import { FrontierStore } from '../storage/repos/frontier-store.ts'
import { collectRunCoverageSummary } from './run-coverage-summary.ts'
import type { RunSession } from './run-session.ts'
import { settleRunSessionLeads } from './run-session-leads.ts'
import { holdsRunRevisions, supersededRevisionDetail } from './run-revision-ownership.ts'

/** Every fallible close step, named so a failure is attributable in `seam.close.step_failed`. */
type CloseStep =
  | 'dispose_clones'
  | 'stop_refreshers'
  | 'settle_worker'
  | 'release_live_claim'
  | 'record_origin_coverage'
  | 'breaker_counters_event'
  | 'count_persisted_frontier'
  | 'read_run_status'
  | 'persist_threat_model'
  | 'close_sweep'
  | 'settle_seeded_steps'
  | 'settle_run_status'
  | 'session_closed_event'
  | 'close_unsettled_run'

/**
 * Report a failed close step as a secret-free `seam.close.step_failed` run event. When the store itself is closed the
 * failure surfaces as one `process.emitWarning` (code `KOVO_SESSION_CLOSE`) instead of vanishing.
 */
function reportCloseStepFailure(
  storage: LiveRunGraph['storage'],
  runId: string,
  assignmentId: string | null,
  step: CloseStep,
  err: unknown,
): void {
  const errorName = err instanceof Error ? err.name : typeof err
  try {
    storage.event(runId, 'seam.close.step_failed', `Run session close step ${step} failed.`, {
      ...(assignmentId !== null ? { assignmentId } : {}),
      step,
      errorName,
    })
  } catch (eventErr) {
    const sinkError = eventErr instanceof Error ? eventErr.name : typeof eventErr
    process.emitWarning(
      `Run session close step ${step} failed (${errorName}); run event sink unavailable (${sinkError}).`,
      { code: 'KOVO_SESSION_CLOSE' },
    )
  }
}

/** Run `fn` as close step `step`: a throw is reported + counted (`failed`) and yields `undefined`; close continues. */
type CloseStepGuard = <T>(step: CloseStep, fn: () => T) => T | undefined

function closeStepGuard(
  storage: LiveRunGraph['storage'],
  runId: string,
  assignmentId: string,
): { readonly guard: CloseStepGuard; readonly failed: readonly CloseStep[] } {
  const failed: CloseStep[] = []
  const guard: CloseStepGuard = (step, fn) => {
    try {
      return fn()
    } catch (err) {
      failed.push(step)
      reportCloseStepFailure(storage, runId, assignmentId, step, err)
      return undefined
    }
  }
  return { guard, failed }
}

/** ONE finalizer for both turn sources: world state, clones, refreshers, worker, claim, coverage, seeded steps, run status. */
export function closeRunSession(
  session: RunSession,
  input: LiveRunSessionClose,
  disposeClones: () => void,
  releaseLiveClaim: (() => void) | null,
): void {
  const { graph, run, assignment, secrets } = session
  const { storage } = graph
  const { guard, failed } = closeStepGuard(storage, run.id, assignment.id)
  releaseV9RunWorldState(run.id, session.wireCatalog)
  guard('dispose_clones', disposeClones)
  guard('stop_refreshers', () => graph.personaAuth.stopRunRefreshers(run.id))
  guard('settle_worker', () => {
    const existing = storage.worker(assignment.id)
    const terminal =
      existing !== undefined &&
      (existing.status === 'complete' ||
        existing.status === 'failed' ||
        existing.status === 'canceled')
    const turns = input.turnsUsed > 0 ? { turnsUsed: input.turnsUsed } : {}
    if (!terminal)
      storage.updateWorker(assignment.id, {
        status: input.workerStatus,
        lease: null,
        leaseExpiresAt: null,
        ...turns,
        outcome: input.workerOutcome,
      })
    else if (input.turnsUsed > 0) storage.updateWorker(assignment.id, turns)
  })
  if (releaseLiveClaim) guard('release_live_claim', releaseLiveClaim)
  guard('record_origin_coverage', () =>
    recordV9OriginCoverage(graph, run, assignment, graph.originBudgetBreaker, secrets),
  )
  graph.trace.count(
    'seam.breaker.observed',
    graph.originBudgetBreaker
      .originStats()
      .reduce((n, st) => n + st.responses + st.timeouts + st.throttled, 0),
  )
  // SE-11: tarpit-exempt slow completions, route-scoped 429 deferrals and half-open recoveries reach the run event log.
  guard('breaker_counters_event', () =>
    storage.event(run.id, 'broker.origin_breaker_counters', 'Per-run origin breaker counters.', {
      workerId: assignment.id,
      ...graph.originBudgetBreaker.counters(),
    }),
  )
  graph.trace.count(
    'seam.frontier.persisted',
    guard('count_persisted_frontier', () => countPersistedFrontier(graph)) ?? 0,
  )
  // A superseded session (revise / scope edit) never settles the successor's seeded steps (they carry the new goal).
  const settleSeeded =
    guard('read_run_status', () => {
      const fresh = storage.run(run.id)
      return (
        fresh.status === 'running' &&
        input.runStatus !== 'budget_paused' &&
        holdsRunRevisions(run, fresh)
      )
    }) ?? false
  const threat = input.threatModel
  if (threat)
    guard('persist_threat_model', () =>
      persistV9ThreatModel(
        storage,
        run,
        threat.assets,
        session.approvedCandidateOrigins,
        threat.confirmedOrigins,
      ),
    )
  const sweep = input.sweep
  if (sweep)
    guard('close_sweep', () => {
      noteSweepCandidateAttempts(session.coverage, session.autorizeDossiers)
      session.coverage.closeSweep(session.approvedCandidateOrigins, [...sweep.exchanges], {
        completed: sweep.completed,
        terminationReason: sweep.terminationReason,
      })
    })
  if (settleSeeded)
    guard('settle_seeded_steps', () =>
      settleV9SeededSteps(storage, run, assignment.id, threat?.assets ?? null),
    )
  // C19 W1 (C19-E2..E5): every worker settled; flush + admit + persist review leads BEFORE the report is written.
  settleRunSessionLeads(graph, run, session.reviewLeadEscrow)
  if (input.runStatus) {
    const runStatus = input.runStatus
    const coverageSummary = summarizeRunCoverage(session)
    const settled = guard('settle_run_status', () =>
      settleRunStatus(session, runStatus, input.partialReport, coverageSummary),
    )
    if (settled && coverageSummary) graph.trace.count('seam.coverage_summary.persisted')
  }
  graph.trace.count('seam.session.closed')
  guard('session_closed_event', () =>
    storage.event(
      run.id,
      'seam.session.closed',
      `Run session closed (${session.turnSource} turn source).`,
      {
        assignmentId: assignment.id,
        turnSource: session.turnSource,
        trace: graph.trace.snapshot(),
        stepsFailed: [...failed],
      },
    ),
  )
}

/** Kernel outcome of one shared pre-swarm candidate (an Autorize dossier) for the sweep coverage ledger. */
function dossierCandidateOutcome(
  d: Pick<AutorizeAnomalyDossier, 'status' | 'rejectedBy'>,
): V9CandidateOutcome {
  switch (d.status) {
    case 'confirmed':
      return 'confirmed'
    case 'rejected':
      // Only an explicitly classified kernel refutation settles the candidate (fail closed: a missing probe arm or an
      // adjudicator fault is a proof gap, never a clean verdict).
      return isKernelRefutation(d.rejectedBy ?? '') ? 'refuted' : 'unsettled'
    case 'unpremised_dossier':
      return 'not_attempted'
    default:
      return assertNever(d.status, 'autorize dossier status')
  }
}

/**
 * The `$0` confirm loop's candidates (BOTH turn sources run the shared pre-swarm stage that fills `autorizeDossiers`):
 * every dossier is one formed access-control candidate on its origin, so `closeSweep` only closes an origin clean when
 * >= 1 of them settled on a kernel verdict.
 */
function noteSweepCandidateAttempts(
  coverage: Pick<V9CoverageLedger, 'noteAttempt'>,
  dossiers: readonly AutorizeAnomalyDossier[],
): void {
  for (const d of dossiers)
    coverage.noteAttempt(d.origin, V9_SWEEP_COVERAGE_CATEGORY, dossierCandidateOutcome(d))
}

/** Durable frontier rows this run persisted on the run DB (`RunGraph.frontierStore`); a throw is a guarded close step. */
function countPersistedFrontier(graph: LiveRunGraph): number {
  const store = new FrontierStore(graph.frontierStore)
  try {
    return store.count()
  } finally {
    store.close()
  }
}

/**
 * C39-W0-E plain host coverage summary for the closing report (same for both turn sources). A failure is recorded as a
 * structured run event and the report is written without a summary — never a fabricated one.
 */
function summarizeRunCoverage(session: RunSession): RunCoverageSummary | null {
  try {
    return collectRunCoverageSummary(session)
  } catch (err) {
    const errorName = err instanceof Error ? err.name : typeof err
    try {
      session.graph.storage.event(
        session.run.id,
        'seam.coverage_summary.failed',
        'Run coverage summary could not be built; the report omits it.',
        { assignmentId: session.assignment.id, errorName },
      )
    } catch (eventErr) {
      process.emitWarning(
        `Run coverage summary failed (${errorName}); run event sink unavailable (${eventErr instanceof Error ? eventErr.name : typeof eventErr}).`,
        { code: 'KOVO_SESSION_CLOSE' },
      )
    }
    return null
  }
}

/**
 * Settle the run row and write its report; `true` only when a report was written. A session whose opening goal/scope
 * revisions no longer match the run row was superseded (operator revise or scope edit): the successor task owns the run,
 * so this settles nothing and records a structured `run.session.superseded` event instead.
 */
function settleRunStatus(
  session: RunSession,
  status: NonNullable<LiveRunSessionClose['runStatus']>,
  partialReport: boolean,
  coverageSummary: RunCoverageSummary | null,
): boolean {
  const { storage } = session.graph
  const runId = session.run.id
  const extras = { coverageSummary }
  return storage.transaction(() => {
    const fresh = storage.run(runId)
    if (fresh.status !== 'running') return false
    if (!holdsRunRevisions(session.run, fresh)) {
      storage.event(
        runId,
        'run.session.superseded',
        'Superseded run session closed without settling the run; the successor task owns it.',
        {
          assignmentId: session.assignment.id,
          requestedStatus: status,
          ...supersededRevisionDetail(session.run, fresh),
        },
      )
      return false
    }
    if (status !== 'complete') {
      storage.setStatus(fresh, status)
      storage.writeReport(storage.run(runId), true, extras)
      return true
    }
    storage.updateRun(runId, { phase: 'complete' })
    storage.setStatus(storage.run(runId), 'complete')
    storage.writeReport(storage.run(runId), partialReport, extras)
    return true
  })
}

/**
 * After a v9 task ends un-aborted, the run must have left `running` (the session close settles it). If it did not, close
 * it explicitly as `failed` so the tick loop never re-enters the engine for a run whose session already finished.
 */
export function closeUnsettledRun(
  storage: LiveRunGraph['storage'],
  runId: string,
  aborted: boolean,
): void {
  if (aborted) return
  try {
    storage.transaction(() => {
      const current = storage.run(runId)
      if (current.status !== 'running' || current.phase !== 'investigation') return
      storage.event(
        runId,
        'v9.option7.unsettled',
        'Option 7 v9 engine ended without closing the run; failing it instead of re-entering the engine.',
        { phase: current.phase },
      )
      storage.setStatus(current, 'failed')
      storage.writeReport(storage.run(runId), true)
    })
  } catch (err) {
    reportCloseStepFailure(storage, runId, null, 'close_unsettled_run', err)
  }
}
