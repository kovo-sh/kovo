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

/** ONE finalizer for both turn sources: world state, clones, refreshers, worker, claim, coverage, seeded steps, run status. */
export function closeRunSession(
  session: RunSession,
  input: LiveRunSessionClose,
  disposeClones: () => void,
  releaseLiveClaim: (() => void) | null,
): void {
  const { graph, run, assignment, secrets } = session
  const { storage } = graph
  releaseV9RunWorldState(run.id, session.wireCatalog)
  try {
    disposeClones()
  } catch {
    /* ignore */
  }
  try {
    graph.personaAuth.stopRunRefreshers(run.id)
  } catch {
    /* ignore */
  }
  try {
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
  } catch {
    /* ignore */
  }
  try {
    releaseLiveClaim?.()
  } catch {
    /* ignore */
  }
  try {
    recordV9OriginCoverage(graph, run, assignment, graph.originBudgetBreaker, secrets)
  } catch {
    /* ignore if closed */
  }
  graph.trace.count(
    'seam.breaker.observed',
    graph.originBudgetBreaker
      .originStats()
      .reduce((n, st) => n + st.responses + st.timeouts + st.throttled, 0),
  )
  // SE-11: tarpit-exempt slow completions, route-scoped 429 deferrals and half-open recoveries reach the run event log.
  try {
    storage.event(run.id, 'broker.origin_breaker_counters', 'Per-run origin breaker counters.', {
      workerId: assignment.id,
      ...graph.originBudgetBreaker.counters(),
    })
  } catch {
    /* ignore if closed */
  }
  graph.trace.count('seam.frontier.persisted', countPersistedFrontier(graph))
  let settleSeeded = false
  try {
    settleSeeded = storage.run(run.id).status === 'running' && input.runStatus !== 'budget_paused'
  } catch {
    /* ignore */
  }
  const threat = input.threatModel
  try {
    if (threat)
      persistV9ThreatModel(
        storage,
        run,
        threat.assets,
        session.approvedCandidateOrigins,
        threat.confirmedOrigins,
      )
  } catch {
    /* advisory */
  }
  const sweep = input.sweep
  try {
    if (sweep) {
      noteSweepCandidateAttempts(session.coverage, session.autorizeDossiers)
      session.coverage.closeSweep(session.approvedCandidateOrigins, [...sweep.exchanges], {
        completed: sweep.completed,
        terminationReason: sweep.terminationReason,
      })
    }
  } catch {
    /* advisory */
  }
  try {
    if (settleSeeded) settleV9SeededSteps(storage, run, assignment.id, threat?.assets ?? null)
  } catch {
    /* advisory */
  }
  // C19 W1 (C19-E2..E5): every worker settled; flush + admit + persist review leads BEFORE the report is written.
  settleRunSessionLeads(graph, run, session.reviewLeadEscrow)
  if (input.runStatus) {
    const coverageSummary = summarizeRunCoverage(session)
    if (
      settleRunStatus(session, input.runStatus, input.partialReport, coverageSummary) &&
      coverageSummary
    )
      graph.trace.count('seam.coverage_summary.persisted')
  }
  graph.trace.count('seam.session.closed')
  try {
    storage.event(
      run.id,
      'seam.session.closed',
      `Run session closed (${session.turnSource} turn source).`,
      {
        assignmentId: assignment.id,
        turnSource: session.turnSource,
        trace: graph.trace.snapshot(),
      },
    )
  } catch {
    /* ignore if closed */
  }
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

/** Durable frontier rows this run persisted on the run DB (`RunGraph.frontierStore`); advisory, 0 when unreadable. */
function countPersistedFrontier(graph: LiveRunGraph): number {
  let store: FrontierStore | null = null
  try {
    store = new FrontierStore(graph.frontierStore)
    return store.count()
  } catch {
    return 0
  } finally {
    store?.close()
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
    try {
      session.graph.storage.event(
        session.run.id,
        'seam.coverage_summary.failed',
        'Run coverage summary could not be built; the report omits it.',
        {
          assignmentId: session.assignment.id,
          errorName: err instanceof Error ? err.name : typeof err,
        },
      )
    } catch {
      /* ignore if closed */
    }
    return null
  }
}

/** Settle the run row and write its report; `true` only when a report was written. */
function settleRunStatus(
  session: RunSession,
  status: NonNullable<LiveRunSessionClose['runStatus']>,
  partialReport: boolean,
  coverageSummary: RunCoverageSummary | null,
): boolean {
  const { storage } = session.graph
  const runId = session.run.id
  const extras = { coverageSummary }
  try {
    return storage.transaction(() => {
      const fresh = storage.run(runId)
      if (fresh.status !== 'running') return false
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
  } catch {
    /* ignore if closed */
    return false
  }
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
  } catch {
    /* store closed */
  }
}
