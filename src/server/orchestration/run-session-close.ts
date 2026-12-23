/**
 * The ONE close path of the shared `RunSession` (`run-session.ts`), for BOTH turn sources: world state, persona clones,
 * refreshers, worker row, live claim, origin coverage, threat model, sweep coverage, seeded steps and run status, plus
 * the `seam.breaker.observed` / `seam.frontier.persisted` / `seam.session.closed` counters. `closeUnsettledRun` is
 * `Execution`'s backstop for a session that ended without settling its run row.
 */
import { type LiveRunGraph, type LiveRunSessionClose } from '../engine/live-adapters.ts'
import {
  persistV9ThreatModel,
  recordV9OriginCoverage,
  settleV9SeededSteps,
} from '../engine/live-seam-helpers.ts'
import { releaseV9RunWorldState } from '../engine/run-world-state.ts'
import type { RunCoverageSummary } from '../../domain.ts'
import { FrontierStore } from '../storage/repos/frontier-store.ts'
import { collectRunCoverageSummary } from './run-coverage-summary.ts'
import type { RunSession } from './run-session.ts'
import {
  disposePostWorkerAdjudicator,
  type PostWorkerAdjudicator,
} from '../core/ports/post-worker-adjudicator.ts'
import { settleRunSessionLeads } from './run-session-leads.ts'
import { sessionOwnsRun, supersededRevisionDetail } from './run-revision-ownership.ts'
import { isSqliteBusyError } from '../core/result/stage-result.ts'
import {
  pinRepoIntake,
  releaseRepoIntake,
  type RepoIntakePin,
} from '../verify/policy-corroboration/intake-pin.ts'
import { assertNever } from '../../shared/run-status.ts'
import { reviewEvent } from './pinned-repo-reviewer.ts'
import type { Tier2LeadDispositionMap } from './post-loop-review-types.ts'
import {
  planTier2JudgedPass,
  startLiveTier2JudgedPass,
  type Tier2JudgedPlan,
  type Tier2JudgedSession,
} from './run-session-judged.ts'
import {
  hasTier3Candidates,
  startLiveTier3SourceEvidencePass,
  TIER3_SOURCE_EVIDENCE_EVENT,
  type Tier3SourceEvidenceSession,
} from './run-session-source-evidence.ts'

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
  | 'settle_review_leads'
  | 'settle_run_status'
  | 'read_run_ownership'
  | 'start_post_loop_review'
  | 'dispose_post_worker_adjudicator'
  | 'settle_post_loop_review'
  | 'session_closed_event'
  | 'close_unsettled_run'

/**
 * Structured failure class of a close step: a SQLite lock (`SQLITE_BUSY` / `SQLITE_LOCKED`) on the run store, or any
 * other throw. `code` names node:sqlite's primary result code (`errcode`), else the error's own string `code`, else
 * `null`.
 */
type CloseStepFailureClass =
  | { readonly kind: 'sqlite_lock'; readonly code: string }
  | { readonly kind: 'exception'; readonly code: string | null }

function sqliteResultCodeName(errcode: number): string {
  switch (errcode & 0xff) {
    case 5:
      return 'SQLITE_BUSY'
    case 6:
      return 'SQLITE_LOCKED'
    default:
      return `SQLITE_ERRCODE_${errcode}`
  }
}

function classifyCloseStepFailure(err: unknown): CloseStepFailureClass {
  const rec =
    err !== null && typeof err === 'object' ? (err as { code?: unknown; errcode?: unknown }) : {}
  const code =
    typeof rec.errcode === 'number'
      ? sqliteResultCodeName(rec.errcode)
      : typeof rec.code === 'string'
        ? rec.code
        : null
  return isSqliteBusyError(err)
    ? { kind: 'sqlite_lock', code: code ?? 'SQLITE_BUSY' }
    : { kind: 'exception', code }
}

/** One `KOVO_SESSION_CLOSE` process warning carrying the secret-free step / run / error-code detail as JSON. */
function emitCloseStepWarning(
  runId: string,
  step: CloseStep,
  errorName: string,
  failure: CloseStepFailureClass,
  sink: string,
): void {
  process.emitWarning(
    `Run session close step ${step} failed (${errorName}, ${failure.kind}${failure.code ? ` ${failure.code}` : ''}); ${sink}.`,
    {
      code: 'KOVO_SESSION_CLOSE',
      detail: JSON.stringify({
        runId,
        step,
        errorName,
        failureKind: failure.kind,
        errorCode: failure.code,
        sink,
      }),
    },
  )
}

/**
 * Report a failed close step as a secret-free `seam.close.step_failed` run event. A SQLite lock fails fast: the run
 * store that just refused the step is locked, so re-entering it for the event would stall another busy-timeout per
 * step; the failure surfaces as one `process.emitWarning` (code `KOVO_SESSION_CLOSE`) instead and close continues.
 * When the event write itself throws (closed or locked store), the same structured warning is emitted.
 */
function reportCloseStepFailure(
  storage: LiveRunGraph['storage'],
  runId: string,
  assignmentId: string | null,
  step: CloseStep,
  err: unknown,
): void {
  const errorName = err instanceof Error ? err.name : typeof err
  const failure = classifyCloseStepFailure(err)
  switch (failure.kind) {
    case 'sqlite_lock':
      emitCloseStepWarning(runId, step, errorName, failure, 'run event sink skipped (store locked)')
      return
    case 'exception':
      try {
        storage.event(runId, 'seam.close.step_failed', `Run session close step ${step} failed.`, {
          ...(assignmentId !== null ? { assignmentId } : {}),
          step,
          errorName,
          ...(failure.code !== null ? { errorCode: failure.code } : {}),
        })
      } catch (eventErr) {
        const sink = classifyCloseStepFailure(eventErr)
        const sinkError = eventErr instanceof Error ? eventErr.name : typeof eventErr
        emitCloseStepWarning(
          runId,
          step,
          errorName,
          failure,
          `run event sink unavailable (${sinkError}, ${sink.kind}${sink.code ? ` ${sink.code}` : ''})`,
        )
      }
      return
    default:
      assertNever(failure)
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

export type PostLoopReviewSession = Tier2JudgedSession & Tier3SourceEvidenceSession

/** The two review passes over one pinned intake (`startLivePostLoopReview` binds the live ones). */
export interface PostLoopReviewPasses {
  readonly judged: (
    session: PostLoopReviewSession,
    plan: Tier2JudgedPlan,
    intake: RepoIntakePin,
  ) => Promise<Tier2LeadDispositionMap>
  readonly sourceEvidence: (
    session: PostLoopReviewSession,
    dispositions: Tier2LeadDispositionMap,
    intake: RepoIntakePin,
  ) => Promise<void>
}

/** `hasTier3Candidates`, with a store fault recorded as the Tier 3 failure it is (Tier 2 still runs). */
function tier3Wanted(session: PostLoopReviewSession): boolean {
  if (session.repoDir === null) return false
  try {
    return hasTier3Candidates(session)
  } catch (err) {
    reviewEvent(session, TIER3_SOURCE_EVIDENCE_EVENT.failed, 'Tier 3 intake could not be read.', {
      errorName: err instanceof Error ? err.name : typeof err,
      ciExitPolicy: 0,
    })
    return false
  }
}

/**
 * Phase 2: when either review tier has a lead, pin the repo intake ONCE (lazily, off the event loop, under the run's own
 * signal and neither tier's wall), run Tier 2 then Tier 3 over it, each on its own wall, and delete the sealed store only
 * once both settled. Tier 3 runs second because it reviews exactly what Tier 2 left without a model verdict. `null`:
 * nothing to review (any Tier 2 skip is already recorded).
 */
export function startPostLoopReview(
  session: PostLoopReviewSession,
  passes: PostLoopReviewPasses,
): Promise<void> | null {
  const plan = planTier2JudgedPass(session)
  const { repoDir } = session
  if (repoDir === null || (plan === null && !tier3Wanted(session))) return null
  return (async () => {
    const intake = await pinRepoIntake(
      repoDir,
      session.intakeSnapshotParent,
      session.graph.signal,
    )
    try {
      const dispositions: Tier2LeadDispositionMap =
        plan === null ? new Map() : await passes.judged(session, plan, intake)
      await passes.sourceEvidence(session, dispositions, intake)
    } finally {
      releaseRepoIntake(intake)
    }
  })()
}

/** Phase 2 as the run session starts it: both live passes over the scan's post-worker adjudicator. */
export const startLivePostLoopReview = (
  session: PostLoopReviewSession,
  adjudicator: PostWorkerAdjudicator,
): Promise<void> | null =>
  startPostLoopReview(session, {
    judged: (s, plan, intake) => startLiveTier2JudgedPass(s, plan, intake, adjudicator),
    sourceEvidence: (s, dispositions, intake) =>
      startLiveTier3SourceEvidencePass(s, dispositions, intake, adjudicator),
  })

/**
 * ONE finalizer for both turn sources, in three phases:
 *   1. settle   sealed run facts (origin coverage, breaker counters, frontier, threat model, sweep, seeded steps, the
 *               review leads) — nothing is torn down yet;
 *   2. review   Tier 2 Judged then Tier 3 Source-Evidenced (`startPostLoopReview`), only when THIS session still owns a
 *               run it is about to settle; both run while clones / refreshers / the live claim are still live, each
 *               bounded by its own registered wall; faults are `policy.<tier>.failed` events, and a fault of the
 *               coordinator itself is the failed `settle_post_loop_review` step;
 *   3. teardown the post-worker adjudicator (the read-only live broker, released once both passes settled), world
 *               state, clones, refreshers, worker row, live claim, run status + report, `seam.session.closed`.
 * Returns `null` when the close finished synchronously, else the promise the session's `dispose` awaits before it
 * drains the run scope. `startReview` is the session's Phase 2 starter (`startLivePostLoopReview` in production).
 */
export function closeRunSession(
  session: RunSession,
  input: LiveRunSessionClose,
  disposeClones: () => void,
  releaseLiveClaim: (() => void) | null,
  startReview: (session: RunSession, adjudicator: PostWorkerAdjudicator) => Promise<void> | null,
): Promise<void> | null {
  const { graph, run, assignment, secrets } = session
  const { storage } = graph
  const { guard, failed } = closeStepGuard(storage, run.id, assignment.id)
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
  // A session that lost ownership (pause, revise, scope edit) never settles the successor's seeded steps.
  const settleSeeded =
    guard(
      'read_run_status',
      () => input.runStatus !== 'budget_paused' && sessionOwnsRun(run, storage.run(run.id)),
    ) ?? false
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
    guard('close_sweep', () =>
      session.coverage.closeSweep(session.approvedCandidateOrigins, [...sweep.exchanges], {
        completed: sweep.completed,
        terminationReason: sweep.terminationReason,
      }),
    )
  if (settleSeeded)
    guard('settle_seeded_steps', () =>
      settleV9SeededSteps(storage, run, assignment.id, threat?.assets ?? null),
    )
  // Tier 2: every worker settled; select + persist review leads from sealed facts BEFORE the report is written.
  guard('settle_review_leads', () =>
    settleRunSessionLeads(graph, run, session.confirmedOperations, session.routes.length),
  )
  // Phase 2 review: only a session that still owns the run it is about to settle; advisory, CI exit 0.
  const ownsSettlement =
    input.runStatus !== null &&
    (guard('read_run_ownership', () => sessionOwnsRun(run, storage.run(run.id))) ?? false)
  const review = ownsSettlement
    ? (guard('start_post_loop_review', () => startReview(session, input.adjudicator)) ?? null)
    : null
  // The read-only live broker outlives `engine.run` only for Phase 2: released once both passes settled, before teardown.
  const releaseAdjudicator = (): void => {
    guard('dispose_post_worker_adjudicator', () => disposePostWorkerAdjudicator(input.adjudicator))
  }
  const teardown = (): void => {
    releaseV9RunWorldState(run.id, session.wireCatalog)
    guard('dispose_clones', disposeClones)
    // Refreshers are run-keyed and lane-owned (`runAuthStarted`): only the owning session may stop them. A superseded
    // session unwinding late would tear down its successor's refreshers while the lane's key says they are live; the
    // wake reconcile / actor disposal stop a paused or stopped run's refreshers with consistent bookkeeping. A read
    // fault fails closed (refreshers retained, step reported).
    guard('stop_refreshers', () => {
      if (sessionOwnsRun(run, storage.run(run.id)))
        graph.personaAuth.stopRunRefreshers(run.id, 'run')
    })
    guard('settle_worker', () => settleWorkerRow(storage, assignment.id, input))
    if (releaseLiveClaim) guard('release_live_claim', releaseLiveClaim)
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
  if (review === null) {
    releaseAdjudicator()
    teardown()
    return null
  }
  const settled = review.catch((err: unknown) => {
    guard('settle_post_loop_review', () => {
      throw err
    })
  })
  return settled.finally(releaseAdjudicator).then(teardown)
}

/** Settle the session's worker row (a terminal row only gains its turn count). */
function settleWorkerRow(
  storage: LiveRunGraph['storage'],
  assignmentId: string,
  input: LiveRunSessionClose,
): void {
  const existing = storage.worker(assignmentId)
  const terminal =
    existing !== undefined &&
    (existing.status === 'complete' ||
      existing.status === 'failed' ||
      existing.status === 'canceled')
  const turns = input.turnsUsed > 0 ? { turnsUsed: input.turnsUsed } : {}
  if (!terminal)
    storage.updateWorker(assignmentId, {
      status: input.workerStatus,
      lease: null,
      leaseExpiresAt: null,
      ...turns,
      outcome: input.workerOutcome,
    })
  else if (input.turnsUsed > 0) storage.updateWorker(assignmentId, turns)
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
 * Settle the run row and write its report; `true` only when a report was written. Only the session that still owns the
 * run (`sessionOwnsRun`: `running` at the session's opening `sessionEpoch`) may settle it. A session that lost ownership
 * while the run is `running` again (pause -> resume while it unwound, operator revise, scope edit) was superseded: the
 * successor task owns the run, so this settles nothing and records a structured `run.session.superseded` event.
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
    if (!sessionOwnsRun(session.run, fresh)) {
      // A non-running run (paused, stopped, settled) has nothing for this session to settle and no successor yet.
      if (fresh.status === 'running')
        storage.event(
          runId,
          'run.session.superseded',
          'Superseded run session closed without settling the run; the successor task owns it.',
          {
            assignmentId: session.assignment.id,
            requestedStatus: status,
            pinnedSessionEpoch: session.run.sessionEpoch,
            runSessionEpoch: fresh.sessionEpoch,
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
