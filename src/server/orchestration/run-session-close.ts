/**
 * The ONE close path of the shared `RunSession` (`run-session.ts`), for BOTH turn sources: world state, persona clones,
 * refreshers, forks, worker row, live claim, origin coverage, threat model, sweep coverage, seeded steps and run status, plus
 * the `seam.breaker.observed` / `seam.frontier.persisted` / `seam.session.closed` counters. `closeUnsettledRun` is
 * `Execution`'s backstop for a session that ended without settling its run row.
 */
import {
  brandPhase2AbortSignal,
  type Phase1AbortSignal,
  type Phase2AbortSignal,
} from '../core/lifecycle/phase-signals.ts'
import { type LiveRunGraph, type LiveRunSessionClose } from '../engine/live-adapters.ts'
import {
  persistV9ThreatModel,
  recordV9OriginCoverage,
  settleV9SeededSteps,
} from '../engine/live-seam-helpers.ts'
import { releaseV9RunWorldState } from '../engine/run-world-state.ts'
import { inSlices } from '../core/async/sliced-steps.ts'
import type { RunCoverageSummary } from '../../domain.ts'
import { savedReportCounts } from '../storage/repos/reviewed-leads.ts'
import { FrontierStore } from '../storage/repos/frontier-store.ts'
import { collectRunCoverageSummary } from './run-coverage-summary.ts'
import type { RunSession } from './run-session.ts'
import {
  createRunEvidenceHistory,
  heldRoutesOf,
  readRunEvidence,
  type RunEvidenceHistory,
} from './run-evidence.ts'
import { settleRunSessionLeads, type ReviewLeadSet } from './run-session-leads.ts'
import {
  sessionOwnsRun,
  stoppedAtSessionDeadline,
  supersededRevisionDetail,
} from './run-revision-ownership.ts'
import { isSqliteBusyError } from '../core/result/stage-result.ts'
import {
  pinRepoIntake,
  releaseRepoIntake,
  type RepoIntakePin,
} from '../verify/policy-corroboration/intake-pin.ts'
import { assertNever } from '../../shared/run-status.ts'
import {
  openLeadsToReview,
  skipJudged,
  type ReviewedRun,
  type Tier2JudgedPlan,
  type Tier2JudgedSession,
} from './run-session-judged.ts'
import { annotateTier1PolicyDisclaimers } from './tier1-policy-disclaimer-pass.ts'
import { planTier2JudgedPass } from './tier2-judged-plan.ts'
import { openReviewWall, reviewEvent, type ReviewWall } from './pinned-repo-reviewer.ts'
import { RunAbortError } from '../run-context.ts'
import { PostLoopStepAttempt } from '../observability/post-loop-timeline.ts'
import type { StatusSettlement, WriteReport } from '../observability/post-loop-results.ts'
import { isDisconnectStep, type PostLoopReviewRecorder } from '../observability/post-loop-review.ts'
import { reviewFailureOf } from './review-failure.ts'
import { redact } from '../redact.ts'
import { TIER2_JUDGED_DRAIN_HOLD_MS } from '../run-safety-budgets.ts'
import type { Run } from '../store.ts'

/** Every fallible close step, named so a failure is attributable in `seam.close.step_failed`. */
type CloseStep =
  | 'release_world_state'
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
  | 'settle_post_loop_review'
  | 'session_closed_event'
  | 'close_unsettled_run'
  | 'force_stored_answers'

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
  timeline: Pick<PostLoopReviewRecorder, 'disconnecting'>,
): { readonly guard: CloseStepGuard; readonly failed: readonly CloseStep[] } {
  const failed: CloseStep[] = []
  const guard: CloseStepGuard = (step, fn) => {
    const end = isDisconnectStep(step) ? timeline.disconnecting(step) : null
    try {
      const value = fn()
      end?.({ kind: value === 'left_to_run_owner' ? 'left_to_run_owner' : 'succeeded' })
      return value
    } catch (err) {
      end?.({ kind: 'threw', error: err })
      failed.push(step)
      reportCloseStepFailure(storage, runId, assignmentId, step, err)
      return undefined
    }
  }
  return { guard, failed }
}

/** The one review pass over the pinned intake, under the pass's one wall (`streaming-tier2-coordinator.ts` runs the live one). */
export type PostLoopReviewPass = (
  session: Tier2JudgedSession,
  plan: Tier2JudgedPlan,
  intake: RepoIntakePin,
  wall: ReviewWall,
) => Promise<void>

/**
 * Phase 2: when the close reconciled a lead (`reviewed.leadSet`) or the run left a board lead, pin the repo intake ONCE (lazily, off the event loop, under
 * `parent`), wait until the run's live targets are gone (`targetsReleased`), plan the pass, open its one registered wall
 * (`plan.maxWallMs`) under `parent`, run the one review pass over it, and delete the sealed store once it settled.
 * Neither the pin nor the teardown spends the wall; only `parent` bounds them. A `parent` that aborts before the wall
 * opens starts no pass (the skip is recorded), unless `holdsConviction`: the pass then settles what the scan already
 * answered and argues nothing. `parent` is the mandate's signal
 * (`postLoopReviewMandateOf`): never an already-aborted Phase-1 signal on a deadline stop. `null`: nothing to review
 * (the skip is already recorded). `pinIntake` hands over the pin a streaming run took at its start.
 */
export function startPostLoopReview(
  session: Tier2JudgedSession,
  reviewed: ReviewedRun,
  pass: PostLoopReviewPass,
  parent: Phase2AbortSignal,
  targetsReleased: Promise<void>,
  pinIntake: (repoDir: string) => Promise<RepoIntakePin> = repoDir =>
    pinRepoIntake(repoDir, session.intakeSnapshotParent, parent),
  holdsConviction: () => boolean = () => false,
): Promise<void> | null {
  const open = openLeadsToReview(session, reviewed)
  const { repoDir } = session
  if (repoDir === null || open === null) return null
  return (async () => {
    const intake = await reviewed.timeline.pinning(() => pinIntake(repoDir))
    try {
      await releasedOrAborted(targetsReleased, parent)
      // An unpinned intake still goes to the pass, which records why nothing was pinned.
      const isCut = (): boolean => parent.aborted && intake.kind === 'pinned' && !holdsConviction()
      const plan = isCut() ? null : await planTier2JudgedPass(session, reviewed, open, intake)
      // Planning lets the event loop turn, so the abort may have come meanwhile.
      if (plan === null || isCut()) {
        skipJudged(session, reviewed.timeline, 'aborted_before_review')
        return
      }
      const wall = openReviewWall(
        { signal: parent, runtime: session.graph.runtime },
        plan.maxWallMs,
      )
      try {
        await pass(session, plan, intake, wall)
      } finally {
        wall.end()
      }
      await annotateTier1PolicyDisclaimers(session, reviewed.evidence, parent, intake)
    } finally {
      releaseRepoIntake(intake)
    }
  })()
}

/** Resolves once `released` settled or `signal` aborted. */
const releasedOrAborted = (released: Promise<void>, signal: AbortSignal): Promise<void> =>
  new Promise(resolve => {
    if (signal.aborted) return resolve()
    const done = (): void => {
      signal.removeEventListener('abort', done)
      resolve()
    }
    signal.addEventListener('abort', done, { once: true })
    void released.then(done, done)
  })

/**
 * How the session stands to the run row it closes (`null`: it lost the run to an operator or a successor). The ONE
 * mandate of the close's lead settlement and its Phase 2: only a session standing here may retract or argue the run's
 * leads.
 */
type CloseStanding = 'owns_run' | 'stopped_at_deadline' | null

function closeStandingOf(
  { run, deadlineMs, graph }: Pick<RunSession, 'run' | 'deadlineMs' | 'graph'>,
  fresh: Pick<Run, 'status' | 'sessionEpoch'>,
): CloseStanding {
  if (sessionOwnsRun(run, fresh)) return 'owns_run'
  return stoppedAtSessionDeadline(run, fresh, deadlineMs, graph.runtime.wallNow())
    ? 'stopped_at_deadline'
    : null
}

/**
 * Why Phase 2 runs at this close, and the one signal its wall answers to besides its own timer.
 *   - `settlement`: THIS session still owns the run it is about to settle, before its deadline; an operator stop
 *     mid-review aborts it through the run's own signal.
 *   - `deadline_stop`: Phase 1 stopped on the run's own deadline (the host wall clock is past `session.deadlineMs`)
 *     and no successor session took the run over: the session still owns it, or the row left `running` straight to
 *     `stopped` from this session's epoch (the epoch trigger bumps it exactly once). The stop that ends such a run may
 *     abort the Phase-1 run signal before the close or at any point of the review (the repo pin included), whether or
 *     not a turn source settled the run, so Phase 2 owns a fresh signal: the pass answers to its own registered wall
 *     (`resolveTier2JudgedWallMs`, at most `TIER2_JUDGED_WALL_HARD_CEILINGS.maxWallMs`) and, once the run is being
 *     disposed, to the end of that drain window (`openDeadlineReviewSignal`).
 * An operator cancel before the deadline (the run row left `running`, or the run signal is already aborted), a pause, a revise or a scope edit has no mandate: the review stays skipped.
 * Neither has a budget pause: the resumed session reviews the leads once the run is really over.
 */
export type PostLoopReviewMandate =
  | { readonly kind: 'settlement'; readonly signal: Phase2AbortSignal }
  | {
      readonly kind: 'deadline_stop'
      readonly signal: Phase2AbortSignal
      readonly release: () => void
    }

/** The Phase 2 mandate of this close (`null`: no Phase 2), from its standing and the host wall clock. */
function postLoopReviewMandateOf(
  session: Pick<RunSession, 'deadlineMs' | 'graph'>,
  runStatus: LiveRunSessionClose['runStatus'],
  standing: CloseStanding,
): PostLoopReviewMandate | null {
  if (standing === null || runStatus === 'budget_paused') return null
  const { signal, runtime } = session.graph
  // Past the deadline the outer stop is due at any moment, also for a run its turn source settled: never the raw signal.
  if (runtime.wallNow() >= session.deadlineMs)
    return { kind: 'deadline_stop', ...openDeadlineReviewSignal(signal) }
  // Before it, an abort is a cancel: one that already came skips the review, a later one must cut it.
  if (runStatus === null || standing !== 'owns_run' || signal.aborted) return null
  return { kind: 'settlement', signal: brandPhase2AbortSignal(signal) }
}

/**
 * The `deadline_stop` review's own signal. A run being disposed (`RunAbortError`, before or during the review) lets it
 * go on under its own wall while the drain waits for it (`TIER2_JUDGED_DRAIN_HOLD_MS`); a drain bounded by its caller
 * aborts it at that bound, so the close teardown lands while the drain still waits. Any other abort during the review
 * (kill switch, superseded session) ends it at once; one that came before it is the Phase-1 stop the mandate already accounts
 * for.
 */
function openDeadlineReviewSignal(runSignal: Phase1AbortSignal): {
  readonly signal: Phase2AbortSignal
  readonly release: () => void
} {
  const review = new AbortController()
  let releaseHold = (): void => undefined
  const holdDrainWindow = (reason: RunAbortError): void => {
    releaseHold = reason.drainWindow.hold(
      expired => review.abort(expired),
      TIER2_JUDGED_DRAIN_HOLD_MS,
    )
  }
  const onRunAbort = (): void => {
    const reason: unknown = runSignal.reason
    if (reason instanceof RunAbortError) holdDrainWindow(reason)
    else review.abort(reason)
  }
  if (!runSignal.aborted) runSignal.addEventListener('abort', onRunAbort, { once: true })
  else if (runSignal.reason instanceof RunAbortError) holdDrainWindow(runSignal.reason)
  return {
    signal: brandPhase2AbortSignal(review.signal),
    release: () => {
      runSignal.removeEventListener('abort', onRunAbort)
      releaseHold()
    },
  }
}

/**
 * Keep a disposed run's drain window open while its Phase 1 unwinds past the run's own deadline. The drain expires a
 * window nobody holds at its timeout, and the review only takes its own hold once the close starts: a slower unwind
 * would find the window expired and the run's resources gone. The hold carries the review's registered budget; a kill
 * switch or a caller-bounded drain still expires the window, and the review is then refused. An operator cancel before
 * the deadline and an abort that is no run disposal (superseded session) hold nothing. Returns the release, called by
 * `closeRunSession` as soon as the review holds the window itself or has no mandate.
 */
export function holdDrainForDeadlineUnwind(
  graph: Pick<RunSession['graph'], 'signal' | 'runtime'>,
  deadlineMs: number,
): () => void {
  const { signal, runtime } = graph
  let releaseHold = (): void => undefined
  const onRunAbort = (): void => {
    const reason: unknown = signal.reason
    if (!(reason instanceof RunAbortError) || runtime.wallNow() < deadlineMs) return
    // Nothing to cut here on expiry: Phase 1 is already aborted, and a later review reads the expired window itself.
    releaseHold = reason.drainWindow.hold(() => undefined, TIER2_JUDGED_DRAIN_HOLD_MS)
  }
  if (signal.aborted) onRunAbort()
  else signal.addEventListener('abort', onRunAbort, { once: true })
  return () => {
    signal.removeEventListener('abort', onRunAbort)
    releaseHold()
  }
}

/** The timeline of a session's one close. The reviews that start during the scan are recorded under it too. */
export interface CloseTimeline {
  readonly attempt: PostLoopStepAttempt
  readonly review: PostLoopReviewRecorder
}

export function openCloseTimeline(
  { storage, runtime }: Pick<RunSession['graph'], 'storage' | 'runtime'>,
  runId: string,
  secrets: RunSession['secrets'],
): CloseTimeline {
  const attempt = new PostLoopStepAttempt(storage, runId, runtime, text => redact(text, secrets))
  return { attempt, review: attempt.review(reviewFailureOf) }
}

/**
 * ONE close for both turn sources, in four phases:
 *   1. settle             sealed run facts (origin coverage, breaker counters, frontier, threat model, sweep, seeded
 *                         steps);
 *   2. releaseLiveTargets world state, persona clones, refreshers and forks: nothing after it reaches the target, so its
 *                         containers and sessions are held through neither the reading of the evidence nor the review;
 *   3. review             the leads, reconciled with the sealed attempts the streaming review had not read yet
 *                         (`handOverHistory`), then the one blind offline review (`startPostLoopReview`), only under a mandate
 *                         (`postLoopReviewMandateOf`: THIS session still owns a run it is about to settle, or Phase 1
 *                         stopped on the run's deadline), bounded by its one registered wall; a fault is a
 *                         `policy.tier2_judged.failed` event, and a fault of the coordinator itself is the failed
 *                         `settle_post_loop_review` step;
 *   4. finalizeRun        worker row, live claim, run status + report (Tier 2 / 3 rows included), `seam.session.closed`.
 * The evidence is read in slices (`sliced-steps.ts`), so the event loop turns while a long run closes; whether the session
 * still stands to the run is asked after it. How many slices that takes is the host's clock, so the end of the forks, which
 * run beside it, is recorded at a place of its own (`PostLoopReviewRecorder.recordBeside`).
 * Returns `null` when nothing was reviewable, no stored file waited for the disk, and the close finished synchronously (the
 * forks' teardown still settles in the session's `dispose`), else the promise `dispose` awaits before it drains the run scope. `startReview` is the
 * session's Phase 2 starter (the streaming coordinator's `drainAndFinalize` in production).
 */
export function closeRunSession(
  session: RunSession,
  input: LiveRunSessionClose,
  disposeClones: () => void,
  releaseLiveClaim: (() => void) | null,
  startReview: (
    session: RunSession,
    reviewed: ReviewedRun,
    parent: Phase2AbortSignal,
    targetsReleased: Promise<void>,
  ) => Promise<void> | null,
): Promise<void> | null {
  const { graph, run, assignment, secrets } = session
  const { storage } = graph
  const { attempt: timeline, review: reviewTimeline } = session.closeTimeline
  const results = timeline.results()
  const { guard, failed } = closeStepGuard(storage, run.id, assignment.id, reviewTimeline)
  guard('record_origin_coverage', () =>
    timeline.coverage(
      () => recordV9OriginCoverage(graph, run, assignment, graph.originBudgetBreaker, secrets),
      () => graph.originBudgetBreaker.originStats(),
    ),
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
      persistV9ThreatModel(storage, run, session.approvedCandidateOrigins, threat.confirmedOrigins),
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
    guard('settle_seeded_steps', () => settleV9SeededSteps(storage, run, assignment.id))
  const releaseLiveTargets = (): Promise<void> => {
    guard('release_world_state', () => releaseV9RunWorldState(run.id, session.wireCatalog))
    guard('dispose_clones', disposeClones)
    // Refreshers are run-keyed and lane-owned (`runAuthStarted`): only the owning session may stop them. A superseded
    // session unwinding late would tear down its successor's refreshers while the lane's key says they are live; the
    // wake reconcile / actor disposal stop a paused or stopped run's refreshers with consistent bookkeeping. A read
    // fault fails closed (refreshers retained, step reported).
    guard('stop_refreshers', () => {
      if (!sessionOwnsRun(run, storage.run(run.id))) return 'left_to_run_owner'
      graph.personaAuth.stopRunRefreshers(run.id, 'run')
      return undefined
    })
    const forksEnded = reviewTimeline.disconnectingBeside('release_forks')
    const faults: unknown[] = []
    const released = session.releaseForks(error => void faults.push(error))
    const recordForks = (): void =>
      forksEnded(faults.length > 0 ? { kind: 'threw', error: faults[0] } : { kind: 'succeeded' })
    void released.then(recordForks, error => forksEnded({ kind: 'threw', error }))
    return released
  }
  const targetsReleased = releaseLiveTargets()
  const standingNow = (): CloseStanding =>
    guard('read_run_ownership', () => closeStandingOf(session, storage.run(run.id))) ?? null
  /** What the scan read already. The evidence takes it, and drops it at its release. */
  let warm: RunEvidenceHistory | null = null
  const evidence = readRunEvidence(
    graph,
    run.id,
    session.confirmedOperations,
    () => heldRoutesOf(session),
    () => {
      const history = warm ?? createRunEvidenceHistory()
      warm = null
      return history
    },
  )
  const settleLeads = (): ReviewLeadSet =>
    guard('settle_review_leads', () => {
      try {
        return settleRunSessionLeads(graph, run, evidence, timeline).leadSet
      } catch (error) {
        timeline.savingLeads()({ kind: 'settle_faulted' }, null, error)
        throw error
      }
    }) ?? { kind: 'settle_faulted' }
  /** A fault is counted and left to the settlement, which reads on from there and reports what still fails. */
  const readFaulted = (): void => graph.trace.count('seam.evidence.close_reading_faulted')
  const readAttempts = (): void | Promise<void> => {
    try {
      const reading = inSlices(evidence.readSealedInSteps())
      return reading instanceof Promise ? reading.catch(readFaulted) : undefined
    } catch {
      readFaulted()
    }
  }
  const takeOver = (history: RunEvidenceHistory): void | Promise<void> => {
    warm = history
    return readAttempts()
  }
  const reviewAndFinalize = (standing: CloseStanding): Promise<void> | null => {
    // Tier 2: every worker settled; reconcile the review leads with the sealed facts BEFORE the report is written. A
    // session without standing leaves them to the run's owner.
    const leadSet = standing === null ? null : settleLeads()
    if (leadSet !== null)
      timeline.boardLeads(() => {
        const leads = storage.listBoardLeads(run.id)
        // Every post: a lead's own row names its agent. Read only when there is a lead to name.
        const all = { limit: Number.MAX_SAFE_INTEGER }
        return { leads, posts: leads.length ? storage.listBoardMessages(run.id, all) : [] }
      })
    // Phase 2 review: a session that still owns the run it settles, or one Phase 1 stopped on its deadline; advisory, CI exit 0.
    const mandate = postLoopReviewMandateOf(session, input.runStatus, standing)
    session.releaseUnwindHold() // the mandate holds the drain window itself from here on
    const review =
      mandate === null || leadSet === null
        ? null
        : (guard('start_post_loop_review', () =>
            startReview(
              session,
              { leadSet, evidence, timeline: reviewTimeline },
              mandate.signal,
              targetsReleased,
            ),
          ) ?? annotateTier1PolicyDisclaimers(session, evidence, mandate.signal, null))
    const releaseReview = (): void => {
      evidence.release()
      if (mandate?.kind === 'deadline_stop') {
        mandate.release()
        if (review !== null && mandate.signal.aborted)
          reviewEvent(
            session,
            'seam.close.review_cut_short',
            'The run was torn down before its deadline review finished.',
            { assignmentId: assignment.id },
          )
      }
    }
    const finalizeRun = (): void => {
      guard('settle_worker', () => settleWorkerRow(storage, assignment.id, input))
      if (releaseLiveClaim) guard('release_live_claim', releaseLiveClaim)
      const { runStatus } = input
      const facts = {
        ...{ reason: input.workerOutcome, stepsFailed: failed },
        terminationReason: input.sweep?.terminationReason ?? null,
      }
      if (runStatus) {
        const coverage = summarizeRunCoverage(
          session,
          input.sweep?.terminationReason ?? session.metrics.terminationReason,
        )
        const coverageSummary = coverage.kind === 'built' ? coverage.summary : null
        const report = {
          partial: runStatus !== 'complete' || input.partialReport,
          coverageSummaryFault: coverage.kind === 'failed' ? coverage : null,
          contentsOf: (reportId: string) => {
            const { candidates, approved } = storage.run(run.id)
            const scope = new Set(
              candidates.filter(c => approved.includes(c.id)).map(c => c.origin),
            )
            return savedReportCounts(storage, run.id, reportId, origin => scope.has(origin))
          },
        }
        const settled = guard('settle_run_status', () =>
          results.settling(facts, report, writeReport =>
            settleRunStatus(session, runStatus, report.partial, coverageSummary, writeReport),
          ),
        )
        if (settled?.kind === 'settled' && coverageSummary)
          graph.trace.count('seam.coverage_summary.persisted')
      } else results.noStatusRequested(facts)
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
            contractTrips: graph.contracts
              .trips()
              .map(({ first: { id, severity }, count }) => ({ id, severity, count })),
          },
        ),
      )
      reviewTimeline.recordBeside()
    }
    // A run that ends waits for its stored answers to be on the disk, here and not in the transaction that ends it.
    const forceAnswers = (): Promise<void> | null =>
      input.runStatus === null || input.runStatus === 'budget_paused'
        ? null
        : (guard('force_stored_answers', () => storage.forceBlobs(run.id)) ?? null)
    if (review === null) {
      releaseReview()
      const forced = forceAnswers()
      if (forced !== null) return forced.then(finalizeRun)
      finalizeRun()
      return null
    }
    const settled = review.catch((err: unknown) => {
      guard('settle_post_loop_review', () => {
        throw err
      })
    })
    return settled.finally(releaseReview).then(forceAnswers).then(finalizeRun)
  }
  const standing = standingNow()
  // Without standing nothing of the evidence is read.
  if (standing === null) return reviewAndFinalize(null)
  const history = session.tier2Stream.handOverHistory()
  const reading = history instanceof Promise ? history.then(takeOver) : takeOver(history)
  // The run may have changed hands while the event loop turned.
  return reading instanceof Promise
    ? reading.then(async () => void (await reviewAndFinalize(standingNow())))
    : reviewAndFinalize(standing)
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
function summarizeRunCoverage(
  session: RunSession,
  stopReason: string,
):
  | { readonly kind: 'built'; readonly summary: RunCoverageSummary }
  | { readonly kind: 'failed'; readonly error: unknown } {
  try {
    return { kind: 'built', summary: collectRunCoverageSummary(session, stopReason) }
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
    return { kind: 'failed', error: err }
  }
}

/**
 * Settle the run row and write its report (through `writeReport`); `settled` only when a report was written. Only the
 * session that still owns the run (`sessionOwnsRun`: `running` at the session's opening `sessionEpoch`) may settle it. A session that lost ownership
 * while the run is `running` again (pause -> resume while it unwound, operator revise, scope edit) was superseded: the
 * successor task owns the run, so this settles nothing and records a structured `run.session.superseded` event.
 */
function settleRunStatus(
  session: RunSession,
  status: NonNullable<LiveRunSessionClose['runStatus']>,
  partialReport: boolean,
  coverageSummary: RunCoverageSummary | null,
  writeReport: WriteReport,
): StatusSettlement {
  const { storage } = session.graph
  const runId = session.run.id
  const extras = { coverageSummary }
  return storage.transaction(() => {
    const fresh = storage.run(runId)
    if (!sessionOwnsRun(session.run, fresh)) {
      // A non-running run (paused, stopped, settled) has nothing for this session to settle and no successor yet.
      if (fresh.status !== 'running') return { kind: 'already_left_running', status: fresh.status }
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
      return { kind: 'superseded', status: fresh.status }
    }
    storage.setStatus(storage.run(runId), status)
    writeReport(() => storage.writeReport(storage.run(runId), partialReport, extras))
    return { kind: 'settled', status }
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
