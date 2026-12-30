/**
 * Drives the post-loop review with an injected attorney through the production Phase 2 coordinator
 * (`startPostLoopReview`: plan, pin the intake once, run, release): the external model is the only thing a caller
 * replaces.
 */
import {
  hostRuntimeOver,
  liveHostRuntime,
  type HostRuntime,
} from '../../src/server/core/fx/host-runtime.ts'
import { UNRECORDED_REVIEW } from '../../src/server/observability/post-loop-review.ts'
import { brandPhase2AbortSignal } from '../../src/server/core/lifecycle/phase-signals.ts'
import { startPostLoopReview } from '../../src/server/orchestration/run-session-close.ts'
import {
  startTier2JudgedPass,
  type Tier2AttorneyBinder,
  type Tier2JudgedSession,
} from '../../src/server/orchestration/run-session-judged.ts'
import { TIER2_JUDGED_WALL_DEFAULTS } from '../../src/server/run-safety-budgets.ts'
import { createConfirmedOperationLedger } from '../../src/server/verify/leads/lead-admission.ts'
import { evidenceOf } from './lead-witness.ts'

/** The session facts a caller states; the run confirmed nothing and names no origin for an unrouted board lead. */
export type JudgedPassSession = Omit<
  Tier2JudgedSession,
  'approvedCandidateOrigins' | 'confirmedOperations'
>

/** The live clock, except that a timer as long as the review wall fires after `firesAfterMs`. */
export const reviewWallAfter = (firesAfterMs: number): HostRuntime =>
  hostRuntimeOver({
    ...liveHostRuntime,
    schedule: (ms, fire, liveness) =>
      liveHostRuntime.schedule(
        ms >= TIER2_JUDGED_WALL_DEFAULTS.minMs ? firesAfterMs : ms,
        fire,
        liveness,
      ),
  })

/** `null` when nothing is reviewable. */
export const runJudgedPass = (
  session: JudgedPassSession,
  binder: Tier2AttorneyBinder,
): Promise<void> | null =>
  startPostLoopReview(
    {
      ...session,
      approvedCandidateOrigins: [],
      confirmedOperations: createConfirmedOperationLedger(),
    },
    {
      timeline: UNRECORDED_REVIEW,
      leadSet: {
        kind: 'reconciled',
        leads: session.graph.storage
          .listVerificationLeadsForRun(session.run.id)
          .filter(l => l.operatorDisposition !== 'dismissed'),
      },
      evidence: evidenceOf(session.graph, session.run.id),
    },
    (s, plan, intake, wall) => startTier2JudgedPass(s, plan, intake, wall, binder),
    brandPhase2AbortSignal(session.graph.signal),
    Promise.resolve(),
  )
