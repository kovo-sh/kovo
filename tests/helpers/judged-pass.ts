/**
 * Drives the Tier 2 Judged pass with an injected attorney through the production Phase 2 coordinator
 * (`startPostLoopReview`: plan, pin the intake once, run, release), with Tier 3 left out: the external model is the only
 * thing a caller replaces.
 */
import { startPostLoopReview } from '../../src/server/orchestration/run-session-close.ts'
import {
  startTier2JudgedPass,
  type Tier2AttorneyBinder,
  type Tier2JudgedSession,
} from '../../src/server/orchestration/run-session-judged.ts'
import type { Tier2LeadDispositionMap } from '../../src/server/orchestration/post-loop-review-types.ts'
import { createConfirmedOperationLedger } from '../../src/server/verify/leads/lead-admission.ts'

/** `null` when nothing is judgeable; `onSettled` receives what Tier 3 would (every lead's Tier 2 disposition). */
export function runJudgedPass(
  session: Tier2JudgedSession,
  binder: Tier2AttorneyBinder,
  onSettled: (dispositions: Tier2LeadDispositionMap) => void = () => undefined,
): Promise<void> | null {
  return startPostLoopReview(
    {
      ...session,
      approvedCandidateOrigins: [],
      confirmedOperations: createConfirmedOperationLedger(),
    },
    {
      judged: (_s, plan, intake) => startTier2JudgedPass(session, plan, intake, binder),
      sourceEvidence: async (_s, dispositions) => onSettled(dispositions),
    },
  )
}
