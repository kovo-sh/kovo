/**
 * What the close's review pass argues, planned once the intake is pinned. The rest of the evidence is read, and the leads
 * are settled, in steps (`sliced-steps.ts`): a long run never holds the event loop for its whole plan.
 */
import { inSlices } from '../core/async/sliced-steps.ts'
import { resolveTier2JudgedWallMs } from '../run-safety-budgets.ts'
import type { StoredVerificationLead } from '../storage/repos/verification-leads.ts'
import type { RepoIntakePin } from '../verify/policy-corroboration/intake-pin.ts'
import { reviewEvent } from './pinned-repo-reviewer.ts'
import { reviewChoicesByOperation } from './review-choices-by-operation.ts'
import type { RunEvidence } from './run-evidence.ts'
import {
  judgedRoutesOf,
  observedDenialsReaderOf,
  TIER2_JUDGED_EVENT,
  type ReviewedRun,
  type Tier2JudgedPlan,
  type Tier2JudgedSession,
} from './run-session-judged.ts'

type DistinctReviews = Pick<Tier2JudgedPlan, 'leads' | 'settledChoices'>

/**
 * `open` with one lead per probe exchange or evidence set its review would argue (`oneReviewPerProbeExchange`). Each
 * folded lead stays an internal one and leaves a `lead_deduplicated` event naming the review that covers it. A lead an earlier close acquitted
 * at `intakeHeadSha` covers none. A single lead has nothing to fold with, so none is settled here.
 */
function* distinctReviewsOf(
  session: Tier2JudgedSession,
  evidence: RunEvidence,
  open: readonly StoredVerificationLead[],
  intakeHeadSha: string,
): Generator<void, DistinctReviews> {
  yield* evidence.readWireInSteps()
  yield* evidence.readWitnessesInSteps(open)
  if (open.length < 2) return { leads: open, settledChoices: new Map() }
  const routes = judgedRoutesOf(session)
  const observedDenialsOf = observedDenialsReaderOf(session, evidence, routes)
  yield
  const { leads, duplicates, settledChoices } = yield* reviewChoicesByOperation(
    session,
    { evidence, routes, observedDenialsOf },
    open,
    intakeHeadSha,
  )
  session.graph.trace.count('policy.review.duplicate_probe_exchange', duplicates.length)
  for (const { lead, reviewedAs, probeExchangeId } of duplicates)
    reviewEvent(
      session,
      TIER2_JUDGED_EVENT.leadDeduplicated,
      'Another review argues the probe exchange or the whole recorded evidence of this lead.',
      { leadId: lead.id, reviewedAs: reviewedAs.id, probeExchangeId, ciExitPolicy: 0 },
    )
  return { leads, settledChoices }
}

/**
 * What the pass argues of `open`, planned once the intake is pinned: an acquittal holds for one commit, and the leads it
 * leaves to argue decide the dedup and the wall. An unpinned intake argues none, so nothing is read or folded.
 */
export async function planTier2JudgedPass(
  session: Tier2JudgedSession,
  { leadSet, evidence, timeline }: ReviewedRun,
  open: readonly StoredVerificationLead[],
  intake: RepoIntakePin,
): Promise<Tier2JudgedPlan> {
  const { leads, settledChoices }: DistinctReviews =
    intake.kind === 'pinned'
      ? await inSlices(distinctReviewsOf(session, evidence, open, intake.repo.intakeHeadSha))
      : { leads: open, settledChoices: new Map() }
  const boardLeads = session.graph.storage.listBoardLeads(session.run.id)
  const maxWallMs = resolveTier2JudgedWallMs(session.maxDurationMs, leads.length)
  return { leadSet, leads, settledChoices, evidence, timeline, boardLeads, maxWallMs }
}
