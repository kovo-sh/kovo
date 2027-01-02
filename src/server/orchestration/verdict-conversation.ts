/**
 * The ONE wiring of a Tier 2 review conversation: the pinned-repo reviewer with the `submit_verdict` handling of
 * `verdict-submissions.ts`. A run close, a review started during the scan and the offline eval all argue through it.
 */
import type {
  AttorneyBrief,
  AttorneyInvocation,
} from '../verify/policy-corroboration/attorney-runner.ts'
import type { ReviewLimitEnd } from '../verify/policy-corroboration/host-review-fault.ts'
import type { ExchangeReadSink } from '../verify/policy-corroboration/omitted-exchange-tools.ts'
import {
  createVerdictSubmissions,
  type CitationSource,
} from '../verify/policy-corroboration/verdict-submissions.ts'
import type { BoundPinnedRepoReviewer } from './pinned-repo-reviewer.ts'

/** How a conversation ended. `unfinished`: no verdict call was accepted, so its invocation is the last rejected one, if any. */
export type VerdictConversationEnd =
  | {
      readonly kind: 'accepted' | 'unfinished'
      readonly invocation: AttorneyInvocation
    }
  | ReviewLimitEnd

/** What the host settles a conversation with, accepted or not. */
export const invocationOf = (end: VerdictConversationEnd): AttorneyInvocation =>
  'invocation' in end ? end.invocation : end

export function argueVerdict(
  reviewer: Pick<BoundPinnedRepoReviewer, 'review'>,
  source: CitationSource,
  brief: AttorneyBrief,
  signal: AbortSignal,
  exchangeRead: ExchangeReadSink,
): Promise<VerdictConversationEnd> {
  const submissions = createVerdictSubmissions(brief, source)
  return reviewer.review<VerdictConversationEnd>(
    brief,
    {
      submit: (turnToolCalls, raw) => {
        const checked = submissions.submit(turnToolCalls, raw)
        return checked.kind === 'rejected'
          ? { kind: 'rejected', toolResult: checked.toolResult }
          : { kind: 'accepted', end: checked }
      },
      turnEnded: submissions.turnEnded,
      exchangeRead,
      unfinished: () => ({ kind: 'unfinished', invocation: submissions.unfinished() }),
    },
    signal,
  )
}
