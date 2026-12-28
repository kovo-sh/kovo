/**
 * The explicit span-claim check of an offline replay or a scripted attorney, where no model client exists. A sealed
 * effect is taken as `consistent`, so its settled verdict stays a deterministic function of the recorded reply; a
 * source-only review has nothing else behind it, so it files no report (`decode_failed`) and never mints (fail
 * closed).
 */
import { assertNever } from '../../src/shared/run-status.ts'
import type { SpanClaimCheck } from '../../src/server/verify/policy-corroboration/span-claim-check.ts'

export const SCRIPTED_SPAN_CLAIMS: SpanClaimCheck = {
  verify: async ({ review }) => {
    switch (review.kind) {
      case 'sealed_effect':
        return { kind: 'consistent' }
      case 'recorded_wire_unproved':
      case 'source_claim':
        return { kind: 'decode_failed', detail: 'offline_replay' }
      default:
        return assertNever(review, 'SpanClaimReview')
    }
  },
}
