/**
 * The explicit span-claim check of an offline replay or a scripted attorney, where no model client exists. A review argues
 * a sealed effect, so its claims are taken as `consistent` and the settled verdict stays a deterministic function of the
 * recorded reply.
 */
import type { SpanClaimCheck } from '../../src/server/verify/policy-corroboration/span-claim-check.ts'

export const SCRIPTED_SPAN_CLAIMS: SpanClaimCheck = {
  verify: async () => ({ kind: 'consistent' }),
}
