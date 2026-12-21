/**
 * The canonical test factory of `ResolveDynamicPremiseInput.sameOriginExchanges` for fixtures that hand the resolver
 * their witnesses directly (no live ledger): a complete, empty same-origin transcript, so a soft-200 proof vetoes over
 * exactly the witness's own cited hops plus the round. Fixtures with a live ledger pass `ledger.sameOriginExchanges`.
 */
import type { SameOriginTranscript } from '../../src/server/verify/coding-prove/prove-host-ports.ts'

export const noSameOriginHops = (_origin: string): SameOriginTranscript => ({
  kind: 'complete',
  exchanges: [],
  backfilled: new Set<string>(),
})
