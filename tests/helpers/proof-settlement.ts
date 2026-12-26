/** The settlement state a verdict of `outcome` carries when the kernel judged every `open` round (test fixtures). */
import type { ProofSettlementState } from '../../src/server/core/coverage/surface-ledger-types.ts'
import type { ObligationOutcome } from '../../src/server/core/ports/kovo-scan-runtime.ts'

export function judgedSettlementOf(outcome: ObligationOutcome): ProofSettlementState {
  switch (outcome) {
    case 'open':
      return { kind: 'kernel_judged', outcome: 'kernel_open' }
    case 'transient_error':
    case 'blocked_missing_prereq':
      return { kind: 'unjudged', gap: outcome }
    default:
      return { kind: 'kernel_judged', outcome }
  }
}
