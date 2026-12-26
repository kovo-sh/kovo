/** The ledger verdict of an `outcome` when the kernel judged every `open` round (test fixtures). */
import type { ProofSettlementState } from '../../src/server/core/coverage/surface-ledger-types.ts'
import type { ObligationOutcome } from '../../src/server/core/ports/kovo-scan-runtime.ts'

export function judgedVerdictOf(
  outcome: ObligationOutcome,
  receiptId = 'rc-1',
): ProofSettlementState {
  switch (outcome) {
    case 'confirmed':
      return { kind: 'confirmed', receiptId }
    case 'transient_error':
    case 'blocked_missing_prereq':
      return { kind: 'host_unarmed', outcome }
    default:
      return { kind: 'kernel_judged', outcome }
  }
}
