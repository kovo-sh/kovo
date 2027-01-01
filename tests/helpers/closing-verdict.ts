/** The verdict that closes an oracle's proof family on an operation, for tests of what is left once every claim is settled. */
import type { ProofSettlementState } from '../../src/server/core/coverage/surface-ledger-types.ts'
import { proofFamiliesOf } from '../../src/server/verify/coding-prove/prove-oracle-routing.ts'

/** A refutation closes every family but `input_execution`: it rules out one sink there, so only a confirmation closes it. */
export function closingVerdictOf(oracle: string): {
  readonly verdict: ProofSettlementState
  readonly reasonCode: string
} {
  return proofFamiliesOf(oracle).includes('input_execution')
    ? { verdict: { kind: 'confirmed', receiptId: `rc-${oracle}` }, reasonCode: 'confirmed' }
    : {
        verdict: { kind: 'kernel_judged', outcome: 'enforced_control' },
        reasonCode: 'public_operation_veto',
      }
}
