/**
 * The reason codes that end a settlement before any kernel judged its claim (`layer: verify`): the claim stays open and
 * is re-run. The union derives from the producers' own result types, so a new way to end unjudged is a tsc error here
 * until it is named; every other reason is a verdict on the claim or on the round's shape.
 */
import type { SettlementTransportRejection } from './prove-transport-error.ts'
import type { TenancyArmsOutcome } from './tactics/causal-refuters.ts'

type UnjudgedReason =
  | SettlementTransportRejection['reasonCode']
  | Exclude<TenancyArmsOutcome['kind'], 'completed'>

/** Whether a lost host send or the settlement deadline ended the settlement before the kernel judged its claim. */
export function isUnjudged(r: { readonly reasonCode: string }): boolean {
  // Any other string is a verdict and takes `default`; the cast only makes the cases exhaustive over the producers.
  const reason = r.reasonCode as UnjudgedReason
  switch (reason) {
    case 'settlement_transport_error':
    case 'settlement_phase_ended':
    case 'refuter_unsent':
      return true
    default:
      reason satisfies never
      return false
  }
}
