/**
 * Test-only custody dispatcher: judge one host-shaped non-authz custody request with its untouched kernel oracle and
 * relay the verdict through the production relays (`verify/inline/non-authz-dispatch.ts`). Live rounds reach the same
 * kernel entries through their custody builders (`projector/kernel-kis-judge.ts`).
 */
import {
  evaluateProtocolStateOracle,
  evaluateTimingDose,
  settleAlgebraicEvalRound,
  settleQueryDifferentialRound,
} from '../../src/server/kernel/index.ts'
import type { AlgebraicEvalRound } from '../../src/server/kernel/causal/adapters/algebraic-eval-adapter.ts'
import type { QueryDiffRound } from '../../src/server/kernel/causal/adapters/observational-quotient-adapter.ts'
import type { TimingDoseInput } from '../../src/server/kernel/oracles/timing-dose.ts'
import { assertNever } from '../../src/server/run-status.ts'
import {
  algebraicEvalOutcomeOf,
  protocolStateOutcomeOf,
  queryDifferentialOutcomeOf,
  type NonAuthzCustodyOutcome,
  type ProtocolCustodyRequest,
} from '../../src/server/verify/inline/non-authz-dispatch.ts'

export type NonAuthzCustodyRequest =
  | { readonly family: 'compute_expr'; readonly input: AlgebraicEvalRound }
  | { readonly family: 'query_differential'; readonly input: QueryDiffRound }
  | { readonly family: 'timing_dose'; readonly input: TimingDoseInput }
  | ProtocolCustodyRequest

function timingDoseOutcomeOf(v: ReturnType<typeof evaluateTimingDose>): NonAuthzCustodyOutcome {
  return {
    family: 'timing_dose',
    oracle: v.oracle,
    ...(v.confirmed ? { confirmed: v.confirmed, witness: v } : { confirmed: v.confirmed }),
    reasonCode: v.reasonCode,
    reason: v.reason,
    witnessId: null,
    missingEvidence: v.confirmed ? [] : [...v.needs],
    ...(v.unsat === undefined ? {} : { obligationUnsat: v.unsat }),
  }
}

export function dispatchNonAuthzCustody(req: NonAuthzCustodyRequest): NonAuthzCustodyOutcome {
  switch (req.family) {
    case 'compute_expr': {
      const r = settleAlgebraicEvalRound(req.input)
      return algebraicEvalOutcomeOf(r.ok ? r.verdict : { ...r, confirmed: false }, req.input.probe)
    }
    case 'query_differential':
      return queryDifferentialOutcomeOf(settleQueryDifferentialRound(req.input))
    case 'protocol_state':
      return protocolStateOutcomeOf(evaluateProtocolStateOracle(req.input))
    case 'timing_dose':
      return timingDoseOutcomeOf(evaluateTimingDose(req.input))
    default:
      return assertNever(req, 'NonAuthzCustodyRequest')
  }
}
