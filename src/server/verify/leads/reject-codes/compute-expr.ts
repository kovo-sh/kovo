import type { OracleRejectCodes } from './types.ts'

/**
 * `compute_expr` settlement reject codes. The kernel verdict is the sealed `algebraic_eval` round's
 * (`kernel/causal/adapters/algebraic-eval-adapter.ts`): its `causal_*` stage codes live in the `causal-proof`
 * registry, so this registry holds only the host's pre-kernel evidence gaps.
 */
export const COMPUTE_EXPR_REJECT_CODES: OracleRejectCodes = {
  registry: 'compute-expr',
  kernel: {},
  host: {
    // compute_expr / stored compute settlement (`prove-compute-expr-settlement.ts`) evidence gaps: no host math
    // challenge, benign control, stored baseline or readback, so the kernel never judged the claim (never a refutation).
    missing_host_math_challenge: 'inconclusive',
    missing_benign_control: 'inconclusive',
    missing_stored_baseline: 'inconclusive',
    missing_stored_readback: 'inconclusive',
    // P2-2D-4a1: the host could not replay a challenge's twins (no in-order operands) or find the one decoded request
    // leaf holding challenge A's operands, so no `algebraic_eval` round was sealed.
    twin_unresolved: 'inconclusive',
    slot_unresolved: 'inconclusive',
  },
  refuted: {},
}
