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
  refuted: {
    // `algebraic_eval` effect refutations (`kernel/causal/effects/algebraic-eval-effect.ts`, raw-echo veto in
    // `algebraic-eval-adapter.ts`): the kernel judged the claim and the wire explains the answer without evaluation.
    answer_in_baseline: true,
    answer_in_request: true,
    challenge_not_distinct: true,
    challenge_trivial: true,
    challenge_unsolved: true,
    control_lacks_literal: true,
    control_not_ok: true,
    eval_request_carries_expr: true,
    operand_outside_expr: true,
    // ADMIN-TEMPLATE-PREVIEW-STAGE2: a privileged actor's arithmetic on a surface a declared low/anon replay is denied.
    // Refuted as an injection claim; its reason names the Stage-2 next move (`file_boundary` / `oob_custody`).
    privileged_actor_arithmetic_only: true,
    raw_expression_echoed: true,
    single_challenge_only: true,
    stale_answer_cross_talk: true,
  },
}
