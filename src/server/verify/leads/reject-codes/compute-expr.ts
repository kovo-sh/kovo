import type { OracleRejectCodes } from './types.ts'

/** `compute_expr` oracle reject codes (`kernel/oracles/compute-expr*.ts`). */
export const COMPUTE_EXPR_REJECT_CODES: OracleRejectCodes = {
  registry: 'compute-expr',
  kernel: {},
  host: {
    // compute_expr / stored compute settlement (`prove-host-settlement.ts`) evidence gaps: no host math challenge,
    // benign control, stored baseline or readback, so the kernel never judged the claim (never a refutation).
    missing_host_math_challenge: 'inconclusive',
    missing_benign_control: 'inconclusive',
    missing_stored_baseline: 'inconclusive',
    missing_stored_readback: 'inconclusive',
  },
  refuted: {
    answer_in_baseline: true,
    answer_in_benign_control: true,
    answer_in_request: true,
    bare_arithmetic_expression: true,
    challenge_not_distinct: true,
    challenge_not_sent: true,
    challenge_product_mismatch: true,
    challenge_trivial: true,
    challenge_unsolved: true,
    control_lacks_literal: true,
    control_not_ok: true,
    control_not_prior: true,
    eval_request_carries_expr: true,
    inert_control_evaluated: true,
    inert_control_missing: true,
    operand_outside_expr: true,
    // ADMIN-TEMPLATE-PREVIEW-STAGE2 compute_expr: a privileged actor's arithmetic on a surface a declared low/anon replay
    // is denied (the privileged template feature). Refuted as an injection claim; its reason names the Stage-2 next move
    // (`file_boundary` / `oob_custody` escape from the same engine), which confirms on its own kernel oracle.
    privileged_actor_arithmetic_only: true,
    raw_expression_echoed: true,
    single_challenge_only: true,
    stale_answer_cross_talk: true,
  },
}
