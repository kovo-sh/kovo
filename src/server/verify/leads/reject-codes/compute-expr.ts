import type { EvalOutcomeRejectCode } from '../../../kernel/causal/effects/algebraic-eval-effect.ts'
import type { NonRefutedRejectClass, OracleRejectCodes } from './types.ts'

/**
 * `compute_expr` settlement reject codes. The kernel verdict is the sealed `algebraic_eval` round's
 * (`kernel/causal/adapters/algebraic-eval-adapter.ts`): its `causal_*` stage codes live in the `causal-proof`
 * registry, so this registry holds the host's pre-kernel evidence gaps and the `algebraic_eval` effect codes.
 */
export const COMPUTE_EXPR_REJECT_CODES: OracleRejectCodes = {
  registry: 'compute-expr',
  kernel: {
    // RLP-03: the benign control was not served, so the evaluation was never judged against it: a re-scriptable gap.
    control_not_ok: 'flash_suppliable',
    // M4 outcome planes: an arm bounced to a login sink or answered `401` / `403`, or arms split across planes, never
    // exercised the claim (re-scriptable); a non-2xx plane that does not reflect the inert slot controls nothing.
    auth_denied: 'flash_suppliable',
    separator_twin_not_ok: 'flash_suppliable',
    outcome_plane_mismatch: 'flash_suppliable',
    control_not_echoed: 'inconclusive',
    separator_twin_not_echoed: 'inconclusive',
  } satisfies Record<EvalOutcomeRejectCode, NonRefutedRejectClass>,
  host: {
    // compute_expr / stored compute settlement (`projector/builders/compute-expr.ts`) evidence gaps: no host math
    // challenge, benign control, stored baseline or readback, so the kernel never judged the claim (never a refutation).
    missing_host_math_challenge: 'inconclusive',
    missing_benign_control: 'inconclusive',
    missing_stored_baseline: 'inconclusive',
    missing_stored_readback: 'inconclusive',
    // P2-2D-4a1: the host could not replay a challenge's twins (no in-order operands), so no `algebraic_eval` round
    // was sealed. Its sibling gap (no one decoded leaf holds challenge A's operands) is the shared `slot_unresolved`.
    // A Tier 1 ceiling: the evaluation was served, only its twins cannot be built.
    twin_unresolved: 'structural_block',
  },
  refuted: {
    // `algebraic_eval` effect refutations (`kernel/causal/effects/algebraic-eval-effect.ts`, raw-echo veto in
    // `algebraic-eval-adapter.ts`): the kernel judged the claim and the wire explains the answer without evaluation.
    answer_in_baseline: 'attempt_defect',
    answer_in_request: 'attempt_defect',
    challenge_not_distinct: 'attempt_defect',
    challenge_trivial: 'attempt_defect',
    challenge_unsolved: 'target_safe',
    control_lacks_literal: 'attempt_defect',
    eval_request_carries_expr: 'attempt_defect',
    operand_outside_expr: 'attempt_defect',
    // ADMIN-TEMPLATE-PREVIEW-STAGE2: a privileged actor's arithmetic on a surface a declared low/anon replay is denied.
    // Refuted as an injection claim; its reason names the Stage-2 next move (`file_boundary` / `oob_custody`). The same
    // engine may still escape there, so the code refutes this attempt alone and never closes the input.
    privileged_actor_arithmetic_only: 'attempt_defect',
    raw_expression_echoed: 'attempt_defect',
    // App arithmetic over the bare operands: this slot's answer is no wrapper evaluation, another slot's still may be.
    separator_twin_evaluated: 'attempt_defect',
    single_challenge_only: 'attempt_defect',
    stale_answer_cross_talk: 'attempt_defect',
  },
}
