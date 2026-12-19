import type { OracleRejectCodes } from './types.ts'

/** `blind_exec_sentinel` oracle reject codes (`kernel/oracles/blind-exec-sentinel.ts`). */
export const BLIND_EXEC_REJECT_CODES: OracleRejectCodes = {
  registry: 'blind-exec',
  kernel: {
    blind_exec_drop_not_clean: 'flash_suppliable',
    blind_exec_expr_not_sent: 'flash_suppliable',
    blind_exec_malformed_input: 'integrity',
    blind_exec_operation_unbound: 'flash_suppliable',
    blind_exec_out_of_order: 'integrity',
    blind_exec_pair_count: 'flash_suppliable',
    blind_exec_unattested: 'integrity',
    // A read-only / absent sentinel mount: the claim was never judged (no writable drop dir to attest).
    unsupported_environment: 'inconclusive',
  },
  host: {},
  refuted: {
    // A by-design calculator / formula field evaluates bare arithmetic (compute-expr `bare_arithmetic_expression`).
    blind_exec_bare_arithmetic: true,
    blind_exec_control_tripped: true,
    blind_exec_drop_mismatch: true,
    blind_exec_operand_outside_expr: true,
    blind_exec_request_carries_product: true,
  },
}
