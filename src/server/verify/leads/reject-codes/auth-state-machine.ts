import type { OracleRejectCodes, RetryDispositionRegistry } from './types.ts'

/** `auth_state_machine` oracle reject codes (`kernel/oracles/auth-state-machine.ts`). */
export const AUTH_STATE_MACHINE_REJECT_CODES: OracleRejectCodes = {
  registry: 'auth-state-machine',
  kernel: {
    auth_state_machine_control_operation_unobserved: 'flash_suppliable',
    auth_state_machine_readback_operation_unobserved: 'flash_suppliable',
    // C27-W1-K3 auth state machine: a malformed / unattested custody claim is integrity; a mis-ordered, unpaired or
    // window-tainted choreography is host-resuppliable (the host re-runs B < N < T < R under one attacker arm).
    principal_missing: 'integrity',
    flawed_parameter_missing: 'integrity',
    custody_step_missing: 'integrity',
    custody_step_aliased: 'integrity',
    readback_not_read: 'integrity',
    transition_missing_flawed_parameter: 'integrity',
    credential_swap_unattested: 'integrity',
    credential_cross_actor: 'integrity',
    // A readback request that differs from the baseline request is a deterministic SCRIPT shape defect: the kernel refuses
    // the same script identically on every re-run, so it is a malformed-input hard drop, never a host-resuppliable retry.
    readback_shape_mismatch: 'integrity',
    custody_out_of_order: 'flash_suppliable',
    control_after_readback: 'flash_suppliable',
    control_not_before_transition: 'flash_suppliable',
    control_transition_gap: 'flash_suppliable',
    control_not_paired: 'flash_suppliable',
    control_carries_flawed_parameter: 'flash_suppliable',
    foreign_activity_in_window: 'flash_suppliable',
    confounding_transition_in_window: 'flash_suppliable',
  },
  host: {
    // auth_state_machine settlement (`oracles/auth-state-machine.settle.ts`): missing steps / flawed-parameter claim, or
    // the kernel relay rejected without a machine code; the claim was never judged (never a refutation).
    auth_state_machine_rejected: 'inconclusive',
    missing_auth_state_machine_steps: 'inconclusive',
    missing_flawed_parameter: 'inconclusive',
  },
  refuted: {
    // C-BIND-2D auth_state_machine: N / R decode to another operation than T / B.
    auth_state_machine_control_operation_unbound: true,
    auth_state_machine_readback_operation_unbound: true,
    baseline_already_authorized: true,
    readback_not_ok: true,
    transition_not_successful: true,
  },
}

/** C74 M7: retry dispositions of this registry's codes (coaching category only; never gates a prove round). */
export const AUTH_STATE_MACHINE_RETRY_DISPOSITIONS: RetryDispositionRegistry = {
  registry: 'auth-state-machine',
  codes: {
    foreign_activity_in_window: 'window_scheduling',
  },
}
