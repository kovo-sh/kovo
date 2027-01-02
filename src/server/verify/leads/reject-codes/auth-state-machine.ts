import type { AuthStateMachineRejectCode } from '../../../kernel/oracles/auth-state-machine.ts'
import type { SharedRejectCode } from './shared.ts'
import type { NonRefutedRejectClass, OracleRejectCodes, RefutedReading } from './types.ts'

const REFUTED = {
  // C-BIND-2D auth_state_machine: N / R decode to another operation than T / B.
  auth_state_machine_control_operation_unbound: 'attempt_defect',
  auth_state_machine_readback_operation_unbound: 'attempt_defect',
  baseline_already_authorized: 'attempt_defect',
  readback_not_ok: 'attempt_defect',
  transition_not_successful: 'attempt_defect',
} as const satisfies Partial<Record<AuthStateMachineRejectCode, RefutedReading>>

const KERNEL = {
  auth_state_machine_control_operation_unobserved: 'flash_suppliable',
  auth_state_machine_readback_operation_unobserved: 'flash_suppliable',
  // C27-W1-K3 auth state machine: a malformed / unattested custody claim is integrity; a mis-ordered, unpaired or
  // window-tainted choreography is host-resuppliable (the host re-runs B < N < T < R under one caller arm).
  principal_missing: 'script_defect',
  flawed_parameter_missing: 'script_defect',
  // The value could be the caller's own password / one-time code: neither a flaw nor a refutation.
  flawed_parameter_may_be_factor: 'inconclusive',
  custody_step_missing: 'script_defect',
  custody_step_aliased: 'script_defect',
  // A state-changing readback over a baseline that was no 403: the script can read the gained authority back instead.
  readback_not_read: 'flash_suppliable',
  // A write readback answered with a redirect or a page: the script can use a read, or a write answered 2xx JSON.
  readback_persistence_unwitnessed: 'flash_suppliable',
  transition_missing_flawed_parameter: 'script_defect',
  credential_swap_unattested: 'script_defect',
  credential_cross_actor: 'script_defect',
  // A readback request that differs from the baseline request is a deterministic SCRIPT shape defect: the kernel refuses
  // the same script identically on every re-run, so it is a malformed-input hard drop, never a host-resuppliable retry.
  readback_shape_mismatch: 'script_defect',
  custody_out_of_order: 'flash_suppliable',
  control_after_readback: 'flash_suppliable',
  control_not_before_transition: 'flash_suppliable',
  control_transition_gap: 'flash_suppliable',
  control_not_paired: 'flash_suppliable',
  control_carries_flawed_parameter: 'flash_suppliable',
  foreign_activity_in_window: 'flash_suppliable',
  confounding_transition_in_window: 'flash_suppliable',
  // Emitted but unregistered until the kernel emitter was typed: pinned at the runtime default (unknown -> inconclusive).
  anon_consent_present: 'inconclusive',
  denied_commit_credential_rotated: 'inconclusive',
  denied_commit_intervening_mutation: 'inconclusive',
  denied_commit_prestate_unwitnessed: 'inconclusive',
} as const satisfies Record<
  Exclude<
    AuthStateMachineRejectCode,
    SharedRejectCode | 'json_walk_budget_exhausted' | keyof typeof REFUTED
  >,
  NonRefutedRejectClass
>

/** `auth_state_machine` oracle reject codes (`kernel/oracles/auth-state-machine.ts`). */
export const AUTH_STATE_MACHINE_REJECT_CODES: OracleRejectCodes = {
  registry: 'auth-state-machine',
  kernel: KERNEL,
  host: {
    // auth_state_machine settlement (`projector/builders/auth-state-machine.ts`): missing steps / flawed-parameter claim, or
    // the kernel relay rejected without a machine code; the claim was never judged (never a refutation).
    auth_state_machine_rejected: 'inconclusive',
    missing_auth_state_machine_steps: 'inconclusive',
    missing_flawed_parameter: 'inconclusive',
  },
  refuted: REFUTED,
}
