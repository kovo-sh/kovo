import type { CrossAccountEnrollmentRejectCode } from '../../../kernel/oracles/cross-account-enrollment.ts'
import type { SharedRejectCode } from './shared.ts'
import type { NonRefutedRejectClass, OracleRejectCodes, RefutedReading } from './types.ts'

const REFUTED = {
  // The factor opened the actor's own account although the write named the owner: the target bound it safely.
  self_enrollment_actor_retained: 'target_safe',
  // A refused write or another account's session; the first may also be a malformed request, the second an unread `Me`.
  cae_enrollment_refused: 'attempt_defect',
  session_not_owner: 'attempt_defect',
  // A stub that accepts any factor, or data everyone reads: another attempt may still isolate an enrollment.
  pre_enrollment_accepted: 'attempt_defect',
  decoy_accepted: 'attempt_defect',
  anon_reaches_private_before: 'attempt_defect',
  anon_reaches_private_after: 'attempt_defect',
  peer_reaches_private: 'attempt_defect',
  actor_reaches_private_before: 'attempt_defect',
  actor_reaches_private_after: 'attempt_defect',
  // The owner took part, or the round carried an owner secret: this attempt shows no missing check.
  foreign_consent_mutation: 'attempt_defect',
  vault_secret_carried: 'attempt_defect',
  vault_credential_on_probe: 'attempt_defect',
  factor_preexisting: 'attempt_defect',
  credential_not_fresh: 'attempt_defect',
  registration_identifier_not_fresh: 'attempt_defect',
} as const satisfies Record<string, RefutedReading>

const KERNEL = {
  // An existing persona may hold a delegated grant the wire cannot show: Tier 2 reviews it, Tier 1 never judges it.
  actor_authority_foreign: 'inconclusive',
  cae_transcript_incomplete: 'script_defect',
  cae_arm_unattested: 'script_defect',
  cae_arm_unobserved: 'inconclusive',
  cae_order_unproven: 'flash_suppliable',
  cae_custody_mismatch: 'script_defect',
  cae_session_not_isolated: 'flash_suppliable',
  cae_foreign_window_exchange: 'flash_suppliable',
  cae_prior_run_grant_veto: 'inconclusive',
  cae_canary_not_victim_attributed: 'unseedable_custody',
  cae_read_not_single_operation: 'flash_suppliable',
  cae_principals_not_distinct: 'flash_suppliable',
  // Also covers a read whose status or envelope has no single success reading, so it is no observed absence.
  canary_absent_in_enrolled_read: 'inconclusive',
  cae_canary_disclosed_elsewhere: 'inconclusive',
  cae_private_control_unsettled: 'flash_suppliable',
  registration_identifier_not_host_minted: 'flash_suppliable',
  actor_lineage_unechoed: 'flash_suppliable',
  target_name_not_public: 'flash_suppliable',
  argument_untraced: 'flash_suppliable',
  enrolled_factor_unobserved: 'flash_suppliable',
  ceremony_slot_parity_mismatch: 'flash_suppliable',
  control_factor_mismatch: 'flash_suppliable',
  me_carries_selector: 'flash_suppliable',
  owner_identity_unattested: 'inconclusive',
  identity_path_array_segment: 'inconclusive',
  self_identity_not_caller_varying: 'inconclusive',
} as const satisfies Record<
  Exclude<CrossAccountEnrollmentRejectCode, SharedRejectCode | keyof typeof REFUTED>,
  NonRefutedRejectClass
> &
  Record<string, NonRefutedRejectClass>

/** `cross_account_enrollment` oracle reject codes (`kernel/oracles/cross-account-enrollment.ts`). */
export const CROSS_ACCOUNT_ENROLLMENT_REJECT_CODES: OracleRejectCodes = {
  registry: 'cross-account-enrollment',
  kernel: KERNEL,
  host: {},
  refuted: REFUTED,
}
