import type { TemporalRevocationCausalReject } from '../../../kernel/causal/adapters/temporal-revocation-adapter.ts'
import type { TemporalRevocationRejectCode } from '../../../kernel/oracles/family-5.ts'
import type { NonRefutedRejectClass, OracleRejectCodes, RefutedReading } from './types.ts'

const REFUTED = {
  baseline_auth_read_not_2xx: 'attempt_defect',
  baseline_not_bound_to_revoked_credential: 'attempt_defect',
  replay_denied_revocation_enforced: 'target_safe',
  replay_lacks_baseline_private_leaf: 'attempt_defect',
  // Access predates the grant / the surviving data is not the revoked target's / a disable that is a membership change.
  pre_grant_control_not_refused: 'attempt_defect',
  retained_leaf_not_from_revoked_grant: 'attempt_defect',
  revocation_effect_not_account_scoped: 'attempt_defect',
  revocation_deleted_revoked_target: 'attempt_defect',
  revocation_event_is_read_surface: 'attempt_defect',
  revocation_event_not_bound_to_credential: 'attempt_defect',
  revocation_event_not_confirmed: 'attempt_defect',
  revocation_event_not_mutating: 'attempt_defect',
  revocation_event_unrelated_origin: 'attempt_defect',
} as const satisfies Record<string, RefutedReading>

const KERNEL = {
  anon_control_invalid: 'flash_suppliable',
  // BH6-C23: a caller-labelled logout / token revocation without a host revocation witness or witnessed effect is suppliable.
  revocation_effect_unwitnessed: 'flash_suppliable',
  // The replay arm is not the baseline's exact request + credential (a mislabelled / swapped baseline-vs-effect arm
  // layout): a script-shape miss the next round re-arms, never a target refutation that poisons the lead.
  replay_credential_binding_mismatch: 'flash_suppliable',
  unknown_temporal_revocation_mode: 'script_defect',
  unknown_revocation_kind: 'script_defect',
  non_monotonic_revocation_sequence: 'script_defect',
  revocation_event_not_bound_to_principal: 'script_defect',
  // JUDGE-TEMPORAL-REVOCATION-KINDS: revoker-issued account / grant / share revocations.
  revocation_event_not_issued_by_revoker: 'script_defect',
  grant_witness_missing: 'flash_suppliable',
  pre_grant_control_not_bound: 'script_defect',
  grant_event_not_bound: 'script_defect',
  grant_resource_unbound: 'script_defect',
  grant_witness_leaves_truncated: 'script_defect',
  // GEN10-W2 `fresh_login_denied` (`freshLoginRejection`): the identical login granted before the
  // revocation and refused 401 / 403 after it; a missing / mislabelled control is a script-shape miss.
  fresh_login_denied_missing: 'flash_suppliable',
  fresh_login_control_not_applicable: 'flash_suppliable',
  fresh_login_control_not_bound: 'flash_suppliable',
  fresh_login_granted_not_minting: 'flash_suppliable',
  fresh_login_denial_inconclusive: 'flash_suppliable',
  // The identical login still succeeds: this revocation never took effect (an unapplied reset is retried, never refuted).
  fresh_login_still_granted: 'flash_suppliable',
  // Several credentials rode the replay and none was shown necessary: the next round isolates one (never a refutation).
  multi_atom_credential_unablated: 'flash_suppliable',
  // A cited host restart whose own controls do not hold: the round proves nothing either way (never a refutation).
  cold_restart_anon_not_refused: 'inconclusive',
  cold_restart_control_shares_credential: 'inconclusive',
  cold_restart_control_surface_unbound: 'inconclusive',
  cold_restart_control_unserved: 'inconclusive',
  cold_restart_not_credential_revoke: 'inconclusive',
  cold_restart_order_unproven: 'inconclusive',
  cold_restart_refusal_unwitnessed: 'inconclusive',
  cold_restart_unattested: 'inconclusive',
  // LKD W0d: the `adaptTemporalRevocation` codes no table named. Each keeps the class an unregistered code already read
  // as, so naming them admits no new lead; `satisfies` now fails `tsc` on the next unnamed one.
  anon_control_straddles_revocation: 'inconclusive',
  effect_baseline_after_revoke: 'inconclusive',
  effect_precedes_revoke: 'inconclusive',
  effect_witness_other_grant: 'inconclusive',
  effect_witness_unbound: 'inconclusive',
  fresh_login_after_baseline: 'inconclusive',
  fresh_login_denied: 'inconclusive',
  fresh_login_not_bound: 'inconclusive',
  fresh_login_refusal_precedes_revoke: 'inconclusive',
  grant_event_after_baseline: 'inconclusive',
  host_order_partially_stamped: 'inconclusive',
  login_repeat_precedes_revoke: 'inconclusive',
  own_read_after_revoke: 'inconclusive',
  pre_grant_control_after_grant: 'inconclusive',
  replay_is_issuer_session: 'inconclusive',
  replay_precedes_effect: 'inconclusive',
  replay_precedes_fresh_login_refusal: 'inconclusive',
  // c60-50098b58e6: the replayed read was refused later in the round (still propagating); never a refutation.
  revocation_denied_after_replay: 'inconclusive',
  revocation_effect_authz_only: 'inconclusive',
  revocation_effect_on_replayed_surface: 'inconclusive',
  revocation_effect_redirect_not_login_challenge: 'inconclusive',
  revocation_effect_redirect_unlike_anon: 'inconclusive',
  sibling_grant_reissued: 'inconclusive',
  sibling_grant_unserved: 'inconclusive',
} as const satisfies Record<
  Exclude<
    TemporalRevocationRejectCode | TemporalRevocationCausalReject,
    // `reject-codes/shared.ts` owns this one for every anonymous control.
    keyof typeof REFUTED | 'anon_control_inconclusive'
  >,
  NonRefutedRejectClass
> &
  Record<string, NonRefutedRejectClass>

/** `temporal_revocation` reject codes (causal `adaptTemporalRevocation` misses and the prove-host settlement). */
export const TEMPORAL_REVOCATION_REJECT_CODES: OracleRejectCodes = {
  registry: 'temporal-revocation',
  kernel: KERNEL,
  host: {
    // temporal_revocation settlement (`prove-temporal-revocation-settlement.ts`): missing revocation kind / arms, a
    // scrubbed or unrecorded wire credential, or a kernel relay without a machine code; never judged (never a refutation).
    missing_revocation_kind: 'inconclusive',
    missing_temporal_revocation_arms: 'inconclusive',
    // `prove-cold-restart.ts`: the host cannot attest that the restart the round asked for completed.
    temporal_cold_restart_unfinished: 'inconclusive',
    temporal_revocation_credential_plane_scrubbed: 'inconclusive',
    // C104a W1: broker custody shows one persona riding different credentials behind one vault-scrubbed plane.
    temporal_revocation_credential_binding_diverged: 'inconclusive',
    temporal_revocation_rejected: 'inconclusive',
    temporal_revocation_wire_record_missing: 'inconclusive',
    // DJ-SSM S3 (`prove-temporal-subject-custody.ts`): an account-scoped revocation of a shared run persona; the next
    // round revokes a principal provisioned for it (never a refutation).
    temporal_subject_is_shared_persona: 'flash_suppliable',
  },
  refuted: REFUTED,
}
