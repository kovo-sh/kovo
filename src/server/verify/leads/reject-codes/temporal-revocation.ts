import type { OracleRejectCodes } from './types.ts'

/** `temporal_revocation` oracle reject codes (`kernel/oracles/temporal-revocation.ts`). */
export const TEMPORAL_REVOCATION_REJECT_CODES: OracleRejectCodes = {
  registry: 'temporal-revocation',
  kernel: {
    anon_control_invalid: 'flash_suppliable',
    // BH6-C23: a caller-labelled logout / token revocation without a host revocation witness or witnessed effect is suppliable.
    revocation_effect_unwitnessed: 'flash_suppliable',
    unknown_temporal_revocation_mode: 'integrity',
    unknown_revocation_kind: 'integrity',
    non_monotonic_revocation_sequence: 'integrity',
    revocation_event_not_bound_to_principal: 'integrity',
    // JUDGE-TEMPORAL-REVOCATION-KINDS: revoker-issued account / grant / share revocations.
    revocation_event_not_issued_by_revoker: 'integrity',
    grant_witness_missing: 'flash_suppliable',
    pre_grant_control_not_bound: 'integrity',
    grant_event_not_bound: 'integrity',
    grant_resource_unbound: 'integrity',
    grant_witness_leaves_truncated: 'integrity',
  },
  host: {
    // temporal_revocation settlement (`prove-temporal-revocation-settlement.ts`): missing revocation kind / arms, a
    // scrubbed or unrecorded wire credential, or a kernel relay without a machine code; never judged (never a refutation).
    missing_revocation_kind: 'inconclusive',
    missing_temporal_revocation_arms: 'inconclusive',
    temporal_revocation_credential_plane_scrubbed: 'inconclusive',
    temporal_revocation_rejected: 'inconclusive',
    temporal_revocation_wire_record_missing: 'inconclusive',
  },
  refuted: {
    baseline_auth_read_not_2xx: true,
    baseline_not_bound_to_revoked_credential: true,
    replay_credential_binding_mismatch: true,
    replay_denied_revocation_enforced: true,
    replay_lacks_baseline_private_leaf: true,
    // Access predates the grant / the surviving data is not the revoked target's / a disable that is a membership change.
    pre_grant_control_not_refused: true,
    retained_leaf_not_from_revoked_grant: true,
    revocation_effect_not_account_scoped: true,
    revocation_deleted_revoked_target: true,
    revocation_event_is_read_surface: true,
    revocation_event_not_bound_to_credential: true,
    revocation_event_not_confirmed: true,
    revocation_event_not_mutating: true,
    revocation_event_unrelated_origin: true,
  },
}
