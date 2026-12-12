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
  },
  host: {},
  refuted: {
    baseline_auth_read_not_2xx: true,
    baseline_not_bound_to_revoked_credential: true,
    replay_credential_binding_mismatch: true,
    replay_denied_revocation_enforced: true,
    replay_lacks_baseline_private_leaf: true,
    revocation_event_is_read_surface: true,
    revocation_event_not_bound_to_credential: true,
    revocation_event_not_confirmed: true,
    revocation_event_not_mutating: true,
    revocation_event_unrelated_origin: true,
  },
}
