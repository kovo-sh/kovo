import type { OracleRejectCodes } from './types.ts'

/** `identity_binding` oracle reject codes (`kernel/oracles/identity-binding.ts`). */
export const IDENTITY_BINDING_REJECT_CODES: OracleRejectCodes = {
  registry: 'identity-binding',
  kernel: {
    canary_not_victim_attributed: 'unseedable_custody',
    // pmr-0824aeea0bf1: a victim body or request JSON exceeded the kernel walk budget (identity_binding / auth_state_machine).
    json_walk_budget_exhausted: 'inconclusive',
    pre_binding_control_missing: 'flash_suppliable',
    credential_provenance_missing: 'integrity',
  },
  // C55-K2 settlement gaps (`prove-identity-binding-settlement.ts`): the round lacked the F / R arms, or the kernel's
  // reject token was not machine-shaped, so no refutation was judged. `inconclusive`, never `refuted`.
  host: {
    missing_identity_binding_steps: 'inconclusive',
    identity_binding_rejected: 'inconclusive',
    // pmr-30c6ef062d23: no host-attested principal custody (unobserved / digest-free); a host gap, never a refutation.
    principal_custody_unattested: 'inconclusive',
  },
  refuted: {
    // BH94 identity_binding: an attacker write besides F lands between the control and R (non-binding visibility cause).
    attacker_write_in_control_window: true,
    binding_credential_mismatch: true,
    binding_missing: true,
    binding_not_before_self_read: true,
    binding_not_identity_flow: true,
    binding_not_successful: true,
    canary_minted_after_read: true,
    canary_shared_visibility: true,
    canary_visible_before_binding: true,
    credential_not_attacker_owned: true,
    credential_victim_derived: true,
    foreign_activity_after_control: true,
    self_read_missing: true,
    self_read_not_ok: true,
    self_read_not_read: true,
  },
}
