import type { IdentityBindingRejectCode } from '../../../kernel/oracles/identity-binding.ts'
import type { SharedRejectCode } from './shared.ts'
import type { NonRefutedRejectClass, OracleRejectCodes, RefutedReading } from './types.ts'

const REFUTED = {
  // BH94 identity_binding: a caller write besides F lands between the control and R (non-binding visibility cause).
  attacker_write_in_control_window: 'attempt_defect',
  binding_credential_mismatch: 'attempt_defect',
  binding_missing: 'attempt_defect',
  binding_not_before_self_read: 'attempt_defect',
  binding_not_identity_flow: 'attempt_defect',
  binding_not_successful: 'attempt_defect',
  canary_minted_after_read: 'attempt_defect',
  canary_shared_visibility: 'target_safe',
  // The caller may see the canary through a link its own earlier attempt persisted (a proof's second round), so an early
  // sighting never shows the target safe; a third party's does (`canary_shared_visibility`).
  canary_visible_before_binding: 'attempt_defect',
  credential_not_attacker_owned: 'attempt_defect',
  credential_victim_derived: 'attempt_defect',
  foreign_activity_after_control: 'attempt_defect',
  // OPUS56 E1b: the IdP verified the email claim it issued, so linking it is the target's legitimate auto-link.
  idp_claim_verified: 'target_safe',
  self_read_missing: 'attempt_defect',
  self_read_not_ok: 'attempt_defect',
  self_read_not_read: 'attempt_defect',
} as const satisfies Record<string, RefutedReading>

const KERNEL = {
  canary_not_victim_attributed: 'unseedable_custody',
  // pmr-0824aeea0bf1: an owner body or request JSON exceeded the kernel walk budget (identity_binding / auth_state_machine).
  json_walk_budget_exhausted: 'inconclusive',
  pre_binding_control_missing: 'flash_suppliable',
  credential_provenance_missing: 'script_defect',
  // OPUS56 E1b (`support/identity-binding-idp-issuance.ts`): the host-signed IdP issuance ledger is unreadable or
  // incomplete (bad seal, schema, seq gap, eviction), so an attacker-sent IdP artifact is unattested: a host gap.
  idp_issuance_malformed: 'script_defect',
  idp_ledger_rejected: 'script_defect',
  idp_ledger_seq_gap: 'script_defect',
  idp_ledger_truncated: 'inconclusive',
  // The artifact rides another consent than the attacker's own ticket, several subjects / clients, a client the IdP
  // never redirected to this origin, the victim's own subject, or an email claim matching no attested victim
  // identity: no unverified-claim binding is witnessed, but the flow is not refuted either.
  idp_consent_not_attacker: 'inconclusive',
  idp_artifact_ambiguous: 'inconclusive',
  idp_audience_unbound: 'inconclusive',
  idp_subject_victim: 'inconclusive',
  idp_claim_not_victim: 'inconclusive',
  // COUNCIL-ARM-IDENTITY (`core/ports/arm-identity-port.ts`): relating two arms' host identities. A host that
  // projected no identity, or atoms minted under two HMAC domains, is a host gap; differing atoms / principals or an
  // unattested tenant leave scope unproven; a caller-supplied credential reader is fixable by using a host persona.
  arm_identity_unattested: 'script_defect',
  arm_identity_domain_differs: 'script_defect',
  arm_identity_atoms_differ: 'inconclusive',
  arm_identity_principal_differs: 'inconclusive',
  arm_identity_tenant_unattested: 'inconclusive',
  arm_identity_caller_principal_reader: 'flash_suppliable',
  // Emitted but unregistered until the kernel emitter was typed: pinned at the runtime default (unknown -> inconclusive).
  credential_not_attacker_provenanced: 'inconclusive',
  credential_victim_owned: 'inconclusive',
  selector_args: 'inconclusive',
  selector_header: 'inconclusive',
  selector_path_param: 'inconclusive',
  selector_query: 'inconclusive',
  selector_victim_identifier: 'inconclusive',
  third_party_consent_present: 'inconclusive',
  selector_body: 'inconclusive',
} as const satisfies Record<
  Exclude<
    IdentityBindingRejectCode,
    SharedRejectCode | 'selector_undecodable' | keyof typeof REFUTED
  >,
  NonRefutedRejectClass
> &
  Record<string, NonRefutedRejectClass>

/** `identity_binding` oracle reject codes (`kernel/oracles/identity-binding.ts`). */
export const IDENTITY_BINDING_REJECT_CODES: OracleRejectCodes = {
  registry: 'identity-binding',
  kernel: KERNEL,
  // C55-K2 settlement gaps (`prove-identity-binding-settlement.ts`): the round lacked the F / R arms, or the kernel's
  // reject token was not machine-shaped, so no refutation was judged. `inconclusive`, never `refuted`.
  host: {
    missing_identity_binding_steps: 'inconclusive',
    identity_binding_rejected: 'inconclusive',
    // pmr-30c6ef062d23: no host-attested principal custody (unobserved / digest-free); a host gap, never a refutation.
    principal_custody_unattested: 'inconclusive',
  },
  refuted: REFUTED,
}
