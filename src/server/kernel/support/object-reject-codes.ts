/**
 * The reject codes of the retired object-binding graph (types only). Recorded capsules still carry them, and the anonymous
 * read judge spells its own object gaps with the same literals (`verify/leads/reject-codes/tenancy.ts` classifies each).
 */

export type ObjectBindingRejectCode =
  | 'unattested_seed_lacks_non_entitlement'
  | 'shared_container_entitled'
  | 'owner_is_probe_principal'
  | 'tenant_relation_undecidable'
  | 'probe_target_object_mismatch'
  | 'victim_object_binding_missing'
  | 'victim_anchor_unverified'
  | 'victim_anchor_public_or_shared'
  | 'intervening_share_or_grant'
  | 'negative_control_missing_or_csrf'
  | 'missing_same_operation_denied_control'
  | 'canary_absent_from_probe_data'
  | 'baseline_id_invalid'
  | 'baseline_object_in_attacker_collection'
