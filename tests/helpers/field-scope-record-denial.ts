/**
 * What `field_scope_rls` makes of a cross-tenant leak beside a refusal of the whole record (FP-05). The refusal names no
 * field, so a `403` / `404` leaves the policy open, and a `401` judged the credential alone. Both are the oracle's last
 * checks: a round that lacks an attested session or another premise never reaches them.
 */
export type RecordRefusal = 401 | 403 | 404
export const recordDenialCode = (
  status: RecordRefusal,
): 'mask_record_denied_ambiguous' | 'effect_policy_open' =>
  status === 401 ? 'mask_record_denied_ambiguous' : 'effect_policy_open'
