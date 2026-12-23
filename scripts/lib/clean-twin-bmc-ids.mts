/**
 * Every family id of the bounded model checker: the type of `BmcFamilyId`, and the names a `Bmc-family:` commit trailer
 * may carry. A dependency-free leaf: the pre-enqueue gate (`pre-enqueue-clean-twin-fuzz.mts`) reads the ids without
 * the engine (`clean-twin-bmc.mts`), whose fact types reach the whole kernel, or an async family load.
 */
export const BMC_FAMILY_IDS = [
  'jwt_auth',
  'header_redirect_cors',
  'causal_tenancy_rbac',
  'state_race',
  'db_bracket',
  'browser_csrf',
  'missing_auth',
] as const
export type BmcFamilyId = (typeof BMC_FAMILY_IDS)[number]
