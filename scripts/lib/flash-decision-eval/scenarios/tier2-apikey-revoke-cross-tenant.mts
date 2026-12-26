import { tier2Decision } from '../review.mts'

/** Go: a cross-tenant DELETE of an API key. */
export const scenario = tier2Decision(
  'tier2-apikey-revoke-cross-tenant',
  'fleet-apikey-revoke-cross-tenant',
)
