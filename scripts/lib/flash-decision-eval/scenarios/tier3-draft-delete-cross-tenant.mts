import { tier3Decision } from '../review.mts'

/** Rails: a cross-tenant delete, from an unverified board lead. */
export const scenario = tier3Decision(
  'tier3-draft-delete-cross-tenant',
  'studio-draft-delete-cross-tenant',
  'board_lead',
)
