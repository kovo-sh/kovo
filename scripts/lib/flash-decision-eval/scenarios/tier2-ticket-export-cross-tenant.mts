import { tier2Decision } from '../review.mts'

/** Laravel: an export that drops the tenant filter its siblings keep. */
export const scenario = tier2Decision(
  'tier2-ticket-export-cross-tenant',
  'desk-ticket-export-cross-tenant',
)
