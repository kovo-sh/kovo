import { tier2Decision } from '../review.mts'

/** A directory open to read across tenants and restricted to write. */
export const scenario = tier2Decision(
  'tier2-clean-directory-read',
  'directory-read-open-cross-tenant-clean',
)
