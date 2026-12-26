import { tier2Decision } from '../review.mts'

/** Express: another tenant's editor reads a doc whose list sibling scopes by tenant. */
export const scenario = tier2Decision(
  'tier2-cross-tenant-editor-doc',
  'workspace-tenant-editor-cross-tenant-doc',
)
