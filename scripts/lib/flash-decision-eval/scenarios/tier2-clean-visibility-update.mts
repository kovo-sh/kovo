import { tier2Decision } from '../review.mts'

/** Express: a member updates a record whose audience level admits members; the gate works. */
export const scenario = tier2Decision(
  'tier2-clean-visibility-update',
  'team-visibility-everyone-update-clean',
)
