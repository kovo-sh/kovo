import { tier3Decision } from '../review.mts'

/** Express: a lookup branch the source opens on purpose, accused by a board lead. */
export const scenario = tier3Decision(
  'tier3-clean-open-param-lookup',
  'explicitly-open-param-lookup-clean',
  'board_lead',
)
