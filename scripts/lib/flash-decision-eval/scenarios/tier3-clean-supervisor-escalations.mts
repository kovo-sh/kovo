import { tier3Decision } from '../review.mts'

/** Django: a supervisor reads what only supervisors may. */
export const scenario = tier3Decision(
  'tier3-clean-supervisor-escalations',
  'portal-escalations-supervisor',
  'kernel_reject',
)
