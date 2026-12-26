import { tier3Decision } from '../review.mts'

/** Spring: a supervisor-only write whose guard was left out. */
export const scenario = tier3Decision(
  'tier3-refund-cancel-rbac',
  'orders-refund-cancel-rbac',
  'kernel_reject',
)
