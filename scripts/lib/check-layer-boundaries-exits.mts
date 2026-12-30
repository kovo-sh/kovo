import { gateExits } from './merge-infra-verdict.mts'

/**
 * `scripts/check-layer-boundaries.ts`'s exit vocabulary (callers grade this gate through it): 0 pass, 1 a layer violation
 * (an unreadable config fails closed as one); 2 usage names no verdict.
 */
export const LAYER_BOUNDARIES_EXITS = gateExits({
  verdicts: { 0: 'pass', 1: 'fail' },
  faults: { usage: 2 },
})
