/**
 * 2B-Pre-2k2: the `jwt_oauth_bypass` capsule fields beyond the shared effect gate (`kis-causal-capsule.ts`, kept under
 * its file budget): the cited `baseline_private_leaf_read` effect, every arm a string id. Any other shape is refused.
 */
import { isRec, isStr, isStrList } from './kis-capsule-arms.ts'

/** A cited `baseline_private_leaf_read` effect (a forged probe's read of a host-issued baseline's private leaf). */
export const isPrivateLeafReadEffect = (v: unknown): boolean =>
  isRec(v) &&
  v.kind === 'baseline_private_leaf_read' &&
  isStr(v.baseline) &&
  isStr(v.probe) &&
  isStrList(v.withheld) &&
  isStrList(v.otherWrites)
