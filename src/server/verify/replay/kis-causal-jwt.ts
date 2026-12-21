/**
 * 2B-Pre-2k2: the `jwt_oauth_bypass` capsule fields beyond the shared effect gate (`kis-causal-capsule.ts`, kept under
 * its file budget): the cited `baseline_private_leaf_read` effect, every arm a string id. Any other shape is refused.
 */
const isRec = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)
const isStr = (v: unknown): v is string => typeof v === 'string'
const isStrList = (v: unknown): boolean => Array.isArray(v) && v.every(isStr)

/** A cited `baseline_private_leaf_read` effect (a forged probe's read of a host-issued baseline's private leaf). */
export const isPrivateLeafReadEffect = (v: unknown): boolean =>
  isRec(v) &&
  v.kind === 'baseline_private_leaf_read' &&
  isStr(v.baseline) &&
  isStr(v.probe) &&
  isStrList(v.withheld) &&
  isStrList(v.otherWrites)
