/**
 * 2B-Pre-2k2: the `jwt_oauth_bypass` capsule fields beyond the shared effect gate (`kis-causal-capsule.ts`, kept under
 * its file budget): the JWT wire carrier and the cited `baseline_private_leaf_read` effect, every arm a string id. Any other shape is refused.
 */
import { isRec, isStr, isStrList } from './kis-capsule-arms.ts'

/** C-44: the closed `JwtWireCarrier` union as a recorded capsule spells it. */
export const isJwtWireCarrier = (v: unknown): boolean => {
  if (!isRec(v)) return false
  if (v.kind === 'authorization_bearer') return true
  if (v.kind === 'cookie' || v.kind === 'custom_header' || v.kind === 'query_param')
    return isStr(v.name)
  return (
    v.kind === 'body_field' && isStrList(v.path) && (v.format === 'json' || v.format === 'form')
  )
}

/** A cited `baseline_private_leaf_read` effect (a forged probe's read of a host-issued baseline's private leaf). */
export const isPrivateLeafReadEffect = (v: unknown): boolean =>
  isRec(v) &&
  v.kind === 'baseline_private_leaf_read' &&
  isStr(v.baseline) &&
  isStr(v.probe) &&
  isStrList(v.withheld) &&
  isStrList(v.otherWrites)
