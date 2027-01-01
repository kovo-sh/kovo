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

/** A cited private-leaf read (a forged probe's read of a host-issued baseline's leaf), or its registered-canary form (D3). */
export const isPrivateLeafReadEffect = (v: unknown): boolean =>
  isRec(v) &&
  (v.kind === 'baseline_private_leaf_read' ||
    (v.kind === 'baseline_canary_leaf_read' && isStr(v.canary))) &&
  isStr(v.baseline) &&
  isStr(v.probe) &&
  isStrList(v.withheld) &&
  isStrList(v.otherWrites)

/**
 * CC0405-D3: a forged write recorded before its request cited a genuine baseline, re-encoded with the one owner read its
 * own effect already cites (a delta round's or a dose's baseline read). The kernel judges it like any cited baseline.
 * `failedStage` is the capsule's recorded kernel reason: a request the D3 kernel itself refused as `baseline_uncited` is
 * no older recording, so it keeps its gap and replays to that refusal, never to a confirmation it did not have.
 */
export function upcastJwtBaseline(
  request: Record<string, unknown>,
  failedStage: unknown,
): Record<string, unknown> {
  if (failedStage === 'baseline_uncited') return request
  const e = request.effect
  if (request.family !== 'jwt_oauth_bypass' || request.baseline !== undefined || !isRec(e))
    return request
  const first: unknown = Array.isArray(e.rounds) ? e.rounds[0] : e.witness
  return isRec(first) && isStr(first.baseline) ? { ...request, baseline: first.baseline } : request
}
