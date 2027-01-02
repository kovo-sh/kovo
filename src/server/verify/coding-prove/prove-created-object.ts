/**
 * Whether a recorded write created the object a probe addresses (`layer: verify`, pure over recorded exchanges): it was
 * answered with a value the probe addresses and the write never sent, in its `2xx` body or its created `Location`. It only
 * names candidates; the kernel judges the custody of any it is given.
 */
import { leafVisitor, walkJsonBounded } from '../../kernel/support/bounded-json-walk.ts'
import { mintedLocationSegmentsOf } from './prove-redirect-create.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { isHttp2xx, isReadOperationRequest, requestTargetsOf } from './prove-request-targets.ts'

/** The writes among `earlier` that created an object `probe` addresses, in the order given. */
export function createsOfProbedObject(
  earlier: readonly RecordedProveExchange[],
  probe: RecordedProveExchange,
): readonly RecordedProveExchange[] {
  const addressed = new Set(requestTargetsOf(probe).filter(v => v !== ''))
  return earlier.filter(e => {
    if (isReadOperationRequest(e)) return false
    if (mintedLocationSegmentsOf(e).some(({ value }) => addressed.has(value))) return true
    if (!isHttp2xx(e.status)) return false
    const sent = new Set(requestTargetsOf(e))
    let isNamed = false
    // A walk past its ceiling before the value is seen names no create: the settlement keeps its own words.
    walkJsonBounded(
      e.responseJson,
      leafVisitor(leaf => {
        isNamed ||= addressed.has(String(leaf)) && !sent.has(String(leaf))
      }),
    )
    return isNamed
  })
}
