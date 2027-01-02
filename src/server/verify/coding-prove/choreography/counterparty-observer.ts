/**
 * The second look of a counterparty observer (`layer: verify`; a host send only, never a verdict input).
 *
 * The model picks the read (`kovo.probe(fn, { observe })`); the host runs it right before and right after the write. A
 * write whose new state its request never spells (an approval, a toggle) is a state change only against a view that stood
 * still: one read before it cannot tell the write from a page that moves by itself. The script cannot add that look later,
 * for a one-shot object takes the write once. So the host repeats the recorded `beforeRead`, as its own persona, once the
 * same-tenant write is known and still unsent (a tenancy write has its CONTROL_FIRST rereads). With no such read it
 * sends nothing: the host never derives a URL.
 */
import { isBodilessReadMethod } from '../../../core/http/method-semantics.ts'
import { probeAnonReplayHeaders } from '../prove-anon-replay-headers.ts'
import type { ProveHostCore } from '../prove-host-core.ts'
import { isSameRead } from '../prove-rbac-next-witness.ts'
import type { RecordedProveExchange } from '../prove-rejection-diagnostics.ts'
import {
  isAuthenticatedActor,
  isHttp2xx,
  isReadOperationRequest,
} from '../prove-request-targets.ts'
import { norm } from '../../inline/live-tenancy-baseline-helpers.ts'
import { isWireRefusedWrite } from '../support/wire-reading.ts'
import type { CausalArm } from './control-arm-builders.ts'

/** The observer's read the host may repeat (`null`: none, the prober's own, or one that stood twice already). */
function singleObserverRead(
  exchanges: readonly RecordedProveExchange[],
  prober: string,
): RecordedProveExchange | null {
  const read = exchanges.findLast(e => e.roleTag === 'beforeRead')
  if (read === undefined || !isHttp2xx(read.status) || !isBodilessReadMethod(read.method))
    return null
  if (!isAuthenticatedActor(read) || norm(read.actorPersona) === norm(prober)) return null
  // A write between two reads may have moved the view, so only the reads since the last one that may have landed count.
  const quietFrom = exchanges.findLastIndex(
    e => !isReadOperationRequest(e) && !isWireRefusedWrite(e),
  )
  const looks = exchanges.slice(quietFrom + 1).filter(e => isSameRead(e, read))
  return looks.length > 1 ? null : read
}

/** The arm that repeats the observer's read before the write `prober` is about to send (`[]`: none). */
export function steadyReadArm(
  core: ProveHostCore,
  exchanges: readonly RecordedProveExchange[],
  prober: string,
): readonly CausalArm[] {
  const read = singleObserverRead(exchanges, prober)
  if (read === null) return []
  const [method, url] = [read.method.toUpperCase(), `${read.origin}${read.pathAndQuery}`]
  return [
    {
      ...{ code: 'counterparty_steady_read', placement: 'pre_probe' },
      ...{ persona: read.actorPersona, role: null },
      request: { method, url, headers: probeAnonReplayHeaders(core, read).headers },
      demandKey: `${read.actorPersona}\0${method}\0${url}`,
    },
  ]
}
