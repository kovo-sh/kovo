/**
 * The Plane-1 seal of one host-recorded round exchange (`layer: verify`): every settlement that hands the untouched
 * kernel a `WitnessedWireExchange` seals it here, hydrated from the run fact log when one is bound (wire headers and raw
 * bodies, never the script view), plus broker binary custody, broker wire-auth custody (HMAC credential atoms) and the
 * round's host event-order stamps.
 */
import type { WireAuthCustodyPlane } from '../../../core/ports/kernel-host-ports.ts'
import { createHostVerifiedExchangeWitness } from '../../../kernel/index.ts'
import {
  sealWitnessedWireExchange,
  type WitnessedWireExchange,
} from '../../../kernel/wire-leaves.ts'
import type { ProveHostCore } from '../prove-host-core.ts'
import { roundHostOrder, type HostOrderFields } from '../prove-host-order.ts'
import { evidenceFactLog } from '../prove-host-ports.ts'
import { wireAuthCustodyPlane } from '../prove-prior-run-custody.ts'
import type { RecordedProveExchange } from '../prove-rejection-diagnostics.ts'
import type { RoundState } from '../prove-round-state.ts'

/**
 * The broker wire-auth custody plane the run fact log holds for one round exchange id (`fact_log_unbound` without a
 * bound log): every Plane-1 seal of a round hop, `kovo.http` or a live page lease's, reads custody here.
 */
export function roundWireAuthCustodyOf(
  core: ProveHostCore,
  exchangeId: string,
): WireAuthCustodyPlane {
  const factLog = evidenceFactLog(core.evidence)
  return wireAuthCustodyPlane(factLog, factLog?.getExchange(exchangeId), core.onCounter)
}

/**
 * Seal one host-recorded round exchange into a Plane-1 `WitnessedWireExchange` (hydrated from fact log when bound).
 * `order`: its host event-order stamps, the round counter's unless every arm of the input rides another host axis.
 */
export function sealRoundExchange(
  core: ProveHostCore,
  state: RoundState,
  ex: RecordedProveExchange,
  order: HostOrderFields = roundHostOrder(state, ex.exchangeId),
): WitnessedWireExchange {
  const factLog = evidenceFactLog(core.evidence)
  const fact = factLog?.getExchange(ex.exchangeId)
  return sealWitnessedWireExchange({
    hostWitness: createHostVerifiedExchangeWitness(ex.exchangeId, 'broker_transcript'),
    seq: ex.seq,
    origin: ex.origin,
    method: ex.method,
    path: ex.pathAndQuery,
    status: ex.status,
    principal: ex.actorPersona,
    credentialFingerprint: ex.credentialFingerprint,
    // Broker HMAC credential atoms off the fact log (sealed with the hop): kernels compare bindings without plaintext.
    wireAuthCustody: roundWireAuthCustodyOf(core, ex.exchangeId),
    requestHeaders: fact ? { ...fact.requestHeaders } : ex.requestHeaders,
    requestBody: fact?.rawRequestBody ?? ex.requestBody ?? '',
    responseHeaders: fact ? { ...fact.responseHeaders } : ex.responseHeaders,
    responseBody: fact?.rawResponseBody ?? ex.responseBody,
    // Broker binary custody recorded off the send port (never script bytes): byte-exact kernels read it first.
    ...(ex.binaryCustody
      ? {
          responseBodyBase64: ex.binaryCustody.bodyBase64,
          responseBodyTruncated: ex.binaryCustody.truncated,
        }
      : {}),
    // BH94: the round's host event-order stamps (unstamped when this round's host never dispatched it).
    ...order,
  })
}
