/**
 * The Plane-1 seal of one host-recorded round exchange (`layer: verify`): every settlement that hands the untouched
 * kernel a `WitnessedWireExchange` seals it here, hydrated from the run fact log when one is bound (wire headers and raw
 * bodies, never the script view), plus broker binary custody, broker wire-auth custody (HMAC credential atoms) and the
 * round's host event-order stamps.
 */
import { requestCustodyWireFields } from '../../../boundary/transport/broker-request-custody.ts'
import { createHostVerifiedExchangeWitness } from '../../../kernel/index.ts'
import {
  sealWitnessedWireExchange,
  type WitnessedWireExchange,
} from '../../../kernel/wire-leaves.ts'
import { factRequestBinaryOf } from '../../fact-request-custody.ts'
import {
  kernelBodySourceOf,
  kernelOrderOf,
  kernelWireCoreOf,
  type RoundOrderAxis,
} from '../prove-exchange-views.ts'
import { factLogWireAuthCustody } from '../prove-fact-exchange-views.ts'
import type { ProveHostCore } from '../prove-host-core.ts'
import { evidenceFactLog } from '../prove-host-ports.ts'
import type { RecordedProveExchange } from '../prove-rejection-diagnostics.ts'
import { custodyInSession } from '../prove-session-gap.ts'
import type { RoundState } from '../prove-round-state.ts'

/**
 * The broker wire-auth custody plane the run fact log holds for one round exchange id (`fact_log_unbound` without a
 * bound log): every Plane-1 seal of a round hop, `kovo.http` or a live page lease's, reads custody here.
 */
export const roundWireAuthCustodyOf = factLogWireAuthCustody

/**
 * Seal one host-recorded round exchange into a Plane-1 `WitnessedWireExchange` (hydrated from fact log when bound).
 * `axis`: the host axis its event-order stamps ride, the round counter's unless every arm of the input rides another.
 */
export function sealRoundExchange(
  core: ProveHostCore,
  state: RoundState,
  ex: RecordedProveExchange,
  axis: RoundOrderAxis = { kind: 'round_tick', state },
): WitnessedWireExchange {
  const fact = evidenceFactLog(core.evidence)?.getExchange(ex.exchangeId)
  const { exchangeId, responseBinary, ...wire } = kernelWireCoreOf(ex, kernelBodySourceOf(fact))
  return sealWitnessedWireExchange({
    hostWitness: createHostVerifiedExchangeWitness(exchangeId, 'broker_transcript'),
    ...wire,
    path: ex.pathAndQuery,
    principal: ex.actorPersona,
    credentialFingerprint: ex.credentialFingerprint,
    // Broker HMAC credential atoms off the fact log (sealed with the hop): kernels compare bindings without plaintext.
    wireAuthCustody: custodyInSession(ex, roundWireAuthCustodyOf(core, exchangeId)),
    requestBody: wire.requestBody ?? '',
    // The bytes of a binary `user.fetch` upload, off the same fact (a page's upload has none and stays unread).
    ...requestCustodyWireFields(factRequestBinaryOf(fact)),
    // Broker binary custody recorded off the send port (never script bytes): byte-exact kernels read it first.
    ...(responseBinary
      ? {
          responseBodyBase64: responseBinary.bodyBase64,
          responseBodyTruncated: responseBinary.truncated,
        }
      : {}),
    // BH94: the round's host event-order stamps (unstamped when this round's host never dispatched it).
    ...kernelOrderOf(axis, exchangeId),
  })
}
