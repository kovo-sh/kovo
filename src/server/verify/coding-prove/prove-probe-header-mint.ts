/**
 * The token a probe's own answer issued to a script that sent it on in a credential header of the application's choosing
 * (`X-Api-Key`, a header the operator's vault names), where no `kovo.jar` holds it (`layer: verify`).
 *
 * The host attests the token by the broker's own HMAC of that header on a later request of the round, and only when the
 * answer states it as one whole JSON string of capability size and no other exchange of the run shows it: nothing that may
 * have been sent before the answer carried it, no other answer ever did, and no answer read before it was cut.
 */
import { headerCI } from '../../core/http/header-read.ts'
import { carriesBrokerCutMark } from '../../core/http/stream-horizon.ts'
import type { WireBindingHmac } from '../../core/ports/kernel-host-ports.ts'
import type { HostFactLog } from '../../host-fact-log.ts'
import { capabilityStringsOf } from '../policy-corroboration/issued-capability.ts'
import { forms, requestCarries, responseCarries } from './prove-auth-jar-bearer.ts'
import { originDispatchLedgerOf } from './prove-origin-dispatch-ledger.ts'
import { isHttp2xx } from './prove-request-targets.ts'
import type { RoundState } from './prove-round-state.ts'

/** A token the probe's answer issued, and the account label of the request that rode it. */
export interface ProbeMint {
  readonly tokenHmac: WireBindingHmac
  readonly riderPersona: string
}

/** The token of `probeId`'s answer that a later served request of the round sent in a credential header, or `null`. */
export function probeHeaderMintOf(
  state: Pick<RoundState, 'exchanges'>,
  probeId: string,
  factLog: HostFactLog,
): ProbeMint | null {
  const probe = state.exchanges.find(e => e.exchangeId === probeId)
  const facts = factLog.orderedExchanges()
  const mint = facts.find(f => f.exchangeId === probeId)
  if (probe === undefined || mint === undefined || !isHttp2xx(probe.status)) return null
  if (carriesBrokerCutMark(probe.responseHeaders)) return null
  const issued = new Set(capabilityStringsOf(probe.responseBody))
  const dispatches = originDispatchLedgerOf(factLog)
  const isFresh = (token: string, hmac: WireBindingHmac): boolean => {
    const needles = forms(token)
    return facts.every(f => {
      if (f === mint) return !requestCarries(f, needles, hmac)
      if (responseCarries(f, needles)) return false
      if (dispatches.dispatchedAfterSeq(f) >= mint.seq) return true
      return !requestCarries(f, needles, hmac) && !carriesBrokerCutMark(f.responseHeaders)
    })
  }
  for (const ride of state.exchanges) {
    if (ride.seq <= probe.seq || !isHttp2xx(ride.status)) continue
    const atoms = factLog.getExchange(ride.exchangeId)?.wireAuthCustody?.wireCredentialAtoms ?? []
    for (const { carrier, name, valueHmac } of atoms) {
      const token = carrier === 'header' ? headerCI(ride.rawRequestHeaders, name).trim() : ''
      if (issued.has(token) && isFresh(token, valueHmac))
        return { tokenHmac: valueHmac, riderPersona: ride.actorPersona }
    }
  }
  return null
}
