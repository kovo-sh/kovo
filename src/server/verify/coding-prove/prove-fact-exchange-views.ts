/**
 * Round fact-exchange views (`layer: verify`; pure projection of host facts, never a verdict): the round's recorded
 * exchanges as kernel fact inputs with their broker wire-auth custody plane, one exchange's fact-log custody plane, and
 * the host canary ledger's `victimCanary` mints bound to the exchange that carried them. Shared by every settlement that
 * hands a round transcript to an untouched kernel oracle.
 */
import type { WireAuthCustodyPlane } from '../../core/ports/kernel-host-ports.ts'
import type { MintedCanaryInput, RawFactExchangeInput } from '../../kernel/fact-graph/types.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { roundHostOrder } from './prove-host-order.ts'
import { evidenceFactLog } from './prove-host-ports.ts'
import { attestedAuthHeadersOf, wireAuthCustodyPlane } from './prove-prior-run-custody.ts'
import type { RoundState } from './prove-round-state.ts'

/** Live counter: round fact inputs that carried projected broker wire-auth custody (delta = exchanges per call). */
const WIRE_AUTH_CUSTODY_PLUMBED_COUNTER = 'coding_prove.wire_auth_custody.plumbed'

/** The run fact log's wire-auth custody plane of one recorded exchange (an unbound fact log names that gap). */
export function factLogWireAuthCustody(
  core: ProveHostCore,
  exchangeId: string,
): WireAuthCustodyPlane {
  const factLog = evidenceFactLog(core.evidence)
  return wireAuthCustodyPlane(factLog, factLog?.getExchange(exchangeId), core.onCounter)
}

/**
 * The round's recorded exchanges as kernel fact inputs (raw wire bytes from the fact log when bound). C104a W1: each
 * carries its host fact's broker wire-auth custody plane as `wireAuthCustody`, the one field the fact-graph builder
 * seals (`unprojected` names the host reason and seals unattested), so the kernel's `principal` / `persona` axes and
 * the `credential_custody` entitlement read broker custody instead of the scrubbed header plane.
 */
export function roundFactExchanges(
  core: ProveHostCore,
  state: RoundState,
): (RawFactExchangeInput & { readonly wireAuthCustody: WireAuthCustodyPlane })[] {
  const factLog = evidenceFactLog(core.evidence)
  const out = state.exchanges.map(ex => {
    const fact = factLog?.getExchange(ex.exchangeId)
    return {
      exchangeId: ex.exchangeId,
      seq: ex.seq,
      origin: ex.origin,
      method: ex.method,
      pathAndQuery: ex.pathAndQuery,
      actorPersona: ex.actorPersona,
      status: ex.status,
      requestHeaders: fact ? { ...fact.requestHeaders } : ex.requestHeaders,
      // The hop's broker-attested credential header names (caller auth + persona vault, names only): a vault-injected
      // custom header is the principal's credential, never non-credential header-plane drift between two principals.
      attestedAuthHeaders: attestedAuthHeadersOf(fact),
      requestBody: fact?.rawRequestBody ?? ex.requestBody ?? null,
      responseHeaders: fact ? { ...fact.responseHeaders } : ex.responseHeaders,
      responseBody: fact?.rawResponseBody ?? ex.responseBody,
      ...roundHostOrder(state, ex.exchangeId),
      wireAuthCustody: wireAuthCustodyPlane(factLog, fact, core.onCounter),
    }
  })
  const plumbed = out.filter(f => f.wireAuthCustody.kind === 'projected').length
  if (plumbed > 0) core.onCounter?.(WIRE_AUTH_CUSTODY_PLUMBED_COUNTER, plumbed)
  return out
}

/** One host-ledger canary mint bound to the round exchange that carried it (every field host-attested). */
export interface HostCanaryMint extends MintedCanaryInput {
  readonly persona: string
  readonly mintExchangeId: string
  readonly mintSeq: number
}

/** Host canary ledger: every sent `victimCanary` bound to the first exchange (seq order) whose request carried its handle. */
export function roundMintedCanaries(state: RoundState): HostCanaryMint[] {
  const bySeq = [...state.exchanges].sort((a, b) => a.seq - b.seq)
  return state.canaries.flatMap((c): HostCanaryMint[] => {
    if (c.kind !== 'victimCanary') return []
    const carrier = bySeq.find(ex => ex.usedHandles.includes(c.handle))
    if (!carrier) return []
    return [
      {
        value: c.plaintext,
        persona: carrier.actorPersona,
        mintExchangeId: carrier.exchangeId,
        mintSeq: carrier.seq,
      },
    ]
  })
}
