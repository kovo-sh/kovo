/**
 * The sealed envelope of a round with no `RoundState` or run fact log: each hop's host order, wire-auth custody and arm
 * identity are the test's own stubs (default: undispatched, unbound log).
 */
import {
  kernelBodySourceOf,
  kernelWireCoreOf,
} from '../../src/server/verify/coding-prove/prove-exchange-views.ts'
import {
  roundHostOrder,
  type HostOrderFields,
} from '../../src/server/verify/coding-prove/prove-host-order.ts'
import type { RecordedProveExchange } from '../../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type {
  ProofRoundEnvelope,
  SealedHopPlanes,
} from '../../src/server/verify/coding-prove/prove-round-envelope.ts'
import type { RoundState } from '../../src/server/verify/coding-prove/prove-round-state.ts'
import { NO_ARM_IDENTITY, NO_WIRE_AUTH_CUSTODY } from './prove-host-test-ports.ts'

export interface EnvelopeStubs {
  readonly hostOrder: (exchangeId: string) => HostOrderFields
  readonly wireAuthCustodyOf: (exchangeId: string) => SealedHopPlanes['wireAuthCustody']
  readonly armIdentityOf: (exchangeId: string) => SealedHopPlanes['armIdentity']
}

export const UNSTAMPED_HOPS: EnvelopeStubs = {
  hostOrder: () => ({ sentOrder: null, doneOrder: null }),
  wireAuthCustodyOf: NO_WIRE_AUTH_CUSTODY,
  armIdentityOf: NO_ARM_IDENTITY,
}

export function stubRoundEnvelope(
  exchanges: readonly RecordedProveExchange[],
  stubs: EnvelopeStubs = UNSTAMPED_HOPS,
  witnessIds: readonly string[] = [],
): ProofRoundEnvelope {
  const planesOf = (id: string): SealedHopPlanes => ({
    wireAuthCustody: stubs.wireAuthCustodyOf(id),
    armIdentity: stubs.armIdentityOf(id),
  })
  return {
    exchanges: [...exchanges],
    probeAdjudication: null,
    canaries: [],
    mintedCanaries: [],
    factExchanges: exchanges.map(ex => ({
      ...kernelWireCoreOf(ex, kernelBodySourceOf(undefined)),
      pathAndQuery: ex.pathAndQuery,
      actorPersona: ex.actorPersona,
      attestedAuthHeaders: ex.wireRequest?.hostAddedHeaders ?? null,
      requestBody: ex.requestBody ?? null,
      ...stubs.hostOrder(ex.exchangeId),
      ...planesOf(ex.exchangeId),
    })),
    witnessPlanes: new Map(witnessIds.map(id => [id, planesOf(id)])),
  }
}

/** The envelope of a state-backed round whose run fact log is unbound: only its own host order stamps are known. */
export const unloggedRoundEnvelope = (state: RoundState): ProofRoundEnvelope =>
  stubRoundEnvelope(state.exchanges, {
    ...UNSTAMPED_HOPS,
    hostOrder: id => roundHostOrder(state, id),
  })
