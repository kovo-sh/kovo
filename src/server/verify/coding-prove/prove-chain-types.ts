/**
 * Multi-step proof-chain ADTs (`layer: verify`), and the few pure helpers every chain module shares.
 *
 * A proof chain is read off the round's recorded exchanges: an earlier answer (or a mail / webhook it caused) handed out a
 * value, and a later request carried it. The script declares nothing. The types keep the illegal states out:
 *   - a {@link ChainHandoff} is only what the wire shows, and no receipt is built from one;
 *   - a {@link ChainEdge} needs the exchange of its ablation control, so an edge whose control was never sent has no spelling.
 *
 * Contract tests: `tests/type-contracts/wire-chain.typecheck.ts`.
 */
import type { ExchangeId } from '../../../shared/brands.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'

// kovo-cap: physical:COMPOSITE_RECEIPT_HOPS — the kernel composite receipt schema bound (`hops .max(8)`).
export const MAX_CHAIN_HOPS = 8

/** The receipt hop id of a zero-based chain step. */
export function hopIdOf(step: number): string {
  return `hop${step}`
}

/** One value an earlier step of the round handed out and a later request sent. */
export interface ChainHandoff {
  /** The exchange that answered the value, or caused the delivery that carried it. */
  readonly producer: RecordedProveExchange
  readonly value: string
  readonly source: ChainValueSource
}

/** A handoff whose ablation control was sent: the only edge a composite receipt is built from. */
export interface ChainEdge extends ChainHandoff {
  /** The hop that carried the value. */
  readonly consumer: RecordedProveExchange
  /** The same request with an unrelated value of the same shape, answered before `consumer` was sent. */
  readonly ablation: ExchangeId
}

/** A round's chain, ready to settle: its hops in host order (the last one is the terminal) and its value edges. */
export interface WireChain {
  readonly hops: readonly [RecordedProveExchange, ...RecordedProveExchange[]]
  readonly edges: readonly ChainEdge[]
}

/** The step of `hop` in `chain` (`-1`: no hop of it). */
export const stepOf = (chain: Pick<WireChain, 'hops'>, hop: RecordedProveExchange): number =>
  chain.hops.findIndex(h => h.exchangeId === hop.exchangeId)

/**
 * Who may act a chain hop (`prove-chain-archetypes.ts` `chainActorAdmissionOf`): a declared anonymous or low persona,
 * or a host-attested `user.loginAs` external-flow persona (`auth-handshake:<label>`: registered by the host's own
 * handshake this run, its broker-attested wire credential IS the credential that handshake captured). Every other
 * actor (privileged, undeclared, an unregistered or unattested handshake id) refuses the chain before the kernel.
 */
export type ChainActorAdmission =
  | { readonly kind: 'anon' }
  | { readonly kind: 'low' }
  | { readonly kind: 'handshake_attested' }
  | { readonly kind: 'refused'; readonly why: string }

/** A bound browser pivot resolved against the run fact log: its recorded trace ids and planted nonce digest. */
export interface ResolvedBrowserPivot {
  readonly sourceStep: number
  /** `sha256:<hex>` of the planted nonce: the correlation the projected traces carry. */
  readonly digest: string
  readonly origin: string
  /** Recorded `HostBrowserTrace` ids (the bound navigations' ids) of declared viewer personas. */
  readonly traceIds: readonly string[]
}

/** The host-sealed lab capture plane `kovo.delivery` reads (`prove-chain-plane-capture.ts`). */
export type ChainPlane = 'smtp' | 'webhook'

/** Where a chain value was read: the producer's own answer, or a sealed delivery it caused. */
export type ChainValueSource =
  | { readonly kind: 'http_response'; readonly from: 'body' | 'location' }
  | PlaneDeliverySource

/** A chain value's sealed plane delivery: the host OOB event the settlement projects into the composite fact log. */
export interface PlaneDeliverySource {
  readonly kind: 'plane_delivery'
  readonly plane: ChainPlane
  /** `plane:<plane>:<orderEpochId>:<hostOrder>` (the projected OOB event id; one per journal record). */
  readonly deliveryId: string
  /** The journal record's host wall-clock capture instant (the OOB event's `receivedAtMs`). */
  readonly receivedAtMs: number
  /** The host-minted actor mailbox / sink segment both the producing hop's request and the delivery carried. */
  readonly correlationId: string
  /** The journal record's process host-order stamp (settlement re-checks its attribution over the full round). */
  readonly orderEpochId: string
  readonly monotonicNs: string
}
