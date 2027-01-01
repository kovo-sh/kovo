/**
 * Multi-step proof-chain ADTs (Council c82 Wave 0 W0-Y, `layer: verify`), and the few pure helpers every chain module shares.
 *
 * A proof chain is a sequence of host-recorded exchanges where an earlier response mints a value that a later request
 * carries forward (create → reference, issue → redeem). Each declared edge must be proven causal by an ablation
 * control: the host re-sends the consumer request with the chain value swapped for a fresh unrelated handle. These
 * types make the illegal states compile errors instead of runtime fallbacks:
 *   - chain values are opaque host mint handles (`ChainValueHandle`), never raw `string`s the model typed;
 *   - an ablation that never reached the wire (`not_sent`) carries no exchange id, so it cannot stand in for a sent
 *     control, and `BuildableChainEdge` accepts only the `sent` arm (`chain_ablation_unsent` otherwise).
 *
 * Contract tests: `tests/type-contracts/chain-ledger.typecheck.ts` (`@ts-expect-error` negatives beside positive
 * controls, checked by `tsconfig.json` and `tsconfig.strict.json`).
 */
import type { ExchangeId } from '../../../shared/brands.ts'

// kovo-cap: physical:COMPOSITE_RECEIPT_HOPS — the kernel composite receipt schema bound (`hops .max(8)`).
export const MAX_CHAIN_HOPS = 8

/** The receipt hop id of a zero-based chain step. */
export function hopIdOf(step: number): string {
  return `hop${step}`
}

/** The text of a scalar a chain value may be read from (`''`: no string or finite number). */
export function chainScalarOf(leaf: unknown): string {
  if (typeof leaf === 'string') return leaf
  return typeof leaf === 'number' && Number.isFinite(leaf) ? String(leaf) : ''
}

/** `text` with every handle of `swaps` replaced by its counterpart (chain handle <-> decoy handle). */
export function swapHandles(text: string, swaps: ReadonlyMap<string, string>): string {
  return [...swaps].reduce((acc, [from, to]) => acc.replaceAll(from, to), text)
}

declare const chainValueHandleTag: unique symbol

/**
 * Opaque host mint handle `__KOVO_MINT_<16+ lowercase hex>__` (byte-length-matched to its plaintext) naming a chain value the host substitutes on egress.
 * The unexported tag makes the brand unforgeable from a raw `string`.
 */
export type ChainValueHandle = string & { readonly [chainValueHandleTag]: true }

/** A model-declared chain edge: the value minted by `producer` that the consumer step carries forward. */
export interface ChainEdgeIntent {
  /** Host exchange whose response first carried the chain value. */
  readonly producer: ExchangeId
  /** Zero-based script step index of the consumer request. */
  readonly consumerStep: number
  /** The chain value, as the host mint handle the script sent (never its plaintext). */
  readonly value: ChainValueHandle
}

/** Why the host did not put an ablation control on the wire. */
export type AblationNotSentReason =
  | 'egress_refused'
  | 'deadline_exceeded'
  | 'handle_unresolved'
  /** P5C: a chain value consumer inside a `kovo.prove({ twins })` twin on a fork (a decoy is no arm of that twin). */
  | 'fork_scope_unsupported'

/** Ablation control that reached the wire: the consumer request re-sent with `ablatedWith` in place of the value. */
export interface SentAblation {
  readonly kind: 'sent'
  readonly exchange: ExchangeId
  readonly ablatedWith: ChainValueHandle
}

/** Ablation control that never reached the wire: no exchange exists to cite. */
export interface NotSentAblation {
  readonly kind: 'not_sent'
  readonly reason: AblationNotSentReason
}

export type AblationOutcome = SentAblation | NotSentAblation

/** A declared edge after host choreography, parameterised by its ablation arm. */
export interface ChainEdge<A extends AblationOutcome> {
  readonly intent: ChainEdgeIntent
  /** Host exchange of the consumer request that carried the chain value. */
  readonly consumer: ExchangeId
  readonly ablation: A
}

/** Any observed edge, whichever ablation arm it took. */
export type ObservedChainEdge = ChainEdge<AblationOutcome>

/** The only edge shape a composite chain may be built from: its ablation control was sent. */
export type BuildableChainEdge = ChainEdge<SentAblation>

/** Outcome of settling a declared chain: every edge buildable, or a refusal naming the first failing edge. */
export type ChainSettlementOutcome =
  | { readonly kind: 'buildable'; readonly edges: readonly BuildableChainEdge[] }
  | {
      readonly kind: 'refused'
      readonly code: 'chain_ablation_unsent'
      readonly edge: ChainEdge<NotSentAblation>
    }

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

/** The host-sealed lab capture plane a cross-plane chain value surfaced on (`prove-chain-plane-capture.ts`). */
export type ChainPlane = 'smtp' | 'webhook'

/**
 * Where a `kovo.bindFromHop` chain value was read (illegal mixes are unrepresentable: an HTTP read names no delivery):
 *   - `http_response`: the producing hop's own 2xx JSON body or created-object `Location`;
 *   - `plane_delivery`: a live `smtp_delivery` / `webhook_delivery` the run's physical-sensor journal recorded strictly
 *     after the producing hop in process host order, digest-verified against the inbox / sink bytes, addressed to a
 *     host-minted actor mailbox / `/sink/*` path (`correlationId`) the producing hop's request carried.
 */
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
