/**
 * Multi-step proof-chain ADTs (Council c82 Wave 0 W0-Y, `layer: verify`). Type-only: this module emits no runtime code.
 *
 * A proof chain is a sequence of host-recorded exchanges where an earlier response mints a value that a later request
 * carries forward (create → reference, issue → redeem). Each declared edge must be proven causal by an ablation
 * control: the host re-sends the consumer request with the chain value swapped for a fresh unrelated handle. These
 * types make the illegal states compile errors instead of runtime fallbacks:
 *   - chain values are opaque host mint handles (`ChainValueHandle`), never raw `string`s the model typed;
 *   - an undeclared ledger and a declared ledger are separate arms (no `edges?` bag that may be empty or absent);
 *   - an ablation that never reached the wire (`not_sent`) carries no exchange id, so it cannot stand in for a sent
 *     control, and `BuildableChainEdge` accepts only the `sent` arm (`chain_ablation_unsent` otherwise);
 *   - escalation views are fixed-shape counts plus spill-file pointers, never inline byte-capped excerpts.
 *
 * Contract tests: `tests/type-contracts/chain-ledger.typecheck.ts` (`@ts-expect-error` negatives beside positive
 * controls, checked by `tsconfig.json` and `tsconfig.strict.json`).
 */
import type { ExchangeId, ScopedScratchPath } from '../../../shared/brands.ts'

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

/** The run's chain ledger: either no chain was declared, or a non-optional edge list was. */
export type ChainLedger =
  | { readonly kind: 'undeclared' }
  | { readonly kind: 'declared'; readonly edges: readonly ChainEdgeIntent[] }

/** Why the host did not put an ablation control on the wire. */
export type AblationNotSentReason =
  | 'egress_refused'
  | 'deadline_exceeded'
  | 'handle_unresolved'
  /** Under `kovo.fork()`, the fork universe could not check out the decoy's sibling fork. */
  | 'fork_unavailable'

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

/** Host refusal codes for a chain that cannot be settled. */
export type ChainRefusalCode = 'chain_ledger_undeclared' | 'chain_ablation_unsent'

/**
 * Type-level build guard: an edge whose ablation arm is `not_sent` resolves to the `chain_ablation_unsent` refusal,
 * a `sent` edge to `buildable`, and an edge whose arm is not statically narrowed to `sent` cannot be `buildable`.
 */
export type ChainEdgeBuildability<E extends ObservedChainEdge> = [E['ablation']] extends [
  SentAblation,
]
  ? { readonly kind: 'buildable'; readonly edge: E }
  : [E['ablation']] extends [NotSentAblation]
    ? { readonly kind: 'refused'; readonly code: 'chain_ablation_unsent'; readonly edge: E }
    : never

/** Outcome of settling a declared chain: every edge buildable, or a refusal naming the first failing edge. */
export type ChainSettlementOutcome =
  | { readonly kind: 'buildable'; readonly edges: readonly BuildableChainEdge[] }
  | { readonly kind: 'refused'; readonly code: 'chain_ledger_undeclared' }
  | {
      readonly kind: 'refused'
      readonly code: 'chain_ablation_unsent'
      readonly edge: ChainEdge<NotSentAblation>
    }

/** Fixed-shape escalation summary: counts plus pointers to untruncated spill files (no inline excerpts). */
export interface EscalationView {
  readonly declaredEdges: number
  readonly sentAblations: number
  readonly unsentAblations: number
  readonly buildableEdges: number
  /** Full per-edge records spilled to scratch; empty when there is nothing to spill. */
  readonly spillFiles: readonly ScopedScratchPath[]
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

/** One structural field of a sealed SMTP / webhook envelope, named by the agent: a MIME header, or a body pointer. */
export type EnvelopeField =
  | { readonly kind: 'header'; readonly name: string }
  | { readonly kind: 'body'; readonly pointer: readonly string[] }

/**
 * The host-sealed physical plane a `kovo.bindFromHop` value was read from (`prove-fork-chain.ts`), always by a
 * structural address the agent named (JSON pointer, MIME header / body field, DB table + pk + column, CSS selector):
 *   - `http_response`: the producing hop's own 2xx JSON body or created-object `Location`;
 *   - `smtp_envelope`: a mail / webhook the host's inbox sealed after the hop (cited by its run fact log OOB event);
 *   - `db_snapshot`: a cell of a host DB row snapshot read after the hop (host custody only: no attacker reads it);
 *   - `browser_dom`: an element of a `kovo.browser` navigation's captured document (cited by its browser trace).
 */
export type HopPlaneSource =
  | { readonly kind: 'http_response'; readonly from: 'body' | 'location' }
  | {
      readonly kind: 'smtp_envelope'
      readonly envelopeId: string
      readonly oobEventId: string
      readonly field: EnvelopeField
    }
  | {
      readonly kind: 'db_snapshot'
      readonly snapshotId: string
      readonly table: string
      readonly pk: string
      readonly column: string
    }
  | {
      readonly kind: 'browser_dom'
      readonly navigationId: string
      readonly browserTraceId: string
      readonly selector: string
      readonly attribute: string | null
    }

/**
 * Who observed a plane value, as host custody attests it: the persona whose sink received it (the producing hop's
 * actor, the recipient mailbox's persona, the navigating browser's persona), or only the host itself (a DB read).
 */
export type HopPlaneObserver =
  | { readonly kind: 'persona'; readonly personaId: string }
  | { readonly kind: 'host_only' }

/**
 * Fork scope of a settled chain (`prove-fork-chain.ts`): every hop on the base universe, or every hop inside one
 * `kovo.fork()` probe fork with each edge's ablation decoy on its own sibling fork (never the probe's fork).
 */
export type ForkScopedChainProvenance =
  | { readonly kind: 'unforked' }
  | {
      readonly kind: 'forked'
      readonly probeForkId: string
      readonly ablationForkIds: readonly string[]
    }
