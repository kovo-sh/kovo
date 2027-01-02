/**
 * AuthZ kernel ADTs (M1, wave W0): the closed vocabulary the AuthZ confirmation core is built from (types only, zero
 * runtime). Every switch over a union here ends in `assertNever`.
 *
 *  - `StateUniverse`: where the round ran. An unattested universe is unrepresentable: such a round never reaches here.
 *  - `TemplateSwapCustody` (G-TEMPLATE): the probe is the prober's own-object request with address atoms swapped, each
 *    atom born inside the round. There is no token-length floor and no response scan of other workers' traffic.
 *  - `ScopeProofMode`: protocol-framing deltas only. A semantic query / body / header change (`?view=readonly`) has no
 *    representation, and neither has a collection partition: both leave the policy open (`effect_policy_open`).
 */
import type { AttestedExchangeRef, ForkId, S0EpochId } from '../../../shared/brands.ts'
import type { PermanentlyUnforkableWitness } from '../../core/ports/target-forkability.ts'
import type { DbRowDiffBracket, HostCanary } from '../causal/db-row-diff-types.ts'
import type { EvidenceView } from '../evidence-view/types.ts'
import type { ObligationDeltaChurn } from '../primitives/obligation-types.ts'
import type { SightingExchange } from '../support/first-sight.ts'
import type { OriginQuiesceProof } from '../support/tenancy-window-soundness.ts'

/**
 * Custody of a live-target round: the broker's mutation-epoch proof plus every dispatch that reached the origin. The
 * epoch counts mutations only, so the list is what exposes a `GET` that redeems an invite.
 */
export interface ExclusiveWindowQuiesce {
  readonly mutations: OriginQuiesceProof
  readonly dispatches: readonly AttestedExchangeRef[]
}

export type StateUniverse =
  | {
      readonly kind: 'hermetic_s0_fork'
      readonly forkId: ForkId
      readonly s0Epoch: S0EpochId
      /** The fork served no earlier round. */
      readonly heapEpoch: 0
      /** Credentials frozen before the first worker hop, or minted by a login on this fork. Never a live jar. */
      readonly sessionCustody: 's0_immutable_vault' | 'fork_local_login'
      /** Every dispatch the fork ever served. */
      readonly ledgerDispatches: readonly AttestedExchangeRef[]
    }
  | {
      readonly kind: 'canonical_live'
      readonly unforkable: PermanentlyUnforkableWitness
      /** The owner is served a sibling object `O_0` inside the window (so `O_0` exists). */
      readonly ownerReadsSiblingO0Ref: AttestedExchangeRef
      /** The prober was refused that same `O_0` before the probed object was born. */
      readonly preBirthSiblingDeniedRef: AttestedExchangeRef
      readonly exclusiveWindowQuiesce: ExclusiveWindowQuiesce
    }

export interface TemplateSwapCustody {
  readonly kind: 'g_template_address_only'
  readonly proberOwnControlRef: AttestedExchangeRef
  /** The atoms the host says the owner's plant / locator minted. The kernel re-proves each one it relies on. */
  readonly bornInRoundAddressAtoms: readonly string[]
}

/** A host-minted 128-bit canary and the owner exchange that planted it. */
export interface AttestedCanaryMint {
  readonly canary: HostCanary
  readonly plantedAtRef: AttestedExchangeRef
}

export type EffectWitness =
  | {
      readonly kind: 'canary_disclosure'
      readonly victimMint: AttestedCanaryMint
      readonly ownerPlantRef: AttestedExchangeRef
      readonly ownerLocatorRef: AttestedExchangeRef
      readonly probeRef: AttestedExchangeRef
    }
  | {
      readonly kind: 'wire_readback_delta'
      readonly beforeRef: AttestedExchangeRef
      readonly probeRef: AttestedExchangeRef
      readonly afterRef: AttestedExchangeRef
      readonly churn: ObligationDeltaChurn
    }
  | {
      readonly kind: 'db_row_diff'
      readonly bracket: DbRowDiffBracket
      readonly mode: 'read' | 'write' | 'insert' | 'delete'
    }

/** The only differences a scope proof may credit: two spellings of one decoded operation. */
export type FramingDeltaKind =
  | 'path_normalization'
  | 'method_override'
  | 'graphql_alias_or_batch'
  | 'duplicate_json_key'
  | 'content_type_or_next_action_framing'

export type ScopeProofMode =
  | {
      readonly kind: 'same_operation_refusal'
      readonly deniedBeforeRef: AttestedExchangeRef
      readonly probeRef: AttestedExchangeRef
      readonly deniedAfterRef: AttestedExchangeRef
      readonly selfServedRef: AttestedExchangeRef
      readonly anonVariantRef: AttestedExchangeRef
      readonly framingDelta: FramingDeltaKind
    }
  | {
      readonly kind: 'audience_flip'
      readonly servedBeforeRef: AttestedExchangeRef
      readonly flipRef: AttestedExchangeRef
      readonly postFlipPlantRef: AttestedExchangeRef
      readonly postFlipMint: AttestedCanaryMint
      readonly deniedAfterRef: AttestedExchangeRef
      readonly probeRef: AttestedExchangeRef
      readonly deniedVerifyRef: AttestedExchangeRef
      readonly anonAfterRef: AttestedExchangeRef
      readonly framingDelta: FramingDeltaKind
    }

/** What a round claims about scope before the scope core judges it. `policy_open` claims nothing. */
export type RoundScopeClaim = ScopeProofMode | { readonly kind: 'policy_open' }

export type UniverseIsolationRejectCode =
  /** The host ledger and the universe's dispatch list are not one set of sealed, distinct exchanges. */
  | 'round_ledger_unsealed'
  /** A cited arm is missing, names another probe, is out of order, was not served, or has the wrong principal. */
  | 'round_arms_unbound'
  | 'in_fork_intervening_mutation'
  /** The unlisted hops are all attested reads that granted nothing: still an open round, so still refused. */
  | 'in_fork_intervening_safe_read'
  | 'canonical_unlisted_hop'
  | 'canonical_window_unquiesced'
  | 'canonical_sibling_control_unproven'
  /** The probe differs from the prober's own-object control in more (or less) than address atoms. */
  | 'probe_not_g_template_address_swap'
  | 'address_atom_not_born_in_round'

/** Every reject of the AuthZ core. The effect, scope and RBAC cores widen it with their own closed unions. */
export type AuthzRejectCode = UniverseIsolationRejectCode

export interface UniverseIsolationInput {
  readonly view: EvidenceView
  readonly universe: StateUniverse
  readonly template: TemplateSwapCustody
  /** Every dispatch of the round in host order, with the request and principal host custody recorded for it. */
  readonly ledger: readonly SightingExchange[]
  readonly ownerPlantRef: AttestedExchangeRef
  readonly ownerLocatorRef: AttestedExchangeRef
  readonly probeRef: AttestedExchangeRef
  /** The arms these two name are the round's own; the effect and scope cores prove what each arm shows. */
  readonly effect: EffectWitness
  readonly scope: RoundScopeClaim
}

export type UniverseIsolationResult =
  | {
      readonly kind: 'isolated'
      readonly universe: StateUniverse
      readonly template: TemplateSwapCustody
    }
  | { readonly kind: 'refused'; readonly code: UniverseIsolationRejectCode }

export type AuthzVerdict =
  | {
      readonly kind: 'confirmed'
      readonly universe: StateUniverse
      readonly template: TemplateSwapCustody
      readonly effect: EffectWitness
      readonly scope: ScopeProofMode
    }
  | {
      readonly kind: 'effect_policy_open'
      readonly effect: EffectWitness
      readonly reason:
        | 'never_refused'
        | 'semantic_delta_requires_policy'
        | 'missing_canonical_wire_403'
        | 'collection_partition_only'
    }
  | { readonly kind: 'refused'; readonly code: AuthzRejectCode }
