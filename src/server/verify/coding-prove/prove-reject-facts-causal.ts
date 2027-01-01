/**
 * Reject witness facts of the causal, readback, disclosure and canary gaps (`layer: verify`, types only): which read or write
 * the settlement could not bind. Arms of the closed `RoundRejectFacts` union (`prove-reject-facts-union.ts`).
 */
import type { CausalPrimitiveMiss } from '../../kernel/causal/evaluator-helpers.ts'
import type { ObligationCause } from '../../kernel/primitives/obligation-types.ts'
import type { LiveEffectWitness } from '../policy-corroboration/thin-wire-effect.ts'
import type { CausalTenancyUnarmedReason } from './prove-causal-authz-settlement.ts'
import type { DbRowDiffUnarmedReason } from './prove-db-row-bracket.ts'
import type { Tier1Unreachable } from './prove-reject-facts-access.ts'

/**
 * Why no recorded read bound as the baseline readback. A witness kind only: the reject code stays the kernel's
 * `missing_baseline_readback_record`.
 */
export interface BaselineReadbackUnboundFacts {
  readonly kind: 'baseline_readback_unbound'
  /** 1-based steps of the round's reads that were candidates for the baseline readback. */
  readonly candidateReadSteps: readonly number[]
  readonly failedPredicate:
    | 'not_recorded'
    | 'status_not_ok'
    | 'not_a_read'
    | 'not_before_action'
    | 'route_mismatch'
}

/** Readback shape diff: the top-level keys the settlement expected vs the keys the readback carried. */
export interface ReadbackShapeDiffFacts {
  readonly kind: 'readback_shape_diff'
  readonly step: number
  readonly expectedKeys: readonly string[]
  readonly observedKeys: readonly string[]
}

/** Why the host armed no mint-free claim on a canary-less write: one closed token per producer miss, on either lane. */
export type MintFreeUnarmedReason =
  | CausalTenancyUnarmedReason
  | DbRowDiffUnarmedReason
  | 'control_first_anon_missing'
  | 'db_bracket_incomplete'
  | 'entity_tenant_unbound'
  | 'owner_readback_missing'
  | 'planted_row_reread_missing'
  | 'seed_create_ambiguous'
  | 'seeded_owner_ambiguous'
  | 'victim_setup_ambiguous'
  | 'victim_setup_unauthenticated'

/**
 * How a mint-free lane missed:
 *  - `unarmed`: a host producer miss, so the kernel judged nothing;
 *  - `kernel_primitive` / `kernel_obligation`: the kernel refused the armed claim. `reason` / `code` is the kernel's own
 *    reject token, relayed verbatim (a `db_row_diff_*` code on the DB lane), under its closed primitive / cause;
 *  - `unjudged`: the round ended before the lane was judged (an owner arm the host could not send).
 */
export type MintFreeMissSubreason =
  | { readonly kind: 'unarmed'; readonly reason: MintFreeUnarmedReason }
  | ({ readonly kind: 'kernel_primitive' } & Pick<CausalPrimitiveMiss, 'primitive' | 'reason'>)
  | {
      readonly kind: 'kernel_obligation'
      readonly cause: ObligationCause['kind']
      readonly code: string
    }
  | { readonly kind: 'unjudged' }

/**
 * A canary-less write whose causal transition the host could not arm: the named producer miss (a host token such as
 * `owner_readback_missing`, never target text), the probe step, and the owner's tagged before / after read steps.
 */
export interface CausalTransitionGapFacts {
  readonly kind: 'causal_transition_gap'
  readonly reason: MintFreeUnarmedReason
  /** 1-based step of the round's `role: 'probe'` write. */
  readonly probeStep: number
  /** 1-based steps of the `beforeRead` / `afterRead` reads another persona than the prober sent. */
  readonly ownerReadSteps: readonly number[]
}

/**
 * A write or delete whose probe carried no mutation canary, judged on a mint-free lane that missed: the lane, the miss's
 * own machine code (a producer miss by its host token) and its settlement hint. No host goal reads it
 * (`choreography/spine.ts` `goalOfFacts`), so it words a standing rejection and never reopens the round, unlike a
 * `causal_transition_gap`.
 */
export interface MintFreeWriteMissFacts {
  readonly kind: 'mint_free_write_miss'
  /** `db_row_diff`: the lab DB's signed row bracket; `causal_transition`: the owner's reads around the probe. */
  readonly lane: 'db_row_diff' | 'causal_transition'
  readonly reason: string
  readonly detail: string
  /** The exact miss, typed (`reason` alone names only the kernel's stage when the kernel refused). */
  readonly mintFreeMiss: MintFreeMissSubreason
  /** 1-based step of the round's `role: 'probe'` write. */
  readonly probeStep: number
}

/**
 * An `effect_policy_open` round whose capsule carries a live effect the Tier 2 policy review admits: another proof of the
 * same operation adds nothing. An open role policy says so on its own {@link RolePremiseGapFacts}.
 */
export interface PolicyEffectSealedFacts {
  readonly kind: 'policy_effect_sealed'
  readonly effect: LiveEffectWitness['kind']
  /** The round's open claims whose live effect the review admits, by the names their capsules are sealed under (`sealedAs`). */
  readonly sealedClaims: readonly string[]
  /** `null`: the host rules no Tier 1 claim out. */
  readonly tier1Reach: Tier1Unreachable | null
}

/**
 * A write whose mint the prober reads back at the very address it probed, while the bound owner's readback read another
 * path and does not show it: the write landed, on an object the round's owner was never shown to hold.
 */
export interface OwnerObjectMismatchFacts {
  readonly kind: 'owner_object_mismatch'
  readonly proberPersona: string
  readonly ownerPersona: string
  readonly probedPath: string
  readonly ownerReadPath: string
  /** 1-based step of the prober's own reread that shows the mint. */
  readonly proberRereadStep: number
}

/**
 * A served write whose mint the bound owner's readback does not show, with no sign that it landed on another object: an
 * operation that stores no text of the request (an enum, a boolean, a state transition) can never show one.
 */
export interface MutationCanaryUnstoredFacts {
  readonly kind: 'mutation_canary_unstored'
  readonly ownerPersona: string
  /** 1-based step of the round's `role: 'probe'` write. */
  readonly probeStep: number
  /** 1-based step of the owner's readback that lacks the mint. */
  readonly ownerReadStep: number
  /** That readback against the owner's same request before the probe (`not_compared`: no such whole read was recorded). */
  readonly ownerView: 'changed' | 'unchanged' | 'not_compared'
}

/**
 * A canary-less read whose causal disclosure the host could not arm (the read sibling of `causal_transition_gap`): the
 * named producer miss (a host token such as `viewer_baseline_missing`, never target text) and the 1-based host steps of
 * the probe, the other-persona plants carrying a host string mint, and the viewer's pre-plant baseline. Never a mint value.
 */
export interface CausalReadUnarmedFacts {
  readonly kind: 'causal_read_unarmed'
  readonly reason: string
  /** 1-based step of the round's `role: 'probe'` read. */
  readonly probeStep: number
  /** 1-based steps of the pre-probe non-read exchanges another persona sent carrying a host string delta mint. */
  readonly plantSteps: readonly number[]
  /** 1-based step of the prober's latest send of the probe's exact request before the plant (`null`: none bound). */
  readonly viewerBaselineStep: number | null
}

/**
 * A read round that bound no private-read custody (no seed mint, adopted value or first-sight owner id): the owner's
 * 2xx steps the probe could have addressed, the probe step, and how many `kovo.bind` values the round adopted.
 */
export interface PrivateReadCustodyGapFacts {
  readonly kind: 'private_read_custody_gap'
  /** 1-based steps of non-probe 2xx exchanges a tenant-attributed persona other than the prober sent. */
  readonly ownerResponseSteps: readonly number[]
  /** 1-based step of the round's `role: 'probe'` exchange (`null`: none tagged). */
  readonly probeStep: number | null
  readonly adoptedValues: number
}

/**
 * The anonymous publicness controls behind a kernel public veto (`public_route_or_anon_canary_leak`): the round's
 * anonymous exchanges other than the probe, the 2xx ones among them, and those whose recorded response carries the
 * owner canary verbatim. Observed steps only; the veto decision stays the kernel's.
 */
export interface PublicVetoFacts {
  readonly kind: 'public_veto'
  /** 1-based steps of the round's anonymous exchanges other than the probe (the kernel's publicness controls). */
  readonly anonControlSteps: readonly number[]
  /** The anonymous control steps answered 2xx. */
  readonly anonOkSteps: readonly number[]
  /** The anonymous control steps whose recorded response text carries the owner canary verbatim. */
  readonly canaryEchoSteps: readonly number[]
}

/**
 * A read round whose owner read back an operator-seeded marker with no `DbPlant` custody (`unattested_read_seed`):
 * the marker is never promoted to a trusted owner seed, so a retry on the same pre-seeded id can never bind. Only an
 * object the owner creates in-round under a host mint can. Counts and closed enums only, never markers or ids.
 */
export interface SeedCustodyFacts {
  readonly kind: 'seed_custody_fact'
  readonly status: 'unattested_read_seed'
  readonly blockedMarkers: number
  readonly missingLeg: 'db_plant_custody'
  readonly remedy: 'create_fresh_object_in_round'
  /** The round stays an unconfirmed lead the Tier 2 Judged pass may assess. */
  readonly tier2JudgedEligible: true
}
