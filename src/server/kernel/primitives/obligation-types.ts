/**
 * C78-W0 K1: the typed proof-obligation IR vocabulary (`layer: kernel` k2; types only, zero runtime).
 *
 * Value-less proof tokens, each an invariant `ObligationProof<S>` brand minted only by `obligation-core.ts`:
 *  - `Before<A, B>`: sealed host order places arm `A` strictly before arm `B` (concurrent / unordered never).
 *  - `Same<A, B, Axis>`: `EvidenceView.bind` bound arm `B` to arm `A` along every `Axis` dimension.
 *  - `Whole<A>`: arm `A`'s response body is attested raw wire text in a complete (never truncated) envelope.
 *  - `Quiet<A, B, Group>`: sealed host order places every `Group` member outside the window `A` -> `B`.
 * C95 K2-W0-B causal leaves:
 *  - `Delta<B, P, R>`: `bind(P, R, ['delta'], { baseline: B })` bound (wired baseline; never `debt_regex`).
 *  - `NegControl<A, C, D>`: control arm `C` is wire-CONTRADICTED against `A` on exactly dimension `D`.
 *  - `Dose<A, B, G, N>`: exactly `N` distinct sealed `G` members lie strictly inside the window `A` -> `B`.
 *  - `Premise<P, A, Axis>`: premise `P` is whole, strictly before claim `A` and bound to it along `Axis`.
 * C104a W0-A1: the `persona` axis binds only broker `HostPersonaBinding` custody (same `persona` handle, request
 * atoms within its vault `atomHmacs`); `SamePersona` is the derived principal + persona alias Wave 1 auth adapters require.
 * `ReadbackPair` / `SamePersona` are derived aliases over them, never minting primitives. A spec tree is built from three
 * combinators only (`need`, `all`, `quiet`): there is deliberately no disjunction.
 */
import type {
  Attested,
  AttestedExchangeRef,
  BoundEvidenceBrand,
  EvidenceViewSeal,
  ObligationProof,
} from '../../../shared/brands.ts'
import type { EgressUniverse } from '../../core/ids/exchange-universe.ts'
import type { EvidenceBindingDimension } from '../support/evidence-binding-types.ts'

/*
 * The sealed-view port. `kernel/primitives` is a k2 leaf beneath the kernel file-SCC (which `evidence-view/` sits in),
 * so it names the few `EvidenceView` readings it needs structurally instead of importing `evidence-view/types.ts`.
 * It extends the nominal `EvidenceViewSeal` brand, so only a view `seal.ts` minted satisfies it (pinned by `tsc` at each
 * caller); the shapes mirror `evidence-view/types.ts`.
 */
/** A fact the wire never showed, or one it contradicts (suffix: the shared reject spelling). */
export interface ObligationFact {
  readonly kind: 'unobserved' | 'contradicted'
  readonly suffix: string
}
/** Sealed host event order of two arms (mirrors `HostOrderRelation`). */
export type ObligationOrder = 'before' | 'after' | 'concurrent' | 'unordered'
/** Sealed placement of one exchange against a window (mirrors `WindowPlacement`). */
export type ObligationPlacement = 'before' | 'inside' | 'overlapping' | 'after' | 'unplaced'
/** A failed `bind()` (mirrors `EvidenceMiss`): the first unbound dimension, `null` when none was judged. */
export interface ObligationMiss {
  readonly kind: 'miss'
  readonly dimension: EvidenceBindingDimension | null
  readonly fact: ObligationFact
}
/** Envelope completeness kinds (mirrors `EnvelopeCompleteness`); only `complete` is whole. */
export type ObligationEnvelopeKind = 'complete' | 'truncated' | 'absent' | 'pre_parsed_lossy'
/** The sealed `EvidenceView` readings the evaluator mints from (foreign handles throw). */
export interface ObligationView extends EvidenceViewSeal {
  ref(exchangeId: string): AttestedExchangeRef | ObligationFact
  order(a: AttestedExchangeRef, b: AttestedExchangeRef): ObligationOrder
  placeIn(
    x: AttestedExchangeRef,
    window: {
      readonly open: AttestedExchangeRef | null
      readonly close: AttestedExchangeRef | null
    },
  ): ObligationPlacement
  envelope(x: AttestedExchangeRef): { readonly kind: ObligationEnvelopeKind }
  rawBodyText(x: AttestedExchangeRef, plane: 'response'): Attested<string> | ObligationFact
  bind<const D extends EvidenceBindingDimension>(
    claim: AttestedExchangeRef,
    citation: AttestedExchangeRef,
    dimensions: readonly D[],
    opts: { readonly baseline: AttestedExchangeRef | null },
  ): BoundEvidenceBrand<D> | ObligationMiss
}

export type Before<A extends string, B extends string> = ObligationProof<{
  readonly before: readonly [A, B]
}>
export type Same<
  A extends string,
  B extends string,
  Axis extends EvidenceBindingDimension,
> = ObligationProof<{ readonly same: readonly [A, B, Axis] }>
export type Whole<A extends string> = ObligationProof<{ readonly whole: A }>
export type Quiet<A extends string, B extends string, Group extends string> = ObligationProof<{
  readonly quiet: readonly [A, B, Group]
}>
export type Delta<B extends string, P extends string, R extends string> = ObligationProof<{
  readonly delta: readonly [B, P, R]
}>
export type NegControl<
  A extends string,
  C extends string,
  D extends NegControlDimension,
> = ObligationProof<{ readonly negControl: readonly [A, C, D] }>
export type Dose<
  A extends string,
  B extends string,
  G extends string,
  N extends number,
> = ObligationProof<{ readonly dose: readonly [A, B, G, N] }>
export type Premise<
  P extends string,
  A extends string,
  Axis extends EvidenceBindingDimension,
> = ObligationProof<{ readonly premise: readonly [P, A, Axis] }>
/** A baseline read, the probe, then a readback on the baseline's request plane (derived: three plain proofs). */
export type ReadbackPair<
  BeforeArm extends string,
  ProbeArm extends string,
  AfterArm extends string,
> = readonly [
  Before<BeforeArm, ProbeArm>,
  Before<ProbeArm, AfterArm>,
  Same<BeforeArm, AfterArm, 'origin' | 'operation' | 'requestPlane'>,
]

/**
 * C104a W0-A1: arm `B` rode arm `A`'s attested credential atoms AND its broker persona binding with only
 * vault-contributed atoms on either wire (derived: one `same` proof over both axes).
 */
export type SamePersona<A extends string, B extends string> = Same<A, B, 'principal' | 'persona'>

/**
 * C95 K2-W0-B: `same` never judges `delta` (a delta is only bound by the `delta` leaf, whose baseline is wired);
 * a `delta` axis on `same` is a `tsc` error.
 */
export type SameAxis = Exclude<EvidenceBindingDimension, 'delta'>
/**
 * The dimensions a negative control can witness: the ones `bind()` can CONTRADICT (both facts observed and decoded,
 * and they disagree). `object` and `delta` only ever report missing evidence, which is never a control. R3-05
 * (C104a W0-A1): `persona` is never a control (a handle mismatch is not a different-principal wire contrast).
 */
export type NegControlDimension = Exclude<EvidenceBindingDimension, 'object' | 'delta' | 'persona'>
/**
 * C95 K2-W0-B: how a `delta` leaf treats resource self-churn. The kernel delta comparison is exact over the two
 * complete 2xx wire bodies; `observed_self_churn` names three probe-free reads of the readback's resource, and a delta
 * bound across them (the resource changed on its own) vetoes the leaf. A churn control only ever vetoes, never
 * credits. There is deliberately no `debt_regex` arm: a regex normalization of volatile fields is unrepresentable.
 */
export type ObligationDeltaChurn =
  | { readonly kind: 'exact' }
  | {
      readonly kind: 'observed_self_churn'
      readonly reads: readonly [string, string, string]
    }

/** One arm-level leaf obligation (`whole` reads the response plane). Arms are caller-declared names. */
export type ObligationLeaf =
  | { readonly kind: 'before'; readonly a: string; readonly b: string }
  | {
      readonly kind: 'same'
      readonly a: string
      readonly b: string
      readonly axis: readonly SameAxis[]
    }
  | { readonly kind: 'whole'; readonly a: string }
  | {
      readonly kind: 'delta'
      readonly baseline: string
      readonly probe: string
      readonly readback: string
      readonly churn: ObligationDeltaChurn
    }
  | {
      readonly kind: 'neg_control'
      readonly a: string
      readonly ctrl: string
      readonly dimension: NegControlDimension
    }
  | {
      readonly kind: 'count'
      readonly a: string
      readonly b: string
      readonly group: string
      /** The dose: a positive safe integer (anything else never discharges). */
      readonly dose: number
    }
  | {
      readonly kind: 'premise'
      readonly p: string
      readonly a: string
      readonly axis: readonly SameAxis[]
    }

/** `need(leaf, code)`: one leaf obligation whose failure reports `code`. */
export interface NeedNode<L extends ObligationLeaf, C extends string> {
  readonly op: 'need'
  readonly leaf: L
  readonly code: C
}
/** `quiet(a, b, group, code)`: no `group` member may lie in the window `a` -> `b`. */
export interface QuietNode<A extends string, B extends string, G extends string, C extends string> {
  readonly op: 'quiet'
  readonly a: A
  readonly b: B
  readonly group: G
  readonly code: C
}
/** One leaf of a spec tree: an arm-level `need` or a window-level `quiet`. */
export type ObligationLeafNode =
  | NeedNode<ObligationLeaf, string>
  | QuietNode<string, string, string, string>
/** `all(...of)`: every leaf holds (flat conjunction in declared order; conjunction is associative, so no nesting). */
export interface AllNode<N extends readonly ObligationLeafNode[]> {
  readonly op: 'all'
  readonly of: N
}
export type ObligationNode = ObligationLeafNode | AllNode<readonly ObligationLeafNode[]>

/** The leaves of a spec (an `all` node's children, else the spec itself). */
type LeavesOf<S> = S extends AllNode<infer N> ? N[number] : S
type ChurnArms<Ch> = Ch extends { readonly reads: readonly (infer R extends string)[] } ? R : never
type NeedArms<X> = X extends {
  readonly kind: 'delta'
  readonly baseline: infer B extends string
  readonly probe: infer P extends string
  readonly readback: infer R extends string
  readonly churn: infer Ch
}
  ? B | P | R | ChurnArms<Ch>
  : X extends { readonly a: infer A extends string; readonly ctrl: infer C extends string }
    ? A | C
    : X extends { readonly p: infer P extends string; readonly a: infer A extends string }
      ? P | A
      : X extends { readonly a: infer A extends string; readonly b: infer B extends string }
        ? A | B
        : X extends { readonly a: infer A extends string }
          ? A
          : never
type LeafArms<L> =
  L extends NeedNode<infer X, string>
    ? NeedArms<X>
    : L extends QuietNode<infer A, infer B, string, string>
      ? A | B
      : never
/** Arm names a spec cites (the evaluator context must name an exchange id for each). */
export type ArmsOf<S> = LeafArms<LeavesOf<S>>
/** Group names a spec cites (the evaluator context must list the member exchange ids of each). */
export type GroupsOf<S> =
  LeavesOf<S> extends infer L
    ? L extends QuietNode<string, string, infer G, string>
      ? G
      : L extends NeedNode<infer X, string>
        ? X extends { readonly kind: 'count'; readonly group: infer G extends string }
          ? G
          : never
        : never
    : never
/** Leaf codes a spec declares (the failure `code` / `core` vocabulary). */
export type CodesOf<S> =
  LeavesOf<S> extends infer L
    ? L extends NeedNode<ObligationLeaf, infer C>
      ? C
      : L extends QuietNode<string, string, string, infer C>
        ? C
        : never
    : never
type LeafProof<L> =
  L extends NeedNode<infer X, string>
    ? X extends {
        readonly kind: 'before'
        readonly a: infer A extends string
        readonly b: infer B extends string
      }
      ? Before<A, B>
      : X extends {
            readonly kind: 'same'
            readonly a: infer A extends string
            readonly b: infer B extends string
            readonly axis: readonly (infer D extends EvidenceBindingDimension)[]
          }
        ? Same<A, B, D>
        : X extends { readonly kind: 'whole'; readonly a: infer A extends string }
          ? Whole<A>
          : NeedProofC95<X>
    : L extends QuietNode<infer A, infer B, infer G, string>
      ? Quiet<A, B, G>
      : never
/** The C95 K2-W0-B leaves' proof tokens (`delta`, `neg_control`, `count`, `premise`). */
type NeedProofC95<X> = X extends {
  readonly kind: 'delta'
  readonly baseline: infer B extends string
  readonly probe: infer P extends string
  readonly readback: infer R extends string
}
  ? Delta<B, P, R>
  : X extends {
        readonly kind: 'neg_control'
        readonly a: infer A extends string
        readonly ctrl: infer C extends string
        readonly dimension: infer D extends NegControlDimension
      }
    ? NegControl<A, C, D>
    : X extends {
          readonly kind: 'count'
          readonly a: infer A extends string
          readonly b: infer B extends string
          readonly group: infer G extends string
          readonly dose: infer N extends number
        }
      ? Dose<A, B, G, N>
      : X extends {
            readonly kind: 'premise'
            readonly p: infer P extends string
            readonly a: infer A extends string
            readonly axis: readonly (infer D extends SameAxis)[]
          }
        ? Premise<P, A, D>
        : never
/** The proof shape of a discharged spec: one token per leaf, `all` mirrors its children tuple. */
export type ProofOf<S> =
  S extends AllNode<infer N> ? { readonly [K in keyof N]: LeafProof<N[K]> } : LeafProof<S>

/** Evaluator context: every cited arm names one exchange id; every cited group lists its member exchange ids. */
export interface ObligationContext<S> {
  readonly arms: Readonly<Record<ArmsOf<S>, string>>
  readonly groups: Readonly<Record<GroupsOf<S>, readonly string[]>>
}

/** C74 M2 role of the exchange a kernel reject cites (`obligation_arm`: an arm of an unmet obligation leaf). */
export type KernelCitationRole = 'grant' | 'intervening' | 'entitlement_witness' | 'obligation_arm'
/** C74 M2 typed exchange citation of a kernel reject; hosts read it instead of parsing the `reason` prose. */
export interface KernelCitations {
  readonly exchangeIds: readonly string[]
  /** `run_wide`: recorded outside the proof window (prior run grants); `in_window`: a proof-pool exchange. */
  readonly scope?: 'in_window' | 'run_wide' | undefined
  readonly role: KernelCitationRole
}

/** One handle token as telemetry: its sha256 prefix, never its text. */
export interface KernelHandleToken {
  readonly fingerprint: string
  readonly byteLength: number
  readonly tokenClass:
    | 'decimal'
    | 'object_id'
    | 'digit_bearing'
    | 'long_opaque'
    | 'sub_handle_grade'
  /** The redeemer request plane that carried it: a value, or an argument / JSON key. */
  readonly plane: 'value' | 'key'
}
/** The host-attested state universe of one hop, as telemetry (`unattested`: it may have touched any). */
export type KernelHandleUniverse = EgressUniverse | { readonly kind: 'unattested' }
/** The issuer -> redeemer pair a handle veto rests on (telemetry; never read by confirmation). A blind plane proves no collision: a blind issuer names the redeemer's first uncredited token. */
export type KernelHandleCollision = {
  readonly issuerExchangeId: string
  readonly redeemerExchangeId: string
  readonly issuerUniverse: KernelHandleUniverse
  readonly redeemerUniverse: KernelHandleUniverse
  /** The probe's universe: the one the settling round proved on. */
  readonly roundUniverse: KernelHandleUniverse
} & (
  | { readonly kind: 'token'; readonly token: KernelHandleToken }
  | { readonly kind: 'blind_issuer'; readonly token: KernelHandleToken }
  | { readonly kind: 'blind_redeemer' }
)

/** The node constructors a leaf failure can name: every `need` leaf kind and `quiet`. */
export type ObligationLeafKind =
  | ObligationLeaf['kind']
  | QuietNode<string, string, string, string>['op']
/** Shared resolution failure: a cited arm (or group) the context omits, or an exchange the view never sealed. */
export interface ObligationArmUnsealed {
  readonly kind: 'arm_unsealed'
  readonly arm: string
  readonly fact: ObligationFact
}
/**
 * C85-W0-K0: the strict 1:1 constructor -> own-failure cause table (one structured variant per sealed reading, no
 * prose). `arm_unsealed` is the single cross-constructor cause (name / seal resolution precedes every reading).
 */
export interface ObligationCauseByLeaf {
  readonly before: {
    readonly kind: 'not_before'
    readonly relation: Exclude<ObligationOrder, 'before'>
  }
  readonly same: { readonly kind: 'unbound'; readonly miss: ObligationMiss }
  readonly whole: {
    readonly kind: 'not_whole'
    readonly envelope: ObligationEnvelopeKind
    readonly body: 'observed' | ObligationFact
  }
  readonly quiet: {
    readonly kind: 'intruder'
    readonly member: string
    readonly placement: ObligationPlacement | 'unsealed'
  }
  /** C95: the bound-delta miss, or a delta bound across the probe-free churn reads (`self_churn`). */
  readonly delta: {
    readonly kind: 'no_delta'
    readonly why: ObligationMiss | { readonly kind: 'self_churn' }
  }
  /** C95: the control bound on `dimension`, or missed it without a contradiction on exactly that dimension. */
  readonly neg_control: {
    readonly kind: 'control_not_contrasted'
    readonly dimension: NegControlDimension
    readonly reading: { readonly kind: 'bound' } | ObligationMiss
  }
  /** C95: `observed` valid inside members vs the `expected` dose; `stray`: the first member that is not one. */
  readonly count: {
    readonly kind: 'dose_mismatch'
    readonly expected: number
    readonly observed: number
    readonly stray: {
      readonly member: string
      readonly placement: ObligationPlacement | 'unsealed' | 'duplicate'
    } | null
  }
  /** C95: the first unmet premise facet (order, then whole, then binding), as that facet's own leaf cause. */
  readonly premise: {
    readonly kind: 'premise_unmet'
    readonly facet:
      | ObligationCauseByLeaf['before']
      | ObligationCauseByLeaf['whole']
      | ObligationCauseByLeaf['same']
  }
}
/** Why the first unmet leaf failed (one variant per fail-closed reading; never a silent default). */
export type ObligationCause = ObligationCauseByLeaf[ObligationLeafKind] | ObligationArmUnsealed

/** C85-W0-K0: the 1:1 cause -> re-witness move table (host / LLM steering, never a verdict input). */
export interface ObligationNextMoveByCause {
  readonly arm_unsealed: 'cite_sealed_arm'
  readonly not_before: 'sequence_arms'
  readonly unbound: 'bind_arms'
  readonly not_whole: 'capture_whole_body'
  readonly intruder: 'quiesce_window'
  readonly no_delta: 'witness_delta'
  readonly control_not_contrasted: 'contrast_control'
  readonly dose_mismatch: 'rewitness_dose'
  readonly premise_unmet: 'establish_premise'
}
/** The re-witness move that could discharge the first unmet leaf. */
export type ObligationNextMove = ObligationNextMoveByCause[ObligationCause['kind']]

/*
 * Compile-time bijection pins (a constructor or cause added without its table row, or two rows sharing a variant,
 * is a `tsc` error here): constructor -> cause kind and cause kind -> move are both total and injective.
 */
type Injective<M> = {
  [K in keyof M]: M[K] extends M[Exclude<keyof M, K>] ? false : true
}[keyof M] extends true
  ? true
  : false
type Exact<A, B> = [A] extends [B] ? ([B] extends [A] ? true : false) : false
type CauseKindByLeaf = { readonly [K in ObligationLeafKind]: ObligationCauseByLeaf[K]['kind'] }
type PinTrue<T extends true> = T
type ObligationBijectionPins = [
  PinTrue<Exact<keyof ObligationCauseByLeaf, ObligationLeafKind>>,
  PinTrue<Injective<CauseKindByLeaf>>,
  PinTrue<Exact<CauseKindByLeaf[ObligationLeafKind] & 'arm_unsealed', never>>,
  PinTrue<Exact<keyof ObligationNextMoveByCause, ObligationCause['kind']>>,
  PinTrue<Injective<ObligationNextMoveByCause>>,
  // C95 K2-W0-B: `debt_regex` is unrepresentable in a churn policy, and `same` never carries a `delta` axis.
  PinTrue<Exact<Extract<ObligationDeltaChurn['kind'], 'debt_regex'>, never>>,
  PinTrue<Exact<Extract<SameAxis, 'delta'>, never>>,
]

/** Where the first unmet leaf sits (declared-order child indices) and which arms / members must be re-witnessed. */
export interface ObligationEdit {
  readonly path: readonly number[]
  readonly rewitness: readonly string[]
}

/** The leaf constructors a spec uses (`all` children, else the spec itself). */
export type LeafKindsOf<S> =
  LeavesOf<S> extends infer L
    ? L extends NeedNode<infer X, string>
      ? X['kind']
      : L extends QuietNode<string, string, string, string>
        ? 'quiet'
        : never
    : never
/** The causes a spec can fail with: each used constructor's own cause, plus the shared resolution cause. */
export type CausesOf<S> = ObligationCauseByLeaf[LeafKindsOf<S>] | ObligationArmUnsealed

/**
 * Typed UNSAT diff: `code` is the first unmet leaf in declared order; `core` lists every unmet leaf code in that
 * order. Distributive over `K`, so `cause` and `nextMove` are correlated (a mismatched pair is unrepresentable).
 */
export type ObligationUnsat<
  C extends string,
  K extends ObligationCause = ObligationCause,
> = K extends ObligationCause
  ? {
      readonly ok: false
      readonly code: C
      readonly cause: K
      readonly citations: KernelCitations
      readonly nextMove: ObligationNextMoveByCause[K['kind']]
      readonly edit: ObligationEdit
      readonly core: readonly C[]
    }
  : never
export type ObligationResult<S> =
  | { readonly ok: true; readonly proofs: ProofOf<S> }
  | ObligationUnsat<CodesOf<S>, CausesOf<S>>

/**
 * P2-2A2 (`RT-P2-04`): why a closed reject refutes its claim, not merely leaves it open. Only a positive host fact
 * refutes: `actor_holds_target` (host persona custody puts the judged target in the actor's own principal or tenant).
 * Absence, ambiguity or truncation never refutes; it leaves an open goal.
 */
export type RefutationKind = 'actor_holds_target'
/**
 * P2-2A2: a reject code's derived goal state (tactic-engine steering, never a verdict input; the verdict stays the
 * stage's). `open_goal`: no sealed fact contradicts the claim, so re-witnessing may still discharge it. `refuted`: a
 * positive host fact contradicts the judged claim (`RefutationKind`; that target only, the lead may name another).
 */
export type OpenGoal<C extends string = string> =
  | { readonly disposition: 'open_goal'; readonly code: C }
  | { readonly disposition: 'refuted'; readonly code: C; readonly refutation: RefutationKind }
export type CausalDisposition = OpenGoal['disposition']
