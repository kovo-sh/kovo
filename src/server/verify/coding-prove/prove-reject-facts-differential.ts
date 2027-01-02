/**
 * Reject witness facts of the clean-twin, slot, stored-render, false-arm and economic gaps (`layer: verify`, types only): where
 * the probe and its control were no single-variable pair. Arms of the closed `RoundRejectFacts` union
 * (`prove-reject-facts-union.ts`).
 */
import type { TypedOutcomeKind } from '../../protocol/wire-outcome.ts'
import type { CausalSlotRefusal } from './prove-causal-slot-resolver.ts'
import type { AttributedPhase } from './prove-phase-runner.ts'

/** A phase whose recorded requests name no one exchange it is about: the causal slot resolver's typed refusal. */
export interface PhaseAttributionGapFacts {
  readonly kind: 'phase_attribution_gap'
  readonly phase: AttributedPhase
  readonly refusal: CausalSlotRefusal
}

/** The custody arm a stored `compute_expr` round left open. */
export type StoredRenderMissingArm =
  | 'challenge_store'
  | 'benign_store'
  | 'baseline_read'
  | 'control_render'
  | 'challenge_render'

/**
 * A stored `compute_expr` round (`baseline read < benign store < control render < challenge store < challenge render`)
 * with an open arm: the 1-based steps of the stores the round did record and of the reads that could have rendered them.
 */
export interface StoredRenderGapFacts {
  readonly kind: 'stored_render_gap'
  readonly missing: readonly StoredRenderMissingArm[]
  /** `null`: the round recorded no request carrying the benign handle. */
  readonly benignStoreStep: number | null
  /** `null`: the round recorded no request carrying a challenge handle. */
  readonly challengeStoreStep: number | null
  /** 1-based steps of the reads bound `beforeRead` / `afterRead`. */
  readonly boundReadSteps: readonly number[]
  /** 1-based steps of the unbound exchanges carrying no host handle. */
  readonly unboundReadSteps: readonly number[]
}

/** The request fingerprint of one side of a stored probe / clean twin pair, as the host observed it. */
export interface TwinRequestFingerprint {
  readonly persona: string
  /** The wire-rendered page (`null`: no single page is attributable). */
  readonly page: { readonly origin: string; readonly pathTemplate: string } | null
  /** Sorted requested query keys, the variant slot left out (`null`: unparsable request URL or query). */
  readonly queryKeys: readonly string[] | null
}

/** A stored clean twin whose request fingerprint is not its probe's: the first differing dimension, both sides. */
export interface StoredTwinParityDrift {
  readonly kind: 'stored_twin_parity_drift'
  readonly dimension:
    | 'persona'
    /** One side names no single wire-rendered page, so the two can never be compared. */
    | 'unattributable_page'
    | 'origin'
    | 'query_shape'
    /** The sole difference: every other dimension agrees. */
    | 'route_template'
  readonly probe: TwinRequestFingerprint
  readonly twin: TwinRequestFingerprint
}

/** One false arm of a `query_differential` window the target did not serve, as recorded. */
export interface FalseArmResponse {
  /** 1-based step of the exchange in the round. */
  readonly step: number
  readonly exchangeId: string
  /** The raw wire status (a `200` whose envelope carries an error keeps its `200`). */
  readonly status: number
  /** The exchange's folded wire / envelope outcome (never `ok`). */
  readonly outcome: Exclude<TypedOutcomeKind, 'ok'>
  /** The recorded response body (a target leaf, scrubbed and clipped at the rejection boundary). */
  readonly body: string
}

/** How the target answered the false arms a `query_differential` window was rejected on, in recorded order. */
export interface FalseArmResponseFacts {
  readonly kind: 'false_arm_response'
  readonly arms: readonly FalseArmResponse[]
}

/** One request leaf the control and the probe disagree on outside the judged slot (`null`: that request lacks it). */
export interface SlotVarianceLeaf {
  /** Canonical leaf path (`json:$.name`, `form:name`, `query:q`, `path:1`) or `method`. */
  readonly field: string
  readonly controlValue: string | null
  readonly probeValue: string | null
}

/**
 * A `compute_expr` control and probe whose requests differ outside the expression's slot, so the judged differential is
 * not one variable: the first differing leaf, both values as sent, and every differing leaf's path.
 */
export interface SlotVarianceGapFacts extends SlotVarianceLeaf {
  readonly kind: 'slot_variance_gap'
  readonly controlSeq: number
  readonly probeSeq: number
  readonly fields: readonly string[]
}

/** A browser clean twin that executed the armed nonce itself: which control navigation fired, and what it loaded. */
export interface CleanTwinFiredGapFacts {
  readonly kind: 'clean_twin_fired_gap'
  /** Origin + path of the control navigation's sealed document load. */
  readonly controlUrl: string
  readonly controlSeq: number
  /** The control loaded its page after the write that planted the nonce. */
  readonly afterWrite: boolean
  /** The control and the probe loaded the same document URL. */
  readonly sameRecord: boolean
}

/** A settled probe page that never called the sink binding: whether it rendered the armed nonce as live markup. */
export interface ProbeSilenceFacts {
  readonly kind: 'probe_silence'
  readonly renderedMarkupCarriesNonce: boolean
}

/**
 * A browser clean twin whose silence nothing backs: an isolated visit that never settled, or a live page that closed with
 * its script before any call carried the armed nonce.
 */
export interface TwinHydrationUnsettledFacts {
  readonly kind: 'twin_hydration_unsettled'
  readonly subCause: 'unsettled_isolated_visit' | 'live_page_closed_silent'
  /** Host clock: how long the visit waited to settle, or how long the live page's navigation ran. */
  readonly elapsedMs: number
}

/** A `compute_expr` round whose recorded requests carry no host expression: was one minted, was one sent. */
export interface MathChallengeGapFacts {
  readonly kind: 'math_challenge_gap'
  readonly minted: boolean
  readonly sent: boolean
}

/** What an `economic_conservation` round lacks to be judged as race twins. */
export interface ConservationGapFacts {
  readonly kind: 'conservation_gap'
  /** No `kovo.sync` barrier ran as host twins. */
  readonly missingSync: boolean
  /** No readback brackets the twins' balance. */
  readonly missingObserve: boolean
  readonly detail: string
}
