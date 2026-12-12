/**
 * C60 typed-kernel EvidenceView core types (Wave 0, slice S1a). Pure, sync, zero-I/O, no runtime state.
 *
 * An `EvidenceView` is a sealed, read-only projection of host exchanges. Oracles get opaque `AttestedExchangeRef` /
 * `Attested<T>` handles. A handle has no `seq`, stamps, raw request or `.value`, so a verdict can only depend on what
 * the sealing view decoded from the raw wire. Every gap is an explicit fact, never a silent default:
 *   - `UnobservedFact`: the wire never showed it (truncated envelope, lossy pre-parsed body, unstamped or cross-epoch
 *     order, walk ceiling, a claim with no corroboration). An unobserved fact can veto but never credit.
 *   - `ContradictedFact`: the wire shows a conflicting reading (duplicate query key, a second `?`, a claim that
 *     disagrees with the wire, an arm placed outside its window).
 * The only owner and minter of every brand used here is `./seal.ts` (`scripts/brand-registry.json`).
 */
import type {
  Attested,
  AttestedExchangeRef,
  BoundEvidenceBrand,
  Claimed,
  EvidenceViewSeal,
  ExhaustiveWalkProof,
} from '../../../shared/brands.ts'
import type {
  EvidenceBindingDimension,
  EvidenceBindingUnboundSuffix,
  EvidenceBindingUnobservedSuffix,
} from '../support/evidence-binding-types.ts'

/** Host timeline custody epoch: stamps from two epochs are never ordered against each other. */
export interface TimelineEpoch {
  readonly id: string
}

/** Host event order of two sealed exchanges (`unordered` = missing stamps or cross-epoch under live custody). */
export type HostOrderRelation = 'before' | 'after' | 'concurrent' | 'unordered'

/** Placement of one sealed exchange against a host window (`unplaced` = order cannot be proven). */
export type WindowPlacement = 'before' | 'inside' | 'overlapping' | 'after' | 'unplaced'

/** A window bounded by two sealed exchanges (`null` = unbounded on that side). */
export interface HostWindow {
  readonly open: AttestedExchangeRef | null
  readonly close: AttestedExchangeRef | null
}

/** Reject suffixes of facts the wire never showed. */
export type UnobservedRejectSuffix =
  | 'exchange_not_in_view'
  | 'envelope_truncated'
  | 'envelope_absent'
  | 'pre_parsed_lossy'
  | 'json_malformed'
  | 'query_undecodable'
  | 'walk_ceiling'
  | 'window_unplaced'
  | 'window_overlap'
  | 'claim_uncorroborated'
  | 'claim_unnarrowed_args'
  | 'citation_is_claim'
  | EvidenceBindingUnobservedSuffix

/** Reject suffixes of facts the wire contradicts. */
export type ContradictedRejectSuffix =
  | 'query_duplicate_key'
  | 'query_second_question_mark'
  | 'placed_outside_window'
  | 'claim_contradicts_wire'
  | EvidenceBindingUnboundSuffix

export interface UnobservedFact {
  readonly kind: 'unobserved'
  readonly suffix: UnobservedRejectSuffix
}

export interface ContradictedFact {
  readonly kind: 'contradicted'
  readonly suffix: ContradictedRejectSuffix
}

/** JSON scalar: the only claim shape a registered wire check compares. */
export type WireScalar = string | number | boolean | null

/** A response body as custody holds it. `pre_parsed_lossy` is a body only kept pre-parsed: it never decodes. */
export type WireBody =
  | {
      readonly kind: 'raw_wire'
      readonly text: string
      /** UTF-8 bytes of the (content-decoded) body the wire delivered. */
      readonly wireBytes: number
      /** `Content-Length` the response declared for that body, or `null` when it declared none. */
      readonly declaredBytes: number | null
      /** The capture layer flagged a cut body. */
      readonly captureTruncated: boolean
    }
  | { readonly kind: 'pre_parsed_lossy' }
  | { readonly kind: 'absent' }

/** One host exchange handed to the sealer. Every field stays private to the view after sealing. */
export interface SealInputExchange {
  readonly exchangeId: string
  readonly epoch: TimelineEpoch
  /** Completion-ordered sequence number (only `kernel/support/host-window.ts` compares it). */
  readonly seq: number
  /** Host event-order stamps (`null` = unstamped). They are validated with `hostOrderOf`. */
  readonly sent: number | null
  readonly done: number | null
  /** Raw request-target as sent on the wire (path plus query). */
  readonly target: string
  readonly status: number
  readonly responseBody: WireBody
}

/** The request side of one host exchange, as sent on the wire. It stays private to the view after sealing. */
export interface SealInputRequest {
  /** Origin the request was sent to (an unparseable or non-http(s) origin binds nothing). */
  readonly origin: string
  readonly method: string
  /** Request headers as sent, credential headers included. */
  readonly headers: Readonly<Record<string, string>>
  /** Header names the host attested as principal-credential carriers. */
  readonly attestedAuthHeaders: readonly string[]
  /** Raw request body text as sent (`null` = no body). */
  readonly body: string | null
}

/** An exchange sealed with its request. Response-only exchanges leave every request dimension of `bind()` unobserved. */
export interface SealInputRequestedExchange extends SealInputExchange {
  readonly request: SealInputRequest
}

/** One exchange handed to the sealer: response-only, or with its request. */
export type SealInput = SealInputExchange | SealInputRequestedExchange

/** Raw-wire decode result. `ok: true` is only representable for a raw-wire source, never `pre_parsed_lossy`. */
export type DecodedValue<T> =
  | { readonly ok: true; readonly source: 'raw_wire'; readonly value: T }
  | {
      readonly ok: false
      readonly source: 'raw_wire'
      readonly reason: 'json_malformed' | 'envelope_truncated' | 'envelope_absent'
    }
  | { readonly ok: false; readonly source: 'pre_parsed_lossy'; readonly reason: 'pre_parsed_lossy' }

/** Whether the captured body is provably the whole body the wire delivered. */
export type EnvelopeCompleteness =
  | { readonly kind: 'complete'; readonly wireBytes: number }
  | {
      readonly kind: 'truncated'
      readonly cause:
        | 'capture_flagged'
        | 'declared_length_mismatch'
        | 'text_length_mismatch'
        | 'at_registered_ceiling'
    }
  | { readonly kind: 'absent' }
  | { readonly kind: 'pre_parsed_lossy' }

/** Unpruned payload walk for one scalar. `absent` is credited only with a view-minted exhaustive-walk proof. */
export type WalkPresence<T extends WireScalar> =
  | { readonly kind: 'present'; readonly needle: T; readonly path: readonly (string | number)[] }
  | { readonly kind: 'absent'; readonly needle: T; readonly proof: ExhaustiveWalkProof }
  | { readonly kind: 'unwalked'; readonly fact: UnobservedFact }

/** Evidence bound for descriptor `D` (minted only by `EvidenceView.bind`). Invariant in `D`. */
export type BoundEvidence<D> = BoundEvidenceBrand<D>

/**
 * `bind()` failed: the first unobserved fact (missing or uncorroborated citation, self-citation, or a dimension the
 * wire never showed) or else the first contradiction. Suffixes are the shared `evidence-binding-types.ts` spellings.
 */
export interface EvidenceMiss {
  readonly kind: 'miss'
  /** The first unbound dimension; `null` when no dimension was judged (no citation, self-citation, no dimension). */
  readonly dimension: EvidenceBindingDimension | null
  readonly fact: UnobservedFact | ContradictedFact
}

/** `bind()` options. `baseline`: the pre-claim read a `delta` readback brackets (`null` = none, `delta` unobserved). */
export interface ViewBindOptions {
  readonly baseline: AttestedExchangeRef | null
}

/**
 * A sealed view. Every method throws `EvidenceViewForeignRefError` for a handle this view did not mint, including a
 * spread clone (`{ ...att }`) of one it did.
 */
export interface EvidenceView extends EvidenceViewSeal {
  /** The sealed ref for a cited exchange id. */
  ref(exchangeId: string): AttestedExchangeRef | UnobservedFact
  /** Non-throwing ownership test (identity, never structure). */
  owns(handle: AttestedExchangeRef | Attested<unknown> | ExhaustiveWalkProof): boolean
  read<T>(att: Attested<T>): T
  order(a: AttestedExchangeRef, b: AttestedExchangeRef): HostOrderRelation
  placeIn(x: AttestedExchangeRef, window: HostWindow): WindowPlacement
  status(x: AttestedExchangeRef): Attested<number>
  query(
    x: AttestedExchangeRef,
  ): Attested<ReadonlyMap<string, string>> | UnobservedFact | ContradictedFact
  envelope(x: AttestedExchangeRef): EnvelopeCompleteness
  responseJson(x: AttestedExchangeRef): Attested<unknown> | UnobservedFact
  walk<T extends WireScalar>(payload: Attested<unknown>, needle: T): WalkPresence<T>
  /**
   * Binds a citation to the claim along every listed dimension, judged only on sealed wire facts. A foreign or cloned
   * `claim` / `citation` / `baseline` throws; a missing (`UnobservedFact`) or uncorroborated (`Claimed`) citation is a
   * miss; all dimensions bound mints a view-owned `BoundEvidence<D>`.
   */
  bind<const D extends EvidenceBindingDimension>(
    claim: AttestedExchangeRef,
    citation: AttestedExchangeRef | UnobservedFact | Claimed<unknown>,
    dimensions: readonly D[],
    opts: ViewBindOptions,
  ): BoundEvidence<D> | EvidenceMiss
}

/** A handle was used with a view that did not mint it (foreign view, spread clone, or forged object). */
export class EvidenceViewForeignRefError extends Error {
  constructor(operation: string) {
    super(`EvidenceView.${operation}: handle was not minted by this view (foreign or cloned ref)`)
    this.name = 'EvidenceViewForeignRefError'
  }
}

/** Folds a decode result: the decoded value, or the unobserved fact that stops it from being credited. */
export function assessDecodedValue<T>(
  decoded: DecodedValue<T>,
): { readonly kind: 'decoded'; readonly value: T } | UnobservedFact {
  if (decoded.ok) return { kind: 'decoded', value: decoded.value }
  return { kind: 'unobserved', suffix: decoded.reason }
}
