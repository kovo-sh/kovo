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
import type { DecodedRequest } from '../../protocol/operation-ir.ts'
import type { FactExchange } from '../fact-graph/types.ts'
import type { HydratableEntry } from '../ir/transcript-entry.ts'
import type {
  EvidenceBindingDimension,
  EvidenceBindingUnboundSuffix,
  EvidenceBindingUnobservedSuffix,
} from '../support/evidence-binding-types.ts'
import type { WireHeadersLike, WitnessedWireExchange } from '../wire-leaves.ts'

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
  | 'exchange_unsealable'
  | 'request_absent'
  | 'headers_unrecorded'
  | 'header_truncated'
  | 'operation_undecodable'
  | 'operation_opaque'
  | EvidenceBindingUnobservedSuffix

/** Reject suffixes of facts the wire contradicts. */
export type ContradictedRejectSuffix =
  | DecodeContradiction
  | 'placed_outside_window'
  | 'walk_presence_mismatch'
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
  | {
      /** RFC 9110 frames this response with no content (see {@link BodyFraming}); only `frameResponseWireBody` builds it. */
      readonly kind: 'framed_no_content'
      readonly framing: BodyFraming
      /** UTF-8 bytes the capture holds anyway (a conforming response holds `0`). */
      readonly wireBytes: number
      readonly declared: DeclaredLength
      readonly captureTruncated: boolean
    }
  | { readonly kind: 'pre_parsed_lossy' }
  | { readonly kind: 'absent' }

/** A `raw_wire` body: complete or cut message content as the capture holds it. */
export type RawWireBody = Extract<WireBody, { readonly kind: 'raw_wire' }>

/** The `Content-Length` a response declared for its content-decoded body, parsed once. */
export type DeclaredLength =
  /** No `Content-Length`, or a non-identity `Content-Encoding` makes it count encoded bytes. */
  | { readonly kind: 'undeclared' }
  | { readonly kind: 'declared'; readonly bytes: number }
  /** Repeated-and-differing, non-decimal or unsafe-integer: it matches no body (fail closed). */
  | { readonly kind: 'malformed' }

/** RFC 9110 rule that frames a response with no content: the final-hop `HEAD` request line (9.3.2) or `204` (15.3.5). */
export type BodilessRule = 'head_method' | 'status_204'

/**
 * RFC 9110 framing of a response the protocol sends without content (a `1xx` / `101` is never one: its stream stays
 * under the stream capture budgets). `framing_bodiless` has no content at all; a `304` (15.4.5) stands for the content
 * of an earlier same-URL / same-jar `200` its validator matched (`inherited`), else that content is unobserved (`blind`).
 */
export type BodyFraming =
  | { readonly kind: 'framing_bodiless'; readonly rule: BodilessRule }
  | { readonly kind: 'revalidated_304'; readonly issuer: RevalidatedIssuer }

/** The content a `304` revalidated: the matched earlier `200` exchange and its complete raw body, or unobserved. */
export type RevalidatedIssuer =
  | { readonly kind: 'inherited'; readonly exchangeId: string; readonly body: RawWireBody }
  | { readonly kind: 'blind' }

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
  /**
   * L9-04: request headers as sent, credential headers included: recorded lines, or a header record whose multi-value
   * entries stay separate (`null`, or a non-string value, = plane never recorded). The seal alone folds it.
   */
  readonly headers: WireHeaderLines | WireHeadersLike | null
  /** Header names the host attested as principal-credential carriers. */
  readonly attestedAuthHeaders: readonly string[]
  /** Raw request body text as sent (`null` = no body; `pre_parsed_lossy` = only a pre-parsed record: never decodes). */
  readonly body: string | null | PreParsedLossyBody
}

/** A request body custody kept only pre-parsed: no request decode, walk or body-bound dimension ever reads it. */
export interface PreParsedLossyBody {
  readonly kind: 'pre_parsed_lossy'
}

/** Header lines of one plane: (name as recorded, value) pairs, every value of a repeated name kept in wire order. */
export type WireHeaderLines = readonly (readonly [string, string])[]

/** Both header planes as custody recorded them (`null` = that plane was never recorded). */
export interface SealInputWireCarrier {
  readonly requestHeaders: WireHeaderLines | null
  readonly responseHeaders: WireHeaderLines | null
  /**
   * DJ-RCP S0 (CE-13/CE-21): custody cut at least one raw response `Set-Cookie` line, so the recorded `set-cookie`
   * lines are a partial reading: `wireHeaders(ref, 'response', 'set-cookie')` is `header_truncated`, never a value.
   * Independent of the body cut (`x-kovo-truncated`); every other header name reads as recorded.
   */
  readonly responseSetCookieTruncated: boolean
}

/** An exchange sealed with its request. Response-only exchanges leave every request dimension of `bind()` unobserved. */
export interface SealInputRequestedExchange extends SealInputExchange {
  readonly request: SealInputRequest
}

/** A requested exchange with its recorded wire carrier (multi-value header planes). Built by the source adapters. */
export interface SealInputCarriedExchange extends SealInputRequestedExchange {
  readonly wire: SealInputWireCarrier
}

/** One exchange handed to the sealer: response-only, with its request, or with its request and wire carrier. */
export type SealInput = SealInputExchange | SealInputRequestedExchange | SealInputCarriedExchange

/**
 * How a view orders its arms (D2 custody; every mode requires one epoch):
 *   - `live_custody`: every compared arm carries host `sentOrder` / `doneOrder` stamps, else `unordered` / `unplaced`;
 *   - `legacy_host_window`: unmigrated (pre-H0b) host transcripts. `kernel/support/host-window.ts`'s rule: wholly
 *     unstamped arms keep its completion-seq fallback, wholly (validly) stamped arms compare stamps, and a mixed
 *     comparison, including any malformed stamp, fails closed as `unordered` / `unplaced`. No stamp is ever fabricated.
 *     A fact-graph arm whose `hostOrderStamp` is `malformed` seals as a stamp that orders nothing (L9-02), so it never
 *     reads as unstamped.
 */
export type SealCustody = 'live_custody' | 'legacy_host_window'

/**
 * Production seal sources (`sealLiveEvidenceView`). Each adapter reads raw custody fields only inside the seal, keeps
 * the source exchange id, and never synthesizes a raw body from a pre-parsed record: a body kept only pre-parsed is
 * `pre_parsed_lossy`. An exchange the seal cannot admit (not host-witnessed / sealed, unsequenced, no target, no
 * response status) is left out, and citing it resolves to an explicit `UnobservedFact`, never to a ref.
 */
export type LiveSealSource =
  | {
      readonly kind: 'witnessed_exchanges'
      readonly epoch: TimelineEpoch
      readonly custody: SealCustody
      readonly exchanges: readonly WitnessedWireExchange[]
    }
  | {
      readonly kind: 'fact_exchanges'
      readonly epoch: TimelineEpoch
      readonly custody: SealCustody
      readonly exchanges: readonly FactExchange[]
    }
  | {
      /**
       * PGI W1.7: one run of fact exchanges sealed under `legacy_host_window` on `epoch`, except that each unstamped
       * (`hostOrder === null`) exchange in `priorRunExchangeIds` seals in its own `prior-run:<exchangeId>` epoch: its raw
       * `seq` sits on a foreign timeline, so it is `unordered` / `unplaced` against every other arm.
       */
      readonly kind: 'run_fact_exchanges'
      readonly epoch: TimelineEpoch
      readonly custody: 'legacy_host_window'
      readonly exchanges: readonly FactExchange[]
      readonly priorRunExchangeIds: ReadonlySet<string>
    }
  | {
      readonly kind: 'hydratable_entries'
      readonly epoch: TimelineEpoch
      readonly custody: SealCustody
      readonly entries: readonly HydratableEntry[]
    }
  | {
      readonly kind: 'outcome_oracle_exchanges'
      readonly epoch: TimelineEpoch
      readonly custody: SealCustody
      readonly exchanges: readonly OutcomeOracleSealExchange[]
    }
  | {
      readonly kind: 'protocol_state_arms'
      readonly epoch: TimelineEpoch
      readonly custody: SealCustody
      readonly exchanges: readonly ProtocolStateSealExchange[]
    }

/**
 * A plain outcome-oracle exchange (`toOutcomeOracleExchange`: `compute_expr` / `query_differential` arms). `seq` is the
 * host send order (no `sent` / `done` stamps). `requestJson` / `responseJson` are the host's pre-parsed records of the
 * raw text beside them: raw text always wins, so a repeated JSON key the record folded stays visible to the view.
 */
export interface OutcomeOracleSealExchange {
  readonly exchangeId: string
  readonly seq: number
  readonly origin?: string | null | undefined
  readonly method: string
  readonly pathAndQuery: string
  readonly status: number | null | undefined
  /** L9-04: an arm's header planes are the transcript step's own (one header shape, never a second declaration). */
  readonly requestHeaders?: HydratableEntry['step']['requestHeaders'] | null | undefined
  /** Raw wire text; a non-string value here is a pre-parsed record (oracle inputs carry either) and seals as one. */
  readonly requestBody?: unknown
  readonly requestJson?: unknown
  readonly responseHeaders?: HydratableEntry['step']['responseHeaders'] | null | undefined
  readonly responseBody?: string | null | undefined
  readonly responseJson?: unknown
}

/**
 * pmr-fad132589de5: what the wire reader attested of an arm's raw response header block before any parser fold or clip
 * (absent = unattested: a legacy record, or a hop no wire reader counted).
 */
export interface ResponseHeaderCutCustody {
  /** One raw `Set-Cookie` line was cut. */
  readonly responseSetCookieHeaderTruncated?: boolean | undefined
  /** Some response header value was cut, raw or joined (which one is not recorded). */
  readonly responseHeaderTruncated?: boolean | undefined
  /** Raw `Location` lines on the wire: Node's parser keeps one of a repeated `Location`. */
  readonly responseLocationCount?: number | undefined
}

/**
 * A `protocol-state` oracle arm (`ProtocolReadArm`): the outcome-oracle planes plus the prove host's `[sentOrder,
 * doneOrder]` event stamps (`prove-host-order.ts`; absent = unstamped, so the custody mode decides, never a fabricated
 * order). `requestBody` is the lossless wire body: it wins over the folded `requestJson` record.
 */
export interface ProtocolStateSealExchange
  extends OutcomeOracleSealExchange, ResponseHeaderCutCustody {
  readonly sentOrder?: number | null | undefined
  readonly doneOrder?: number | null | undefined
}

/** Decode failures that leave a fact unobserved. */
export type DecodeUnobservedReason =
  | 'json_malformed'
  | 'envelope_truncated'
  | 'envelope_absent'
  | 'request_absent'
  | 'headers_unrecorded'
  | 'query_undecodable'
  | 'operation_undecodable'
  | 'operation_opaque'

/** Decode failures where the wire carries two readings (a repeated JSON / query key, a second `?`). */
export type DecodeContradiction =
  | 'json_duplicate_key'
  | 'query_duplicate_key'
  | 'query_second_question_mark'

/** Body-only decode reasons (`decodeRawWireJson`): a repeated JSON key is two readings, never a last-wins fold. */
export type BodyDecodeReason =
  | 'json_malformed'
  | 'json_duplicate_key'
  | 'envelope_truncated'
  | 'envelope_absent'

/** Raw-wire decode result. `ok: true` is only representable for a raw-wire source, never `pre_parsed_lossy`. */
export type DecodedValue<
  T,
  R extends DecodeUnobservedReason | DecodeContradiction = BodyDecodeReason,
> =
  | { readonly ok: true; readonly source: 'raw_wire'; readonly value: T }
  | { readonly ok: false; readonly source: 'raw_wire'; readonly reason: R }
  | { readonly ok: false; readonly source: 'pre_parsed_lossy'; readonly reason: 'pre_parsed_lossy' }

/** Request-plane decode result: every reason `decodedOperation` / `queryPairs` may report. */
export type DecodedRequestValue<T> = DecodedValue<T, DecodeUnobservedReason | DecodeContradiction>

/** The plane a request-plane accessor reads. */
export type WirePlane = 'request' | 'response'

/**
 * Whether the captured body is provably the whole body the wire delivered. A conforming `framed_no_content` body is
 * `complete` (nothing was cut: `0` bytes, or its inherited `200` body's bytes); its content planes still read only what
 * the framing proves (`contentBody`). A bodiless frame holding bytes is `bodiless_framing_violated`.
 */
export type EnvelopeCompleteness =
  | { readonly kind: 'complete'; readonly wireBytes: number }
  | {
      readonly kind: 'truncated'
      readonly cause:
        | 'capture_flagged'
        | 'declared_length_mismatch'
        | 'text_length_mismatch'
        | 'at_registered_ceiling'
        | 'bodiless_framing_violated'
    }
  | { readonly kind: 'absent' }
  | { readonly kind: 'pre_parsed_lossy' }

/** Unpruned wire-body walk for one scalar. `absent` is credited only with a view-minted exhaustive-walk proof. */
export type WalkPresence<T extends WireScalar> =
  | { readonly kind: 'present'; readonly needle: T; readonly path: readonly (string | number)[] }
  | { readonly kind: 'absent'; readonly needle: T; readonly proof: ExhaustiveWalkProof }
  | { readonly kind: 'unwalked'; readonly fact: UnobservedFact | ContradictedFact }

/** A walk folded for credit: only a found path (`present`) or a view-owned exhaustive proof (`absent`) credits. */
export type WalkCredit = { readonly credited: true } | UnobservedFact | ContradictedFact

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
  responseJson(x: AttestedExchangeRef): Attested<unknown> | UnobservedFact | ContradictedFact
  walk<T extends WireScalar>(payload: Attested<unknown>, needle: T): WalkPresence<T>
  /**
   * The request's protocol operation, decoded only from raw wire custody. A repeated JSON key (in any carrier), a
   * repeated query key or a second `?` is contradicted; a lossy body, undecodable target or codec sentinel (an opId
   * naming no observed operation) is unobserved.
   */
  decodedOperation(x: AttestedExchangeRef): DecodedRequestValue<DecodedRequest>
  /** Decoded query pairs in exact wire order, repeated keys kept (never sorted or folded). */
  queryPairs(x: AttestedExchangeRef): DecodedRequestValue<readonly (readonly [string, string])[]>
  /**
   * Every value of one header (case-insensitive name) in recorded order, never last-wins. Only as faithful as the
   * source record: a source that already folded its headers into a single-value record (the fact-graph builder
   * lower-cases and keeps the last value) yields that fold.
   */
  wireHeaders(
    x: AttestedExchangeRef,
    plane: WirePlane,
    name: string,
  ): readonly Attested<string>[] | UnobservedFact
  /** Unpruned walk of one plane's raw-wire JSON (a repeated JSON key never walks: the fold hides a reading). */
  walkPayload<T extends WireScalar>(
    x: AttestedExchangeRef,
    plane: WirePlane,
    needle: T,
  ): WalkPresence<T>
  /** Credits `expect` only from a walk result this view minted (a hand-built, edited or foreign walk throws). */
  foldWalkForCredit<T extends WireScalar>(
    walk: WalkPresence<T>,
    expect: 'present' | 'absent',
  ): WalkCredit
  /** A veto on `vetoOn` stands unless a view-minted walk proves the opposite reading (`unwalked` keeps it). */
  foldWalkForVeto<T extends WireScalar>(
    walk: WalkPresence<T>,
    vetoOn: 'present' | 'absent',
  ): boolean
  /**
   * Raw body text exactly as the wire carried it (response: complete envelope only). No body, a lossy or truncated
   * body and a response-only exchange's request are explicit `UnobservedFact`s (never a falsely empty reading).
   */
  rawBodyText(x: AttestedExchangeRef, plane: WirePlane): Attested<string> | UnobservedFact
  /** The request's operation args are not all wire scalars, or never decoded (fail closed: unnarrowed). */
  isUnnarrowedArgs(x: AttestedExchangeRef): boolean
  /**
   * Whether sealed broker custody attests that the request carried no credential at all. Fails closed (`false`):
   * unattested custody, a repeated (ambiguous) atom, a bound persona, a hop whose credential the broker withheld, or a
   * recorded credential header custody lists no atom for.
   */
  isAttestedCredentialFree(x: AttestedExchangeRef): boolean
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

const isDecodeContradiction = (reason: string): reason is DecodeContradiction =>
  reason === 'json_duplicate_key' ||
  reason === 'query_duplicate_key' ||
  reason === 'query_second_question_mark'

/** Folds a decode result: the decoded value, or the fact (unobserved, or contradicted) that stops it crediting. */
export function assessDecodedValue<T, R extends DecodeUnobservedReason | DecodeContradiction>(
  decoded: DecodedValue<T, R>,
):
  | { readonly kind: 'decoded'; readonly value: T }
  | UnobservedFact
  | (Extract<R, DecodeContradiction> extends never ? never : ContradictedFact) {
  if (decoded.ok) return { kind: 'decoded', value: decoded.value }
  const reason: DecodeUnobservedReason | DecodeContradiction | 'pre_parsed_lossy' = decoded.reason
  if (isDecodeContradiction(reason)) {
    const fact: ContradictedFact = { kind: 'contradicted', suffix: reason }
    return fact as Extract<R, DecodeContradiction> extends never ? never : ContradictedFact
  }
  return { kind: 'unobserved', suffix: reason }
}
