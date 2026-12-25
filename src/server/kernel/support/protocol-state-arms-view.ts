/**
 * Pure `k2` support for the `protocol-state` oracle family: ONE sealed `EvidenceView` over an evaluation's arms
 * (`protocol_state_arms`, `legacy_host_window`) plus the sealed-acceptance readings built on it. Host
 * `[sentOrder, doneOrder]` stamps order stamped arms (a straddling or half-stamped arm is never ordered), wholly
 * unstamped arms keep the completion-seq fallback, and raw wire bodies win over the host's pre-parsed records (a cut body
 * or a repeated JSON / form key is unobserved).
 *
 * Generic over the arm shape: the oracle's acceptance predicates and its JSON text decoder arrive through
 * {@link ArmsPolicy}, so this module imports no `k3` oracle code.
 */
import type { AttestedExchangeRef } from '../../../shared/brands.ts'
import { sealLiveEvidenceView } from '../evidence-view/seal.ts'
import type {
  EvidenceView,
  ProtocolStateSealExchange,
  TimelineEpoch,
} from '../evidence-view/types.ts'
import { textMultipartOf } from './request-plane-diffs.ts'
import type { ObservedOrAbsentBaseline } from './typed-baseline.ts'
import { statusReading, type OutcomePolarity, type StatusReading } from './typed-outcome.ts'

/** The oracle-owned readings a sealed arms view needs (each single-sourced in the oracle family). */
export interface ArmsPolicy<X extends ProtocolStateSealExchange> {
  /** Decodes request text the sealed walk accepted as one JSON reading. */
  readonly decodeJson: (text: string) => unknown
  /** Folded `ok` outcome and no structured failure envelope on the pre-parsed record. */
  readonly isAccepted: (ex: X) => boolean
  readonly isStructuredFailure: (json: unknown) => boolean
  /** A write accepted as 2xx or PRG. */
  readonly writeAccepted: (ex: X) => boolean
  /**
   * The sealed view's response JSON reading of `r`: `absent` when the walk contradicts itself (a repeated key), else
   * the single JSON reading (`undefined` = not JSON).
   */
  readonly responseJsonReading: (
    view: EvidenceView,
    r: AttestedExchangeRef,
  ) => ObservedOrAbsentBaseline<unknown>
  /** Urlencoded form fields of a request body (`UNOBSERVED` when a key repeats). */
  readonly formFields: (text: string) => unknown
}

const ARMS_EPOCH: TimelineEpoch = Object.freeze({ id: 'protocol-state-round' })
/** A request body the sealed view cannot show whole or as one reading (cut, lossy, repeated key, unsealable arm). */
export const UNOBSERVED: unknown = Object.freeze({ unobserved: 'protocol-state-request-body' })

/**
 * c60-7ae2b573b2: THE protocol-state family's one 2xx status reading, the kernel's typed {@link StatusReading}
 * (c60-aad491dbcf hoisted it into `typed-outcome.ts`). `whole_ok` is a single-outcome 2xx attesting the whole request;
 * `multi_status` is a per-item `207 Multi-Status` (RFC 4918) whose items may each have succeeded or been refused, so
 * credit readers refuse it and veto / refusal / grace-opener readers fail closed on it; `not_ok` is every non-2xx. Bare
 * boolean `ok` reads are banned family-wide (`scripts/static-invariants/no-bare-ok-in-protocol-state.mts`).
 */
export type OkReading = StatusReading
export const okReading = statusReading
function assertNeverOk(x: never): never {
  throw new TypeError(`unhandled ok reading: ${String(x)}`)
}
type Obj = Readonly<Record<string, unknown>>
const isRecord = (v: unknown): v is Obj => typeof v === 'object' && v !== null && !Array.isArray(v)

/**
 * Typed structured failure envelope inside a 2xx (`{ ok: false }` / `{ success: false }` / `{ error }` / a non-empty
 * `errors`). c60-ebbb1d7765: a JSON array (a tRPC / JSON-RPC / REST batch) carries one when ANY item does, so a batch
 * holding an error item is never credited as a whole-request success.
 *
 * @deprecated c60-94843e8634 Hop 2: an exact-case, top-level-only boolean read under no declared polarity; migrated
 * callers read {@link readEnvelope} through {@link envelopeReadingAdmits} instead.
 */
export function isStructuredFailure(json: unknown): boolean {
  if (Array.isArray(json)) return json.some(isStructuredFailure)
  if (!isRecord(json)) return false
  if (json.ok === false || json.success === false) return true
  const e = json.error
  if (e !== undefined && e !== null && e !== false && e !== '') return true
  return Array.isArray(json.errors) && json.errors.length > 0
}
/** `k: v` alone reads as a structured failure: the member carries the failure, so it is no data beside it. */
const isFailureMember = (k: string, v: unknown): boolean => isStructuredFailure({ [k]: v })
/** A structured (object / array) value holding a non-null child: it served something (`{}`, `[]`, all-null do not). */
const servesStructure = (v: unknown): boolean =>
  typeof v === 'object' && v !== null && Object.values(v).some(c => c !== null && c !== undefined)
/**
 * A nested (wrapped) failure item serves data unless it is nothing but its failure: any non-failure member, scalar or
 * `null` included (`{"errors":[..],"result":"ok"}`, `{"ok":false,"message":"refused"}`), may be a succeeded item's
 * result beside an item-level error list. Only the top-level envelope reads scalars as metadata.
 */
const nestedFailureServes = (v: unknown): boolean =>
  typeof v === 'object' && v !== null && Object.entries(v).some(([k, c]) => !isFailureMember(k, c))
/**
 * A member value beside a structured failure that served data. A batch array (top-level or wrapped, c60-1dcbcc04cf P1:
 * `{"errors":[{"index":1}],"results":[null]}`) serves when any slot is a non-failure (a `null` succeeded void item
 * included) or a failure item carrying anything beside its failure. A non-failure record serves when it holds a non-null
 * child; a failure record by {@link nestedFailureServes}. A scalar is envelope metadata (`id`, `message`, `code`).
 * kernel-r305-qa-207-leak7-p0-ada830ccc2: no member name is reserved metadata (`extensions` / `details` beside a
 * failure may carry a succeeded item's data), so every non-failure structured member is read (veto fail closed).
 */
const servesData = (v: unknown): boolean => {
  if (Array.isArray(v)) return v.some(it => !isStructuredFailure(it) || nestedFailureServes(it))
  if (!isRecord(v)) return false
  return isStructuredFailure(v) ? nestedFailureServes(v) : servesStructure(v)
}
/**
 * c60-ebbb1d7765: a whole-`2xx` structured failure that still served data beside it, a mixed / partial batch: a batch
 * array holding a non-failure slot (a succeeded tRPC / JSON-RPC / REST item, a `null` / scalar slot included, as in
 * the multiplexed reader: a non-record slot is never positively dataless) or an item serving data beside its own
 * failure, or an envelope with a non-failure member serving data ({@link servesData}:
 * `{"ok":false,"results":[{...}]}`, `{"errors":[...],"results":[null]}`, GraphQL `data` holding a non-null root).
 * Scalar members (`id`, `jsonrpc`, `message`, `code`) beside a top-level failure are envelope metadata. Never a whole
 * refusal, a denial or a failed grace-opener; credit readers already refuse it (`isStructuredFailure`). `false` for a body that carries no structured failure at all.
 *
 * @deprecated c60-94843e8634 Hop 2: migrated callers read the `partial_data` arm of {@link readEnvelope}.
 */
export function failureServesPartialData(json: unknown): boolean {
  if (!isStructuredFailure(json)) return false
  // qa-207 P0 2a851ed4b0: every non-failure slot counts, `null` included (a succeeded void item serializes as `null`).
  if (Array.isArray(json))
    return json.some(it => !isStructuredFailure(it) || failureServesPartialData(it))
  return Object.entries(json as Obj).some(([k, v]) => !isFailureMember(k, v) && servesData(v))
}

/**
 * A member name the exact grammar ({@link isStructuredFailure}) reads, derived from that one grammar (never a second
 * name list): `ok` / `success` read a `false`, `error` / `errors` a non-empty list.
 */
const readsFailureMember = (canon: string): boolean =>
  isStructuredFailure({ [canon]: false }) || isStructuredFailure({ [canon]: [0] })
/** `canon: v` signals a failure: the exact grammar, or a non-empty field-to-messages `errors` map (Rails / ActiveModel). */
const memberSignalsFailure = (canon: string, v: unknown): boolean =>
  isStructuredFailure({ [canon]: v }) ||
  (canon === 'errors' && isRecord(v) && Object.keys(v).length > 0)
/**
 * c60-94843e8634 (Leak 8): a record whose failure-grammar members the exact-case reading misreads. A case variant
 * (`Success`, `OK`, `Error`, `ERRORS`) or an `errors` map signals a failure the exact reading misses, or a variant
 * `ok` / `success: true` contradicts the exact-case failure: either way the record has two readings.
 */
function caseVariantAmbiguous(rec: Obj): boolean {
  const exact = isStructuredFailure(rec)
  return Object.entries(rec).some(([k, v]) => {
    const canon = k.toLowerCase()
    if (!readsFailureMember(canon)) return false
    const signals = memberSignalsFailure(canon, v)
    if (k === canon) return signals && !isStructuredFailure({ [k]: v })
    return signals ? !exact : exact && (canon === 'ok' || canon === 'success') && v === true
  })
}
/** A batch slot (or a top-level record) carrying a failure under either reading. */
const slotSignalsFailure = (it: unknown): boolean =>
  isStructuredFailure(it) || (isRecord(it) && caseVariantAmbiguous(it))
/**
 * The two-reading envelope shapes: a case-variant failure member (top level or a top-level batch slot), or an
 * object-wrapped batch (`{"results":[{"error":..}, {..}]}`) whose slot carries a failure while the wrapper does not.
 */
function envelopeAmbiguous(json: unknown): boolean {
  if (Array.isArray(json)) return json.some(it => isRecord(it) && caseVariantAmbiguous(it))
  if (!isRecord(json)) return false
  if (caseVariantAmbiguous(json)) return true
  return (
    !isStructuredFailure(json) &&
    Object.values(json).some(v => Array.isArray(v) && v.some(slotSignalsFailure))
  )
}
/**
 * c60-94843e8634 / c60-dc4b0b2759 (Leak 8): THE protocol-state family's one sealed envelope reading of a whole-`2xx`
 * JSON body. `clean` carries no structured failure under any reading; `whole_failure` is an exact, data-free refusal;
 * `partial_data` is a failure serving data beside it ({@link failureServesPartialData}); `ambiguous` has two readings
 * (a case-variant failure member, a variant contradicting the exact failure, an `errors` map, or an object-wrapped
 * batch holding a failure slot). A caller never reads it as a bare boolean: it states its polarity through
 * {@link envelopeReadingAdmits}.
 */
export type EnvelopeReading = 'clean' | 'whole_failure' | 'partial_data' | 'ambiguous'
export function readEnvelope(json: unknown): EnvelopeReading {
  if (envelopeAmbiguous(json)) return 'ambiguous'
  if (!isStructuredFailure(json)) return 'clean'
  return failureServesPartialData(json) ? 'partial_data' : 'whole_failure'
}
/**
 * `credit` ("the whole request succeeded") admits only `clean`: partial data and every two-reading body fail closed.
 * `veto` ("it may have succeeded") admits all but an exact data-free `whole_failure`, so a partial or ambiguous body
 * still vetoes; its complement is the only whole-refusal credit.
 */
export function envelopeReadingAdmits(r: EnvelopeReading, polarity: OutcomePolarity): boolean {
  switch (r) {
    case 'clean':
      return true
    case 'partial_data':
    case 'ambiguous':
      return polarity === 'veto'
    case 'whole_failure':
      return false
    default:
      throw new TypeError(`unhandled envelope reading: ${String(r satisfies never)}`)
  }
}

/** A sealed response: complete raw text (`''` = a recorded empty body), its JSON (`undefined` = not JSON), and `text/html`. */
export interface SealedResponse {
  readonly text: string
  readonly json: unknown
  readonly isHtml: boolean
}

export interface ArmsView<X extends ProtocolStateSealExchange> {
  /** `a` completed before `b` was sent; an unsealable, straddling or mixed-stamp pair is never ordered. */
  readonly precedes: (a: X | null | undefined, b: X | null | undefined) => boolean
  /** `x` provably ran wholly before `open` or wholly after `close` (`overlapping` / `unplaced` = inside). */
  readonly outside: (x: X | null | undefined, open: X, close: X) => boolean
  /** Decoded request body (`undefined` = none sent): raw JSON text, else a urlencoded / multipart form; never the record. */
  readonly requestPayload: (x: X | null | undefined) => unknown
  /** QA-03AAD72E4: `absent` (unrecorded, cut, lossy, contradicted, unsealable) is never an observed empty body. */
  readonly response: (x: X | null | undefined) => ObservedOrAbsentBaseline<SealedResponse>
  /** The policy the view was sealed under (read by the sealed-acceptance readings below). */
  readonly policy: ArmsPolicy<X>
}

/**
 * The form fields of a sealed non-JSON request body under its single `Content-Type` (repeated or unrecorded: none):
 * urlencoded, or a text-only multipart envelope of that header's own boundary ({@link textMultipartOf}). A repeated
 * field name is two readings, and a `__proto__` field stays data.
 */
function formPayload<X extends ProtocolStateSealExchange>(
  view: EvidenceView,
  r: AttestedExchangeRef,
  text: string,
  policy: ArmsPolicy<X>,
): unknown {
  const ct = view.wireHeaders(r, 'request', 'content-type')
  if ('kind' in ct || ct.length !== 1) return UNOBSERVED
  const type = view.read(ct[0]!)
  if (type.split(';')[0]!.trim().toLowerCase() === 'application/x-www-form-urlencoded')
    return policy.formFields(text)
  const form = textMultipartOf(type, text)
  if (form === null) return UNOBSERVED
  const fields: Record<string, string> = {}
  for (const { name, value } of form.parts) {
    if (Object.hasOwn(fields, name)) return UNOBSERVED
    const own = { value, enumerable: true, writable: true, configurable: true }
    Object.defineProperty(fields, name, own)
  }
  return fields
}

/** The single `Content-Type` of a sealed response is `text/html` (a repeated, comma-folded, non-HTML or unrecorded header is not). */
function isHtmlResponse(view: EvidenceView, r: AttestedExchangeRef): boolean {
  const ct = view.wireHeaders(r, 'response', 'content-type')
  if ('kind' in ct || ct.length !== 1) return false
  const raw = view.read(ct[0]!)
  return !raw.includes(',') && raw.split(';')[0]!.trim().toLowerCase() === 'text/html'
}

/** Seals the arms (first occurrence per exchange id wins); `null` when the seal refuses (fail closed). */
export function sealArms<X extends ProtocolStateSealExchange>(
  arms: readonly (X | null | undefined)[],
  policy: ArmsPolicy<X>,
): ArmsView<X> | null {
  const ids = new Set<string>()
  const exchanges = arms.filter((x): x is X => {
    if (!x || typeof x.exchangeId !== 'string' || x.exchangeId === '' || ids.has(x.exchangeId))
      return false
    ids.add(x.exchangeId)
    return true
  })
  let view: EvidenceView
  try {
    view = sealLiveEvidenceView({
      kind: 'protocol_state_arms',
      epoch: ARMS_EPOCH,
      custody: 'legacy_host_window',
      exchanges,
    })
  } catch (err) {
    if (err instanceof TypeError) return null
    throw err
  }
  const ref = (x: X | null | undefined): AttestedExchangeRef | null => {
    const r = x && typeof x.exchangeId === 'string' ? view.ref(x.exchangeId) : null
    return r === null || 'kind' in r ? null : r
  }
  const precedes = (a: X | null | undefined, b: X | null | undefined): boolean => {
    const [ra, rb] = [ref(a), ref(b)]
    return !!ra && !!rb && view.order(ra, rb) === 'before'
  }
  const outside = (x: X | null | undefined, open: X, close: X): boolean => {
    const [r, ro, rc] = [ref(x), ref(open), ref(close)]
    const at = r && ro && rc ? view.placeIn(r, { open: ro, close: rc }) : 'unplaced'
    return at === 'before' || at === 'after'
  }
  const requestPayload = (x: X | null | undefined): unknown => {
    const r = ref(x)
    const raw = r ? view.rawBodyText(r, 'request') : null
    if (!r || !raw) return UNOBSERVED
    if ('kind' in raw) return raw.suffix === 'envelope_absent' ? undefined : UNOBSERVED
    const text = view.read(raw)
    if (text.trim() === '') return undefined
    const walk = view.walkPayload(r, 'request', null)
    if (walk.kind !== 'unwalked') return policy.decodeJson(text)
    // R3-05: a repeated form key is two readings, like a repeated JSON key.
    return walk.fact.suffix === 'json_malformed' ? formPayload(view, r, text, policy) : UNOBSERVED
  }
  const response = (x: X | null | undefined): ObservedOrAbsentBaseline<SealedResponse> => {
    const r = ref(x)
    const raw = r ? view.rawBodyText(r, 'response') : null
    if (!r || !raw) return { kind: 'absent', reason: 'exchange_unsealable' }
    if ('kind' in raw) return { kind: 'absent', reason: raw.suffix }
    const json = policy.responseJsonReading(view, r)
    if (json.kind === 'absent') return json
    const value = { text: view.read(raw), json: json.value }
    return { kind: 'observed', value: { ...value, isHtml: isHtmlResponse(view, r) } }
  }
  return Object.freeze({ precedes, outside, requestPayload, response, policy })
}

/**
 * R3-05 credit-side sealed acceptance: `isAccepted(ex)` plus an observed raw-wire response must not carry a
 * structured failure envelope under any reading (`readEnvelope` read `credit`: a case-variant, `errors`-map or
 * object-wrapped batch failure never credits; raw wire wins over pre-parsed `responseJson`). An `absent` body stays unhandled here so
 * callers that require an observed body fail under their own unobserved-body code (e.g. `readback_failed`,
 * `rotation_not_fresh`) rather than misclassifying a cut response as a refuting rejection.
 */
export function sealedAccepted<X extends ProtocolStateSealExchange>(
  ex: X,
  av: ArmsView<X>,
): boolean {
  if (!av.policy.isAccepted(ex)) return false
  const r = av.response(ex)
  return r.kind === 'absent' || envelopeReadingAdmits(readEnvelope(r.value.json), 'credit')
}

/**
 * R3-05 veto-side sealed acceptance: true when `isAccepted(ex)` holds, on any per-item `207` (an item may have taken
 * effect whatever top-level envelope sits beside it: c60-7ae2b573b2), OR when a whole-`2xx` arm's sealed raw-wire
 * response is absent / cut / contradicted or lacks a structured failure envelope (a stale pre-parsed failure never
 * masks wire 2xx), or whose structured failure still served data beside it or reads two ways (`readEnvelope` read
 * `veto`: only an exact data-free `whole_failure` is a refusal).
 */
export function sealedControlAccepted<X extends ProtocolStateSealExchange>(
  ex: X,
  av: ArmsView<X>,
): boolean {
  if (av.policy.isAccepted(ex)) return true
  const ok = okReading(ex.status)
  switch (ok) {
    case 'not_ok':
      return false
    case 'multi_status':
      return true
    case 'whole_ok': {
      // c60-ebbb1d7765: a mixed / partial 200 batch (data beside the failure envelope) is never a whole refusal.
      const r = av.response(ex)
      return r.kind === 'absent' || envelopeReadingAdmits(readEnvelope(r.value.json), 'veto')
    }
    default:
      return assertNeverOk(ok)
  }
}

/**
 * R3-05: a write accepted by `writeAccepted` (2xx or PRG) still fails closed on a raw-wire 2xx structured failure, and
 * a per-item `207` never credits (`sealedAccepted` refuses it).
 */
export const sealedWriteAccepted = <X extends ProtocolStateSealExchange>(
  ex: X,
  av: ArmsView<X>,
): boolean =>
  av.policy.writeAccepted(ex) && (okReading(ex.status) === 'not_ok' || sealedAccepted(ex, av))
