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
import { isBatchOperation } from '../../protocol/operation-ir.ts'
import type {
  EvidenceView,
  ProtocolStateSealExchange,
  TimelineEpoch,
} from '../evidence-view/types.ts'
import { isObservedOperation } from './observed-operation.ts'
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
  /** Urlencoded form fields of a request body (`null` when a key repeats: two readings). */
  readonly formFields: (text: string) => FormFields | null
}

/** The text fields of one form body as own properties. */
export type FormFields = Readonly<Record<string, string>>
/**
 * C-07: one sealed request body by wire encoding. A form carries only text, so a typed scalar is read from it through
 * its canonical JSON text, never by coercing a JSON leaf; `empty` = none sent, `unobserved` = no single whole reading.
 */
export type SealedRequestBody =
  | { readonly kind: 'json'; readonly value: unknown }
  | { readonly kind: 'form'; readonly fields: FormFields }
  | { readonly kind: 'empty' }
  | { readonly kind: 'unobserved' }
const EMPTY_BODY: SealedRequestBody = Object.freeze({ kind: 'empty' })
const UNOBSERVED_BODY: SealedRequestBody = Object.freeze({ kind: 'unobserved' })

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
function assertNeverReading(x: never): never {
  throw new TypeError(`unhandled protocol-state reading: ${JSON.stringify(x)}`)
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
/**
 * recall-3a5777b548: what the slots of an array in the body are. `operation`: each may be the outcome of one item of the
 * request (a write, a batch, any arm not proven a single read), so one failure slot is a failed item. `single_read`: the
 * arm is one observed non-batch read, so a slot is a row of the resource it read and an `error` / `success: false` beside
 * the row's own members is that row's data. A slot that is nothing but its failure, slots that all fail, and a failure slot
 * lacking a healthy row's member still speak for the read.
 */
export type EnvelopeScope = 'operation' | 'single_read'
/** A slot holding failure-grammar members only: no row of a collection, so it is the read's own failure. */
const isBareFailureSlot = (it: unknown): boolean =>
  isRecord(it) &&
  slotSignalsFailure(it) &&
  Object.keys(it).every(k => readsFailureMember(k.toLowerCase()))
/**
 * A failure slot lacking a data member some healthy slot holds (`[{id, result}, {id, error}]`), or beside a non-record
 * slot: the slots are alternative outcomes of a batch, never rows of one collection (c60-ebbb1d7765 mixed batch).
 */
function failureSlotIsNoRow(slots: readonly unknown[]): boolean {
  const healthy = slots.filter(it => !slotSignalsFailure(it))
  const failed = slots.filter(slotSignalsFailure)
  if (failed.length > 0 && !healthy.every(isRecord)) return true
  const members = new Set(healthy.filter(isRecord).flatMap(it => Object.keys(it)))
  const data = [...members].filter(k => !readsFailureMember(k.toLowerCase()))
  return failed.some(it => !isRecord(it) || data.some(k => !Object.hasOwn(it, k)))
}
/** One array of a single read: `clean` = every slot is a row; the one slot reading, top-level and object-wrapped alike. */
function readRowSlots(slots: readonly unknown[]): EnvelopeReading {
  if (slots.some(it => isBareFailureSlot(it) || (isRecord(it) && caseVariantAmbiguous(it))))
    return 'ambiguous'
  if (slots.length > 0 && slots.every(slotSignalsFailure)) return 'whole_failure'
  return failureSlotIsNoRow(slots) ? 'ambiguous' : 'clean'
}
/** One record of a single read: its own failure members, then each directly held array as rows ({@link readRowSlots}). */
function readRecordEnvelope(rec: Obj): EnvelopeReading {
  if (caseVariantAmbiguous(rec)) return 'ambiguous'
  if (isStructuredFailure(rec))
    return failureServesPartialData(rec) ? 'partial_data' : 'whole_failure'
  const brokenRows = (v: unknown) => Array.isArray(v) && readRowSlots(v) !== 'clean'
  return Object.values(rec).some(brokenRows) ? 'ambiguous' : 'clean'
}
/** `null`, `''`, `[]` and `{}` hold no data. */
const holdsNothing = (v: unknown): boolean =>
  v === undefined ||
  v === null ||
  v === '' ||
  (typeof v === 'object' && Object.keys(v).length === 0)
/**
 * The one record a pure envelope wrapper holds (`{"data":{..},"errors":null}`): every other member holds nothing or is
 * failure grammar. `null` for a record with any data of its own beside the nested one: that one is the reader's data.
 */
function wrappedRecord(rec: Obj): Obj | null {
  const held = Object.entries(rec).filter(
    ([k, v]) => !holdsNothing(v) && (isRecord(v) || !readsFailureMember(k.toLowerCase())),
  )
  const only = held.length === 1 ? held[0]![1] : null
  return isRecord(only) ? only : null
}
/**
 * {@link readEnvelope} under `single_read`: a top-level array reads as rows, a record by {@link readRecordEnvelope}, and
 * so does the record inside a pure wrapper ({@link wrappedRecord}), at any depth. A failure inside a record beside other
 * data is either the read's own or the reader's data; one body cannot tell, so the bystander's liveness compares two
 * ({@link wireResponseContinued}).
 */
function readSingleReadEnvelope(json: unknown): EnvelopeReading {
  if (Array.isArray(json)) return readRowSlots(json)
  // A loop, not recursion: a parsed document is finite, so no depth ceiling.
  for (let rec = isRecord(json) ? json : null; rec !== null; rec = wrappedRecord(rec)) {
    const reading = readRecordEnvelope(rec)
    if (reading !== 'clean') return rec === json ? reading : 'ambiguous'
  }
  return 'clean'
}
export function readEnvelope(json: unknown, scope: EnvelopeScope = 'operation'): EnvelopeReading {
  switch (scope) {
    case 'single_read':
      return readSingleReadEnvelope(json)
    case 'operation':
      if (envelopeAmbiguous(json)) return 'ambiguous'
      if (!isStructuredFailure(json)) return 'clean'
      return failureServesPartialData(json) ? 'partial_data' : 'whole_failure'
    default:
      return assertNeverReading(scope)
  }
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

// ===== c60-203906f340: wire continuity of one read replayed around the probe =====

/** The response plane of an observed body that is not JSON. */
export const NOT_JSON: unique symbol = Symbol('not-json')
/** One arm's sealed response: its decoded JSON ({@link NOT_JSON} = observed non-JSON text) and its raw text. */
export interface WireResponse {
  readonly response: unknown
  readonly responseText: string
}
/** Interned ids of one JSON node: equal `value` = the same JSON, equal `shape` = the same value-free structure. */
interface NodeIds {
  readonly value: number
  readonly shape: number
}
type IdsOf = (v: unknown) => NodeIds

/**
 * Interns every node below `roots` bottom-up, so any two subtrees compare in one step. A shape is the object's keys and
 * leaf types (`z` = `null`, so `null` never shares a shape with a string); an array's is the set of its element shapes.
 */
function internJson(roots: readonly unknown[]): IdsOf {
  const table = new Map<string, number>()
  const intern = (key: string): number => {
    const id = table.get(key) ?? table.size
    table.set(key, id)
    return id
  }
  const nodes = new Map<object, NodeIds>()
  const idsOf: IdsOf = v => {
    if (v === null) return { value: intern('z'), shape: intern('z') }
    if (typeof v === 'object') return nodes.get(v)!
    return { value: intern(`${typeof v}:${String(v)}`), shape: intern(typeof v) }
  }
  // Explicit stack: a parsed document is finite, so no depth ceiling.
  const stack = roots.map(v => ({ v, childrenDone: false }))
  while (stack.length > 0) {
    const { v, childrenDone } = stack.pop()!
    if (typeof v !== 'object' || v === null) continue
    if (!childrenDone) {
      stack.push({ v, childrenDone: true })
      for (const c of Object.values(v)) stack.push({ v: c, childrenDone: false })
    } else if (Array.isArray(v)) {
      const ids = v.map(idsOf)
      const shapes = [...new Set(ids.map(i => i.shape))].sort((x, y) => x - y)
      nodes.set(v, {
        value: intern(`[${ids.map(i => i.value).join()}]`),
        shape: intern(`shape[${shapes.join()}]`),
      })
    } else {
      const members = Object.keys(v)
        .sort()
        .map(k => ({ k: JSON.stringify(k), ids: idsOf((v as Obj)[k]) }))
      nodes.set(v, {
        value: intern(`{${members.map(m => `${m.k}:${m.ids.value}`).join()}}`),
        shape: intern(`shape{${members.map(m => `${m.k}:${m.ids.shape}`).join()}}`),
      })
    }
  }
  return idsOf
}

/** A comparison step: yields each nested `[before, after]` pair it depends on and resumes with that pair's answer. */
type PreservedStep = Generator<readonly [unknown, unknown], boolean, boolean>

/**
 * Every element of `before` is preserved by its own element of `after` (identical ones pair up first, the rest in order),
 * and each element `after` adds has the exact shape of one served before: a feed may grow, never by a foreign slot.
 */
function* arrayPreserved(
  before: readonly unknown[],
  after: readonly unknown[],
  idsOf: IdsOf,
): PreservedStep {
  if (after.length < before.length || (before.length === 0 && after.length > 0)) return false
  const unpaired = new Map<number, number>()
  for (const b of before) {
    const id = idsOf(b).value
    unpaired.set(id, (unpaired.get(id) ?? 0) + 1)
  }
  const rest = after.filter(a => {
    const id = idsOf(a).value
    const n = unpaired.get(id) ?? 0
    if (n > 0) unpaired.set(id, n - 1)
    return n === 0
  })
  const changed = before.filter(b => {
    const id = idsOf(b).value
    const n = unpaired.get(id)!
    if (n > 0) unpaired.set(id, n - 1)
    return n > 0
  })
  const shapes = new Set(before.map(b => idsOf(b).shape))
  let paired = 0
  for (const a of rest) {
    if (paired < changed.length && (yield [changed[paired], a])) paired++
    else if (!shapes.has(idsOf(a).shape)) return false
  }
  return paired === changed.length
}

/** Scalars are equal, objects hold the same keys with every value preserved, arrays per {@link arrayPreserved}. */
function* valuePreserved(before: unknown, after: unknown, idsOf: IdsOf): PreservedStep {
  if (idsOf(before).value === idsOf(after).value) return true
  if (Array.isArray(before) && Array.isArray(after))
    return yield* arrayPreserved(before, after, idsOf)
  if (!isRecord(before) || !isRecord(after)) return false
  const keys = Object.keys(before)
  if (keys.length !== Object.keys(after).length) return false
  if (!keys.every(k => Object.hasOwn(after, k))) return false
  for (const k of keys) if (!(yield [before[k], after[k]])) return false
  return true
}

/** Drives {@link valuePreserved} on an explicit stack, so no nesting exhausts the call stack. */
function jsonPreserved(before: unknown, after: unknown): boolean {
  const idsOf = internJson([before, after])
  const stack: PreservedStep[] = [valuePreserved(before, after, idsOf)]
  let answer = false
  while (stack.length > 0) {
    const step = stack.at(-1)!.next(answer)
    if (step.done) {
      answer = step.value
      stack.pop()
    } else stack.push(valuePreserved(...step.value, idsOf))
  }
  return answer
}

/**
 * c60-203906f340 / recall-3a5777b548: the replayed read was served again what it was served before. A session that ended
 * in between is answered with something else wherever its failure sits, while a live reader's own past failure stays as it
 * was. Two JSON bodies compare by {@link jsonPreserved}, two non-JSON ones by their text, a mixed pair never continues.
 */
export function wireResponseContinued(before: WireResponse, after: WireResponse): boolean {
  if (before.response === NOT_JSON || after.response === NOT_JSON)
    return before.response === after.response && before.responseText === after.responseText
  return jsonPreserved(before.response, after.response)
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
  /** The same request body tagged by its wire encoding. */
  readonly sealedRequest: (x: X | null | undefined) => SealedRequestBody
  /** QA-03AAD72E4: `absent` (unrecorded, cut, lossy, contradicted, unsealable) is never an observed empty body. */
  readonly response: (x: X | null | undefined) => ObservedOrAbsentBaseline<SealedResponse>
  /** The policy the view was sealed under (read by the sealed-acceptance readings below). */
  readonly policy: ArmsPolicy<X>
}

/**
 * The fields of a text-only multipart body under its own `Content-Type` ({@link textMultipartOf}); `null` = no single
 * reading (a repeated field name included). A `__proto__` field stays data.
 */
export function multipartFields(type: string, text: string): FormFields | null {
  const form = textMultipartOf(type, text)
  if (form === null) return null
  const fields: Record<string, string> = {}
  for (const { name, value } of form.parts) {
    if (Object.hasOwn(fields, name)) return null
    const own = { value, enumerable: true, writable: true, configurable: true }
    Object.defineProperty(fields, name, own)
  }
  return fields
}

/**
 * The form fields of a sealed non-JSON request body under its single `Content-Type` (repeated or unrecorded: `null`):
 * urlencoded, or a text-only multipart envelope ({@link multipartFields}). A repeated field name is two readings.
 */
function formPayload<X extends ProtocolStateSealExchange>(
  view: EvidenceView,
  r: AttestedExchangeRef,
  text: string,
  policy: ArmsPolicy<X>,
): FormFields | null {
  const ct = view.wireHeaders(r, 'request', 'content-type')
  if ('kind' in ct || ct.length !== 1) return null
  const type = view.read(ct[0]!)
  if (type.split(';')[0]!.trim().toLowerCase() === 'application/x-www-form-urlencoded')
    return policy.formFields(text)
  return multipartFields(type, text)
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
  const sealedRequest = (x: X | null | undefined): SealedRequestBody => {
    const r = ref(x)
    const raw = r ? view.rawBodyText(r, 'request') : null
    if (!r || !raw) return UNOBSERVED_BODY
    if ('kind' in raw) return raw.suffix === 'envelope_absent' ? EMPTY_BODY : UNOBSERVED_BODY
    const text = view.read(raw)
    if (text.trim() === '') return EMPTY_BODY
    const walk = view.walkPayload(r, 'request', null)
    if (walk.kind !== 'unwalked') return { kind: 'json', value: policy.decodeJson(text) }
    // R3-05: a repeated form key is two readings, like a repeated JSON key.
    const fields = walk.fact.suffix === 'json_malformed' ? formPayload(view, r, text, policy) : null
    return fields === null ? UNOBSERVED_BODY : { kind: 'form', fields }
  }
  const requestPayload = (x: X | null | undefined): unknown => {
    const b = sealedRequest(x)
    switch (b.kind) {
      case 'json':
        return b.value
      case 'form':
        return b.fields
      case 'empty':
        return undefined
      case 'unobserved':
        return UNOBSERVED
      default:
        return assertNeverReading(b)
    }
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
  return Object.freeze({ precedes, outside, requestPayload, sealedRequest, response, policy })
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

// ===== C-03 / N-B1-2: one write-outcome reading =====

/**
 * What one state-changing arm's response proves. `whole_2xx_ok` and `prg_ok` (a same-origin Post-Redirect-Get bounce,
 * never an auth sink) credit an accepted write; `semantic_refusal` is a definitive data-free refusal; everything else
 * (a `207`, a cut or self-contradicting `2xx`, a throttle, a `5xx`, a login redirect) proves neither.
 */
export type WriteOutcomeReading =
  | { readonly kind: 'whole_2xx_ok' }
  | { readonly kind: 'prg_ok' }
  | { readonly kind: 'semantic_refusal' }
  | { readonly kind: 'ambiguous_or_other' }

/** The oracle-owned readings {@link readWriteOutcome} folds (`refused` must exclude anything that may have been accepted). */
export interface WriteOutcomeReadings<X> {
  /** Credit-side `2xx` acceptance over the sealed raw wire. */
  readonly sealedAccepted: (ex: X) => boolean
  /** 2xx or PRG acceptance; read only on a non-2xx arm, where its `2xx` short-circuit cannot skip the seal. */
  readonly writeAccepted: (ex: X) => boolean
  readonly refused: (ex: X) => boolean
}
export function readWriteOutcome<X extends { readonly status: number | null }>(
  ex: X,
  r: WriteOutcomeReadings<X>,
): WriteOutcomeReading {
  const ok = okReading(ex.status)
  switch (ok) {
    case 'whole_ok':
      if (r.sealedAccepted(ex)) return { kind: 'whole_2xx_ok' }
      break
    case 'not_ok':
      if (r.writeAccepted(ex)) return { kind: 'prg_ok' }
      break
    case 'multi_status':
      return { kind: 'ambiguous_or_other' }
    default:
      return assertNeverOk(ok)
  }
  return { kind: r.refused(ex) ? 'semantic_refusal' : 'ambiguous_or_other' }
}
/** The reading credits an accepted write (never on its own a persisted effect). */
export function writeOutcomeCredits(o: WriteOutcomeReading): boolean {
  switch (o.kind) {
    case 'whole_2xx_ok':
    case 'prg_ok':
      return true
    case 'semantic_refusal':
    case 'ambiguous_or_other':
      return false
    default:
      return assertNeverReading(o)
  }
}

// ===== C-04 / N-B1-2: one decoded read arm =====

/**
 * How a readback arm reads. `rest_read`: the caller's own safe verb, read as its whole response body. `rpc_read`: a
 * `POST` that decodes to one observed, non-batch GraphQL / tRPC query, read as its decoded `data` root (`undefined` =
 * the response served none). `not_a_read`: anything else (a REST write, a mutation, a batch, an undecodable body).
 */
export type ReadArmDecode =
  | { readonly kind: 'rest_read' }
  | { readonly kind: 'rpc_read'; readonly transport: 'graphql' | 'trpc'; readonly data: unknown }
  | { readonly kind: 'not_a_read' }

/** The RPC transport of an arm whose sealed request is one observed, non-batch query; `null` otherwise. */
export function rpcReadTransport(
  view: EvidenceView,
  ref: AttestedExchangeRef,
): 'graphql' | 'trpc' | null {
  const op = view.decodedOperation(ref)
  if (!op.ok || !isObservedOperation(op.value)) return null
  const { transport, isReadOperation } = op.value
  if (!isReadOperation || isBatchOperation(op.value)) return null
  return transport === 'graphql' || transport === 'trpc' ? transport : null
}

/** Decodes one readback arm; `safeVerb` is the caller's own REST verb rule, `payload` the family's decoded data body. */
export function decodeReadArm<X extends ProtocolStateSealExchange>(
  x: X,
  safeVerb: boolean,
  payload: (x: X) => unknown,
): ReadArmDecode {
  if (safeVerb) return { kind: 'rest_read' }
  let view: EvidenceView
  try {
    view = sealLiveEvidenceView({
      kind: 'protocol_state_arms',
      epoch: ARMS_EPOCH,
      custody: 'legacy_host_window',
      exchanges: [x],
    })
  } catch (err) {
    if (err instanceof TypeError) return { kind: 'not_a_read' }
    throw err
  }
  const ref = view.ref(x.exchangeId)
  const transport = 'kind' in ref ? null : rpcReadTransport(view, ref)
  return transport === null
    ? { kind: 'not_a_read' }
    : { kind: 'rpc_read', transport, data: payload(x) }
}

/** GraphQL's own type-name field: served whether or not a session is live, so it is no data. */
const isMetaField = (k: string): boolean => k === '__typename'
/**
 * Some leaf below `v` is data: a scalar other than `null`, `false`, `0` and `''` (what a dead session's defaults read
 * as) outside a meta field. Explicit stack: a parsed document is finite, so no depth ceiling.
 */
function holdsLeaf(v: unknown): boolean {
  const stack: unknown[] = [v]
  while (stack.length > 0) {
    const at = stack.pop()
    if (!at) continue
    if (typeof at !== 'object') return true
    for (const [k, c] of Object.entries(at)) if (!isMetaField(k)) stack.push(c)
  }
  return false
}
/** At least one root beside the meta field, and every such root holds data. */
const everyRootServes = (data: unknown): boolean => {
  if (typeof data !== 'object' || data === null) return false
  const roots = Object.entries(data).filter(([k]) => !isMetaField(k))
  return roots.length > 0 && roots.every(([, v]) => holdsLeaf(v))
}
/**
 * The read served its reader everything it selected. An RPC query answers `200` with null roots to a dead or anonymous
 * session (`{"data":{"me":null}}`), and a public root beside the viewer root stays served
 * (`{"data":{"me":null,"posts":[..]}}`). No root (a tRPC payload member) is known to be the viewer's, so one holding no
 * data (`null`, `[]`, `{}`, all-null, or only `__typename` and default scalars: `{"session":{"active":false,"user":null}}`)
 * refuses the whole read; an empty field beside data inside a root does not. A REST read's status already says so.
 */
export function readArmServes(d: ReadArmDecode): boolean {
  switch (d.kind) {
    case 'rest_read':
      return true
    case 'rpc_read':
      return everyRootServes(d.data)
    case 'not_a_read':
      return false
    default:
      return assertNeverReading(d)
  }
}
/** The response body a readback consumer reads: an RPC read's decoded data root, else the sealed body unchanged. */
export const readArmBody = (d: ReadArmDecode, res: SealedResponse): SealedResponse =>
  d.kind === 'rpc_read' ? { ...res, json: d.data } : res
