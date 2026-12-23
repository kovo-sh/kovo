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
import type { ObservedOrAbsentBaseline } from './typed-baseline.ts'
import { foldStatus, outcomeIsOk, outcomeIsWholeOk } from './typed-outcome.ts'
import { multiplexedEnvelopeHasPartialData } from './typed-outcome-control.ts'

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
 * c60-7ae2b573b2: THE protocol-state family's one 2xx status reading. `whole_ok` is a single-outcome 2xx attesting the
 * whole request; `multi_status` is a per-item `207 Multi-Status` (RFC 4918) whose items may each have succeeded or been
 * refused, so credit readers refuse it and veto / refusal / grace-opener readers fail closed on it; `not_ok` is every
 * non-2xx. Bare boolean `ok` reads are banned family-wide (`scripts/static-invariants/no-bare-ok-in-protocol-state.mts`).
 */
export type OkReading = 'whole_ok' | 'multi_status' | 'not_ok'
export function okReading(status: number | null | undefined): OkReading {
  const o = foldStatus(status)
  if (outcomeIsWholeOk(o)) return 'whole_ok'
  return outcomeIsOk(o) ? 'multi_status' : 'not_ok'
}
function assertNeverOk(x: never): never {
  throw new TypeError(`unhandled ok reading: ${String(x)}`)
}
type Obj = Readonly<Record<string, unknown>>
const isRecord = (v: unknown): v is Obj => typeof v === 'object' && v !== null && !Array.isArray(v)

/**
 * Typed structured failure envelope inside a 2xx (`{ ok: false }` / `{ success: false }` / `{ error }` / a non-empty
 * `errors`). c60-ebbb1d7765: a JSON array (a tRPC / JSON-RPC / REST batch) carries one when ANY item does, so a batch
 * holding an error item is never credited as a whole-request success.
 */
export function isStructuredFailure(json: unknown): boolean {
  if (Array.isArray(json)) return json.some(isStructuredFailure)
  if (!isRecord(json)) return false
  if (json.ok === false || json.success === false) return true
  const e = json.error
  if (e !== undefined && e !== null && e !== false && e !== '') return true
  return Array.isArray(json.errors) && json.errors.length > 0
}
/** The envelope members `isStructuredFailure` reads (everything else beside them may be served data). */
const FAILURE_MEMBERS: ReadonlySet<string> = new Set(['ok', 'success', 'error', 'errors'])
/** Every transport a 2xx failure envelope may be read under (multiplexed partial data under any one counts). */
const TRANSPORTS = ['rest', 'graphql', 'trpc', 'next-action', 'jsonrpc', 'ws', 'socketio'] as const

/** A non-null scalar leaf sits anywhere in `v` (explicit stack: a parsed document is finite). */
function carriesLeaf(v: unknown): boolean {
  const stack: unknown[] = [v]
  while (stack.length > 0) {
    const n = stack.pop()
    if (n === null || n === undefined) continue
    if (typeof n !== 'object') return true
    stack.push(...Object.values(n))
  }
  return false
}
/**
 * One body slot served data: a non-failure slot carrying any leaf (a succeeded batch item), or a failure envelope with
 * a structured (object / array) member beside its failure members carrying a leaf (`results`, `data`, ...). Scalar
 * members beside a failure (`id`, `jsonrpc`, `message`, `code`) are envelope metadata, not served data.
 */
function slotServesData(it: unknown): boolean {
  if (Array.isArray(it)) return it.some(slotServesData)
  if (!isRecord(it)) return it !== null && it !== undefined
  if (!isStructuredFailure(it)) return carriesLeaf(it)
  return Object.entries(it).some(
    ([k, v]) => !FAILURE_MEMBERS.has(k) && typeof v === 'object' && carriesLeaf(v),
  )
}
/**
 * c60-ebbb1d7765: a whole-`2xx` structured failure that still served data beside it: a mixed / partial batch (some
 * items succeeded alongside errors: `{"ok":false,"results":[{"status":201}]}`, `{"errors":[...],"results":[...]}`, a
 * tRPC / JSON-RPC batch array with a success item) or a multiplexed partial (`multiplexedEnvelopeHasPartialData` under
 * any transport). Never a whole refusal, a denial or a failed grace-opener; credit readers already refuse it
 * (`isStructuredFailure`). `false` for a body that carries no structured failure at all.
 */
export function failureServesPartialData(json: unknown): boolean {
  if (!isStructuredFailure(json)) return false
  return slotServesData(json) || TRANSPORTS.some(t => multiplexedEnvelopeHasPartialData(t, json))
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
  /** Decoded request body (`undefined` = none sent): raw JSON text, else a urlencoded form; never the record. */
  readonly requestPayload: (x: X | null | undefined) => unknown
  /** QA-03AAD72E4: `absent` (unrecorded, cut, lossy, contradicted, unsealable) is never an observed empty body. */
  readonly response: (x: X | null | undefined) => ObservedOrAbsentBaseline<SealedResponse>
  /** The policy the view was sealed under (read by the sealed-acceptance readings below). */
  readonly policy: ArmsPolicy<X>
}

/** The single `Content-Type` of a sealed request is a urlencoded form (a repeated or unrecorded header is not). */
function isFormBody(view: EvidenceView, r: AttestedExchangeRef): boolean {
  const ct = view.wireHeaders(r, 'request', 'content-type')
  if ('kind' in ct || ct.length !== 1) return false
  const media = view.read(ct[0]!).split(';')[0]!.trim().toLowerCase()
  return media === 'application/x-www-form-urlencoded'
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
    if (walk.fact.suffix !== 'json_malformed' || !isFormBody(view, r)) return UNOBSERVED
    return policy.formFields(text)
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
 * structured failure envelope (raw wire wins over pre-parsed `responseJson`). An `absent` body stays unhandled here so
 * callers that require an observed body fail under their own unobserved-body code (e.g. `readback_failed`,
 * `rotation_not_fresh`) rather than misclassifying a cut response as a refuting rejection.
 */
export function sealedAccepted<X extends ProtocolStateSealExchange>(
  ex: X,
  av: ArmsView<X>,
): boolean {
  if (!av.policy.isAccepted(ex)) return false
  const r = av.response(ex)
  return r.kind === 'absent' || !av.policy.isStructuredFailure(r.value.json)
}

/**
 * R3-05 veto-side sealed acceptance: true when `isAccepted(ex)` holds, on any per-item `207` (an item may have taken
 * effect whatever top-level envelope sits beside it: c60-7ae2b573b2), OR when a whole-`2xx` arm's sealed raw-wire
 * response is absent / cut / contradicted or lacks a structured failure envelope (a stale pre-parsed failure never
 * masks wire 2xx), or whose structured failure still served data beside it (`failureServesPartialData`).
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
      if (r.kind === 'absent') return true
      const j = r.value.json
      return !av.policy.isStructuredFailure(j) || failureServesPartialData(j)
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
