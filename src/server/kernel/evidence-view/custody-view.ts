/**
 * C60 fact-exchange custody view: the one `legacy_host_window` EvidenceView adapter over fact-graph exchanges, shared by
 * every kernel support module and oracle that reads a fact's request / response planes or orders facts (the capability
 * lattices, typed RBAC / tenancy oracles). Raw custody fields are read only inside the seal (`seal.ts`); this module
 * holds no raw exchange read and imports no `kernel/oracles/**` module, so support code imports it without a cycle.
 *
 * Pure and synchronous: no I/O, clocks, randomness, or module-level mutable state.
 */
import type { AttestedExchangeRef } from '../../../shared/brands.ts'
import type { FactExchange } from '../fact-graph/types.ts'
import type { RecordedRequest } from '../ir/transcript-entry.ts'
import { requestPayloadOf } from '../../protocol/wire-payload.ts'
import { MAX_WIRE_BODY_CHARS } from '../wire-leaves.ts'
import { sealLiveEvidenceView } from './seal.ts'
import type { EvidenceView } from './types.ts'

/**
 * A request body as the sealed view shows it: raw wire text (`json` = its JSON decode, `undefined` when not JSON), no
 * body sent, a body kept only pre-parsed (`lossy`: never decoded by the view), or unobservable (unsealed exchange, or
 * a body that repeats a JSON key: two readings).
 */
export type SealedRequestBody =
  | { readonly kind: 'wire'; readonly text: string; readonly json: unknown }
  | { readonly kind: 'none' }
  | { readonly kind: 'lossy' }
  | { readonly kind: 'unobserved' }
/**
 * A response body as the sealed view shows it: complete raw wire text, no body, a body kept only pre-parsed (`lossy`:
 * never decoded, never an empty body; a reader that must see every byte fails closed), or cut / unobservable.
 */
export type SealedResponseBody =
  | { readonly kind: 'wire'; readonly text: string }
  | { readonly kind: 'none' }
  | { readonly kind: 'lossy' }
  | { readonly kind: 'unobserved' }

/**
 * C60 EvidenceView over one oracle's fact exchanges under `legacy_host_window` custody: wholly unstamped arms keep the
 * completion-seq order, wholly stamped arms compare host stamps, a mixed comparison is unordered (never `before`). Raw
 * custody fields are read only inside the seal; an exchange the seal does not admit (no response status) orders,
 * decodes and binds nothing.
 */
export interface FactCustodyView {
  /** `a` surely completed before `b` was sent. */
  readonly before: (a: FactExchange, b: FactExchange) => boolean
  /**
   * BH83: `x` may have taken effect inside the window `open`..`close` whose other cited arms are `cited`. A wholly
   * unstamped window holds only a sealed unstamped `x` strictly inside it; a partially stamped window, a stamped one
   * with an unstamped or unsealed `x`, or any malformed stamp holds it; a wholly stamped window holds every `x` not
   * before or after all arms.
   */
  readonly mayLieIn: (
    x: FactExchange,
    open: FactExchange,
    close: FactExchange,
    cited: readonly FactExchange[],
  ) => boolean
  readonly requestPayload: (f: FactExchange) => SealedRequestBody
  readonly responsePayload: (f: FactExchange) => SealedResponseBody
  /**
   * {@link responsePayload} as text: `''` = no body only; `null` when kept only pre-parsed, cut or unobservable (QA
   * 77b38ef76: a lossy record never reads as an empty body; a reader of its record switches on `responsePayload`).
   */
  readonly responseText: (f: FactExchange) => string | null
  /** The sealed request as `bindEvidence` records it (`null` = body lossy or unobservable, or headers unrecorded). */
  readonly recordedRequest: (f: FactExchange) => RecordedRequest | null
}

const CUSTODY_EPOCH = Object.freeze({ id: 'fact-transcript' })
const NO_BODY = Object.freeze({ kind: 'none' } as const)
const LOSSY_BODY = Object.freeze({ kind: 'lossy' } as const)
const UNOBSERVED_BODY = Object.freeze({ kind: 'unobserved' } as const)
/**
 * The fact graph's own raw-wire request decode (same ceiling), so a sealed body reads as the builder decoded it. A body
 * repeating a JSON key has two readings (first-wins / last-wins): it is unobserved, never the last-wins fold.
 */
const wirePayload = (text: string): SealedRequestBody => {
  const payload = requestPayloadOf(text)
  switch (payload.kind) {
    case 'json_duplicate_key':
      return UNOBSERVED_BODY
    case 'json_unique':
      return {
        kind: 'wire',
        text,
        json: text.length <= MAX_WIRE_BODY_CHARS ? payload.wire.value : undefined,
      }
    case 'not_json':
      return { kind: 'wire', text, json: undefined }
    default:
      return assertNeverPayload(payload)
  }
}

function assertNeverPayload(payload: never): never {
  throw new Error(`custody-view: unhandled request payload ${JSON.stringify(payload)}`)
}

/** `f`'s request body through `view`: the one sealed-body read every kernel custody reader shares. */
export function sealedRequestPayload(view: EvidenceView, f: FactExchange): SealedRequestBody {
  const r = view.ref(f.exchangeId)
  if ('kind' in r) return UNOBSERVED_BODY
  const text = view.rawBodyText(r, 'request')
  if (!('kind' in text)) return wirePayload(view.read(text))
  if (text.suffix === 'envelope_absent') return NO_BODY
  return text.suffix === 'pre_parsed_lossy' ? LOSSY_BODY : UNOBSERVED_BODY
}

/** Seals `exchanges` (`null` when an empty, duplicate or unsequenced exchange id makes the seal refuse: fail closed). */
export function sealFactCustodyView(exchanges: readonly FactExchange[]): FactCustodyView | null {
  let view: EvidenceView
  try {
    view = sealLiveEvidenceView({
      kind: 'fact_exchanges',
      epoch: CUSTODY_EPOCH,
      custody: 'legacy_host_window',
      exchanges,
    })
  } catch (err) {
    if (err instanceof TypeError) return null
    throw err
  }
  const refOf = (f: FactExchange): AttestedExchangeRef | null => {
    const r = view.ref(f.exchangeId)
    return 'kind' in r ? null : r
  }
  const before = (a: FactExchange, b: FactExchange): boolean => {
    const [ra, rb] = [refOf(a), refOf(b)]
    return ra !== null && rb !== null && view.order(ra, rb) === 'before'
  }
  const mayLieIn: FactCustodyView['mayLieIn'] = (x, open, close, cited) => {
    const arms = [open, close, ...cited]
    // A malformed stamp orders nothing: `x` is never proven outside the window.
    // Only wholly zero-width arms (host instants) still order, strictly by stamp.
    const instants = [x, ...arms].every(c => c.hostInstant !== null)
    if (!instants && [x, ...arms].some(c => c.hostOrderStamp === 'malformed')) return true
    if (instants) return !arms.every(c => before(x, c)) && !arms.every(c => before(c, x))
    if (arms.every(c => c.hostOrder === null)) {
      const [rx, ro, rc] = [refOf(x), refOf(open), refOf(close)]
      if (x.hostOrder !== null || rx === null || ro === null || rc === null) return true
      return view.placeIn(rx, { open: ro, close: rc }) === 'inside'
    }
    if (x.hostOrder === null || arms.some(c => c.hostOrder === null)) return true
    return !arms.every(c => before(x, c)) && !arms.every(c => before(c, x))
  }
  const requestPayload = (f: FactExchange): SealedRequestBody => sealedRequestPayload(view, f)
  const responsePayload = (f: FactExchange): SealedResponseBody => {
    const r = refOf(f)
    const text = r === null ? null : view.rawBodyText(r, 'response')
    if (text === null) return UNOBSERVED_BODY
    if (!('kind' in text)) return { kind: 'wire', text: view.read(text) }
    if (text.suffix === 'envelope_absent') return NO_BODY
    return text.suffix === 'pre_parsed_lossy' ? LOSSY_BODY : UNOBSERVED_BODY
  }
  const responseText = (f: FactExchange): string | null => {
    const body = responsePayload(f)
    return body.kind === 'wire' ? body.text : body.kind === 'none' ? '' : null
  }
  const recordedRequest = (f: FactExchange): RecordedRequest | null => {
    const body = requestPayload(f)
    if (body.kind === 'lossy' || body.kind === 'unobserved') return null
    if (f.requestHeaderCustody === 'unrecorded') return null
    const { origin, method, pathAndQuery, requestHeaders } = f
    return body.kind === 'wire'
      ? { origin, method, pathAndQuery, requestHeaders, requestBody: body.text }
      : { origin, method, pathAndQuery, requestHeaders }
  }
  return Object.freeze({
    before,
    mayLieIn,
    requestPayload,
    responsePayload,
    responseText,
    recordedRequest,
  })
}
