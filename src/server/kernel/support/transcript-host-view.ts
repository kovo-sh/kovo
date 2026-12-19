/**
 * C60 (`C60-1FILE-V8-ORACLE-HYDRATE`): v8 transcript hydration reads host custody only through a sealed `EvidenceView`
 * (the S1d `hydratable_entries` adapter, legacy host-window custody), never raw `seq` / `requestJson`.
 *
 * - `hostBefore`: host causal order (`host-order.ts`): host spans never straddle, and the view's order under a host clock
 *   that never inverts it always holds.
 * - `wireText`: one plane's body exactly as the entry's own sealed view holds it.
 * - `reqPlane` / `reqJsonOf`: the request plane, raw wire text first (BH67), every parser reading of a repeated key kept
 *   (QA-03AAD72E4: through the lossless wire decoder, a BOM / non-RFC 8259 whitespace prefix never hiding one).
 *
 * Pure and synchronous: no I/O, clocks, randomness, or module-level mutable state.
 */
import type { HydratableEntry } from '../../v8-oracle-hydrate.ts'
import { sealLiveEvidenceView } from '../evidence-view/seal.ts'
import type { EvidenceView, UnobservedFact, WirePlane } from '../evidence-view/types.ts'
import { parseWireJsonText } from '../../core/json/wire-json.ts'
import { stepRequestBody } from './v8-family-evidence.ts'
import {
  clockSpanOf,
  hostInstantOf,
  legacyClockBefore,
  legacyClockStrictlyBefore,
  strictlyBeforeByHostOrder,
  type HostClockedEntry,
  type HostSpanStamp,
} from './host-order.ts'

const HOST_EPOCH = Object.freeze({ id: 'v8-hydrate-transcript' })

/** One legacy host-window view of `es`, last id wins (`null`: the seal rejects it, e.g. a malformed `seq`). */
export function sealHost(es: readonly HydratableEntry[]): EvidenceView | null {
  const byId = new Map(
    es.map(e => [e.exchangeId, { ...e, step: { ...e.step, pathAndQuery: '/', status: 0 } }]),
  )
  try {
    const custody = 'legacy_host_window'
    return sealLiveEvidenceView({
      kind: 'hydratable_entries',
      epoch: HOST_EPOCH,
      custody,
      entries: [...byId.values()],
    })
  } catch (err) {
    if (err instanceof TypeError) return null
    throw err
  }
}

/** The sealed ref of a cited exchange (`null`: no view, a non-exchange point, or an exchange the seal left out). */
export const refIn = (v: EvidenceView | null, id: string | null) => {
  const r = id === null ? null : v?.ref(id)
  return r && !('kind' in r) ? r : null
}

/** One plane's body exactly as the entry's own sealed view holds it: an absent, lossy or cut body is a fact. */
function wireText(e: HydratableEntry, plane: WirePlane): string | UnobservedFact | null {
  const v = sealHost([{ ...e, seq: 0 }]),
    r = refIn(v, e.exchangeId),
    t = v && r ? v.rawBodyText(r, plane) : null
  return t && !('kind' in t) ? v!.read(t) : t
}

/** The body a derived response digest names: complete raw wire text, else a record kept only pre-parsed (`null`: none / cut). */
export function responseDigestText(e: HydratableEntry): string | null {
  const w = wireText(e, 'response')
  return typeof w === 'string'
    ? w
    : w?.suffix === 'pre_parsed_lossy'
      ? JSON.stringify(e.step.json)
      : null
}

/**
 * The request plane (BH67): the sealed raw wire text wins over the folded `requestJson` record, and a body custody kept
 * only pre-parsed reads through the recorded-body primitive (`null`: none, or unreadable). A text that repeats a JSON key
 * keeps each parser reading, so `reqJsonOf` (one unambiguous reading) never binds it while a token scan sees every copy.
 * `recorded`: custody holds a request body, even one with no exact text (R3-05: a lossy record is never "no body").
 */
export function reqPlane(e: HydratableEntry): {
  text: string | null
  readings: unknown[]
  recorded: boolean
} {
  const w = wireText(e, 'request'),
    lossy = typeof w !== 'string' && w?.suffix === 'pre_parsed_lossy',
    text = typeof w === 'string' ? w : lossy ? stepRequestBody(e) : null
  return {
    text,
    readings: text === null ? [] : wireReadings(text),
    recorded: text !== null || lossy,
  }
}

/**
 * QA-03AAD72E4 Ask 4: every parser reading of a request body through the lossless wire decoder. A body a lenient reader
 * takes as JSON (a `{` / `[` document once `String#trim` drops the JS whitespace it admits: BOM, NBSP, VT, FF, ...) is
 * decoded from exactly that span, so a byte-order mark or non-RFC 8259 padding never hides a repeated key: a repeated key
 * keeps its last-wins and first-wins readings (never one folded reading), a unique lossless document its one value, and a
 * unique document carrying an IEEE-754 precision-loss numeral keeps both its folded value and raw wire text so it never
 * binds as one unambiguous reading. Any other body, or text the decoder rejects (malformed, cut, past the registered body
 * ceiling), is its own only reading.
 */
function wireReadings(text: string): unknown[] {
  const doc = text.trim()
  if (!doc.startsWith('{') && !doc.startsWith('[')) return [text]
  const wj = parseWireJsonText(doc)
  switch (wj.kind) {
    case 'unique':
      return wj.exactNumerals.size === 0 ? [wj.value] : [wj.value, text]
    case 'duplicate_key':
      return [wj.lastWins, wj.firstWins]
    case 'invalid_or_truncated':
      return [text]
    default:
      throw new TypeError(`transcript-host-view: unhandled wire JSON ${JSON.stringify(wj)}`)
  }
}

/** The decoded request body when it has exactly one reading (`undefined`: none, unreadable, or parser-ambiguous). */
export const reqJsonOf = (e: HydratableEntry): unknown => {
  const { readings } = reqPlane(e)
  return readings.length === 1 ? readings[0] : undefined
}

/**
 * A host event: a sealed exchange entry (`exchangeId`, with its required `step`) or a non-exchange event (`null`: OOB
 * callback, browser trace). An exchange's host clock span (`startedAt` / `endedAt`, on the entry or its step) is read
 * through `host-order.ts`; an exchange is always passed as its own host entry, so a synthesized exchange point that
 * drops the span (and so reads as unstamped, never ordering against a stamped exchange) is a compile error.
 */
export type HostPoint =
  | (HostClockedEntry & { readonly timestampMs?: number | undefined })
  | { readonly exchangeId: null; readonly timestampMs?: number | undefined }

/** A host point's span: an exchange's host clock span, a non-exchange event's instant (`timestampMs`). */
const spanOfPoint = (p: HostPoint): HostSpanStamp =>
  p.exchangeId === null ? hostInstantOf(p.timestampMs) : clockSpanOf(p)

/**
 * `a` provably precedes `b` (QA a51aed10e n5: one causal order, `host-order.ts` `strictlyBeforeByHostOrder`). Host
 * spans decide: `a` completed strictly before `b` was sent, so a straddling or overlapping pair (`b` sent while `a` was
 * still in flight: completion seq and send clocks both "in order") never orders, and a malformed span or a span against
 * an unspanned exchange fails closed. The legacy custody order must also hold: two exchanges order only through the
 * view under a host clock that never inverts it (a completion tie, a mixed sequenced / unsequenced pair or a view the
 * seal rejects never orders); wholly unsequenced exchanges and non-exchange events keep the strictly earlier clock.
 * Only a wholly unspanned pair (untimed transcripts, point events) rests on the legacy order alone.
 */
export const hostBefore = (v: EvidenceView | null) => {
  const arm = (p: HostPoint) => ({
    p,
    span: spanOfPoint(p),
    ...(p.timestampMs === undefined ? {} : { timestampMs: p.timestampMs }),
  })
  return (a: HostPoint, b: HostPoint): boolean =>
    strictlyBeforeByHostOrder(arm(a), arm(b), (x, y) => {
      if (!legacyClockBefore(x, y)) return false
      const [ra, rb] = [refIn(v, x.p.exchangeId), refIn(v, y.p.exchangeId)]
      if (ra && rb) return v!.order(ra, rb) === 'before'
      const point = x.p.exchangeId === null || y.p.exchangeId === null
      return legacyClockStrictlyBefore(x, y) && (point || (!ra && !rb && v !== null))
    })
}
