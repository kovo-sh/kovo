/**
 * TENANCY-PRIOR-ROUND-ID-SLOT (`victimIssuedHandle`, pure, zero I/O): H2's prior-round probe exemption
 * (`isPriorRoundProbe`, tenancy-grant-provenance) for a non-decimal principal_b id in the sibling-slot read exemption
 * (`siblingSlotToken`, FIX-TENANCY-SIBLING-SLOT-READ).
 *
 * An earlier round's same-operation probe (round 1: principal_b mints object `x` with `POST /docs`, the prober reads
 * `GET /docs/x`; round 2: principal_b mints `vid`, the probe reads `GET /docs/vid`) carries `x`, which principal_b's
 * round-1 create issued, so the earlier probe read as a redeemer of a principal_b-issued handle and vetoed the fresh round.
 * The kernel's premise is that the probe's `vid` is an object address, not a capability; `x` is exempt for that one
 * run-wide hop only when the sealed wire proves it is a strictly earlier object id of the SAME role as `vid`:
 *
 * - `x` and `vid` are distinct (neither contains the other) and no plane of the hop names `vid`;
 * - the anchor's complete unambiguous JSON object serves `vid` under exactly one direct key `K`;
 * - a run-wide principal_b write (non-safe, no verb override, not share / grant) that host-precedes the hop freshly minted
 *   `x` (readable request, path and headers never carrying it) in a complete unambiguous JSON object holding `x` under `K`
 *   alone, with no plane (request / response text, path, request or response headers) naming `vid`;
 * - the hop host-precedes the anchor and serves `x` under `K`;
 * - no round principal_b hop carries `x` on any plane, response headers included (a blind plane carries anything).
 *
 * Every "names" / "carries" veto reads each plane raw AND in every decoded view (percent, JSON unicode, C / XML escapes,
 * encoded runs): an escaped spelling of `vid` or `x` vetoes exactly as its raw form does.
 *
 * Any doubt fails closed (no exemption). A share token, a nested or keyed-elsewhere handle, an in-round hop, a hop after
 * the anchor and every hop touching `vid` redeem as before.
 */
import type { FactExchange } from '../fact-graph/types.ts'
import { parseWireJsonText } from '../../core/json/wire-json.ts'
import type { SlotCustody } from './tenancy-sibling-write-slot.ts'
import { requestPlaneViewsWitnessAbsence } from './decoded-request-plane.ts'

/** The caller's sealed custody reads plus complete response wire text (`null` = blind / lossy) and host order. */
export interface PriorRoundIdView extends SlotCustody {
  readonly resp: (f: FactExchange) => string | null
  /** `a` provably completed before `b` was sent (host fact-log / sealed order; unprovable = `false`). */
  readonly precedes: (a: FactExchange, b: FactExchange) => boolean
}
/** One principal_b hop as `victimIssuedHandle` reads it: its fact and whether it is run-wide (an earlier round). */
export interface PriorRoundVictimHop {
  readonly f: FactExchange
  readonly at: { readonly run: boolean }
}

/** Direct keys of a complete unambiguous JSON object whose string value is `v` (`null`: not such an object). */
function idKeys(text: string | null, v: string): string[] | null {
  if (text === null) return null
  const wj = parseWireJsonText(text)
  if (wj.kind !== 'unique') return null
  const root = wj.value
  if (!root || typeof root !== 'object' || Array.isArray(root)) return null
  return Object.entries(root as Record<string, unknown>).flatMap(([k, val]) =>
    typeof val === 'string' && val.trim().toLowerCase() === v ? [k] : [],
  )
}
const isSafeMethod = (f: FactExchange): boolean =>
  ['GET', 'HEAD', 'OPTIONS'].includes(f.method.toUpperCase())
const hdrs = (h: Readonly<Record<string, string>>): string[] => Object.entries(h).flat()
/** `f`'s request planes (wire text, path and headers), or `null` when its request is blind. */
const reqPlanes = (view: PriorRoundIdView, f: FactExchange): string[] | null => {
  const req = view.reqText(f)
  return req === null ? null : [req, f.pathAndQuery, ...hdrs(f.requestHeaders)]
}
/** Every wire plane of `f` (both texts, path, request AND response headers), or `null` when one is blind. */
const planes = (view: PriorRoundIdView, f: FactExchange): string[] | null => {
  const req = reqPlanes(view, f),
    resp = view.resp(f)
  return req === null || resp === null ? null : [...req, resp, ...hdrs(f.responseHeaders)]
}
/**
 * Some plane names `v` (case-folded) raw or in ANY decoded view (`%XX`, JSON `\\uXXXX`, C / XML escapes, form `+`, UTF-8
 * byte runs, every base64 / hex run): the veto side normalizes at least as much as `idKeys`' JSON-decoded match side. A
 * decode search a registered ceiling cut short counts as naming `v` (fail closed).
 */
const names = (ss: readonly string[], v: string): boolean =>
  !requestPlaneViewsWitnessAbsence(ss, 'every', view => view.toLowerCase().includes(v))
/** Every plane of `f` is readable and none names `v` (case-folded, in any decoded view). */
const surelyLacks = (view: PriorRoundIdView, f: FactExchange, v: string): boolean => {
  const p = planes(view, f)
  return p !== null && !names(p, v)
}

/** `x` (the run-wide `hop`'s slot value, case-folded) is a strictly earlier principal_b object id of `vid`'s role. */
export function priorRoundIdSlot(
  view: PriorRoundIdView,
  anchor: FactExchange,
  victim: readonly PriorRoundVictimHop[],
  hop: FactExchange,
  vid: string,
  x: string,
): boolean {
  if (x === '' || vid === '' || x.includes(vid) || vid.includes(x)) return false
  if (!surelyLacks(view, hop, vid)) return false
  const anchorKeys = idKeys(view.resp(anchor), vid)
  if (anchorKeys?.length !== 1 || !view.precedes(hop, anchor)) return false
  const k = anchorKeys[0]!
  if (!idKeys(view.resp(hop), x)?.includes(k)) return false
  if (victim.some(v => !v.at.run && !surelyLacks(view, v.f, x))) return false
  return victim.some(({ f, at }) => {
    const req = reqPlanes(view, f),
      keys = idKeys(view.resp(f), x)
    return (
      at.run &&
      !isSafeMethod(f) &&
      !view.overridden(f) &&
      !view.isShare(f) &&
      view.precedes(f, hop) &&
      req !== null &&
      !names(req, x) &&
      keys?.length === 1 &&
      keys[0] === k &&
      surelyLacks(view, f, vid)
    )
  })
}
