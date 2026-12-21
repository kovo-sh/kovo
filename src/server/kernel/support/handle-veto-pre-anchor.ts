/**
 * KFIX-D (R3-05): pre-anchor scoping of `victimIssuedHandle`'s short-id object-existence predicates (`respPointsAt` /
 * `reqNamesShort`, `oracles/tenancy-handle-veto.ts`). Pure k2 support leaf: no I/O, clocks, randomness or env.
 *
 * A short decimal victim id (`7`) is a bare token of unrelated wire text, so the handle veto reads any hop naming it as
 * pointing at the victim object. That reading is void only for a hop that provably completed before the object existed:
 *   - fresh anchor: a non-safe request answered `201 Created` (RFC 9110 §15.3.2) whose own wire is the first sight of the
 *     id. Its request never carries it (a blind request does); its readable, `%`-free JSON (or empty) response shows it in
 *     exactly one slot: one occurrence on the raw and on the decoded body, and/or one sole `Location` terminal, and on no
 *     other non-transport header. No victim-side exchange the host does not order after the anchor sent or showed it
 *     (blind = shown). A read anchor, a planted row, a write naming the id, or any other status never qualifies.
 *   - unborn hop: a readable replay-safe read (never a share / grant flag) the host orders strictly before that anchor.
 * Only the short-id term is scoped: every other redeemer term (blind plane, redirect, Set-Cookie / Authorization, a 2xx
 * without issued data, host canary marks) and the `mayFollow` issuer -> redeemer order stay untouched.
 */
import type { FactExchange } from '../fact-graph/types.ts'
import { carriesToken } from './carries-token.ts'

/** The handle veto's sealed reads: `resp` wire text (`null` = blind / pre-parsed only), `respText` decoded body (a key-unique
 * JSON body's tree serialization), `precedes` = `a` provably completed before `b` was sent (host order). */
interface View {
  readonly resp: (f: FactExchange) => string | null
  readonly respText: (f: FactExchange) => string | null
  readonly isShare: (f: FactExchange) => boolean
  readonly precedes: (a: FactExchange, b: FactExchange) => boolean
}
/** The short id on `f`'s request planes (`req`: blind = true), response planes (`resp`: `null` = blind) and headers. */
interface ShortId {
  readonly req: (f: FactExchange) => boolean
  readonly resp: (f: FactExchange) => boolean | null
  readonly hdr: (h: Readonly<Record<string, string>>, n: string) => boolean
}

/** The last path segment of a `Location` value (query, fragment and trailing slashes dropped). */
const terminal = (loc: string): string => {
  let p = loc
  for (const c of ['#', '?']) p = p.includes(c) ? p.slice(0, p.indexOf(c)) : p
  while (p.endsWith('/')) p = p.slice(0, -1)
  return p.slice(p.lastIndexOf('/') + 1)
}

/** The anchor's response shows `vid` in exactly one slot and mints nothing a `%` escape could hide. */
function mintsOnce(view: View, a: FactExchange, vid: string, hdr: ShortId['hdr']): boolean {
  const raw = view.resp(a) ?? '%',
    dec = view.respText(a) ?? '%'
  if ((raw !== '' && a.responseJson === undefined) || `${raw}${dec}`.includes('%')) return false
  if (carriesToken(raw, vid, 2) || carriesToken(dec, vid, 2)) return false
  const h = Object.entries(a.responseHeaders).map(([k, v]) => [k.trim().toLowerCase(), v] as const)
  if (hdr(Object.fromEntries(h.filter(([k]) => k !== 'location')), vid)) return false
  const locs = h.flatMap(([k, v]) => (k === 'location' && carriesToken(v, vid) ? [v] : []))
  const loc =
    locs.length === 1 &&
    !locs[0]!.includes('%') &&
    !carriesToken(locs[0]!, vid, 2) &&
    terminal(locs[0]!) === vid
  return (locs.length === 0 || loc) && (carriesToken(raw, vid) || loc)
}

/**
 * `hop` cannot point at the short victim id `vid`: a readable replay-safe read the host orders before a fresh `201`
 * anchor whose own wire first showed `vid`. `victim`: every victim-side fact (round + run-wide).
 */
export function preAnchorUnborn(
  view: View,
  anchor: FactExchange,
  victim: readonly FactExchange[],
  vid: string,
  safeRead: (f: FactExchange) => boolean,
  reads: ShortId,
): (hop: FactExchange) => boolean {
  let fresh: boolean | undefined
  const isFresh = (): boolean =>
    (fresh ??=
      anchor.status === 201 &&
      !safeRead(anchor) &&
      !reads.req(anchor) &&
      mintsOnce(view, anchor, vid, reads.hdr) &&
      !victim.some(
        v => v !== anchor && !view.precedes(anchor, v) && (reads.req(v) || reads.resp(v) !== false),
      ))
  return hop =>
    hop !== anchor &&
    safeRead(hop) &&
    !view.isShare(hop) &&
    view.resp(hop) !== null &&
    view.precedes(hop, anchor) &&
    isFresh()
}
