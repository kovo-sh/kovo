/**
 * PGI W1.5 ruling (b2 R7): the pure wire discharges of the bearer handle-flow cone (`./handle-flow.ts`), each a
 * fact about who could have known a presented token before an issuer acted. A discharge only drops a matched token
 * for one (hop, issuer) pair; every other token of the hop still matches.
 *
 * `publicBeforeIssue`: a token a complete, non-refused, credential-less anonymous read served strictly before every
 * authenticated non-prober exchange of the run (and before the hop) was public data before any principal could have
 * issued it: no grantor handed it over. Exemption polarity: a blind anonymous response, a write, a refusal, or any
 * authenticated non-prober exchange the view does not surely order after it, never discharges.
 *
 * W1.7 R7′ (target URL): a token on a request-target plane (`path`, `query`, `request_body`) discharges only when the
 * hop is a safe read (GET / HEAD, empty body, a read operation) AND the public read linked the hop's exact request
 * target. A public page listing a join code does not make a write redeeming it at another route, or a read of an URL
 * the page never linked (a handle beside a public cache-buster), public. Header-plane tokens keep token-level R7.
 *
 * W1.9 `priorRoundSlotKeys` (the prior-round id slot): an earlier same-operation read of an object the owner minted at
 * the anchor's own create route, in the probe's own path slot, addresses an object of the probed id's role; it
 * redeems nothing, so that one path segment leaves the hop's presented values (rule at its definition).
 *
 * Pure and synchronous: no I/O, clocks, randomness, or module-level mutable state.
 */
import type { FactExchange } from '../fact-graph/types.ts'
import { planesWitnessAbsence } from '../support/plane-decode.ts'
import { foldOutcome, outcomeIsOk } from '../support/typed-outcome.ts'
import type { PresentedToken } from './handle-flow-types.ts'
import type { ExchangeValuePlanes, WirePlane, WireSidePlanes } from './wire-value-planes.ts'

/** The run-wide memoized reads a discharge needs (the cone's own `FlowRun` reads). */
export interface DischargeReads {
  /** B1: `a` completed before `b` was sent on the cone's order axis. */
  readonly follows: (a: FactExchange, b: FactExchange) => boolean
  /** A complete clean `denied_or_not_found` refusal that set no cookie. */
  readonly refused: (f: FactExchange) => boolean
  /** A credential-less anonymous exchange: anonymous actor, no broker credential atom. */
  readonly credentialLess: (f: FactExchange) => boolean
  /** `token` occurs as a handle in the exchange's whole decoded response (`false` for a blind response). */
  readonly servedWhole: (f: FactExchange, token: string) => boolean
  /** R7′: GET / HEAD with an empty sealed request body on a read operation. */
  readonly safeRead: (f: FactExchange) => boolean
  /** R7′: a whole response value of `u` is exactly `hop`'s request target (raw or decoded, path or absolute URL). */
  readonly linksTarget: (u: FactExchange, hop: FactExchange) => boolean
}

/** R7′: the request-target planes whose tokens need the public read to have linked the hop's exact target. */
const TARGET_PLANE: Readonly<Record<WirePlane, boolean>> = {
  path: true,
  query: true,
  request_body: true,
  request_header: false,
  cookie: false,
  response_header: false,
  set_cookie: false,
  response_body: false,
}

/**
 * `token` was public before any authenticated non-prober exchange of the run: some credential-less anonymous read
 * served it on a whole response, completed before `hop` was sent, and completed before every authenticated issuer.
 * On a target plane (R7′) the hop must also be a safe read whose exact target that public read linked.
 */
export function publicBeforeIssue(
  reads: DischargeReads,
  token: PresentedToken,
  hop: FactExchange,
  issuers: readonly FactExchange[],
): boolean {
  const target = TARGET_PLANE[token.plane]
  if (target && !reads.safeRead(hop)) return false
  const authenticated = issuers.filter(e => !reads.credentialLess(e))
  return issuers.some(
    u =>
      reads.credentialLess(u) &&
      u.isReadOperation &&
      !reads.refused(u) &&
      reads.servedWhole(u, token.token) &&
      (!target || reads.linksTarget(u, hop)) &&
      reads.follows(u, hop) &&
      authenticated.every(e => reads.follows(u, e)),
  )
}

/** Raw request-path segments, split exactly as the value planes key them (index 0 precedes the leading `/`). */
export const rawPathSegments = (f: FactExchange): readonly string[] => {
  const q = f.pathAndQuery.indexOf('?')
  return (q < 0 ? f.pathAndQuery : f.pathAndQuery.slice(0, q)).split('/')
}
const queryOf = (f: FactExchange): string | null => {
  const q = f.pathAndQuery.indexOf('?')
  return q < 0 ? null : f.pathAndQuery.slice(q)
}

/** The reads the prior-round id slot needs (the cone's own `FlowRun` reads). */
export interface PriorRoundSlotReads {
  readonly follows: DischargeReads['follows']
  readonly refused: DischargeReads['refused']
  readonly safeRead: DischargeReads['safeRead']
  readonly planes: (f: FactExchange) => ExchangeValuePlanes
  /** `v` is `mint`'s first sight: no other issuer not provably after `mint` served (or may have served) it. */
  readonly firstSight: (v: string, mint: FactExchange) => boolean
  /** `e` served `v` (case-folded or in a decoded view) or, blind, may have served it. */
  readonly servedBy: (e: FactExchange, v: string) => boolean
}

/** The one decoded value a request path segment holds (`null`: several readings, e.g. a percent-escaped segment). */
function soleSegment(side: WireSidePlanes, key: string): string | null {
  const vs = side.values.filter(v => v.plane === 'path' && v.key === key && v.role === 'value')
  return vs.length === 1 ? vs[0]!.value : null
}

/** The body keys at which a complete response serves exactly `v` (none for a blind response). */
const bodyKeysOf = (side: WireSidePlanes, v: string): ReadonlySet<string> =>
  new Set(
    side.kind === 'complete'
      ? side.values.flatMap(x =>
          x.plane === 'response_body' && x.role === 'value' && x.value === v ? [x.key] : [],
        )
      : [],
  )

/** Some value of `side` names one of `needles` (case-folded) in any decoded view; a decode ceiling names it. */
const names = (side: WireSidePlanes, needles: readonly string[]): boolean =>
  !planesWitnessAbsence(
    side.values.map(v => v.value),
    view => needles.some(n => view.toLowerCase().includes(n.toLowerCase())),
    'every',
  )

/** The request body keys of `side` (decoded values only). */
const requestKeysOf = (side: WireSidePlanes): string =>
  [...new Set(side.values.flatMap(v => (v.plane === 'request_body' && v.role === 'value' ? [v.key] : [])))]
    .sort()
    .join('\u0000')

/** The response body keys of `side` (decoded values only). */
const responseKeysOf = (side: WireSidePlanes): string =>
  [...new Set(side.values.flatMap(v => (v.plane === 'response_body' && v.role === 'value' ? [v.key] : [])))]
    .sort()
    .join('\u0000')

/**
 * W1.9 prior-round id slot (the pure port of `tenancy-prior-round-id-slot.ts`): the path keys `k` of the prober's
 * principal `hop` (never the probe) that leave its presented values. One key at most, and only when every wire fact holds:
 *  - `hop` is a same-origin, same-method request whose raw request target differs from the probe's ONLY at path
 *    segment `k` (same segment count, same query), where the probe's segment is `vid` and the hop's is `x` (each one
 *    unescaped reading; neither contains the other), and the hop completed before the anchor was sent (B1);
 *  - Branch A (W1.9, a create anchor): `hop` is a safe read, `vid` is a bound anchor id, the anchor's complete body
 *    serves `vid` under exactly one key `K`, and an owner twin (the anchor's persona, at the anchor's exact origin,
 *    method and request target; a complete, non-refused `ok` outcome) served `x` under exactly `K` and nowhere else in
 *    its body, on first sight; its whole request never named `x` and its response never named an anchor id (case-folded,
 *    every decoded view; a decode ceiling names them); the twin completed before the hop was sent;
 *  - Branch B (W1.11 Fix E, a native create-then-read slot): the anchor is a safe read of the probe's exact target
 *    whose complete body serves `vid` (the probe's LEAF segment, a probed object id) under exactly one key `K`; the hop
 *    names no anchor or probed id on any plane of a complete request and response (a hop that touched the current object
 *    is a grant path: `tenancy-prior-round-uuid-earlier-object-names-vid-fp`); and an anchor-persona `POST` twin at the
 *    probe's collection route (its path minus the leaf, no query) served `x` exactly as in Branch A, with `x` its SOLE
 *    sight: no other issuer, in any order, served (or, blind, may have served) it. A hop that is no safe read also needs
 *    `vid`'s own anchor-persona `POST` mint at that route serving `vid` under exactly `K`, with the twin's request and
 *    response body keys (`tenancy-sibling-write-slot-round1-same-op-tp`).
 * An earlier round's probe of an object the owner's same create minted addresses an object of `vid`'s role, so it redeems
 * nothing. Any doubt (unordered, blind, ambiguous key, escaped segment) keeps every value presented. Known soundness TP
 * gaps kept fail closed: a short `vid` a sibling body names (`tenancy-prior-round-sibling-child-read-tp`) and the
 * trailing-slash `Location` sibling create (`wave2c`, P0 92ec8036d1).
 */
export function priorRoundSlotKeys(
  reads: PriorRoundSlotReads,
  hop: FactExchange,
  probe: FactExchange,
  anchor: FactExchange,
  anchorIds: ReadonlySet<string>,
  probedObjectIds: ReadonlySet<string>,
  issuers: readonly FactExchange[],
): ReadonlySet<string> {
  const none = new Set<string>()
  const same =
    hop.origin === probe.origin && hop.method.toUpperCase() === probe.method.toUpperCase()
  if (hop === probe || !same || queryOf(hop) !== queryOf(probe)) return none
  if (!reads.follows(hop, anchor)) return none
  const [h, p] = [rawPathSegments(hop), rawPathSegments(probe)]
  const diff = h.length === p.length ? [...h.keys()].filter(i => h[i] !== p[i]) : []
  if (diff.length !== 1) return none
  const k = `${diff[0]}`
  const vid = soleSegment(reads.planes(probe).request, k)
  const x = soleSegment(reads.planes(hop).request, k)
  if (vid === null || x === null || x.includes(vid) || vid.includes(x)) return none
  const keys = bodyKeysOf(reads.planes(anchor).response, vid)
  if (keys.size !== 1) return none
  const ids = [...new Set([...anchorIds, ...probedObjectIds])]
  /** `t` is an anchor-persona, complete, non-refused `ok` exchange serving `v` under exactly `K` and nowhere else. */
  const servesUnderK = (t: FactExchange, v: string): boolean => {
    const { request, response } = reads.planes(t)
    const served = bodyKeysOf(response, v)
    return (
      t !== anchor &&
      t.actorPersona !== null &&
      t.actorPersona === anchor.actorPersona &&
      t.origin === anchor.origin &&
      outcomeIsOk(foldOutcome(t)) &&
      !reads.refused(t) &&
      served.size === 1 &&
      [...keys].every(key => served.has(key)) &&
      request.kind === 'complete'
    )
  }
  /** The twin minted `x` before the hop, never named it in its request, and never named one of `named`. */
  const mintedX = (t: FactExchange, named: readonly string[]): boolean => {
    const { request, response } = reads.planes(t)
    return (
      servesUnderK(t, x) &&
      reads.follows(t, hop) &&
      reads.firstSight(x, t) &&
      !names(request, [x]) &&
      !names(response, named)
    )
  }
  // Branch A (W1.9): an owner twin at the anchor's own create target.
  const branchA = (): boolean =>
    reads.safeRead(hop) &&
    anchorIds.has(vid) &&
    issuers.some(
      t =>
        mintedX(t, [...anchorIds]) &&
        t.method === anchor.method &&
        t.pathAndQuery === anchor.pathAndQuery,
    )
  // Branch B (W1.11 Fix E): the anchor is the owner's read of the probe's exact target; the twin is a collection create.
  const nativeSlot = (): boolean => {
    const hopSide = reads.planes(hop)
    if (diff[0] !== p.length - 1 || !probedObjectIds.has(vid)) return false
    if (!reads.safeRead(anchor) || anchor.origin !== probe.origin) return false
    if (anchor.pathAndQuery !== probe.pathAndQuery) return false
    if (hopSide.request.kind !== 'complete' || hopSide.response.kind !== 'complete') return false
    if (names(hopSide.request, ids) || names(hopSide.response, ids)) return false
    const route = p.slice(0, -1).join('/')
    const create = (t: FactExchange): boolean =>
      t.method.toUpperCase() === 'POST' &&
      queryOf(t) === null &&
      rawPathSegments(t).join('/') === route
    const soleSight = (t: FactExchange): boolean =>
      !issuers.some(e => e !== t && reads.servedBy(e, x))
    const twins = issuers.filter(t => create(t) && mintedX(t, ids) && soleSight(t))
    if (reads.safeRead(hop)) return twins.length > 0
    const sameShape = (a: FactExchange, b: FactExchange): boolean => {
      const [sa, sb] = [reads.planes(a), reads.planes(b)]
      return (
        requestKeysOf(sa.request) === requestKeysOf(sb.request) &&
        responseKeysOf(sa.response) === responseKeysOf(sb.response)
      )
    }
    return twins.some(t =>
      issuers.some(m => m !== t && create(m) && servesUnderK(m, vid) && sameShape(t, m)),
    )
  }
  return branchA() || nativeSlot() ? new Set([k]) : none
}
