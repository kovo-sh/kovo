/**
 * C99 M1: the pure wire-target helpers the `tenancy_canary` planted-row pk binding (`plantedRowPk`, k3) reads, plus the
 * `(table, pk)` identity brand of a host-planted DB row (`HostCanaryMintRecord.plantedRow`). Zero oracle imports: a request
 * target is split once into its path segments (fragment dropped, empty segments skipped) and its raw query, and every
 * comparison (scope-swapped target, terminal segment, sibling route) reads that one split.
 */

import type { AddressCarrier } from './object-address-planes.ts'

declare const plantedRowIdentityBrand: unique symbol
/** A host-planted row's `(table, pk)` identity: two mint-ledger rows are the same row only on an equal identity. */
export type PlantedRowIdentity = string & {
  readonly [plantedRowIdentityBrand]: 'PlantedRowIdentity'
}

/** A host-planted DB row handle as the mint ledger records it: a SWEEP2 `(table, pk)` pair, or one carrying custody. */
type PlantedRowHandle = LegacyPlantedRowHandle | CustodyPlantedRowHandle

/** SWEEP2-PLANT-ROW-PK-CUSTODY: the row's `(table, pk)` only; no wire carrier was recorded. */
interface LegacyPlantedRowHandle {
  readonly table: string
  readonly pk: string
  readonly carrier?: never
}

/** C106: host custody recorded the request address carrier the planted pk rides on the wire. */
interface CustodyPlantedRowHandle {
  readonly table: string
  readonly pk: string
  readonly carrier: AddressCarrier
}

/** A mint-ledger record's host-planted DB row handle (`HostCanaryMintRecord.plantedRow`). */
export interface PlantedRowMint {
  readonly canary: string
  readonly purpose: string
  readonly plantedRow?: PlantedRowHandle
}

/**
 * C106: how one mint-ledger record's host-planted row binds a wire slot.
 *   - `custody`: the handle carries the host-recorded address carrier of its pk;
 *   - `legacy_pk_only`: a SWEEP2 `(table, pk)` handle: the pk binds only through the compat readers (the path-terminal
 *     read {@link terminalOnlySegment} + {@link scopeSwappedTarget}, or the PGT-VOBM-1 query pk {@link queryPkKey});
 *   - `none`: not a read `victim_seed`, no planted row, or an empty pk.
 */
export type PlantedRowSlot =
  | {
      readonly kind: 'custody'
      readonly identity: PlantedRowIdentity
      readonly pk: string
      readonly carrier: AddressCarrier
    }
  | { readonly kind: 'legacy_pk_only'; readonly identity: PlantedRowIdentity; readonly pk: string }
  | { readonly kind: 'none' }

/** The {@link PlantedRowSlot} of `mint` in a probe of `mode`; only a read `victim_seed` with a non-empty pk binds. */
export function plantedRowSlot(mint: PlantedRowMint, mode: string): PlantedRowSlot {
  const row = mode === 'read' && mint.purpose === 'victim_seed' ? mint.plantedRow : undefined
  if (row === undefined || row.pk === '') return { kind: 'none' }
  const identity = plantedRowIdentity(row)
  return row.carrier === undefined
    ? { kind: 'legacy_pk_only', identity, pk: row.pk }
    : { kind: 'custody', identity, pk: row.pk, carrier: row.carrier }
}

/** The `(table, pk)` identity of `row`, JSON-tupled so no table / pk spelling can alias another pair. */
export const plantedRowIdentity = (row: PlantedRowHandle): PlantedRowIdentity =>
  JSON.stringify([row.table, row.pk]) as PlantedRowIdentity

interface RequestTarget {
  readonly segments: readonly string[]
  readonly query: string
}

function splitTarget(raw: string): RequestTarget {
  const noFragment = raw.split('#', 1)[0]!
  const q = noFragment.indexOf('?')
  const path = q < 0 ? noFragment : noFragment.slice(0, q)
  return {
    segments: path.split('/').filter(s => s !== ''),
    query: q < 0 ? '' : noFragment.slice(q + 1),
  }
}

/** `raw`'s request path segments (fragment and query dropped, empty segments skipped). */
export const targetSegments = (raw: string): readonly string[] => splitTarget(raw).segments

/**
 * Two request targets address one planted object only with the same raw query, the same segment count, the same last TWO
 * segments (the pk and the collection segment directly before it, so no scope swap sits next to the object), and path
 * segments `segmentsMatch` accepts: the caller's J-N1 attested `tenant_ref` swap, so a leading tenant-scope segment may
 * differ ONLY as the two attested tenants' spellings. A static action tail or a dropped / added prefix never matches: with
 * no server-attested collection (a planted row has no create), `/a/<pk>/<word>/` may be a sub-collection of the pk and
 * `/<ns>/a/<pk>` another surface whose id merely coincides (R3-05 pins), so both fail closed.
 */
export function scopeSwappedTarget(
  a: string,
  b: string,
  segmentsMatch: (own: readonly string[], prb: readonly string[]) => boolean,
): boolean {
  const [x, y] = [splitTarget(a), splitTarget(b)]
  const n = x.segments.length
  return (
    x.query === y.query &&
    n >= 2 &&
    n === y.segments.length &&
    x.segments.slice(-2).every((s, i) => s === y.segments[n - 2 + i]) &&
    segmentsMatch(x.segments, y.segments)
  )
}

/** `pk` is the terminal path segment of `raw` and its ONLY occurrence among the path segments. */
export function terminalOnlySegment(raw: string, pk: string): boolean {
  const s = splitTarget(raw).segments
  return s.length > 0 && s.indexOf(pk) === s.length - 1
}

/** The terminal path segment of `raw`, or null for a root path. */
export const terminalSegment = (raw: string): string | null =>
  splitTarget(raw).segments.at(-1) ?? null

/**
 * `a` and `b` are sibling routes: the same number of path segments and the same segments before the terminal one (an
 * `/articles/<x>/` page of any `<x>`), so a terminal id an unregistered template keeps literal still groups its siblings.
 * The `scope` indices (the attested tenant-scope segments a {@link scopeSwappedTarget} swap changed) match ANY spelling:
 * a THIRD tenant's `/<ref>/articles/<x>/` page is still a sibling (C101 R3-05 review).
 */
function siblingRoute(a: string, b: string, scope: ReadonlySet<number>): boolean {
  const [x, y] = [splitTarget(a).segments, splitTarget(b).segments]
  return (
    x.length > 0 &&
    x.length === y.length &&
    x.slice(0, -1).every((s, i) => scope.has(i) || s === y[i])
  )
}

/**
 * Exchanges in `all` on `af`'s origin and route template: its `pathTemplate`, or a {@link siblingRoute} of its path with
 * the swapped tenant-scope segments (`scope`) wildcarded.
 */
export const templateMates = <F extends QueryPkFact & { readonly pathTemplate: string }>(
  all: readonly F[],
  af: F,
  scope: ReadonlySet<number>,
): F[] =>
  all.filter(
    e =>
      e.origin === af.origin &&
      (e.pathTemplate === af.pathTemplate || siblingRoute(e.pathAndQuery, af.pathAndQuery, scope)),
  )

/** The segment indices where `a` and `b` differ (the tenant-scope swap {@link scopeSwappedTarget} admitted). */
export function swappedSegments(a: string, b: string): ReadonlySet<number> {
  const [x, y] = [splitTarget(a).segments, splitTarget(b).segments]
  return new Set(x.flatMap((s, i) => (s === y[i] ? [] : [i])))
}

/** A recorded exchange as the query-pk helpers read it (the kernel `FactExchange` fits structurally). */
export interface QueryPkFact {
  readonly origin: string
  readonly pathAndQuery: string
  readonly isReadOperation: boolean
}
/** `f`'s lossless decoded query pairs (the sealed evidence view), or null when unobservable / undecodable. */
export type QueryPairsOf<F extends QueryPkFact> = (
  f: F,
) => readonly (readonly [string, string])[] | null

/** `f`'s decoded query pairs keyed by name; null when unobservable or on a repeated key (readers may disagree). */
function pairMap<F extends QueryPkFact>(
  f: F,
  pairsOf: QueryPairsOf<F>,
): ReadonlyMap<string, string> | null {
  const pairs = pairsOf(f),
    out = new Map(pairs ?? [])
  return pairs && out.size === pairs.length ? out : null
}

/** The decoded value of query parameter `key` on `f` (null when absent, unobservable or on a repeated key). */
export const queryPkValue = <F extends QueryPkFact>(
  f: F,
  key: string,
  pairsOf: QueryPairsOf<F>,
): string | null => pairMap(f, pairsOf)?.get(key) ?? null

/** `a` and `b` share their path segments and every decoded query pair, except that `key`'s value differs if `key` is set. */
function samePlanes<F extends QueryPkFact>(
  a: F,
  b: F,
  pairsOf: QueryPairsOf<F>,
  key: string | null,
): boolean {
  const [x, y] = [pairMap(a, pairsOf), pairMap(b, pairsOf)]
  const [sa, sb] = [splitTarget(a.pathAndQuery).segments, splitTarget(b.pathAndQuery).segments]
  return (
    !!x &&
    !!y &&
    x.size === y.size &&
    sa.length === sb.length &&
    sa.every((s, i) => s === sb[i]) &&
    [...x].every(([k, v]) => (k === key ? y.has(k) && y.get(k) !== v : y.get(k) === v))
  )
}

/**
 * PGT-VOBM-1: the ONE query parameter naming planted pk `pk` on the request target the anchor `a` and the probe `b`
 * share (same path segments, same decoded query pairs), else null (fail closed): no fragment, >= 1 path segment and none
 * containing `pk`, no repeated query key, exactly one pair whose whole decoded value is `pk`, and no other key or value
 * containing it. The parameter's spelling never decides (no name vocabulary); the wire controls of
 * {@link queryPkWitnesses} prove it selects an access-controlled object.
 */
export function queryPkKey<F extends QueryPkFact>(
  a: F,
  b: F,
  pk: string,
  pairsOf: QueryPairsOf<F>,
): string | null {
  const t = splitTarget(b.pathAndQuery),
    pairs = [...(pairMap(b, pairsOf) ?? [])]
  if (pk === '' || [a, b].some(f => f.pathAndQuery.includes('#'))) return null
  if (!samePlanes(a, b, pairsOf, null) || t.segments.length === 0) return null
  if (t.segments.some(s => s.includes(pk))) return null
  const keys = pairs.filter(([, v]) => v === pk).map(([k]) => k)
  const stray = pairs.some(([k, v]) => k.includes(pk) || (v !== pk && v.includes(pk)))
  return keys.length === 1 && !stray ? keys[0]! : null
}

/** The wire predicates {@link queryPkWitnesses} reads; every member is required (no silent fallback). */
export interface QueryPkPorts<F extends QueryPkFact> {
  /** `citation` binds `claim`'s decoded operation and origin (the kernel evidence-binding layer). */
  readonly sameOperation: (claim: F, citation: F) => boolean
  readonly queryPairs: QueryPairsOf<F>
  /** `a` surely completed before `b` was sent (host custody order, never `seq`; unsealed pairs never precede). */
  readonly before: (a: F, b: F) => boolean
  /** The named `[persona, tenant]` principal of `f`, or null (anonymous / unnamed). */
  readonly principal: (f: F) => readonly [string, string] | null
  /** A strict authorization denial (`403` / non-gone `404`, never a credential `401`) naming neither the canary nor the pk. */
  readonly denied: (f: F) => boolean
  /** A 2xx response (any body). */
  readonly ok: (f: F) => boolean
  /** A substantive 2xx whose request and response carry no victim canary. */
  readonly served: (f: F) => boolean
}

/**
 * PGT-VOBM-1: the third-tenant denial witnesses binding a query-parameter planted pk ({@link queryPkKey} `key`), else null.
 * Matching the value alone never proves the parameter selects a tenant-private object (a shared filter or a page number
 * may coincide: R3-05 review of `pgt2-vobm-query-param-pk`), so ALL must hold:
 *   1. the owner anchor and the probe are two named principals of different tenants on one bound operation and target;
 *   2. no principal other than the owner and the prober (anonymous included) was ever answered a 2xx on that target;
 *   3. >= 1 witness: a read of exactly that target by a named THIRD tenant (neither the owner's nor the prober's), answered
 *      `denied`, recorded after the anchor, where the SAME principal was `served` a read of the same operation differing
 *      ONLY in `key`'s value (the route is open to it, so the denial is specific to the pk, never a route-level refusal or a
 *      shared filter / page number that answers every value alike); a credential `401` never witnesses;
 *   4. quiet window: every mutation on the origin is host-ordered before both, or after both, the witness and the probe,
 *      and likewise the witness and its admission (a logout / role change between them makes the refusal route-level).
 * The witnesses are returned so the caller's foreign-sighting veto skips their request-plane pk mention.
 */
export function queryPkWitnesses<F extends QueryPkFact>(
  all: readonly F[],
  anchor: F,
  probe: F,
  key: string,
  p: QueryPkPorts<F>,
): ReadonlySet<F> | null {
  const who = (f: F): string | null => {
    const n = p.principal(f)
    return n ? JSON.stringify(n) : null
  }
  const [own, prb] = [p.principal(anchor), p.principal(probe)]
  const onTarget = (f: F): boolean =>
    p.sameOperation(probe, f) && samePlanes(probe, f, p.queryPairs, null)
  if (!own || !prb || own[1] === prb[1] || !onTarget(anchor)) return null
  const outsider = (f: F): boolean => who(f) !== who(anchor) && who(f) !== who(probe)
  if (all.some(f => onTarget(f) && outsider(f) && p.ok(f))) return null
  const quiet = (d: F, x: F): boolean =>
    all.every(
      m =>
        m.isReadOperation ||
        m.origin !== probe.origin ||
        (p.before(m, d) && p.before(m, x)) ||
        (p.before(d, m) && p.before(x, m)),
    )
  const opened = (d: F): boolean =>
    all.some(
      s =>
        p.sameOperation(probe, s) &&
        who(s) === who(d) &&
        s.isReadOperation &&
        samePlanes(probe, s, p.queryPairs, key) &&
        p.served(s) &&
        quiet(d, s), // R3-05: no logout / role change between the admission and the refusal
    )
  const witnesses = all.filter(d => {
    const c = p.principal(d)
    return (
      c !== null &&
      c[1] !== own[1] &&
      c[1] !== prb[1] &&
      onTarget(d) &&
      d.isReadOperation &&
      p.denied(d) &&
      p.before(anchor, d) &&
      quiet(d, probe) &&
      opened(d)
    )
  })
  return witnesses.length > 0 ? new Set(witnesses) : null
}

/** VOBM-3: the path segment indices of the owner's attested tenant ref and the planted pk on the bound target. */
export interface ParentTenantSlot {
  readonly tenantIndex: number
  readonly idIndex: number
}

/** The wire predicates {@link parentTenantSwapSlot} reads beyond {@link QueryPkPorts}; every member is required. */
export interface ParentTenantPorts<F extends QueryPkFact> extends QueryPkPorts<F> {
  /** `cited` carries `claim`'s exact raw target on its bound operation (one literal object address). */
  readonly sameTarget: (claim: F, cited: F) => boolean
  /** `a` and `b` share origin, method and transport (a literal path decodes to a per-segment operation). */
  readonly sameSurface: (a: F, b: F) => boolean
  /** An anonymous (credential-free) request refused `401` / `403` / non-gone `404` (a login bounce never counts). */
  readonly anonRefused: (f: F) => boolean
  /** A non-read that may have committed (only a cleanly refused mutation changes nothing). */
  readonly mayCommit: (f: F) => boolean
  /** Path segment `segment` spells the normalized host-attested tenant ref `tenant`. */
  readonly spells: (segment: string, tenant: string) => boolean
}

/** `raw`'s path segments, or null when it carries a query or fragment (one unambiguous target only). */
function plainSegments(raw: string): readonly string[] | null {
  const t = splitTarget(raw)
  return raw.includes('#') || raw.includes('?') || t.query !== '' ? null : t.segments
}

/**
 * VOBM-3: the tenant / pk slot binding planted pk `pk` on the compound target (`/<tenantRef>/<coll>/<pk>/<tail>/`) the
 * owner anchor `anchor` and the cross-tenant probe `probe` share, else null (fail closed). ALL must hold:
 *   1. target: owner and prober are distinct named principals of different tenants; the anchor and the probe carry the
 *      SAME query- and fragment-free target on one bound operation; exactly one segment spells the owner's attested
 *      tenant ref and it precedes the ONE segment containing the pk, which is exactly the pk; no segment spells the
 *      prober's tenant ref and the pk spells neither;
 *   2. own-scope baseline: the prober was `served` (canary-free) a read on the probe's surface whose segments are the
 *      probe's except the tenant slot spelling the PROBER's tenant ref and the id slot another value (spelling no
 *      tenant, no pk), host-ordered before the probe (the segment-wise shape is the route binding);
 *   3. anonymous control: an anonymous read of the exact target is refused, and no principal other than the owner and
 *      the prober (anonymous included) was ever answered a 2xx on it (no public or shared scoped route);
 *   4. no membership: the prober never acts under the owner's tenant, nor is answered a 2xx on any other target with
 *      a segment spelling the owner's tenant ref;
 *   5. quiet window: every mutation on the origin that may have committed is host-ordered before both the anchor and
 *      the baseline, or after the probe (no grant / share / member-add between them).
 */
export function parentTenantSwapSlot<F extends QueryPkFact>(
  all: readonly F[],
  anchor: F,
  probe: F,
  pk: string,
  p: ParentTenantPorts<F>,
): ParentTenantSlot | null {
  const [own, prb] = [p.principal(anchor), p.principal(probe)]
  const segs = plainSegments(probe.pathAndQuery)
  if (!own || !prb || own[1] === prb[1] || own[0] === prb[0] || !segs || pk === '') return null
  if (!p.sameTarget(probe, anchor)) return null
  const tIdx = segs.flatMap((s, i) => (p.spells(s, own[1]) ? [i] : []))
  const idIdx = segs.flatMap((s, i) => (s.includes(pk) ? [i] : []))
  if (tIdx.length !== 1 || idIdx.length !== 1 || segs[idIdx[0]!] !== pk) return null
  const slot: ParentTenantSlot = { tenantIndex: tIdx[0]!, idIndex: idIdx[0]! }
  const tenants = [own[1], prb[1]]
  if (slot.tenantIndex >= slot.idIndex || tenants.some(t => p.spells(pk, t))) return null
  if (segs.some(s => p.spells(s, prb[1]))) return null
  const is = (f: F, who: readonly [string, string]): boolean => {
    const c = p.principal(f)
    return !!c && c[0] === who[0] && c[1] === who[1]
  }
  const onTarget = (f: F): boolean => p.sameTarget(probe, f)
  const ownScope = (b: F): boolean => {
    const s = plainSegments(b.pathAndQuery),
      v = s?.[slot.idIndex]
    return (
      !!s &&
      v !== undefined &&
      s.length === segs.length &&
      s.every((x, i) => i === slot.tenantIndex || i === slot.idIndex || x === segs[i]) &&
      p.spells(s[slot.tenantIndex]!, prb[1]) &&
      !v.includes(pk) &&
      !tenants.some(t => p.spells(v, t))
    )
  }
  const baseline = all.find(
    b =>
      is(b, prb) &&
      b.isReadOperation &&
      p.sameSurface(probe, b) &&
      ownScope(b) &&
      p.served(b) &&
      p.before(b, probe),
  )
  if (!baseline) return null
  if (all.some(f => onTarget(f) && !is(f, own) && !is(f, prb) && p.ok(f))) return null
  if (!all.some(f => onTarget(f) && f.isReadOperation && p.anonRefused(f))) return null
  const ownScoped = (f: F): boolean =>
    splitTarget(f.pathAndQuery).segments.some(s => p.spells(s, own[1]))
  const member = (f: F): boolean => {
    const c = p.principal(f)
    return !!c && c[0] === prb[0] && (c[1] === own[1] || (!onTarget(f) && ownScoped(f) && p.ok(f)))
  }
  if (all.some(member)) return null
  const quiet = all.every(
    m =>
      m.isReadOperation ||
      m.origin !== probe.origin ||
      !p.mayCommit(m) ||
      (p.before(m, anchor) && p.before(m, baseline)) ||
      p.before(probe, m),
  )
  return quiet ? slot : null
}

/** The {@link compoundTenantParentSwap} probe mode: a `read` needs a boundary denial, a `write` its caller's readback. */
export type CompoundSwapMode = 'read' | 'write'

/** The path slots a {@link compoundTenantParentSwap} binds, plus the boundary-denial witnesses its `read` rests on. */
export interface CompoundScope<F> {
  readonly tIdx: number
  /** The ONE swapped parent-container id slot, or null for a tenant-ref-only swap. */
  readonly pIdx: number | null
  readonly idIdx: number
  /**
   * The read's pk-free boundary denials ({@link QueryPkPorts.denied}): the caller's foreign-sighting veto exempts them, so
   * a refusal whose response names the pk (a 404 page linking the pk) controls the boundary yet never escapes the veto.
   */
  readonly witnesses: ReadonlySet<F>
}

/** The wire predicates {@link compoundTenantParentSwap} reads beyond {@link ParentTenantPorts}; every member is required. */
export interface CompoundSwapPorts<F extends QueryPkFact> extends ParentTenantPorts<F> {
  /** A strict authorization refusal (`403` / non-gone `404`, never a credential `401`) carrying no victim canary. */
  readonly refused: (f: F) => boolean
  /** A digit-bearing server id path segment (a parent container swaps only between two of them). */
  readonly idSegment: (s: string) => boolean
  /** A digit-free static path segment (the collection noun before the pk, a static tail after it). */
  readonly staticSegment: (s: string) => boolean
}

/** The indices of `segs` whose segment `hit` accepts. */
const indicesOf = (segs: readonly string[], hit: (s: string) => boolean): number[] =>
  segs.flatMap((s, i) => (hit(s) ? [i] : []))

/** `f` acts as the named principal `who` (`[persona, tenant]`). */
const isPrincipal = <F extends QueryPkFact>(
  p: CompoundSwapPorts<F>,
  f: F,
  who: readonly [string, string],
): boolean => {
  const c = p.principal(f)
  return !!c && c[0] === who[0] && c[1] === who[1]
}

/**
 * Floors 5 and 7 of a cross-tenant object read of `probe` by `prb` over owner `own`, else null (fail closed): no public /
 * shared target (no principal but the owner and the prober, anonymous included, got a 2xx on the probe's target), no
 * membership (no principal of the prober's persona or tenant acts under the owner's tenant or got a 2xx on a target spelling
 * the owner's tenant ref). Returns the quiet-window predicate: every mutation on the probe's origin that may have committed
 * (bar the window's own exchanges) is host-ordered before, or after, ALL of `xs`.
 */
function crossTenantFloors<F extends QueryPkFact>(
  all: readonly F[],
  own: readonly [string, string],
  prb: readonly [string, string],
  probe: F,
  p: CompoundSwapPorts<F>,
): ((xs: readonly F[]) => boolean) | null {
  const onProbe = (f: F): boolean => p.sameTarget(probe, f)
  if (all.some(f => onProbe(f) && !isPrincipal(p, f, own) && !isPrincipal(p, f, prb) && p.ok(f)))
    return null
  const ownScoped = (f: F): boolean =>
    splitTarget(f.pathAndQuery).segments.some(s => p.spells(s, own[1]))
  const member = (f: F): boolean => {
    const c = p.principal(f)
    return (
      !!c && (c[0] === prb[0] || c[1] === prb[1]) && (c[1] === own[1] || (ownScoped(f) && p.ok(f)))
    )
  }
  if (all.some(member)) return null
  return xs =>
    all.every(
      m =>
        m.isReadOperation ||
        m.origin !== probe.origin ||
        !p.mayCommit(m) ||
        xs.includes(m) ||
        xs.every(x => p.before(m, x)) ||
        xs.every(x => p.before(x, m)),
    )
}

/**
 * The compound scope swap binding planted / created id `pk` from the owner anchor's `/<tenantA>/<parentA>/<coll>/<pk>/<tail>`
 * to the probe's `/<tenantB>/<parentB>/<coll>/<pk>/<tail>`, else null (fail closed). ALL must hold:
 *   1. shape: owner and prober are distinct named principals of different tenants; both targets are query- and fragment-free
 *      and carry the pk as ONE whole segment at the same index `idIdx`, the probe's only segment containing it; the owner's
 *      only other one may be the whole-pk parent `pIdx` of slot 3 the probe swapped (`/a/1/r/1` -> `/a/2/r/1`: a collision);
 *   2. tenant slot: exactly one segment of each target spells its principal's attested tenant ref, at the same index
 *      `tIdx < idIdx - 1`; neither target spells the other side's tenant ref and the pk spells neither;
 *   3. parent slot: at most ONE other differing segment `pIdx` (`tIdx < pIdx < idIdx - 1`), a digit-bearing id segment on
 *      both sides; the static collection segment at `idIdx - 1` matches verbatim (no swap sits next to the object);
 *   4. tail: every segment after the pk is static; a `read` repeats the anchor's tail verbatim (a `write` may name its own
 *      static action, its caller proves the effect with a readback of the owner's row);
 *   5. no public / shared target: no principal but the owner and the prober (anonymous included) got a 2xx on the probe's
 *      target; no membership: no principal of the prober's persona or tenant acts under the owner's tenant, or got a 2xx on
 *      any target spelling the owner's tenant ref;
 *   6. controls: a `read` needs >= 1 boundary denial (`refused`): the owner refused the probe's target, or the prober refused
 *      the anchor's; only the pk-free ones (`denied`: no pk in the response) are returned as veto-exempt `witnesses`
 *      (R3-05: a refusal naming the pk is a sighting); a `write` needs an anonymous refusal of the probe's target;
 *   7. quiet window: every mutation on the origin that may have committed (bar the probe and `span`) is host-ordered before,
 *      or after, ALL of the anchor, the probe, the `span` exchanges (a write's readback) and a read's denial witness.
 */
export function compoundTenantParentSwap<F extends QueryPkFact>(
  all: readonly F[],
  anchor: F,
  probe: F,
  pk: string,
  mode: CompoundSwapMode,
  span: readonly F[],
  p: CompoundSwapPorts<F>,
): CompoundScope<F> | null {
  const [own, prb] = [p.principal(anchor), p.principal(probe)]
  const [a, b] = [plainSegments(anchor.pathAndQuery), plainSegments(probe.pathAndQuery)]
  if (!own || !prb || own[1] === prb[1] || own[0] === prb[0] || !a || !b || pk === '') return null
  const [ha, hb] = [indicesOf(a, s => s.includes(pk)), indicesOf(b, s => s.includes(pk))]
  const idIdx = hb[0] ?? -1
  // The probe names the pk once; the owner's ONE other hit may only be the swapped parent colliding with it (pinned below).
  const clash = ha.length === 2 && ha[1] === idIdx ? ha[0]! : null
  if (hb.length !== 1 || (ha.length !== 1 && clash === null) || ha.at(-1) !== idIdx) return null
  if (a[idIdx] !== pk || b[idIdx] !== pk || (clash !== null && a[clash] !== pk)) return null
  const [ta, tb] = [a.slice(idIdx + 1), b.slice(idIdx + 1)]
  if (idIdx < 2 || ![a[idIdx - 1]!, ...ta, ...tb].every(p.staticSegment)) return null
  if (mode === 'read' && (ta.length !== tb.length || ta.some((s, i) => s !== tb[i]))) return null
  const [ownT, prbT] = [
    indicesOf(a, s => p.spells(s, own[1])),
    indicesOf(b, s => p.spells(s, prb[1])),
  ]
  const tIdx = ownT[0] ?? -1
  if (ownT.length !== 1 || prbT.length !== 1 || prbT[0] !== tIdx || tIdx >= idIdx - 1) return null
  if (a.some(s => p.spells(s, prb[1])) || b.some(s => p.spells(s, own[1]))) return null
  if ([own[1], prb[1]].some(t => p.spells(pk, t))) return null
  const swapped = a.slice(0, idIdx).flatMap((s, i) => (s === b[i] ? [] : [i]))
  const parents = swapped.filter(i => i !== tIdx)
  const pIdx = parents[0] ?? null
  if (!swapped.includes(tIdx) || parents.length > 1 || (clash !== null && clash !== pIdx))
    return null
  if (
    pIdx !== null &&
    !(tIdx < pIdx && pIdx < idIdx - 1 && p.idSegment(a[pIdx]!) && p.idSegment(b[pIdx]!))
  )
    return null
  const is = (f: F, who: readonly [string, string]): boolean => isPrincipal(p, f, who)
  const onProbe = (f: F): boolean => p.sameTarget(probe, f)
  const quiet = crossTenantFloors(all, own, prb, probe, p)
  if (!quiet) return null
  const window = [anchor, probe, ...span]
  const scope = { tIdx, pIdx, idIdx }
  if (mode === 'write')
    return all.some(f => onProbe(f) && p.anonRefused(f)) && quiet(window)
      ? { ...scope, witnesses: new Set() }
      : null
  const denials = all.filter(
    f =>
      f.isReadOperation &&
      p.refused(f) &&
      ((is(f, own) && onProbe(f)) || (is(f, prb) && p.sameTarget(anchor, f))) &&
      quiet([...window, f]),
  )
  // R3-05: the veto exempts only a pk-free denial (as PGT-VOBM-1 `denied`); one naming the pk stays a sighting
  return denials.length > 0 ? { ...scope, witnesses: new Set(denials.filter(p.denied)) } : null
}

/**
 * VOBM-A in-place read: the cross-tenant boundary denials for an owner object readback `anchor` that the `probe` reads at
 * the SAME bound target, else null (fail closed). ALL must hold:
 *   1. owner and prober are distinct named principals of different tenants; `anchor` and `probe` share one bound operation,
 *      origin and exact target;
 *   2. {@link crossTenantFloors}: no public / shared target and no membership in the owner's tenant;
 *   3. >= 1 witness: a read of exactly that target by a named THIRD tenant (neither the owner's nor the prober's), `refused`
 *      (`403` / non-gone `404`, never a credential `401`), host-ordered after `mint` (the owner's in-place write: an earlier
 *      refusal never speaks for the written object), with the anchor, the probe and the witness in one quiet window.
 * Only the pk-free witnesses (`denied`: no pk in the response) are returned as veto-exempt (R3-05: a refusal naming the pk
 * is a sighting, as in {@link compoundTenantParentSwap}), so the caller's foreign-sighting veto still reads the rest.
 */
export function exactTargetRefusals<F extends QueryPkFact>(
  all: readonly F[],
  anchor: F,
  probe: F,
  mint: F,
  p: CompoundSwapPorts<F>,
): ReadonlySet<F> | null {
  const [own, prb] = [p.principal(anchor), p.principal(probe)]
  if (!own || !prb || own[1] === prb[1] || own[0] === prb[0] || !p.sameTarget(probe, anchor))
    return null
  const quiet = crossTenantFloors(all, own, prb, probe, p)
  if (!quiet) return null
  const witnesses = all.filter(f => {
    const c = p.principal(f)
    return (
      !!c &&
      c[1] !== own[1] &&
      c[1] !== prb[1] &&
      f.isReadOperation &&
      p.refused(f) &&
      p.sameTarget(probe, f) &&
      p.before(mint, f) &&
      quiet([anchor, probe, f])
    )
  })
  return witnesses.length > 0 ? new Set(witnesses.filter(p.denied)) : null
}
