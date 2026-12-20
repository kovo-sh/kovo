/**
 * C99 M1: the pure wire-target helpers the `tenancy_canary` compound `tenant_ref` + parent-container swap bindings read,
 * plus the `(table, pk)` identity brand of a host-planted DB row (`HostCanaryMintRecord.plantedRow`).
 * CC-W1D: no binding reads a host-planted row pk as object custody any more (the legacy path-terminal read is deleted);
 * the slot below only classifies a ledger row. DJ6-S1: the query-pk control (`queryPkWitnesses`) moved to
 * `object-binding-selector-custody.ts`, generalized to every decoded address plane. Zero oracle imports.
 */

import type { AddressCarrier } from './object-address-planes.ts'
import type { QueryPkFact, QueryPkPorts } from './object-binding-selector-custody.ts'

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
 *   - `legacy_pk_only`: a SWEEP2 `(table, pk)` handle with no address carrier (CC-W1D: never bound as custody);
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

/** `raw`'s path segments (query and fragment dropped, empty segments skipped). */
function pathSegmentsOf(raw: string): readonly string[] {
  const end = [raw.indexOf('?'), raw.indexOf('#')].filter(i => i >= 0)
  const path = end.length === 0 ? raw : raw.slice(0, Math.min(...end))
  return path.split('/').filter(s => s !== '')
}

/** The wire predicates {@link compoundTenantParentSwap} reads beyond {@link QueryPkPorts}; every member is required. */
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
  return raw.includes('#') || raw.includes('?') ? null : pathSegmentsOf(raw)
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
  /** A strict authorization refusal (`403` / non-gone `404`, never a credential `401`) carrying no principal_b canary. */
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
    pathSegmentsOf(f.pathAndQuery).some(s => p.spells(s, own[1]))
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
