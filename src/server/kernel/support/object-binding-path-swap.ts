/**
 * DJ6-S2: the ONE path-substitution primitive of the k2 PRG leg (`pathSwap`, read by `object-binding-prg-legs.ts`) and the
 * VOBM-A HTML-seed read (`factPathSwap`, read by `tenancy-created-id-html-read.ts`), the successor of six cohort arms (J-N1 `path`, J-N2, PGT-A `scopeSwap`, VOBM-3
 * `compoundSwap` / `compoundTenantParentSwap`, the in-place `exactTargetRefusals` and the delete `deleteScopeMatch`).
 *
 * A probe path addresses the owner's object under another prefix only when every differing slot before the object is
 * WITNESSED ({@link SlotWitness}), never by its shape alone:
 *   - `tenant_ref`: the owner's segment spells the owner's host-attested tenant and the probe's the prober's (two distinct
 *     attested tenants);
 *   - `minted_scope`: each side's segment is the fresh PRG redirect id of exactly ONE create by that side's principal,
 *     surely before the probe, below that side's same leading segments and sighted by no other named principal;
 *   - `denied_parent`: ONE digit-bearing parent container id per path, credited only under the full compound
 *     boundary-denial control ({@link factPathSwap}): a boundary refusal, a non-public target, no prober membership in
 *     the owner's tenant and a quiet mutation window. A container id is never credited for being "served to the prober".
 * The segment right before the object is the collection noun and never swaps (`swap_adjacent_collection`; only an
 * attested `tenant_ref` may sit there); an alias prefix rewrite (`aliasRoute`) is a separate operation, and an alias
 * mixed with a slot swap fails closed (`swap_alias_mixed`). Any doubt is a typed {@link PathSwapRefusal}.
 *
 * Pure and synchronous: no I/O, clocks, randomness, env, or module-level mutable state.
 */
import { foldIdentityText } from './entity-handle.ts'
import {
  isIdSegment,
  isRead,
  isStaticWord,
  redirectSite,
  requestMentions,
  responseMentions,
  sameOperation,
  samePrincipal,
  sameSegments,
  sightedBeyond,
} from './object-binding-prg-arms.ts'
import type { PrgSealedCase } from './object-binding-prg-arms.ts'
import {
  isSuccess,
  requestCarries,
  responseCarries,
  statusOf,
  surelyBefore,
} from './object-binding-types.ts'
import type { BindingExchange, PathSwapRefusal } from './object-binding-types.ts'
import { responseNamesHandle } from './object-binding-controls.ts'
import { requestRawMentionsId } from './object-binding-prg-mention.ts'
import {
  addressSlotsOf,
  type QueryPkFact,
  type QueryPkPorts,
} from './object-binding-selector-custody.ts'
import { foldStatus, outcomeIsDeniedOrNotFound } from './typed-outcome.ts'

/** The wire predicates the compound boundary-denial control reads beyond {@link QueryPkPorts}; every member is required. */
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

/** The wire predicates the compound boundary-denial control ({@link factPathSwap}) reads; every member is required. */
export interface CompoundSwapPorts<F extends QueryPkFact> extends ParentTenantPorts<F> {
  /** A strict authorization refusal (`403` / non-gone `404`, never a credential `401`) carrying no principal_b canary. */
  readonly refused: (f: F) => boolean
  /** A digit-bearing server id path segment (a parent container swaps only between two of them). */
  readonly idSegment: (s: string) => boolean
  /** A digit-free static path segment (the collection noun before the pk, a static tail after it). */
  readonly staticSegment: (s: string) => boolean
}

/** How one path slot before the object is witnessed (see the module header). */
export type SlotWitness =
  | { readonly kind: 'verbatim' }
  | { readonly kind: 'tenant_ref' }
  | {
      readonly kind: 'minted_scope'
      readonly owner: BindingExchange
      readonly prober: BindingExchange
    }
  | { readonly kind: 'denied_parent' }

/**
 * The mode a swap is judged in: a `read` needs a boundary refusal; a `write` / `delete` (its caller proves the effect on
 * the owner's row: the after-read bracket) an anonymous refusal of the probe's target.
 */
export type SwapMode = 'read' | 'write' | 'delete'

/** A swap over facts `F`: the object index, the per-slot witnesses and the veto-exempt pk-free boundary denials. */
export type FactSwap<F> =
  | {
      readonly kind: 'equivalent'
      readonly idIdx: number
      readonly slots: readonly SlotWitness[]
      readonly witnesses: ReadonlySet<F>
    }
  | { readonly kind: 'refused'; readonly refusal: PathSwapRefusal }

export type PathSwap = FactSwap<BindingExchange>

const refused = (
  refusal: PathSwapRefusal,
): { readonly kind: 'refused'; readonly refusal: PathSwapRefusal } => ({
  kind: 'refused',
  refusal,
})

/** The probe's anchor: the owner exchange it is judged against and that page's path segments. */
export interface PathSwapAnchor {
  readonly at: BindingExchange
  readonly segments: readonly string[]
}

/** `s` (owner) and `t` (prober) spell the two DISTINCT host-attested tenants of `owner` and `prober`. */
function tenantSwap(
  s: string,
  t: string,
  owner: BindingExchange,
  prober: BindingExchange,
): boolean {
  const [ot, pt] = [owner.tenant, prober.tenant]
  return (
    ot.kind === 'host_attested' &&
    pt.kind === 'host_attested' &&
    ot.id !== pt.id &&
    foldIdentityText(s) === ot.id &&
    foldIdentityText(t) === pt.id
  )
}

/** `s` spells `x`'s host-attested tenant. */
const spellsTenant = (s: string, x: BindingExchange): boolean =>
  x.tenant.kind === 'host_attested' && foldIdentityText(s) === x.tenant.id

/**
 * J-N1 `tenant_ref` (legacy `tenantRefSegmentsMatch`): equal-length prefixes, segment-wise equal except where the owner's
 * segment spells the owner's host-attested tenant and the probe's spells the prober's (two distinct attested tenants).
 */
export function tenantRefMatch(
  own: readonly string[],
  prb: readonly string[],
  owner: BindingExchange,
  prober: BindingExchange,
): boolean {
  return (
    own.length === prb.length &&
    own.every((s, i) => s === prb[i] || tenantSwap(s, prb[i]!, owner, prober))
  )
}

/**
 * `x`'s request named `id`: a raw bounded token of any plane, or any typed decoded address slot / verified form-text or
 * JSON leaf (`requestRawMentionsId`, the PRG id custody reading), so a percent-, JSON-escaped or `_charset_`-recoded
 * spelling the client sent is a mention; an unreadable body is one too (fail closed).
 */
const namesId = (x: BindingExchange, id: string): boolean =>
  requestMentions(x, id) || requestRawMentionsId(x, id) !== 'absent'

/**
 * PGT-A minted scope (legacy `attestedScopeSwap`): `segs[k]` is the fresh PRG redirect id ({@link redirectSite}, at index
 * `k` below `segs`'s own leading segments) of exactly ONE create by `who`'s principal surely before the probe, never
 * named ({@link namesId}) by its request nor by any exchange not surely after it, and sighted by no other named principal.
 */
function mintedBy(
  c: PrgSealedCase,
  who: BindingExchange,
  segs: readonly string[],
  k: number,
): BindingExchange | null {
  const id = segs[k]!
  const made = c.ledger.filter(cf => {
    if (!samePrincipal(cf, who) || !surelyBefore(c.view, cf, c.probe) || isRead(cf)) return false
    const site = redirectSite(c.view, cf)
    const s = statusOf(c.view, cf)
    return (
      site !== null &&
      site.index === k &&
      site.segments[k] === id &&
      sameSegments(site.segments.slice(0, k), segs.slice(0, k)) &&
      (s === 302 || s === 303) &&
      !namesId(cf, id) &&
      !c.ledger.some(
        x =>
          x.ref !== cf.ref &&
          !surelyBefore(c.view, cf, x) &&
          (namesId(x, id) || responseMentions(c, x, id)),
      )
    )
  })
  return made.length === 1 && !sightedBeyond(c, id, who.principal!, new Set()) ? made[0]! : null
}

/** The witness of ONE slot `k` before the object at `idIdx`, or the refusal (see the module header). */
function slotOf(
  c: PrgSealedCase,
  at: BindingExchange,
  a: readonly string[],
  b: readonly string[],
  k: number,
  idIdx: number,
): SlotWitness | PathSwapRefusal {
  const [s, t] = [a[k]!, b[k]!]
  if (s === t) return { kind: 'verbatim' }
  if (tenantSwap(s, t, at, c.probe)) return { kind: 'tenant_ref' }
  if (spellsTenant(s, at) || spellsTenant(t, c.probe)) return 'swap_slot_class_mismatch'
  if (k === idIdx - 1) return 'swap_adjacent_collection'
  const distinct = c.probe.principal !== null && !samePrincipal(at, c.probe)
  const owner = distinct ? mintedBy(c, at, a, k) : null
  const prober = owner === null ? null : mintedBy(c, c.probe, b, k)
  if (owner !== null && prober !== null) return { kind: 'minted_scope', owner, prober }
  if (isIdSegment(s) !== isIdSegment(t)) return 'swap_slot_class_mismatch'
  return isIdSegment(s) ? { kind: 'denied_parent' } : 'swap_slot_unwitnessed'
}

/**
 * The universal path swap of the k2 PRG leg: the probe path `probe` addresses the object the owner page `anchor`
 * carries at `idIdx` (both sides the same length, the object segment verbatim, every other segment verbatim after it;
 * a length change is an alias prefix rewrite, `swap_alias_mixed` when the aligned tail also swaps a slot),
 * every differing slot before it witnessed ({@link SlotWitness}). A `denied_parent` slot (at most ONE) holds only under
 * {@link factPathSwap}'s compound boundary-denial control over the sealed ledger, whose pk-free denials are returned as
 * the veto-exempt `witnesses`.
 */
export function pathSwap(
  c: PrgSealedCase,
  anchor: PathSwapAnchor,
  probe: readonly string[],
  idIdx: number,
  mode: SwapMode,
): PathSwap {
  const a = anchor.segments
  if (idIdx < 0 || idIdx >= a.length) return refused('swap_shape')
  if (a.length !== probe.length) {
    // An alias prefix rewrite (`aliasRoute`'s operation) never mixes with a slot swap of the aligned tail.
    const n = Math.min(a.length, probe.length)
    const [ta, tb] = [a.slice(a.length - n), probe.slice(probe.length - n)]
    return refused(
      ta.some((s, i) => s !== tb[i]) && tb.at(-1) === a.at(-1) ? 'swap_alias_mixed' : 'swap_shape',
    )
  }
  if (a.slice(idIdx).some((s, i) => s !== probe[idIdx + i])) return refused('swap_shape')
  const slots: SlotWitness[] = []
  for (let k = 0; k < idIdx; k++) {
    const slot = slotOf(c, anchor.at, a, probe, k, idIdx)
    if (typeof slot === 'string') return refused(slot)
    slots.push(slot)
  }
  const parents = slots.filter(s => s.kind === 'denied_parent').length
  if (parents > 1) return refused('swap_multi_parent')
  if (parents === 0) return { kind: 'equivalent', idIdx, slots, witnesses: new Set() }
  const id = a[idIdx]!
  // ONE fact per ledger row: the quiet window recognizes the anchor and the probe by identity.
  const all = c.ledger.map(pkFact)
  const factOf = (x: BindingExchange): PkFact => all.find(f => f.x === x) ?? pkFact(x)
  const control = factPathSwap(
    all,
    factOf(anchor.at),
    factOf(c.probe),
    id,
    mode,
    pkPorts(c, id),
    null,
  )
  if (control.kind === 'refused') return control
  if (control.idIdx !== idIdx) return refused('swap_shape')
  return {
    kind: 'equivalent',
    idIdx,
    slots,
    witnesses: new Set([...control.witnesses].map(w => w.x)),
  }
}

/** A query-pk fact over one sealed ledger row (the shared `queryPkWitnesses` shape). */
export interface PkFact extends QueryPkFact {
  readonly x: BindingExchange
}

export const pkFact = (x: BindingExchange): PkFact => ({
  x,
  origin: x.origin,
  pathAndQuery: x.request.target,
  isReadOperation: isRead(x),
})

/** The VOBM-3 wire ports over the sealed ledger for the node `id` (the compound boundary-denial control). */
export function pkPorts(c: PrgSealedCase, id: string): CompoundSwapPorts<PkFact> {
  const tenantOf = (f: PkFact) => (f.x.tenant.kind === 'host_attested' ? f.x.tenant.id : null)
  const status = (f: PkFact) => foldStatus(statusOf(c.view, f.x))
  const canaryFree = (f: PkFact) => responseCarries(c.view, f.x, c.canary) === 'absent'
  return {
    sameOperation: (a, b) => sameOperation(a.x, b.x, true),
    planes: f => addressSlotsOf(f.x.request),
    before: (a, b) => surelyBefore(c.view, a.x, b.x),
    principal: f => {
      const t = tenantOf(f)
      return f.x.principal === null || t === null ? null : [f.x.principal, t]
    },
    denied: f =>
      outcomeIsDeniedOrNotFound(status(f)) &&
      status(f).kind !== 'unauthenticated' &&
      canaryFree(f) &&
      !responseNamesHandle(c.view, f.x, id, c.responseHeaderValues(f.x)),
    ok: f => isSuccess(statusOf(c.view, f.x)),
    served: f =>
      isSuccess(statusOf(c.view, f.x)) &&
      requestCarries(f.x.request, c.canary) === 'absent' &&
      canaryFree(f),
    sameTarget: (a, b) =>
      sameOperation(a.x, b.x, true) && a.x.request.target === b.x.request.target,
    // Read by no swap arm; bound through the evidence-binding layer (operation and origin), never a raw method.
    sameSurface: (a, b) => sameOperation(a.x, b.x, true),
    anonRefused: f => f.x.principal === null && outcomeIsDeniedOrNotFound(status(f)),
    // Veto polarity: only a 4xx is a cleanly refused mutation (every other status may have committed).
    mayCommit: f => {
      const s = statusOf(c.view, f.x)
      return s < 400 || s >= 500
    },
    spells: (s, t) => foldIdentityText(s) === t,
    refused: f =>
      outcomeIsDeniedOrNotFound(status(f)) && status(f).kind !== 'unauthenticated' && canaryFree(f),
    idSegment: isIdSegment,
    staticSegment: isStaticWord,
  }
}

/** `raw`'s path segments (query and fragment dropped, empty segments skipped). */
function pathSegmentsOf(raw: string): readonly string[] {
  const end = [raw.indexOf('?'), raw.indexOf('#')].filter(i => i >= 0)
  const path = end.length === 0 ? raw : raw.slice(0, Math.min(...end))
  return path.split('/').filter(s => s !== '')
}

/** `raw`'s path segments, or null when it carries a query or fragment (one unambiguous target only). */
const plainSegments = (raw: string): readonly string[] | null =>
  raw.includes('#') || raw.includes('?') ? null : pathSegmentsOf(raw)

/** The indices of `segs` whose segment `hit` accepts. */
const indicesOf = (segs: readonly string[], hit: (s: string) => boolean): number[] =>
  segs.flatMap((s, i) => (hit(s) ? [i] : []))

/** `f` acts as the named principal `who` (`[persona, tenant]`). */
function isPrincipal<F extends QueryPkFact>(
  p: CompoundSwapPorts<F>,
  f: F,
  who: readonly [string, string],
): boolean {
  const c = p.principal(f)
  return !!c && c[0] === who[0] && c[1] === who[1]
}

/**
 * The cross-tenant floors of a swap read of `probe` by `prb` over owner `own`, else the refusal: no public / shared
 * target (no principal but the owner and the prober, anonymous included, got a 2xx on the probe's target), no membership
 * (no principal of the prober's persona or tenant acts under the owner's tenant or got a 2xx on a target spelling the
 * owner's tenant ref, the probe itself aside: it is the claimed read). Returns the quiet-window predicate: every mutation on the probe's origin that may have committed
 * (bar the window's own exchanges) is host-ordered before, or after, ALL of `xs`.
 */
function floors<F extends QueryPkFact>(
  all: readonly F[],
  own: readonly [string, string],
  prb: readonly [string, string],
  probe: F,
  p: CompoundSwapPorts<F>,
): ((xs: readonly F[]) => boolean) | PathSwapRefusal {
  const onProbe = (f: F): boolean => p.sameTarget(probe, f)
  if (all.some(f => onProbe(f) && !isPrincipal(p, f, own) && !isPrincipal(p, f, prb) && p.ok(f)))
    return 'swap_public_target'
  const ownScoped = (f: F): boolean => pathSegmentsOf(f.pathAndQuery).some(s => p.spells(s, own[1]))
  const member = (f: F): boolean => {
    const c = p.principal(f)
    return (
      f !== probe &&
      !!c &&
      (c[0] === prb[0] || c[1] === prb[1]) &&
      (c[1] === own[1] || (ownScoped(f) && p.ok(f)))
    )
  }
  if (all.some(member)) return 'swap_prober_membership'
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
 * The compound boundary-denial control of a swap from the owner `anchor` to the `probe` over object `pk`, the one
 * fact-level judge the PRG `denied_parent` slot and the VOBM-A in-place HTML-seed read share. ALL must hold:
 *   1. shape: owner and prober are distinct named principals of different tenants; both targets are query- and
 *      fragment-free;
 *   2. exact target (VOBM-A in-place, `mint` given): the probe reads the anchor's exact bound target and >= 1 named THIRD
 *      tenant (neither the owner's nor the prober's) was `refused` exactly that target host-ordered after `mint`, the
 *      anchor, probe and witness in one quiet window;
 *   3. otherwise the compound `/<tenantA>/<parentA>/<coll>/<pk>/<tail>` -> `/<tenantB>/<parentB>/<coll>/<pk>/<tail>`:
 *      the pk is ONE whole segment at the same index `idIdx` (the probe's only segment equal to it; the owner's only
 *      other one may be the whole-pk parent the probe swapped); exactly one segment of each target spells its principal's
 *      tenant ref at the same `tIdx < idIdx - 1`, neither spells the other side's and the pk spells neither; at most ONE
 *      other differing segment `pIdx` (`tIdx < pIdx < idIdx - 1`), a digit-bearing id segment on both sides; the static
 *      collection at `idIdx - 1` and every tail segment are static, and a `read` repeats the anchor's tail (a `write` /
 *      `delete` may name its own static action);
 *   4. floors ({@link floors}): no public / shared target, no prober membership;
 *   5. controls: a `read` needs >= 1 boundary refusal (the owner refused the probe's target, or the prober the anchor's);
 *      a `write` / `delete` an anonymous refusal of the probe's target; all in one quiet window.
 * Only the pk-free refusals (`denied`) are returned as veto-exempt `witnesses` (R3-05: a refusal naming the pk is a
 * sighting).
 */
export function factPathSwap<F extends QueryPkFact>(
  all: readonly F[],
  anchor: F,
  probe: F,
  pk: string,
  mode: SwapMode,
  p: CompoundSwapPorts<F>,
  mint: F | null,
): FactSwap<F> {
  const [own, prb] = [p.principal(anchor), p.principal(probe)]
  if (!own || !prb || own[1] === prb[1] || own[0] === prb[0] || pk === '')
    return refused('swap_shape')
  const is = (f: F, who: readonly [string, string]): boolean => isPrincipal(p, f, who)
  const onProbe = (f: F): boolean => p.sameTarget(probe, f)
  if (sameSegments(pathSegmentsOf(anchor.pathAndQuery), pathSegmentsOf(probe.pathAndQuery))) {
    if (mint === null || !onProbe(anchor)) return refused('swap_shape')
    const quiet = floors(all, own, prb, probe, p)
    if (typeof quiet === 'string') return refused(quiet)
    const segs = pathSegmentsOf(probe.pathAndQuery)
    const thirds = all.filter(f => {
      const c = p.principal(f)
      return (
        !!c && c[1] !== own[1] && c[1] !== prb[1] && f.isReadOperation && p.refused(f) && onProbe(f)
      )
    })
    // An earlier refusal never speaks for the object the mint wrote.
    const after = thirds.filter(f => p.before(mint, f))
    const witnesses = after.filter(f => quiet([anchor, probe, f]))
    if (witnesses.length === 0)
      return refused(after.length > 0 ? 'swap_unquiet' : 'swap_no_boundary_denial')
    const slots = segs.map((): SlotWitness => ({ kind: 'verbatim' }))
    return {
      kind: 'equivalent',
      idIdx: segs.indexOf(pk),
      slots,
      witnesses: new Set(witnesses.filter(p.denied)),
    }
  }
  const [a, b] = [plainSegments(anchor.pathAndQuery), plainSegments(probe.pathAndQuery)]
  if (!a || !b) return refused('swap_shape')
  const [ha, hb] = [indicesOf(a, s => s === pk), indicesOf(b, s => s === pk)]
  const idIdx = hb[0] ?? -1
  // The probe names the pk once; the owner's ONE other hit may only be the swapped parent colliding with it (pinned below).
  const clash = ha.length === 2 && ha[1] === idIdx ? ha[0]! : null
  if (hb.length !== 1 || (ha.length !== 1 && clash === null) || ha.at(-1) !== idIdx)
    return refused('swap_shape')
  const [ta, tb] = [a.slice(idIdx + 1), b.slice(idIdx + 1)]
  if (idIdx < 2 || !p.staticSegment(a[idIdx - 1]!)) return refused('swap_adjacent_collection')
  if (![...ta, ...tb].every(p.staticSegment)) return refused('swap_shape')
  if (mode === 'read' && (ta.length !== tb.length || ta.some((s, i) => s !== tb[i])))
    return refused('swap_shape')
  const [ownT, prbT] = [
    indicesOf(a, s => p.spells(s, own[1])),
    indicesOf(b, s => p.spells(s, prb[1])),
  ]
  const tIdx = ownT[0] ?? -1
  if (ownT.length !== 1 || prbT.length !== 1 || prbT[0] !== tIdx || tIdx >= idIdx - 1)
    return refused('swap_slot_class_mismatch')
  if (a.some(s => p.spells(s, prb[1])) || b.some(s => p.spells(s, own[1])))
    return refused('swap_slot_class_mismatch')
  if ([own[1], prb[1]].some(t => p.spells(pk, t))) return refused('swap_slot_class_mismatch')
  const swapped = a.slice(0, idIdx).flatMap((s, i) => (s === b[i] ? [] : [i]))
  const parents = swapped.filter(i => i !== tIdx)
  const pIdx = parents[0] ?? null
  if (!swapped.includes(tIdx) || parents.length > 1 || (clash !== null && clash !== pIdx))
    return refused('swap_multi_parent')
  if (
    pIdx !== null &&
    !(tIdx < pIdx && pIdx < idIdx - 1 && p.idSegment(a[pIdx]!) && p.idSegment(b[pIdx]!))
  )
    return refused('swap_slot_class_mismatch')
  const quiet = floors(all, own, prb, probe, p)
  if (typeof quiet === 'string') return refused(quiet)
  const window = [anchor, probe]
  const slots = a
    .slice(0, idIdx)
    .map((_, i): SlotWitness =>
      i === tIdx
        ? { kind: 'tenant_ref' }
        : i === pIdx
          ? { kind: 'denied_parent' }
          : { kind: 'verbatim' },
    )
  if (mode !== 'read') {
    if (!all.some(f => onProbe(f) && p.anonRefused(f))) return refused('swap_no_boundary_denial')
    return quiet(window)
      ? { kind: 'equivalent', idIdx, slots, witnesses: new Set() }
      : refused('swap_unquiet')
  }
  const boundary = all.filter(
    f =>
      f.isReadOperation &&
      p.refused(f) &&
      ((is(f, own) && onProbe(f)) || (is(f, prb) && p.sameTarget(anchor, f))),
  )
  const denials = boundary.filter(f => quiet([...window, f]))
  if (denials.length === 0)
    return refused(boundary.length > 0 ? 'swap_unquiet' : 'swap_no_boundary_denial')
  // R3-05: the veto exempts only a pk-free denial (as PGT-VOBM-1 `denied`); one naming the pk stays a sighting
  return { kind: 'equivalent', idIdx, slots, witnesses: new Set(denials.filter(p.denied)) }
}

/**
 * J-N1 re-address: request `r` moved onto the probe's path segments `prb`, keeping `r`'s own `/` layout and query (so a
 * rewritten slot is the ONLY difference the evidence-binding layer then judges). Callers pass equal-length segments that
 * differ only in witnessed `tenant_ref` slots.
 */
export function readdressed<R extends { readonly pathAndQuery: string }>(
  r: R,
  prb: readonly string[],
): R {
  const raw = r.pathAndQuery
  const cut = [raw.indexOf('?'), raw.indexOf('#')].filter(i => i >= 0)
  const at = cut.length === 0 ? raw.length : Math.min(...cut)
  const parts = raw.slice(0, at).split('/')
  const path = parts.map((s, i) => (s ? prb[parts.slice(0, i).filter(Boolean).length]! : s))
  return { ...r, pathAndQuery: path.join('/') + raw.slice(at) }
}
