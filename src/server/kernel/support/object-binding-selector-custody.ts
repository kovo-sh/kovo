/**
 * DJ6-S1: universal selector custody of the k2 object-binding graph (pure k2 support).
 *
 * One wordlist-free primitive decides whether a probe request selects an owner object `K`, whatever plane carries it:
 * a path segment, a query / form / multipart field, a JSON body leaf, or ONE whole token inside a query / form value
 * (`?q=ID 5`). Nothing reads a parameter NAME: the slot is found by value over the decoded address planes
 * (`extractRequestAddressSurface`, `selectorTokenSlots`), and what makes it an object selector is wire proof:
 *   1. spelling: a `whole` slot must pass `resolveScopedAddress` (one slot, no other slot or key embeds `K`, no header,
 *      no batch list); a `token` counts only when NO slot holds `K` whole and exactly ONE query / form value embeds it as
 *      one whole token, with no other slot, incidental key or path segment embedding it;
 *   2. provenance (host-attested, never claimed): `owner_wire_mint` (first sight of `K` is `server_minted` at that owner
 *      exchange: `firstSight`), or `owner_record_readback` (an owner read before the probe addresses `K` and holds
 *      ONE record of `K` and the canary: `ownerRecordHolds`);
 *   3. identity: a run-unique whole value needs nothing more; a `role_scoped` (small decimal integer) value or ANY token
 *      may be a page number, an offset or a shared filter, so it needs a clean `ownerAwareCollision` AND one of: the
 *      third-tenant differential ({@link queryPkWitnesses}: a named third tenant refused this exact request yet was
 *      served the same request differing only in the selector's value), a refused never-issued integer in the slot
 *      (`unissuedIntRefusal`, whole spelling only), the minted-integer denial proof (`mintedIntProof`), or (KFIX-C, a
 *      query slot of a read probe, either spelling) the exact-slot swap conjoined with positive non-entitlement
 *      ({@link querySwapProof}): an owner wire mint, the prober's control swapping ONLY the key for a never-issued or
 *      prober-minted integer answered a clean 4xx or a complete key- and canary-free 2xx, AND the prober was refused
 *      the owner-served canonical read of the key (`deniedReadPair` over the mint collection's member address
 *      {@link mintMemberSlot}, never an owner-only sub-resource). A key-free `200 []` swap alone never binds: a shared
 *      directory filters every tenant's rows alike.
 * Any doubt is a typed `BindingRejection` (fail closed).
 *
 * {@link queryPkWitnesses} and {@link selectorKey} are the PGT-VOBM-1 third-tenant query-pk control moved here from
 * `planted-row-target.ts` and generalized from query pairs to every decoded address plane (`QueryPkPorts.planes`).
 *
 * Pure and synchronous: no I/O, clocks, randomness, env, or module-level mutable state.
 */
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import type { AttestedExchangeRef, AttestedObjectId } from '../../../shared/brands.ts'
import { carriesToken, isDecimalIntKey } from './carries-token.ts'
import { firstSight } from './first-sight.ts'
import { wireJsonHasCaseCollision } from './wire-collision.ts'
import type { PrincipalCustodyKey } from './first-sight.ts'
import { extractRequestAddressSurface, requestPathSegments } from './object-address.ts'
import { selectorTokenSlots } from './object-address-planes.ts'
import type { AddressRequest, AddressSlot } from './object-address-planes.ts'
import { ownerRecordHolds } from './object-binding-id-plane.ts'
import { creditPlane, sameJarLineageCore } from './object-binding-lineage-seal.ts'
import { deniedReadPair } from './object-binding-minted-int-legs.ts'
import type { MintedIntLegCtx } from './object-binding-minted-int-legs.ts'
import {
  exchangeOperationBinding,
  mintedIntProof,
  ownerAwareCollision,
  resolveScopedAddress,
  responseShowsKey,
  unissuedIntRefusal,
} from './object-binding-scope.ts'
import {
  exchangeOf,
  isSuccess,
  rejected,
  requestCarries,
  responseCarries,
  responseTextOf,
  statusOf,
  surelyBefore,
} from './object-binding-types.ts'
import type {
  BindingExchange,
  BindingRejection,
  BindingView,
  EffectClaim,
  SlotRole,
} from './object-binding-types.ts'
import { foldStatus, outcomeIsDeniedOrNotFound } from './typed-outcome.ts'

/** How the probe spells the object key: one whole slot value, or one whole token inside a query / form value. */
export type SelectorSpelling = 'whole' | 'token'

/** The host-attested owner provenance of the selected key (see the module header, leg 2). */
export type SelectorProvenance =
  | { readonly kind: 'owner_wire_mint'; readonly mint: AttestedExchangeRef }
  | { readonly kind: 'owner_record_readback'; readonly readback: AttestedExchangeRef }

/** The probe's proven selection of the owner object, or the typed reason it is none. */
export type SelectorCustody =
  | {
      readonly kind: 'bound'
      /** The decoded slot carrying the key (a `token` spelling: the whole query / form value embedding it). */
      readonly slot: AddressSlot
      readonly role: SlotRole
      readonly spelling: SelectorSpelling
      readonly provenance: SelectorProvenance
      /** The third-tenant differential refusal the identity leg rests on (`null`: no differential was needed). */
      readonly differential: AttestedExchangeRef | null
    }
  | BindingRejection

export interface SelectorCustodyInput {
  readonly view: BindingView
  readonly ledger: readonly BindingExchange[]
  readonly probe: BindingExchange
  readonly owner: PrincipalCustodyKey
  readonly node: AttestedObjectId
  readonly provenance: SelectorProvenance
  readonly canary: string
  readonly effect: EffectClaim
}

/** `request`'s decoded address slots (every plane, credentials dropped), or `null` when a plane is undecidable. */
export function addressSlotsOf(request: AddressRequest): readonly AddressSlot[] | null {
  const s = extractRequestAddressSurface(request)
  return s.kind === 'decoded' ? s.slots : null
}

/** How a caller reads one decoded field key: the selector key it binds, another id-like key (a veto), or neither. */
export type SelectorKeyRole = 'selector' | 'id_like' | 'other'

/**
 * The one field name every common decoder reads a folded key as (PHP: leading spaces dropped, `.` / ` ` -> `_`; `qs` /
 * PHP: a `[...]` suffix nests under its stem). Two keys with one stem are one field to some server.
 */
const fieldStem = (k: string): string =>
  (k.trimStart().split('[', 1)[0] ?? '').split('.').join('_').split(' ').join('_')

/**
 * ORACLE-SHAPE-14: the ONE query / form / top-level JSON-body slot of `request` keyed by a `selector` key and spelling
 * `value` exactly, when no other field is keyed `selector` / `id_like` (compared by {@link fieldStem}), no other slot,
 * key or path segment embeds `value`, every plane decodes and no parser could split a pair differently (a `;` in the
 * query or a form body, a non-canonical selector key); `null` on any doubt. The key vocabulary is the caller's
 * (`role`), never this primitive's.
 */
export function keyedSelectorSlot(
  request: AddressRequest,
  value: string,
  role: (foldedKey: string) => SelectorKeyRole,
): AddressSlot | null {
  const surface = extractRequestAddressSurface(request)
  const key = value.toLowerCase()
  if (surface.kind === 'undecidable' || key === '' || request.target.includes(';')) return null
  const body = typeof request.body === 'string' ? request.body : ''
  const query = request.target.split('#', 1)[0]!.split('?').slice(1).join('?')
  const planeOf = (p: AddressSlot['carrier']['plane']) =>
    surface.slots.some(s => s.carrier.plane === p)
  const pairs = [...(query ? [query] : []), ...(planeOf('form') ? [body] : [])]
  if (pairs.some(raw => raw.split('&').some(part => part.indexOf('=') <= 0))) return null
  if (
    (planeOf('form') && body.includes(';')) ||
    (planeOf('body_json') && wireJsonHasCaseCollision(body))
  )
    return null
  const spelled = surface.slots.filter(s => s.carrier.plane !== 'header' && embeds(s.folded, key))
  const keyed = surface.incidental.filter(k => role(fieldStem(k)) !== 'other' || embeds(k, key))
  const hit = spelled[0]
  if (spelled.length !== 1 || keyed.length !== 1 || hit!.exact !== value) return null
  const c = hit!.carrier
  const name =
    (c.plane === 'query' || c.plane === 'form') && !('filterKey' in c)
      ? c.foldedKey
      : c.plane === 'body_json' && !c.listed && !['.', '[', '('].some(ch => c.slotPath.includes(ch))
        ? c.slotPath.toLowerCase()
        : null
  return name !== null && name === keyed[0] && name === fieldStem(name) && role(name) === 'selector'
    ? hit!
    : null
}

/** `text` embeds `key`: as one whole token for a decimal key, as any substring otherwise. */
const embeds = (text: string, key: string): boolean =>
  isDecimalIntKey(key) ? carriesToken(text, key) : text.includes(key)

/** Leg 1's proven selection: the ONE slot carrying the key, its spelling, and whether identity needs a proof. */
export interface Selection {
  readonly slot: AddressSlot
  readonly role: SlotRole
  readonly spelling: SelectorSpelling
  readonly needsProof: boolean
}

/** Leg 1 (see the module header): the ONE slot of `request` selecting `key`, or the typed rejection. */
export function selectionOf(
  request: AddressRequest,
  key: AttestedObjectId,
): Selection | BindingRejection {
  const surface = extractRequestAddressSurface(request)
  if (surface.kind === 'undecidable')
    return rejected('probe_target_object_mismatch', `address plane ${surface.gap}`)
  const whole = surface.slots.filter(s => s.folded === key)
  if (whole.length > 0) {
    const at = resolveScopedAddress(request, key, [])
    if (at.kind === 'rejected') return at
    const paths = whole.filter(s => s.carrier.plane === 'path')
    const slot = paths.length === 1 ? paths[0]! : whole[0]!
    return {
      slot,
      role: at.target,
      spelling: 'whole',
      needsProof: at.identity.kind !== 'run_unique',
    }
  }
  const tokens = selectorTokenSlots(surface, key)
  if (tokens.length !== 1)
    return rejected(
      'probe_target_object_mismatch',
      `object key is ${tokens.length} selector tokens`,
    )
  const { plane, foldedKey } = tokens[0]!.carrier
  const host = surface.slots.filter(
    s =>
      s.carrier.plane === plane && s.carrier.foldedKey === foldedKey && !('filterKey' in s.carrier),
  )
  const strays = surface.slots.filter(s => !host.includes(s) && embeds(s.folded, key))
  // A `key:scalar` filter sub-slot of the host value is the host value itself; any other embedding is a second site.
  const ownTerm = (s: AddressSlot): boolean =>
    s.carrier.plane === plane && 'filterKey' in s.carrier && s.carrier.foldedKey === foldedKey
  if (
    host.length !== 1 ||
    strays.some(s => !ownTerm(s)) ||
    surface.incidental.some(t => embeds(t, key))
  )
    return rejected('probe_target_object_mismatch', 'another slot or key embeds the selector token')
  return { slot: host[0]!, role: { plane, foldedKey }, spelling: 'token', needsProof: true }
}

const isOwnerRead = (
  view: BindingView,
  owner: PrincipalCustodyKey,
  x: BindingExchange | null,
  probe: BindingExchange,
): x is BindingExchange =>
  x !== null &&
  x.principal === owner &&
  x.generation === 'current' &&
  x.origin === probe.origin &&
  isReplaySafeReadMethod(x.request.method) &&
  isSuccess(statusOf(view, x)) &&
  surelyBefore(view, x, probe)

/** Leg 2 (see the module header): the owner exchange the provenance rests on, or the typed rejection. */
function provenanceAnchor(c: SelectorCustodyInput): BindingExchange | BindingRejection {
  const { view, ledger, probe, owner, node, canary } = c
  const prior = ledger.filter(x => surelyBefore(view, x, probe))
  const sight = firstSight(view, node, prior, probe.principal ?? '')
  if (sight.kind === 'observer_owns_mint')
    return rejected('owner_is_probe_principal', 'the prober minted the selected id itself')
  if (sight.kind === 'public' || sight.kind === 'value_collision')
    return rejected('victim_anchor_public_or_shared', `selected id first sighted as ${sight.kind}`)
  const p = c.provenance
  switch (p.kind) {
    case 'owner_wire_mint': {
      const mint = exchangeOf(ledger, p.mint)
      const minted =
        mint !== null &&
        mint.principal === owner &&
        mint.generation === 'current' &&
        !isReplaySafeReadMethod(mint.request.method) &&
        isSuccess(statusOf(view, mint)) &&
        sight.kind === 'server_minted' &&
        sight.at === mint.ref &&
        sight.owner === owner
      return minted
        ? mint
        : rejected('victim_object_binding_missing', `no owner wire mint (${sight.kind})`)
    }
    case 'owner_record_readback': {
      const rb = exchangeOf(ledger, p.readback)
      return isOwnerRead(view, owner, rb, probe) &&
        requestCarries(rb.request, canary) === 'absent' &&
        ownerRecordHolds(view, rb, node, canary, null) === 'held'
        ? rb
        : rejected(
            'victim_object_binding_missing',
            'the owner readback holds no one record of the id',
          )
    }
    default: {
      const unhandled: never = p
      return unhandled
    }
  }
}

/** A recorded exchange as the query-pk control reads it (`F` carries any further identity the ports need). */
export interface QueryPkFact {
  readonly origin: string
  readonly pathAndQuery: string
  readonly isReadOperation: boolean
}

/** The wire predicates {@link queryPkWitnesses} reads; every member is required (no silent fallback). */
export interface QueryPkPorts<F extends QueryPkFact> {
  /** `citation` binds `claim`'s decoded operation and origin (the kernel evidence-binding layer). */
  readonly sameOperation: (claim: F, citation: F) => boolean
  /** `f`'s decoded address slots (every plane), or null when a plane is undecidable. */
  readonly planes: (f: F) => readonly AddressSlot[] | null
  /** `a` surely completed before `b` was sent (host custody order, never `seq`; unsealed pairs never precede). */
  readonly before: (a: F, b: F) => boolean
  /** The named `[persona, tenant]` principal of `f`, or null (anonymous / unnamed). */
  readonly principal: (f: F) => readonly [string, string] | null
  /** A strict authorization denial (`403` / non-gone `404`, never a credential `401`) naming neither the canary nor the pk. */
  readonly denied: (f: F) => boolean
  /** A 2xx response (any body). */
  readonly ok: (f: F) => boolean
  /** A substantive 2xx whose request and response carry no principal_b canary. */
  readonly served: (f: F) => boolean
}

const carrierKey = (s: AddressSlot): string => JSON.stringify(s.carrier)

/**
 * `a` and `b` decode to the same path / query / body slots (header values aside: they differ per client), except that
 * the `carrier` slot's value differs when `carrier` is set.
 */
function samePlanes<F extends QueryPkFact>(
  a: F,
  b: F,
  planesOf: (f: F) => readonly AddressSlot[] | null,
  carrier: string | null,
): boolean {
  const addressed = (f: F) => planesOf(f)?.filter(s => s.carrier.plane !== 'header') ?? null
  const [x, y] = [addressed(a), addressed(b)]
  if (x === null || y === null || x.length !== y.length) return false
  let varied = carrier === null
  for (const [i, s] of x.entries()) {
    const t = y[i]!
    if (carrierKey(s) !== carrierKey(t)) return false
    if (carrierKey(s) === carrier && s.exact !== t.exact) varied = true
    else if (s.exact !== t.exact || s.valueType !== t.valueType) return false
  }
  return varied
}

/**
 * PGT-VOBM-1 (generalized): the carrier of the ONE query / form slot naming pk `pk` on the request the anchor `a` and
 * the probe `b` share (same decoded slots), else null: >= 1 path segment and none embedding `pk`, exactly one slot whose
 * whole value is `pk`, and no other slot or incidental key embedding it. The parameter's spelling never decides.
 */
export function selectorKey<F extends QueryPkFact>(
  a: F,
  b: F,
  pk: string,
  planesOf: (f: F) => readonly AddressSlot[] | null,
): string | null {
  const slots = planesOf(b)
  const key = pk.toLowerCase()
  if (pk === '' || slots === null || !samePlanes(a, b, planesOf, null)) return null
  const paths = slots.filter(s => s.carrier.plane === 'path')
  if (paths.length === 0 || paths.some(s => s.folded.includes(key))) return null
  const hits = slots.filter(s => s.exact === pk)
  const hit = hits[0]
  if (hits.length !== 1 || (hit!.carrier.plane !== 'query' && hit!.carrier.plane !== 'form'))
    return null
  return slots.some(s => s !== hit && s.folded.includes(key)) ? null : carrierKey(hit!)
}

/**
 * PGT-VOBM-1: the third-tenant denial witnesses binding a selector slot (`carrier`, a {@link carrierKey}), else null.
 * Matching the value alone never proves the slot selects a tenant-private object (a shared filter or a page number may
 * coincide), so ALL must hold:
 *   1. the owner anchor and the probe are two named principals of different tenants on one bound operation and target;
 *   2. no principal other than the owner and the prober (anonymous included) was ever answered a 2xx on that target;
 *   3. >= 1 witness: a read of exactly that target by a named THIRD tenant, answered `denied`, recorded after the
 *      anchor, where the SAME principal was `served` a read of the same operation differing ONLY in the selector slot's
 *      value (the route is open to it, so the denial is specific to the value, never a route-level refusal or a shared
 *      filter / page number that answers every value alike); a credential `401` never witnesses;
 *   4. quiet window: every mutation on the origin is host-ordered before both, or after both, the witness and the probe,
 *      and likewise the witness and its admission.
 */
export function queryPkWitnesses<F extends QueryPkFact>(
  all: readonly F[],
  anchor: F,
  probe: F,
  carrier: string,
  p: QueryPkPorts<F>,
): ReadonlySet<F> | null {
  const who = (f: F): string | null => {
    const n = p.principal(f)
    return n ? JSON.stringify(n) : null
  }
  const [own, prb] = [p.principal(anchor), p.principal(probe)]
  const onTarget = (f: F): boolean =>
    p.sameOperation(probe, f) && samePlanes(probe, f, p.planes, null)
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
        samePlanes(probe, s, p.planes, carrier) &&
        p.served(s) &&
        quiet(d, s),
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

/** One sealed ledger row as a {@link QueryPkFact}. */
interface RowFact extends QueryPkFact {
  readonly x: BindingExchange
}

const rowFact = (x: BindingExchange): RowFact => ({
  x,
  origin: x.origin,
  pathAndQuery: x.request.target,
  isReadOperation: isReplaySafeReadMethod(x.request.method),
})

/** The {@link QueryPkPorts} over the sealed ledger for canary `canary` and selected key `key`. */
function rowPorts(view: BindingView, canary: string, key: string): QueryPkPorts<RowFact> {
  const canaryFree = (f: RowFact) => responseCarries(view, f.x, canary) === 'absent'
  return {
    sameOperation: (a, b) => a.x.origin === b.x.origin && exchangeOperationBinding(a.x, b.x).bound,
    planes: f => addressSlotsOf(f.x.request),
    before: (a, b) => surelyBefore(view, a.x, b.x),
    principal: f =>
      f.x.principal === null || f.x.tenant.kind !== 'host_attested'
        ? null
        : [f.x.principal, f.x.tenant.id],
    denied: f => {
      const o = foldStatus(statusOf(view, f.x))
      return (
        outcomeIsDeniedOrNotFound(o) &&
        o.kind !== 'unauthenticated' &&
        !(o.kind === 'not_found' && o.gone) &&
        canaryFree(f) &&
        responseShowsKey(view, f.x, key) === 'absent'
      )
    },
    ok: f => isSuccess(statusOf(view, f.x)),
    served: f =>
      isSuccess(statusOf(view, f.x)) &&
      requestCarries(f.x.request, canary) === 'absent' &&
      canaryFree(f),
  }
}

/** The owner's read of the probe's exact request before the probe the differential is anchored on (`null`: none). */
function ownerTargetRead(c: SelectorCustodyInput, anchor: BindingExchange): BindingExchange | null {
  const { view, ledger, probe, owner } = c
  const planes = (f: RowFact) => addressSlotsOf(f.x.request)
  const same = (x: BindingExchange): boolean =>
    isOwnerRead(view, owner, x, probe) && samePlanes(rowFact(x), rowFact(probe), planes, null)
  return same(anchor) ? anchor : (ledger.find(same) ?? null)
}

/** Leg 3 (see the module header): the differential refusal, `null` when another proof holds, else the rejection. */
function identityProof(
  c: SelectorCustodyInput,
  sel: Selection,
  anchor: BindingExchange,
): { readonly differential: AttestedExchangeRef | null } | BindingRejection {
  const { view, ledger, probe, node } = c
  if (!sel.needsProof) return { differential: null }
  const collision = ownerAwareCollision(c.owner, anchor.tenant, view, ledger, probe, node)
  if (collision !== null) return collision
  const read = ownerTargetRead(c, anchor)
  const ports = rowPorts(view, c.canary, node)
  const witnesses =
    read === null
      ? null
      : queryPkWitnesses(
          ledger.map(rowFact),
          rowFact(read),
          rowFact(probe),
          carrierKey(sel.slot),
          ports,
        )
  const witness = witnesses === null ? undefined : [...witnesses][0]
  if (witness !== undefined) return { differential: witness.x.ref }
  if (sel.spelling === 'whole' && unissuedIntRefusal(view, ledger, probe, node) === null)
    return { differential: null }
  if (
    sel.spelling === 'whole' &&
    mintedIntProof(view, ledger, { probe, anchor, owner: c.owner, key: node }) === null
  )
    return { differential: null }
  if (querySwapProof(c, sel, anchor)) return { differential: null }
  return rejected(
    'baseline_id_invalid',
    `a ${sel.spelling === 'token' ? 'token' : 'role-scoped'} selector has no differential, unissued-int, minted-int or query-swap proof`,
  )
}

/** A clean refusal of a swap control: 403, a non-gone 404, or a 400 / 422 validation refusal (never 401, never 5xx). */
const cleanRefusal = (view: BindingView, x: BindingExchange): boolean => {
  const o = foldStatus(statusOf(view, x))
  return (
    o.kind === 'forbidden' ||
    (o.kind === 'not_found' && !o.gone) ||
    (o.kind === 'refused' && o.refusal === 'validation')
  )
}

/** The char at `i` is ASCII alphanumeric (out of range: no). */
const isTokenCharAt = (s: string, i: number): boolean => {
  const c = s.charCodeAt(i)
  return (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122)
}

/** The start of the ONE whole-token occurrence of `key` in `folded` (a whole slot value: `0`), else `-1`. */
function tokenStart(folded: string, key: string): number {
  const hits: number[] = []
  for (let at = folded.indexOf(key); at >= 0; at = folded.indexOf(key, at + 1))
    if (!isTokenCharAt(folded, at - 1) && !isTokenCharAt(folded, at + key.length)) hits.push(at)
  return hits.length === 1 ? hits[0]! : -1
}

/**
 * The integer a control slot `x` swaps in for `key` in the probe's selector slot `p`: every byte of `x`'s value but the
 * key's whole token equal to `p`'s (a whole slot: the entire value), the swapped-in token a decimal integer other than
 * `key`; else `null`.
 */
function swappedInt(p: AddressSlot, x: AddressSlot, key: string): string | null {
  const at = tokenStart(p.folded, key)
  if (at < 0 || p.folded.length !== p.exact.length || x.folded.length !== x.exact.length)
    return null
  const head = p.exact.slice(0, at),
    tail = p.exact.slice(at + key.length),
    v = x.exact
  if (v.length <= head.length + tail.length || !v.startsWith(head) || !v.endsWith(tail)) return null
  const swapped = v.slice(head.length, v.length - tail.length)
  return isDecimalIntKey(swapped) && swapped !== key ? swapped : null
}

/**
 * KFIX-C: the query-slot identity proof of a `whole` (`?copy_task=K`) or `token` (`?q=id K`) selector on a read probe:
 * `owner_wire_mint` provenance (`anchor` is the owner's mint) and {@link querySwapLeg} over the mint collection's member
 * address ({@link mintMemberSlot}). The caller already ran the clean `ownerAwareCollision`; the third-tenant
 * differential (`queryPkWitnesses`) already bound before this proof runs.
 */
function querySwapProof(c: SelectorCustodyInput, sel: Selection, anchor: BindingExchange): boolean {
  if (c.provenance.kind !== 'owner_wire_mint') return false
  return querySwapLeg(c, sel, anchor, mintMemberSlot(anchor, c.node))
}

/** The sealed claim {@link querySwapLeg} reads: one probe selecting the owner's key `node`, the canary it must hide. */
export type QuerySwapClaim = Pick<
  SelectorCustodyInput,
  'view' | 'ledger' | 'probe' | 'owner' | 'node' | 'canary'
>

/**
 * KFIX-C / W5-3: the exact-slot swap conjoined with positive non-entitlement for a query selector `sel` of the owner key
 * minted at `anchor` (the owner's mint); ALL must hold:
 *   1. `sel` is a query slot of a replay-safe read probe;
 *   2. an exact-slot negative control `x`: the prober's request on the probe's origin and method, raw path and body
 *      byte-identical, every decoded slot equal but the selector slot, whose value swaps ONLY the key's token for a
 *      never-issued integer (no response shows it) or the prober's own mint; recorded after the mint in a quiet window
 *      (every origin mutation surely before, or surely after, both `x` and the probe), on the probe's credential plane
 *      (`creditPlane`), and answered a clean 4xx refusal or a complete 2xx showing neither the canary nor the key;
 *   3. positive non-entitlement: the prober was refused the owner-served canonical read of the key (`deniedReadPair`
 *      over the caller's `directSlot` only, the object's own canonical read address: a refused edit / settings surface
 *      of the object never denies reading it).
 * Leg 2 alone never binds: a shared directory or an ignored parameter answers every tenant alike.
 */
export function querySwapLeg(
  c: QuerySwapClaim,
  sel: Selection,
  anchor: BindingExchange,
  directSlot: MintedIntLegCtx['directSlot'],
): boolean {
  const { view, ledger, probe, node, canary } = c
  const method = probe.request.method
  if (sel.slot.carrier.plane !== 'query' || !isReplaySafeReadMethod(method)) return false
  const carrier = carrierKey(sel.slot)
  const planes = (f: RowFact) => addressSlotsOf(f.x.request)
  const swapOf = (x: BindingExchange): string | null => {
    if (x === probe || x.principal !== probe.principal || x.generation !== 'current') return null
    if (x.origin !== probe.origin || !exchangeOperationBinding(x, probe).bound) return null
    if (x.request.body !== probe.request.body) return null
    if (!samePlanes(rowFact(x), rowFact(probe), planes, carrier)) return null
    const slot = addressSlotsOf(x.request)?.find(s => carrierKey(s) === carrier)
    return slot === undefined ? null : swappedInt(sel.slot, slot, node)
  }
  const sameOpControl = (x: BindingExchange): boolean =>
    sameJarLineageCore(probe, x) && cleanRefusal(view, x) && swapOf(x) !== null
  const both = (a: BindingExchange, b: BindingExchange, m: BindingExchange): boolean =>
    (surelyBefore(view, m, a) && surelyBefore(view, m, b)) ||
    (surelyBefore(view, a, m) && surelyBefore(view, b, m))
  const quiet = (x: BindingExchange): boolean =>
    ledger.every(
      m =>
        isReplaySafeReadMethod(m.request.method) || m.origin !== probe.origin || both(x, probe, m),
    )
  const fresh = (x: BindingExchange, v: string): boolean =>
    ledger.every(o => responseShowsKey(view, o, v) === 'absent') ||
    firstSight(
      view,
      v,
      ledger.filter(y => surelyBefore(view, y, x)),
      probe.principal ?? '',
    ).kind === 'observer_owns_mint'
  const keyFree = (x: BindingExchange): boolean =>
    isSuccess(statusOf(view, x)) &&
    responseTextOf(view, x).kind === 'text' &&
    responseCarries(view, x, canary) === 'absent' &&
    responseShowsKey(view, x, node) === 'absent'
  const negative = (x: BindingExchange): boolean => {
    const v = swapOf(x)
    if (v === null || !surelyBefore(view, anchor, x) || !quiet(x) || !fresh(x, v)) return false
    if (!cleanRefusal(view, x) && !keyFree(x)) return false
    const mode = surelyBefore(view, x, probe) ? 'before_probe' : 'after_read_probe'
    return creditPlane(view, ledger, probe, x, { mode, sameOpControlPred: sameOpControl })
  }
  if (!ledger.some(negative)) return false
  const ctx: MintedIntLegCtx = {
    view,
    ledger,
    q: { probe, anchor, owner: c.owner, key: node },
    directSlot,
    sameOpControl,
  }
  return deniedReadPair(ctx, anchor) === null
}

/**
 * Leg 3's probe-independent canonical read of the minted key: the member address of the mint's own collection
 * (`POST /api/tasks` -> `GET /api/tasks/K`), the key the LAST path segment after exactly the mint's path segments, no
 * query, form or body slot. An owner-only sub-resource or management surface of the object (`/api/tasks/K/edit`,
 * `/api/tasks/edit/K`, `/admin/api/tasks/K`, `/api/tasks/K?view=settings`) only shows the prober cannot manage it,
 * never that it cannot read it, so it is no denied read (`null`). A root mint (`POST /`) has no member address.
 */
function mintMemberSlot(
  mint: BindingExchange,
  node: AttestedObjectId,
): (request: AddressRequest) => { readonly pathDepth: number | null } | null {
  const collection = requestPathSegments(mint.request.target)
  return request => {
    const segs = requestPathSegments(request.target)
    if (collection === null || collection.length === 0 || segs === null) return null
    if (segs.length !== collection.length + 1 || collection.some((g, i) => g !== segs[i]))
      return null
    return pathMemberSlot(request, node, collection.length)
  }
}

/**
 * `request` addresses `node` directly as its path segment at `depth` and carries no query, form or body slot (a
 * canonical member read), else `null`. The caller pins every other path segment.
 */
export function pathMemberSlot(
  request: AddressRequest,
  node: AttestedObjectId,
  depth: number,
): { readonly pathDepth: number } | null {
  if (addressSlotsOf(request)?.every(s => s.carrier.plane === 'path') !== true) return null
  const at = resolveScopedAddress(request, node, [])
  if (at.kind !== 'scoped' || at.shape !== 'direct' || at.target.plane !== 'path') return null
  return at.target.depth === depth ? { pathDepth: depth } : null
}

/** The probe's proven selection of the owner object `c.node` (see the module header). */
export function wireSelectorCustody(c: SelectorCustodyInput): SelectorCustody {
  const { probe, owner } = c
  if (probe.principal === null)
    return rejected(
      'victim_object_binding_missing',
      'a credential-free probe selects no owner object',
    )
  if (probe.principal === owner)
    return rejected('owner_is_probe_principal', 'the probe runs as the owner')
  const sel = selectionOf(probe.request, c.node)
  if ('kind' in sel) return sel
  // A selector names the node itself: a container reveal or a derived copy addresses another object.
  if (c.effect.kind === 'container_reveal' || c.effect.kind === 'derived_copy')
    return rejected(
      'probe_target_object_mismatch',
      `a ${c.effect.kind} effect selects another object`,
    )
  const anchor = provenanceAnchor(c)
  if ('kind' in anchor) return anchor
  const proof = identityProof(c, sel, anchor)
  if ('kind' in proof) return proof
  return {
    kind: 'bound',
    slot: sel.slot,
    role: sel.role,
    spelling: sel.spelling,
    provenance: c.provenance,
    differential: proof.differential,
  }
}
