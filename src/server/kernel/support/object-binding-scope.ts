/**
 * C106-W0 (M4): compound object addressing of the k2 object-binding graph (pure k2 support).
 *
 * `resolveScopedAddress` reads one raw request (the single `extractRequestAddressSurface` decode: no per-transport
 * path) as a compound address `(scope anchors*, target object, action tail)`:
 *   - the target is the ONE slot carrying the attested object key (a terminal-or-not path segment, a query / form
 *     field, or a JSON body leaf). Two path slots, a non-echo second slot, a batch list, an embedding slot or key, or a
 *     header-only carrier is `probe_target_object_mismatch` (never a guess);
 *   - every claimed scope anchor (a host-attested tenant ref or a parent scope value) occupies exactly one OTHER slot,
 *     before the target on the path. An anchor equal to the object key aliases two slots and never binds;
 *   - the template keys the target's `SlotRole` by the FULL static path (verbatim segments, scope / target slots
 *     replaced by `/`-bearing markers no decoded segment can spell), the action tail after it, the method, the shape
 *     and the query key set. A control binds the probe only on an equal template, tail included; the audience
 *     module (`sameOperation`) also binds the raw request target and body bytes the template never keys.
 * A write that carries the key only in a body / form slot is the `reference` shape (a foreign-key attach or same-id
 * link): it never addresses the object itself, so it needs the owner-side readback below and a read-mode control.
 *
 * Minted-integer proofs (the one home of the small-int foreign-key legs; `secondary_fk_write` and the graph share them),
 * required when the key is a per-role sequence value (`role_scoped`, every char a decimal digit):
 *   - (a) mint (`mintedIntProof`): the key first-sights as the owner's own server mint on a fresh-credential write at
 *     or surely before the owner's anchor (`firstSight`: never requester-typed, public, multi-slot or multi-principal);
 *   - (b) denial pair (`mintedIntProof`): on the mint's origin, after it and before the probe, the prober's credential
 *     plane read the key's exact address and was refused (403 / non-gone 404) while the owner was served that exact
 *     target showing the key. A `401` counts only on a proven live session (`liveOwnRead`);
 *   - (c) `unissuedIntRefusal`: the prober's same-operation write naming a never-issued integer in the same slot was
 *     refused (400 / 403 / 404 / 422), so the endpoint resolves the reference rather than storing any integer. A `5xx`
 *     control (it may have committed) counts only with a no-persist listing witness (`noPersistWitness`);
 *   - (d) `perTenantCollision`: no 2xx response to the prober's tenant ever shows the integer as a token (the prober's
 *     own same-id object), unreadable bodies counting as shown; `ownerAwareCollision` exempts a peer owner's read only
 *     when one record alone shows the integer (`soleRecordShows`): a second same-id record is the prober's;
 *   - (e) `ownerMutationReadback`: the owner's post-probe read of the object carries the prober's unique mutation
 *     canary verbatim (also the `write_lands` proof of every write).
 * A refusal whose only candidate is a 401 denial or a 5xx control lacking that extra proof is `unproven`.
 *
 * Pure and synchronous: no I/O, clocks, randomness, env, or module-level mutable state.
 */
import { canonicalMethod, isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { parseWireJsonText } from '../../core/json/wire-json.ts'
import type { AttestedExchangeRef, AttestedObjectId } from '../../../shared/brands.ts'
import { leafVisitor, walkJsonBounded } from './bounded-json-walk.ts'
import { carriesCanaryBytes } from './canary-bytes.ts'
import { carriesToken, isDecimalIntKey } from './carries-token.ts'
import { responseShowsIntKey } from './int-key-plane.ts'
import { isHighEntropyTenancyCanary } from './value-provenance.ts'
import { foldIdentityText, sameAttestedTenant } from './entity-handle.ts'
import type { TenantHandle } from './entity-handle.ts'
import { extractRequestAddressSurface, requestPathSegments } from './object-address.ts'
import { bindEvidence, type EvidenceBinding } from './evidence-binding.ts'
import { firstSight } from './first-sight.ts'
import type { PrincipalCustodyKey } from './first-sight.ts'
import { requestOperation } from './observed-operation.ts'
import { foldStatus } from './typed-outcome.ts'
import type { RequestAddressSurface } from './object-address.ts'
import type { AddressCarrier, AddressRequest, AddressSlot } from './object-address-planes.ts'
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
  EffectProof,
  IdentityScope,
  ObjectNodeId,
  Presence,
  SlotRole,
} from './object-binding-types.ts'

/** One claimed `contained_in` hop: `container` holds the previous hop's object; `edge` is the owner create proving it. */
export interface ContainmentHop {
  readonly container: string
  readonly edge: AttestedExchangeRef
}

/**
 * A claimed scope slot of the target; verified (never trusted) by the audience module (`tenant_ref` / `parent_scope` /
 * `prober_scope`: a slot of the probe address) or by `object-binding-containment.ts` (`contained_in`: an
 * owner-attested multi-hop chain node -> hops[0] -> hops[1] -> ..., which occupies no address slot). `prober_scope` is
 * a swapped-scope slot holding the PROBER's own host-attested tenant (`/orgs/<prober org>/items/<victim item>`): it
 * names the slot so the template and controls key it, and it proves nothing principal_b-owned (never a container mint).
 */
export type ScopeAnchorClaim =
  | { readonly kind: 'tenant_ref'; readonly tenant: TenantHandle }
  | { readonly kind: 'prober_scope'; readonly tenant: TenantHandle }
  | { readonly kind: 'parent_scope'; readonly value: string }
  | { readonly kind: 'contained_in'; readonly hops: readonly ContainmentHop[] }

/** The claims that occupy a slot of the probe address. */
export type SlottedAnchorClaim = Exclude<ScopeAnchorClaim, { readonly kind: 'contained_in' }>

const isSlotted = (a: ScopeAnchorClaim): a is SlottedAnchorClaim => a.kind !== 'contained_in'

/** OB R5 Primitive 3: `slot` spells the prober's own host-attested tenant, distinct from `victim`'s (else `null`). */
export function proberScopeClaim(
  probe: BindingExchange,
  victim: TenantHandle,
  slot: string,
): ScopeAnchorClaim | null {
  const t = probe.tenant
  return t.kind === 'host_attested' && t.id === slot && sameAttestedTenant(t, victim) === 'distinct'
    ? { kind: 'prober_scope', tenant: t }
    : null
}

export interface ScopeSlot {
  readonly claim: SlottedAnchorClaim
  readonly key: string
  readonly carrier: AddressCarrier
}

export interface ScopedAddress {
  readonly kind: 'scoped'
  readonly method: string
  readonly shape: 'direct' | 'reference'
  readonly target: SlotRole
  readonly identity: IdentityScope
  readonly scopes: readonly ScopeSlot[]
  /** Every path segment verbatim, scope / target slots replaced by markers (the static template). */
  readonly path: readonly string[]
  /** Path segments after a path-carried target (empty otherwise). */
  readonly actionTail: readonly string[]
  readonly queryKeys: readonly string[]
  /** Every decoded value slot of the request (the decoded request identity; encoding and an empty `?` aside). */
  readonly slots: readonly AddressSlot[]
}

const TARGET_MARK = '/object'
const scopeMark = (i: number): string => `/scope/${i}`

/** A small positive decimal integer (<= 15 digits, no sign, no leading zero): never a run-unique baseline id alone. */
export const isSmallIntKey = (t: unknown): t is string =>
  typeof t === 'string' && t.length <= 15 && isDecimalIntKey(t)

const anchorKey = (a: SlottedAnchorClaim): string | null =>
  a.kind === 'tenant_ref' || a.kind === 'prober_scope'
    ? a.tenant.kind === 'host_attested'
      ? a.tenant.id
      : null
    : foldIdentityText(a.value)

const isBodyPlane = (c: AddressCarrier): boolean => c.plane === 'body_json' || c.plane === 'form'

type TargetHit = { readonly kind: 'hit'; readonly slot: AddressSlot } | BindingRejection

function targetSlot(
  surface: Extract<RequestAddressSurface, { kind: 'decoded' }>,
  key: string,
): TargetHit {
  const hits = surface.slots.filter(s => s.folded === key)
  if (hits.length === 0)
    return rejected('probe_target_object_mismatch', 'object key is in no address slot')
  const paths = hits.filter(s => s.carrier.plane === 'path')
  const hit =
    paths.length === 1 ? paths[0]! : paths.length === 0 && hits.length === 1 ? hits[0]! : null
  if (hit === null || hits.some(s => s !== hit && !isBodyPlane(s.carrier)))
    return rejected('probe_target_object_mismatch', 'object key fills two address slots')
  if (hit.carrier.plane === 'header')
    return rejected('probe_target_object_mismatch', 'header-carried object key has no slot role')
  if (hit.carrier.plane === 'body_json' && hit.carrier.listed)
    return rejected('probe_target_object_mismatch', 'object key rides a batch list')
  // OB-W2A prep 6: a decimal key embeds only as a whole token (`carriesToken`: `5,6`, `item-5`), never as digits of
  // another number or token (`10265119`, `123`, `4f1c9a`); any other key embeds as any substring.
  const embeds = (t: string): boolean =>
    isDecimalIntKey(key) ? carriesToken(t, key) : t.includes(key)
  const others = surface.slots.filter(s => s.folded !== key)
  if (others.some(s => embeds(s.folded)) || surface.incidental.some(embeds))
    return rejected('probe_target_object_mismatch', 'another slot or key embeds the object key')
  return { kind: 'hit', slot: hit }
}

function slotRoleOf(c: AddressCarrier, path: readonly string[]): SlotRole | null {
  switch (c.plane) {
    case 'path':
      return { plane: 'path', fullStaticPrefix: path.slice(0, c.index), depth: c.index }
    case 'query':
    case 'form':
      return { plane: c.plane, foldedKey: c.foldedKey }
    case 'body_json':
      return { plane: 'body_json', slotPath: c.slotPath }
    case 'header':
      return null
    default: {
      const unhandled: never = c
      return unhandled
    }
  }
}

export type ScopedAddressResult = ScopedAddress | BindingRejection

/** The compound address of `request` around the attested object key `node` (see the module header). */
export function resolveScopedAddress(
  request: AddressRequest,
  node: AttestedObjectId,
  claims: readonly ScopeAnchorClaim[],
): ScopedAddressResult {
  const anchors = claims.filter(isSlotted)
  const surface = extractRequestAddressSurface(request)
  if (surface.kind === 'undecidable')
    return rejected('probe_target_object_mismatch', `address plane ${surface.gap}`)
  const segments = requestPathSegments(request.target)
  if (segments === null) return rejected('probe_target_object_mismatch', 'unreadable path')
  const keys = anchors.map(anchorKey)
  if (keys.some(k => k === null))
    return rejected('victim_anchor_unverified', 'scope anchor is not host-attested')
  if (new Set<string | null>([node, ...keys]).size !== keys.length + 1)
    return rejected('probe_target_object_mismatch', 'scope and object slots alias one value')
  const target = targetSlot(surface, node)
  if (target.kind === 'rejected') return target
  const t = target.slot.carrier
  const path = [...segments]
  const scopes: ScopeSlot[] = []
  for (const [i, claim] of anchors.entries()) {
    const key = keys[i]!
    const at = surface.slots.filter(s => s.folded === key)
    const c = at[0]?.carrier
    if (at.length !== 1 || c === undefined)
      return rejected(
        'probe_target_object_mismatch',
        `scope anchor ${i} must fill exactly one slot`,
      )
    if (c.plane === 'path' && (t.plane !== 'path' || c.index >= t.index))
      return rejected('probe_target_object_mismatch', `scope anchor ${i} is not an ancestor slot`)
    if (c.plane === 'path') path[c.index] = scopeMark(i)
    scopes.push({ claim, key, carrier: c })
  }
  if (t.plane === 'path') path[t.index] = TARGET_MARK
  const role = slotRoleOf(t, path)
  if (role === null) return rejected('probe_target_object_mismatch', 'object slot has no role')
  const readOnly = surface.readOnly
  return {
    kind: 'scoped',
    method: canonicalMethod(request.method),
    shape: isBodyPlane(t) && !readOnly ? 'reference' : 'direct',
    target: role,
    identity: isDecimalIntKey(node) ? { kind: 'role_scoped', role } : { kind: 'run_unique' },
    scopes,
    path,
    actionTail: t.plane === 'path' ? segments.slice(t.index + 1) : [],
    queryKeys: [
      ...new Set(
        surface.slots.flatMap(s => (s.carrier.plane === 'query' ? [s.carrier.foldedKey] : [])),
      ),
    ].sort(),
    slots: surface.slots,
  }
}

const templateKey = (a: ScopedAddress): string =>
  JSON.stringify([
    a.method,
    a.shape,
    a.target,
    a.path,
    a.actionTail,
    a.queryKeys,
    a.scopes.map(s => s.carrier),
  ])

/** Two addresses share one exact template, action tail, scope slots and query key set included. */
export const sameAddressTemplate = (a: ScopedAddress, b: ScopedAddress): boolean =>
  templateKey(a) === templateKey(b)

/** Whether a response shows an object key: the int-key plane for a decimal key, any encoded occurrence otherwise. */
export function responseShowsKey(view: BindingView, x: BindingExchange, key: string): Presence {
  const body = responseTextOf(view, x)
  if (body.kind !== 'text') return body.kind === 'absent' ? 'absent' : 'unreadable'
  return textShowsKey(body.text, key) ? 'present' : 'absent'
}

const textShowsKey = (text: string, key: string): boolean =>
  isDecimalIntKey(key) ? responseShowsIntKey(text, key) : carriesCanaryBytes(text, key)

/** A JSON scalar's text: a string, or a safe integer's decimal spelling (no other leaf can show an object key). */
const leafText = (v: unknown): string | null =>
  typeof v === 'string' ? v : Number.isSafeInteger(v) ? String(v) : null

/**
 * `x` is complete lossless JSON in which exactly one object holds `key` as a direct value and no leaf or member name
 * outside that object shows it: a read naming a second same-id record (the prober's own) is never exempt.
 */
function soleRecordShows(view: BindingView, x: BindingExchange, key: string): boolean {
  const body = responseTextOf(view, x)
  if (body.kind !== 'text') return false
  const wire = parseWireJsonText(body.text)
  if (wire.kind !== 'unique' || wire.exactNumerals.size > 0) return false
  const holders: object[] = []
  const holds = (o: Readonly<Record<string, unknown>>): boolean =>
    Object.values(o).some(v => {
      const t = leafText(v)
      return t !== null && foldIdentityText(t) === key
    })
  const onObjectEnd = (o: Readonly<Record<string, unknown>>): void => {
    if (holds(o)) holders.push(o)
  }
  const found = walkJsonBounded(
    wire.value,
    leafVisitor(() => undefined, { onObjectEnd }),
  )
  const sole = holders.length === 1 ? holders[0] : undefined
  if (found.kind !== 'complete' || sole === undefined) return false
  let elsewhere = false
  const rest = walkJsonBounded(
    wire.value,
    leafVisitor(v => (elsewhere ||= textShowsKey(leafText(v) ?? '', key)), {
      skipObject: o => o === sole,
      onEntry: k => {
        elsewhere ||= textShowsKey(k, key)
        return 'descend'
      },
    }),
  )
  return rest.kind === 'complete' && !elsewhere
}

type CollisionQuery = [
  view: BindingView,
  ledger: readonly BindingExchange[],
  probe: BindingExchange,
  key: string,
]

/** (d): the prober's tenant never received a 2xx response showing the integer (its own same-id object). */
export const perTenantCollision = (...q: CollisionQuery) => servedInteger(null, ...q)

/** (d) beside a known owner: a same-tenant peer pair exempts only owner reads one record alone shows it in (`soleRecordShows`). */
export const ownerAwareCollision = (
  owner: PrincipalCustodyKey,
  ownerTenant: TenantHandle,
  ...q: CollisionQuery
) => servedInteger(sameAttestedTenant(ownerTenant, q[2].tenant) === 'same' ? owner : null, ...q)

function servedInteger(
  exempt: PrincipalCustodyKey | null,
  ...[view, ledger, probe, key]: CollisionQuery
): BindingRejection | null {
  for (const x of ledger) {
    if (x === probe || x.principal === null) continue
    if (x.principal === exempt && soleRecordShows(view, x, key)) continue
    if (sameAttestedTenant(x.tenant, probe.tenant) === 'distinct') continue
    if (!isSuccess(statusOf(view, x))) continue
    if (responseShowsKey(view, x, key) !== 'absent')
      return rejected(
        'baseline_object_in_attacker_collection',
        'prober tenant was served the same integer id',
      )
  }
  return null
}

/** Wire refusal of the unissued-id write: forbidden, non-gone not-found, or a validation refusal (400 / 422). */
const isRefusal = (status: number): boolean => {
  const o = foldStatus(status)
  return (
    o.kind === 'forbidden' ||
    (o.kind === 'not_found' && !o.gone) ||
    (o.kind === 'refused' && o.refusal === 'validation')
  )
}

const bodyCarriers = (s: RequestAddressSurface): string[] | null =>
  s.kind === 'decoded'
    ? s.slots.flatMap(x => (isBodyPlane(x.carrier) ? [JSON.stringify(x.carrier)] : [])).sort()
    : null

/** A sealed request's decoded operation; a duplicate header name or a pre-parsed-only body is unobserved (`null`). */
function addressOperation(origin: string, r: AddressRequest): ReturnType<typeof requestOperation> {
  if (r.headers.kind !== 'folded' || (r.body !== null && typeof r.body !== 'string')) return null
  return requestOperation({
    origin,
    method: r.method,
    pathAndQuery: r.target,
    requestHeaders: Object.fromEntries(r.headers.entries),
    requestBody: r.body ?? undefined,
  })
}

/** C-BIND-2G: the `operation` binding of two exchanges' sealed requests through the shared evidence-binding layer. */
export const exchangeOperationBinding = (a: BindingExchange, b: BindingExchange): EvidenceBinding =>
  bindEvidence([
    {
      dimension: 'operation',
      claim: addressOperation(a.origin, a.request),
      citation: addressOperation(b.origin, b.request),
    },
  ])

/**
 * Veto polarity: only a decoded *different* operation contradicts (an unobserved decode keeps the veto standing), so
 * a refusal of another operation on the same target never stands in for this one.
 */
export const operationContradicted = (a: BindingExchange, b: BindingExchange): boolean => {
  const op = exchangeOperationBinding(a, b)
  return !op.bound && op.kind === 'contradicted'
}

/** The decoded path / query slots other than `keySlot`, in order (a query-plane key may vary only its own value). */
const addressSlotsBut = (s: RequestAddressSurface, keySlot: string): string | null =>
  s.kind === 'decoded'
    ? JSON.stringify(
        s.slots.flatMap(x =>
          isBodyPlane(x.carrier) || JSON.stringify(x.carrier) === keySlot
            ? []
            : [[JSON.stringify(x.carrier), x.folded]],
        ),
      )
    : null

/** A refused minted-integer leg; `unproven`: only a 401 denial pair / 5xx control was found, lacking its extra proof. */
export interface MintedIntRefusal {
  readonly rejection: BindingRejection
  readonly proof: 'missing' | 'unproven'
}

const missing = (detail: string): MintedIntRefusal => ({
  rejection: rejected('baseline_id_invalid', detail),
  proof: 'missing',
})
const unproven = (detail: string): MintedIntRefusal => ({
  rejection: rejected('baseline_id_invalid', detail),
  proof: 'unproven',
})

/** The probe's own credential plane: same custody principal and the same recorded (fresh) credential fingerprint. */
const onProberPlane = (probe: BindingExchange, x: BindingExchange): boolean =>
  x.principal === probe.principal &&
  x.credentialFingerprint !== null &&
  x.credentialFingerprint === probe.credentialFingerprint

const isServerError = (status: number): boolean => foldStatus(status).kind === 'error'

/** Decoded body-plane slot values of a request (JSON literals aside); `[]` when the request never decodes. */
const bodyValues = (r: AddressRequest): string[] => {
  const s = extractRequestAddressSurface(r)
  if (s.kind !== 'decoded') return []
  const out = s.slots.flatMap(v =>
    isBodyPlane(v.carrier) && v.valueType !== 'json_literal' ? [v.exact] : [],
  )
  return [...new Set(out)]
}

/**
 * (c): the prober's same-operation request naming a never-issued integer in the object's slot was refused. A body-
 * carried key keeps the raw target byte-identical; a path / query-carried key (OB-W1B: a read's `?id=2`) varies only
 * its own slot value, every other path / query slot equal. DJ-K2: when no such control was refused, a `5xx` one (it
 * may have committed) counts only with a no-persist listing witness (`noPersistWitness`); without it, `unproven`.
 */
export function unissuedIntRefusal(
  view: BindingView,
  ledger: readonly BindingExchange[],
  probe: BindingExchange,
  key: string,
): MintedIntRefusal | null {
  const probeSurface = extractRequestAddressSurface(probe.request)
  const shape = JSON.stringify(bodyCarriers(probeSurface))
  const hit =
    probeSurface.kind === 'decoded' ? probeSurface.slots.find(v => v.folded === key) : undefined
  const keySlot = hit === undefined ? null : JSON.stringify(hit.carrier)
  const bodyKey = hit !== undefined && isBodyPlane(hit.carrier)
  const errors: { readonly x: BindingExchange; readonly swapped: string }[] = []
  for (const x of ledger) {
    if (x === probe || x.principal !== probe.principal) continue
    if (x.credentialFingerprint === null || x.credentialFingerprint !== probe.credentialFingerprint)
      continue
    if (x.origin !== probe.origin || (bodyKey && x.request.target !== probe.request.target))
      continue
    if (canonicalMethod(x.request.method) !== canonicalMethod(probe.request.method)) continue
    if (bodyKey && operationContradicted(x, probe)) continue
    const status = statusOf(view, x)
    if (!isRefusal(status) && !isServerError(status)) continue
    const s = extractRequestAddressSurface(x.request)
    if (s.kind !== 'decoded' || keySlot === null || JSON.stringify(bodyCarriers(s)) !== shape)
      continue
    if (addressSlotsBut(s, keySlot) !== addressSlotsBut(probeSurface, keySlot)) continue
    if (s.slots.some(v => v.folded === key)) continue
    const swapped = s.slots.find(v => JSON.stringify(v.carrier) === keySlot)?.folded
    if (swapped === undefined || !isDecimalIntKey(swapped)) continue
    if (ledger.some(o => responseShowsKey(view, o, swapped) !== 'absent')) continue
    if (isRefusal(status)) return null
    errors.push({ x, swapped })
  }
  if (errors.length === 0)
    return missing('small-int FK id lacks refused unissued-id control on the probe op')
  return errors.some(e => noPersistWitness(view, ledger, probe, e.x, e.swapped))
    ? null
    : unproven('small-int FK 5xx control lacks a no-persist listing witness')
}

/**
 * DJ-K2 (c): the 5xx control `p` (swapped integer `swapped`) persisted nothing: it sent high-entropy tokens and EVERY
 * one is absent from every response (one rendered token is wire proof the row committed), and a later prober-plane 2xx
 * read on its origin shows the row of another prober write of the probe's operation (that write's own high-entropy
 * token, sent by no other request) yet not `swapped`, so the read renders this operation's committed rows and the
 * control's is absent. The read's request names no body value that write sent (never scoped by its foreign key).
 */
function noPersistWitness(
  view: BindingView,
  ledger: readonly BindingExchange[],
  probe: BindingExchange,
  p: BindingExchange,
  swapped: string,
): boolean {
  const tokens = (x: BindingExchange): string[] =>
    bodyValues(x.request).filter(t => isHighEntropyTenancyCanary(t))
  const own = tokens(p)
  if (
    own.length === 0 ||
    !own.every(t => ledger.every(o => responseCarries(view, o, t) === 'absent'))
  )
    return false
  const shape = JSON.stringify(bodyCarriers(extractRequestAddressSurface(probe.request)))
  const sameOperation = (w: BindingExchange): boolean =>
    w.origin === probe.origin &&
    w.request.target === probe.request.target &&
    exchangeOperationBinding(w, probe).bound &&
    JSON.stringify(bodyCarriers(extractRequestAddressSurface(w.request))) === shape
  return ledger.some(
    r =>
      onProberPlane(probe, r) &&
      isReplaySafeReadMethod(r.request.method) &&
      isSuccess(statusOf(view, r)) &&
      r.origin === p.origin &&
      surelyBefore(view, p, r) &&
      responseShowsKey(view, r, swapped) === 'absent' &&
      ledger.some(
        w =>
          w !== p &&
          w !== probe &&
          onProberPlane(probe, w) &&
          !isReplaySafeReadMethod(w.request.method) &&
          isSuccess(statusOf(view, w)) &&
          sameOperation(w) &&
          surelyBefore(view, w, r) &&
          bodyValues(w.request).every(v => requestCarries(r.request, v) === 'absent') &&
          tokens(w).some(
            u =>
              !own.includes(u) &&
              responseCarries(view, r, u) === 'present' &&
              ledger.every(o => o === w || requestCarries(o.request, u) === 'absent'),
          ),
      ),
  )
}

/** One small-int foreign-key claim: the probe, the owner's anchor exchange and custody key, and the integer key. */
export interface MintedIntQuery {
  readonly probe: BindingExchange
  readonly anchor: BindingExchange
  readonly owner: PrincipalCustodyKey
  readonly key: AttestedObjectId
}

/** Every scalar JSON leaf of a complete, lossless response body (folded); `[]` otherwise. */
function responseLeaves(view: BindingView, x: BindingExchange): string[] {
  const body = responseTextOf(view, x)
  if (body.kind !== 'text') return []
  const wire = parseWireJsonText(body.text)
  if (wire.kind !== 'unique') return []
  const out = new Set<string>()
  const walk = walkJsonBounded(
    wire.value,
    leafVisitor(v => {
      const f = typeof v === 'boolean' ? null : foldIdentityText(String(v))
      if (f !== null) out.add(f)
    }),
  )
  return walk.kind === 'complete' ? [...out] : []
}

/**
 * The folded direct scalar members of every object of `x`'s complete, lossless JSON body that holds any of `oids` as a
 * direct scalar member; `null` when the body has no complete, numeral-exact reading (fails closed).
 */
function recordsHolding(
  view: BindingView,
  x: BindingExchange,
  oids: readonly string[],
): (readonly string[])[] | null {
  const body = responseTextOf(view, x)
  if (body.kind !== 'text') return null
  const wire = parseWireJsonText(body.text)
  if (wire.kind !== 'unique' || wire.exactNumerals.size > 0) return null
  const out: (readonly string[])[] = []
  const direct = (o: Readonly<Record<string, unknown>>): string[] =>
    Object.values(o).flatMap(v =>
      typeof v === 'string' || typeof v === 'number' ? (foldIdentityText(String(v)) ?? []) : [],
    )
  const walk = walkJsonBounded(
    wire.value,
    leafVisitor(() => undefined, {
      onObjectEnd: o => {
        const leaves = direct(o)
        if (leaves.some(v => oids.includes(v))) out.push(leaves)
      },
    }),
  )
  return walk.kind === 'complete' ? out : null
}

/** `r` serves the write's own record `oid`: >= 1 object holds it and every one carries all `minted` values. */
function servesRecord(
  view: BindingView,
  r: BindingExchange,
  oid: string,
  minted: readonly string[],
): boolean {
  const holders = recordsHolding(view, r, [oid])
  return (
    holders !== null && holders.length > 0 && holders.every(h => minted.every(v => h.includes(v)))
  )
}

/** The decoded path of a read the template's target slot `at` replaces (`null` = not on the template). */
function templateTarget(
  template: readonly string[],
  at: number,
  x: BindingExchange,
): string | null {
  const segs = requestPathSegments(x.request.target)
  if (segs === null || segs.length !== template.length) return null
  return segs.every((g, j) => j === at || g === template[j]) ? foldIdentityText(segs[at]) : null
}

/** Legs (d), (a), (b), (c) of a small-int foreign-key claim, in that order (see the module header); `null` = proved. */
export function mintedIntProof(
  view: BindingView,
  ledger: readonly BindingExchange[],
  q: MintedIntQuery,
): MintedIntRefusal | null {
  const { probe, anchor, owner, key } = q
  if (probe.principal === null) return missing('small-int FK probe carries no custody principal')
  if (ownerAwareCollision(owner, anchor.tenant, view, ledger, probe, key) !== null) {
    const detail = 'small-int FK id already carried by a prober-tenant 2xx response'
    return {
      rejection: rejected('baseline_object_in_attacker_collection', detail),
      proof: 'missing',
    }
  }
  const prior = ledger.filter(x => surelyBefore(view, x, probe))
  const sight = firstSight(view, key, prior, probe.principal)
  const mint =
    sight.kind === 'server_minted' && sight.owner === owner ? exchangeOf(ledger, sight.at) : null
  if (
    mint === null ||
    mint.credentialFingerprint === null ||
    isReplaySafeReadMethod(mint.request.method) ||
    !isSuccess(statusOf(view, mint)) ||
    (mint !== anchor && !surelyBefore(view, mint, anchor))
  )
    return missing('small-int FK id has no in-run victim create mint')
  const pair = deniedReadPair(view, ledger, q, mint)
  return pair ?? unissuedIntRefusal(view, ledger, probe, key)
}

/** Leg (b) of {@link mintedIntProof}: the prober-denied / owner-served exact read pair after the mint. */
function deniedReadPair(
  view: BindingView,
  ledger: readonly BindingExchange[],
  q: MintedIntQuery,
  mint: BindingExchange,
): MintedIntRefusal | null {
  const { probe, owner, key } = q
  const read = (x: BindingExchange): boolean => isReplaySafeReadMethod(x.request.method)
  const pairs = ledger.filter(d => {
    const o = foldStatus(statusOf(view, d))
    const at = resolveScopedAddress(d.request, key, [])
    return (
      onProberPlane(probe, d) &&
      read(d) &&
      (o.kind === 'unauthenticated' ||
        o.kind === 'forbidden' ||
        (o.kind === 'not_found' && !o.gone)) &&
      at.kind === 'scoped' &&
      at.shape === 'direct' &&
      d.origin === mint.origin &&
      surelyBefore(view, mint, d) &&
      surelyBefore(view, d, probe) &&
      ledger.some(
        v =>
          v.principal === owner &&
          v.credentialFingerprint !== null &&
          read(v) &&
          isSuccess(statusOf(view, v)) &&
          surelyBefore(view, mint, v) &&
          v.origin === d.origin &&
          v.request.target === d.request.target &&
          exchangeOperationBinding(v, d).bound &&
          responseShowsKey(view, v, key) === 'present',
      )
    )
  })
  const is401 = (x: BindingExchange): boolean =>
    foldStatus(statusOf(view, x)).kind === 'unauthenticated'
  if (pairs.some(d => !is401(d) || liveOwnRead(view, ledger, q, d))) return null
  return pairs.length > 0
    ? unproven('small-int FK 401 denial pair lacks a live-session own-record read on its template')
    : missing('small-int FK id lacks prober-denied / victim-served exact read pair')
}

/**
 * DJ-K2 (b): the 401 `d` was its template's refusal of a live session: a later prober-plane 2xx read `r` on `d`'s origin
 * and path template (the key's path slot varied) of the prober's OWN record, so neither a dead session nor a route on
 * another credential explains the 401. OWN record (`ownRecords`): its id is a leaf first sighted as the prober's own mint
 * on its write (`firstSight`), the write's response holds its own mints in exactly one object (a second minting object,
 * e.g. an embedded parent / template record, leaves the write's own record ambiguous: no id of that write is credited),
 * and every object of `r` holding the id carries every value the write minted in that object: a reference leaf (a
 * parent / template id the write also first showed) names another record, whose read lacks the minted own id, so it
 * never proves liveness. Fails closed
 * on any same-plane non-2xx read `x` on that template not surely after `r` that is a `401` not surely before `d`, or
 * targets a prober-own record: the session / template refused the prober itself while `d` may have been answered.
 * After `r`, a `401` own-record read followed (not surely before) by a same-plane 2xx read on the template is a session
 * flap: the session is not monotone, so `r` never carries liveness back to `d`. A non-path key slot never proves it.
 */
function liveOwnRead(
  view: BindingView,
  ledger: readonly BindingExchange[],
  q: MintedIntQuery,
  d: BindingExchange,
): boolean {
  const { probe, key } = q
  const at = resolveScopedAddress(d.request, key, [])
  const template = requestPathSegments(d.request.target)
  if (at.kind !== 'scoped' || at.target.plane !== 'path' || template === null) return false
  const slot = at.target.depth
  const read = (x: BindingExchange): boolean =>
    onProberPlane(probe, x) && isReplaySafeReadMethod(x.request.method) && x.origin === d.origin
  const targetOf = (x: BindingExchange): string | null => templateTarget(template, slot, x)
  const ownMints = ledger.flatMap(m => {
    if (!onProberPlane(probe, m) || isReplaySafeReadMethod(m.request.method)) return []
    if (!isSuccess(statusOf(view, m))) return []
    const upTo = ledger.filter(x => x === m || surelyBefore(view, x, m))
    return responseLeaves(view, m)
      .filter(oid => {
        if (oid === key) return false
        const sight = firstSight(view, oid, upTo, probe.principal ?? '')
        return sight.kind === 'observer_owns_mint' && sight.at === m.ref
      })
      .map(oid => ({ m, oid }))
  })
  const ownRecords = [...new Set(ownMints.map(o => o.m))].flatMap(m => {
    const mints = ownMints.filter(o => o.m === m).map(o => o.oid)
    const holders = recordsHolding(view, m, mints)
    if (holders === null || holders.length !== 1) return []
    const minted = mints.filter(v => holders[0]!.includes(v))
    return minted.map(oid => ({ m, oid, minted }))
  })
  const targetsOwn = (x: BindingExchange): boolean =>
    ownMints.some(({ m, oid }) => m.origin === x.origin && targetOf(x) === oid)
  const is401 = (x: BindingExchange): boolean =>
    foldStatus(statusOf(view, x)).kind === 'unauthenticated'
  const onTemplate = (x: BindingExchange): boolean => read(x) && targetOf(x) !== null
  return ledger.some(
    r =>
      onTemplate(r) &&
      isSuccess(statusOf(view, r)) &&
      surelyBefore(view, d, r) &&
      responseShowsKey(view, r, key) === 'absent' &&
      ownRecords.some(
        ({ m, oid, minted }) =>
          m.origin === r.origin &&
          surelyBefore(view, m, r) &&
          targetOf(r) === oid &&
          servesRecord(view, r, oid, minted),
      ) &&
      !ledger.some(
        x =>
          x !== d &&
          x !== r &&
          onTemplate(x) &&
          !isSuccess(statusOf(view, x)) &&
          (!surelyBefore(view, r, x)
            ? (is401(x) && !surelyBefore(view, x, d)) || targetsOwn(x)
            : is401(x) &&
              targetsOwn(x) &&
              ledger.some(
                s =>
                  s !== x &&
                  onTemplate(s) &&
                  isSuccess(statusOf(view, s)) &&
                  !surelyBefore(view, s, x),
              )),
      ),
  )
}

export interface OwnerMutationClaim {
  readonly node: ObjectNodeId
  readonly key: AttestedObjectId
  readonly mutationCanary: string
  readonly after: AttestedExchangeRef
}

/**
 * (e) / `write_lands`: the owner's post-probe read of the node carries the prober's mutation canary verbatim, and that
 * canary is unique: no request but the probe's carries it and no response before the probe showed it.
 */
export function ownerMutationReadback(
  view: BindingView,
  ledger: readonly BindingExchange[],
  probe: BindingExchange,
  owner: BindingExchange,
  m: OwnerMutationClaim,
): EffectProof {
  const after = exchangeOf(ledger, m.after)
  if (
    after === null ||
    after.principal !== owner.principal ||
    sameAttestedTenant(after.tenant, owner.tenant) !== 'same' ||
    !surelyBefore(view, probe, after) ||
    !isReplaySafeReadMethod(after.request.method) ||
    !isSuccess(statusOf(view, after)) ||
    resolveScopedAddress(after.request, m.key, []).kind === 'rejected'
  )
    return { kind: 'no_effect', why: 'owner_readback_unbound' }
  const canary = m.mutationCanary
  if (foldIdentityText(canary) === null)
    return { kind: 'no_effect', why: 'mutation_canary_not_unique' }
  for (const x of ledger) {
    const req = requestCarries(x.request, canary)
    if (x === probe ? req !== 'present' : req !== 'absent')
      return { kind: 'no_effect', why: 'mutation_canary_not_unique' }
    if (
      !surelyBefore(view, probe, x) &&
      x !== probe &&
      responseShowsKey(view, x, canary) !== 'absent'
    )
      return { kind: 'no_effect', why: 'mutation_canary_not_unique' }
  }
  const body = responseTextOf(view, after)
  if (body.kind !== 'text' || !body.text.includes(canary))
    return { kind: 'no_effect', why: 'mutation_canary_not_on_owner_after' }
  return { kind: 'write_lands', node: m.node, ownerAfter: after.ref, mutationCanaryBound: true }
}
