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
 * Minted-integer proofs (the R3-05 re-encoding of the retired small-int foreign-key leg), required when the key is a
 * per-role sequence value (`role_scoped`, every char a decimal digit):
 *   - (c) `unissuedIntRefusal`: the prober's same-operation write naming a never-issued integer in the same slot was
 *     refused (400 / 403 / 404 / 422), so the endpoint resolves the reference rather than storing any integer;
 *   - (d) `perTenantCollision`: no 2xx response to the prober's tenant ever shows the integer as a token (the prober's
 *     own object with the same per-tenant id), unreadable bodies counting as shown;
 *   - (e) `ownerMutationReadback`: the owner's post-probe read of the object carries the prober's unique mutation
 *     canary verbatim (also the `write_lands` proof of every write).
 *
 * Pure and synchronous: no I/O, clocks, randomness, env, or module-level mutable state.
 */
import { canonicalMethod, isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import type { AttestedExchangeRef, AttestedObjectId } from '../../../shared/brands.ts'
import { carriesCanaryBytes } from './canary-bytes.ts'
import { foldIdentityText, sameAttestedTenant } from './entity-handle.ts'
import type { TenantHandle } from './entity-handle.ts'
import { extractRequestAddressSurface, requestPathSegments } from './object-address.ts'
import { bindEvidence, type EvidenceBinding } from './evidence-binding.ts'
import { requestOperation } from './observed-operation.ts'
import { foldStatus } from './typed-outcome.ts'
import type { RequestAddressSurface } from './object-address.ts'
import type { AddressCarrier, AddressRequest, AddressSlot } from './object-address-planes.ts'
import {
  exchangeOf,
  isSuccess,
  rejected,
  requestCarries,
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
 * A claimed container of the target; verified (never trusted) by the audience module (`tenant_ref` / `parent_scope`:
 * a slot of the probe address) or by `object-binding-containment.ts` (`contained_in`: an owner-attested multi-hop
 * chain node -> hops[0] -> hops[1] -> ..., which occupies no address slot).
 */
export type ScopeAnchorClaim =
  | { readonly kind: 'tenant_ref'; readonly tenant: TenantHandle }
  | { readonly kind: 'parent_scope'; readonly value: string }
  | { readonly kind: 'contained_in'; readonly hops: readonly ContainmentHop[] }

/** The claims that occupy a slot of the probe address. */
export type SlottedAnchorClaim = Exclude<ScopeAnchorClaim, { readonly kind: 'contained_in' }>

const isSlotted = (a: ScopeAnchorClaim): a is SlottedAnchorClaim => a.kind !== 'contained_in'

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

/** Every char an ASCII decimal digit, no leading zero: a per-role sequence value, never run-unique by itself. */
function isDecimalIntKey(key: string): boolean {
  if (key.length === 0 || key[0] === '0') return false
  for (let i = 0; i < key.length; i++) {
    const c = key.charCodeAt(i)
    if (c < 48 || c > 57) return false
  }
  return true
}

const anchorKey = (a: SlottedAnchorClaim): string | null =>
  a.kind === 'tenant_ref'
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
  const others = surface.slots.filter(s => s.folded !== key)
  if (others.some(s => s.folded.includes(key)) || surface.incidental.some(t => t.includes(key)))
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

const isTokenChar = (code: number): boolean =>
  (code >= 48 && code <= 57) || (code >= 65 && code <= 90) || (code >= 97 && code <= 122)

/** `text` carries `token` bounded by non-alphanumerics on both sides. */
function carriesToken(text: string, token: string): boolean {
  for (let at = text.indexOf(token); at >= 0; at = text.indexOf(token, at + 1)) {
    const prev = at === 0 ? -1 : text.charCodeAt(at - 1)
    const next = at + token.length >= text.length ? -1 : text.charCodeAt(at + token.length)
    if ((prev < 0 || !isTokenChar(prev)) && (next < 0 || !isTokenChar(next))) return true
  }
  return false
}

/** Whether a response shows an object key: a token match for a decimal key, any encoded occurrence otherwise. */
export function responseShowsKey(view: BindingView, x: BindingExchange, key: string): Presence {
  const body = responseTextOf(view, x)
  if (body.kind !== 'text') return body.kind === 'absent' ? 'absent' : 'unreadable'
  const shown = isDecimalIntKey(key)
    ? carriesToken(body.text.toLowerCase(), key)
    : carriesCanaryBytes(body.text, key)
  return shown ? 'present' : 'absent'
}

/** (d): the prober's tenant never received a 2xx response showing the integer (its own same-id object). */
export function perTenantCollision(
  view: BindingView,
  ledger: readonly BindingExchange[],
  probe: BindingExchange,
  key: string,
): BindingRejection | null {
  for (const x of ledger) {
    if (x === probe || x.principal === null) continue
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

/**
 * (c): the prober's same-operation request naming a never-issued integer in the object's slot was refused. A body-
 * carried key keeps the raw target byte-identical; a path / query-carried key (OB-W1B: a read's `?id=2`) varies only
 * its own slot value, every other path / query slot equal.
 */
export function unissuedIntRefusal(
  view: BindingView,
  ledger: readonly BindingExchange[],
  probe: BindingExchange,
  key: string,
): BindingRejection | null {
  const probeSurface = extractRequestAddressSurface(probe.request)
  const shape = JSON.stringify(bodyCarriers(probeSurface))
  const hit =
    probeSurface.kind === 'decoded' ? probeSurface.slots.find(v => v.folded === key) : undefined
  const keySlot = hit === undefined ? null : JSON.stringify(hit.carrier)
  const bodyKey = hit !== undefined && isBodyPlane(hit.carrier)
  for (const x of ledger) {
    if (x === probe || x.principal !== probe.principal) continue
    if (x.credentialFingerprint === null || x.credentialFingerprint !== probe.credentialFingerprint)
      continue
    if (x.origin !== probe.origin || (bodyKey && x.request.target !== probe.request.target))
      continue
    if (canonicalMethod(x.request.method) !== canonicalMethod(probe.request.method)) continue
    if (bodyKey && operationContradicted(x, probe)) continue
    if (!isRefusal(statusOf(view, x))) continue
    const s = extractRequestAddressSurface(x.request)
    if (s.kind !== 'decoded' || keySlot === null || JSON.stringify(bodyCarriers(s)) !== shape)
      continue
    if (addressSlotsBut(s, keySlot) !== addressSlotsBut(probeSurface, keySlot)) continue
    if (s.slots.some(v => v.folded === key)) continue
    const swapped = s.slots.find(v => JSON.stringify(v.carrier) === keySlot)?.folded
    if (swapped === undefined || !isDecimalIntKey(swapped)) continue
    if (ledger.every(o => responseShowsKey(view, o, swapped) === 'absent')) return null
  }
  return rejected(
    'baseline_id_invalid',
    'no refused same-operation write naming an unissued integer',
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
