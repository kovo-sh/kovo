/**
 * C106-W0 (M1, M5): who may see the bound object, decided on wire controls only (pure k2 support).
 *
 *   - `causalAnchor`: principal_b's own wire binds the canary to the node. A wire-created node anchors on its mint
 *     response (canary and minted id leaves of ONE JSON object) or on an owner read in the mint's `lineageAfter`
 *     chain: same owner, host-ordered, a recorded credential fingerprint that changes only right after a response
 *     that set a cookie. The chain's first read after the mint (flash slot 0) anchors only through that same-object
 *     JSON co-location, never through a page that merely shows the canary. A planted row anchors on the owner's read
 *     for every effect (DJ-DBOP S3): its mutating effects still clear canary custody, the share veto, the outsider
 *     control and the grant window below, exactly as a wire-created node's.
 *   - `canaryCustody`: before the probe, no other principal (anonymous included) was shown or typed the canary.
 *   - `ancestorScopedShareVeto`: a veto-only scan of the canary's JSON node and its ancestor chain (never sibling
 *     subtrees) through the caller's share-flag predicate; it can refute, never confirm.
 *   - `smallIntCanaryCustody` (DJ-WIRE-ANCHOR S2): a small integer id the owner's mint showed in >= 2 slots binds
 *     only through ONE-record `(id, canary)` co-location on the mint and on the effect's own exchange, first shown by
 *     that mint, never shown to an anonymous caller or to the prober's tenant.
 *   - `cleanGrantWindow` (no possibly-committed mutation by ANY principal between the last non-entitlement proof and
 *     the probe; unordered or straddling counts as inside; a prober-side redemption of a pre-window invitation grants
 *     just the same), `outsiderControl`, `sameOwnerReadPlane` and `wireControlRefutesShareVeto` live in
 *     `object-binding-controls.ts` (re-exported here).
 *
 * Pure and synchronous: no I/O, clocks, randomness, env, or module-level mutable state.
 */
import { parseWireJsonText } from '../../core/json/wire-json.ts'
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import type { AttestedObjectId } from '../../../shared/brands.ts'
import { isDecimalIntKey } from './carries-token.ts'
import { sameAttestedTenant } from './entity-handle.ts'
import type { TenantHandle } from './entity-handle.ts'
import { firstSight } from './first-sight.ts'
import type { PrincipalCustodyKey } from './first-sight.ts'
import { canaryAncestors, coLocatesInOneObject } from './object-binding-containment.ts'
import { ownerRecordHolds } from './object-binding-id-plane.ts'
import {
  perTenantCollision,
  resolveScopedAddress,
  responseShowsKey,
} from './object-binding-scope.ts'
import type { ScopedAddress } from './object-binding-scope.ts'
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
} from './object-binding-types.ts'

/** Caller-supplied share / public flag test over one scalar JSON entry (veto polarity only). */
export type ShareFlagPredicate = (key: string, value: string | number | boolean | null) => boolean

/** The mint's owner chain after it (excluding the mint), cut at the first order, fingerprint or cookie break. */
function lineageAfter(
  view: BindingView,
  ledger: readonly BindingExchange[],
  mint: BindingExchange,
): readonly BindingExchange[] {
  if (mint.credentialFingerprint === null) return []
  const chain: BindingExchange[] = []
  let prev = mint
  for (const cur of ledger) {
    if (cur === mint || cur.principal !== mint.principal || !surelyBefore(view, mint, cur)) continue
    if (!surelyBefore(view, prev, cur) || cur.credentialFingerprint === null) break
    if (cur.credentialFingerprint !== prev.credentialFingerprint && !setsCookie(view, prev)) break
    chain.push(cur)
    prev = cur
  }
  return chain
}

const setsCookie = (view: BindingView, x: BindingExchange): boolean => {
  const lines = view.wireHeaders(x.ref, 'response', 'set-cookie')
  return !('kind' in lines) && lines.length > 0
}

const isScalar = (v: unknown): v is string | number | boolean | null =>
  v === null || typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean'

/**
 * Veto: some object on the path to the canary (its node or an ancestor; never a sibling subtree) carries a scalar the
 * share-flag predicate flags. An unreadable or unwalkable JSON body vetoes; a non-JSON body has no tree to scope.
 */
export function ancestorScopedShareVeto(
  view: BindingView,
  x: BindingExchange,
  canary: string,
  isShareFlag: ShareFlagPredicate,
): boolean {
  const body = responseTextOf(view, x)
  if (body.kind === 'unreadable') return true
  if (body.kind === 'absent') return false
  const wire = parseWireJsonText(body.text)
  if (wire.kind === 'duplicate_key') return true
  if (wire.kind !== 'unique') return false
  const paths = canaryAncestors(wire.value, canary)
  if (paths === null) return true
  return paths.some(chain =>
    chain.some(obj => Object.entries(obj).some(([k, v]) => isScalar(v) && isShareFlag(k, v))),
  )
}

/** An owner read that anchors the canary on the node: read, 2xx, addresses it, shows the canary it did not send. */
function anchorsRead(
  view: BindingView,
  x: BindingExchange,
  key: AttestedObjectId,
  canary: string,
): boolean {
  const at = resolveScopedAddress(x.request, key, [])
  return (
    isReplaySafeReadMethod(x.request.method) &&
    isSuccess(statusOf(view, x)) &&
    at.kind === 'scoped' &&
    at.shape === 'direct' &&
    responseCarries(view, x, canary) === 'present' &&
    requestCarries(x.request, canary) === 'absent'
  )
}

export type AnchorOrigin =
  | { readonly kind: 'wire_created'; readonly mint: BindingExchange }
  | { readonly kind: 'db_planted_exclusive'; readonly ownerReadback: BindingExchange }

/** The principal_b exchange that binds the canary to the node before the probe (see the module header). */
export function causalAnchor(
  view: BindingView,
  ledger: readonly BindingExchange[],
  origin: AnchorOrigin,
  probe: BindingExchange,
  key: AttestedObjectId,
  canary: string,
): BindingExchange | BindingRejection {
  if (origin.kind === 'db_planted_exclusive') {
    // Effect-independent: the readback only anchors the row; every audience and effect leg still runs after it.
    const r = origin.ownerReadback
    return surelyBefore(view, r, probe) && anchorsRead(view, r, key, canary)
      ? r
      : rejected('victim_anchor_unverified', 'owner readback does not anchor the planted row')
  }
  const mint = origin.mint
  if (coLocatesInOneObject(view, mint, key, canary)) return mint
  const chain = lineageAfter(view, ledger, mint)
  const anchor = chain.find(
    (x, i) =>
      x.origin === mint.origin &&
      surelyBefore(view, x, probe) &&
      anchorsRead(view, x, key, canary) &&
      (i > 0 || coLocatesInOneObject(view, x, key, canary)),
  )
  return (
    anchor ??
    rejected('victim_anchor_unverified', 'no lineage-guarded owner read anchors the canary')
  )
}

/** Before the probe, no principal but the owner was shown or typed the canary (anonymous included). */
export function canaryCustody(
  view: BindingView,
  ledger: readonly BindingExchange[],
  probe: BindingExchange,
  owner: PrincipalCustodyKey,
  canary: string,
): BindingRejection | null {
  for (const x of ledger) {
    if (x.principal === owner || surelyBefore(view, probe, x)) continue
    if (x !== probe && requestCarries(x.request, canary) !== 'absent')
      return rejected('victim_anchor_public_or_shared', 'a non-owner request carried the canary')
    if (x !== probe && responseCarries(view, x, canary) !== 'absent')
      return rejected('victim_anchor_public_or_shared', 'a non-owner response showed the canary')
  }
  return null
}

/**
 * DJ-WIRE-ANCHOR S2: custody of a decimal-integer node id the owner's mint showed in >= 2 slots (`id: 4` beside
 * `category_id: 4`: first sight reads a `multi_slot` collision, which slot minted it unknowable). The id binds to the
 * node only when ALL hold:
 *   - the mint first showed it: first sight over every exchange surely before the mint is `unsighted` (nobody typed or
 *     was shown it earlier), with the mint appended it is a `multi_slot` collision AT the mint (so the mint's own
 *     request never supplied it), and no exchange is unordered with the mint;
 *   - the mint and the effect's own exchange each hold `(id, marker)` in ONE record (`coLocatesInOneObject`, or the
 *     addressed record hold `ownerRecordHolds`): a read / container reveal on the probe with the canary, a write on the
 *     owner's after read with its mutation canary, a delete on the owner's before read with the canary; a derived copy
 *     never binds through it;
 *   - it never went public: no credential-free exchange not surely after the probe was shown the id, or served (2xx)
 *     an address of it, and no non-owner was shown or typed the canary pre-probe (`canaryCustody`);
 *   - the prober's tenant was never served (2xx) the integer (`perTenantCollision`: its own same-integer object, the
 *     `observer_owns_mint` reading a multi-slot first sight hides).
 */
export function smallIntCanaryCustody(
  view: BindingView,
  ledger: readonly BindingExchange[],
  mint: BindingExchange,
  probe: BindingExchange,
  key: AttestedObjectId,
  canary: string,
  effect: EffectClaim,
): boolean {
  const owner = mint.principal
  const observer = probe.principal
  if (!isDecimalIntKey(key) || owner === null || observer === null || observer === owner)
    return false
  if (ledger.some(x => x !== mint && !surelyBefore(view, x, mint) && !surelyBefore(view, mint, x)))
    return false
  const before = ledger.filter(x => surelyBefore(view, x, mint))
  const atMint = firstSight(view, key, [...before, mint], observer)
  if (
    firstSight(view, key, before, observer).kind !== 'unsighted' ||
    atMint.kind !== 'value_collision' ||
    atMint.reason !== 'multi_slot'
  )
    return false
  const holds = (x: BindingExchange | null, marker: string): boolean =>
    x !== null &&
    (coLocatesInOneObject(view, x, key, marker) ||
      ownerRecordHolds(view, x, key, marker, null) === 'held')
  let effectHeld: boolean
  switch (effect.kind) {
    case 'read':
    case 'container_reveal':
      effectHeld = holds(probe, canary)
      break
    case 'write':
      effectHeld = holds(exchangeOf(ledger, effect.ownerAfter), effect.mutationCanary)
      break
    case 'delete':
      effectHeld = holds(exchangeOf(ledger, effect.ownerBefore), canary)
      break
    case 'derived_copy':
      effectHeld = false
      break
    default: {
      const unhandled: never = effect
      return unhandled
    }
  }
  if (!effectHeld || !coLocatesInOneObject(view, mint, key, canary)) return false
  const wentPublic = ledger.some(
    x =>
      x.principal === null &&
      x !== probe &&
      !surelyBefore(view, probe, x) &&
      (responseShowsKey(view, x, key) !== 'absent' ||
        (isSuccess(statusOf(view, x)) &&
          resolveScopedAddress(x.request, key, []).kind === 'scoped')),
  )
  return (
    !wentPublic &&
    canaryCustody(view, ledger, probe, owner, canary) === null &&
    perTenantCollision(view, ledger, probe, key) === null
  )
}

export { cleanGrantWindow, outsiderControl, sameOwnerReadPlane } from './object-binding-controls.ts'
export type { GrantWindow } from './object-binding-controls.ts'

/**
 * Scope anchors verified as the victim's and never served (2xx) to a non-owner of the prober's tenant pre-probe; a
 * `prober_scope` slot verifies only as the prober's own tenant, distinct from the victim's, and adds no parent mint.
 */
export interface AnchorCheck {
  readonly kind: 'verified'
  /** The owner's in-run mints of every parent-scope anchor (empty = no fresh victim-owned container: a flat route). */
  readonly parentMints: readonly BindingExchange[]
}

export function verifyScopeAnchors(
  view: BindingView,
  ledger: readonly BindingExchange[],
  probe: BindingExchange,
  owner: PrincipalCustodyKey,
  victimTenant: TenantHandle,
  address: ScopedAddress,
): AnchorCheck | BindingRejection {
  const prior = ledger.filter(x => surelyBefore(view, x, probe))
  const parentMints: BindingExchange[] = []
  for (const s of address.scopes) {
    if (s.claim.kind === 'prober_scope') {
      // The prober's own tenant: shown to it by construction, never a victim container (no parent mint).
      if (
        sameAttestedTenant(s.claim.tenant, probe.tenant) !== 'same' ||
        sameAttestedTenant(s.claim.tenant, victimTenant) !== 'distinct'
      )
        return rejected('victim_anchor_unverified', 'prober scope is not the prober’s own tenant')
      continue
    }
    const sighted = prior.some(
      x =>
        x.principal !== null &&
        x.principal !== owner &&
        sameAttestedTenant(x.tenant, probe.tenant) !== 'distinct' &&
        isSuccess(statusOf(view, x)) &&
        responseShowsKey(view, x, s.key) !== 'absent',
    )
    if (sighted)
      return rejected('shared_container_entitled', 'the prober tenant was shown a scope anchor')
    if (s.claim.kind === 'tenant_ref') {
      if (sameAttestedTenant(s.claim.tenant, victimTenant) !== 'same')
        return rejected('victim_anchor_unverified', 'tenant anchor is not the victim tenant')
      continue
    }
    const sight = firstSight(view, s.claim.value, prior, probe.principal ?? '')
    const mint = sight.kind === 'server_minted' ? exchangeOf(ledger, sight.at) : null
    if (sight.kind === 'server_minted' && sight.owner === owner && mint !== null) {
      parentMints.push(mint)
      continue
    }
    const shared =
      sight.kind === 'observer_owns_mint' ||
      sight.kind === 'public' ||
      sight.kind === 'value_collision'
    return shared
      ? rejected('shared_container_entitled', `parent scope first sighted as ${sight.kind}`)
      : rejected('victim_anchor_unverified', `parent scope first sighted as ${sight.kind}`)
  }
  return { kind: 'verified', parentMints }
}
