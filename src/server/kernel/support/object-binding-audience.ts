/**
 * C106-W0 (M1, M5): who may see the bound object, decided on wire controls only (pure k2 support).
 *
 *   - `causalAnchor`: the victim's own wire binds the canary to the node. A wire-created node anchors on its mint
 *     response (canary and minted id leaves of ONE JSON object) or on an owner read in the mint's `lineageAfter`
 *     chain: same owner, host-ordered, a recorded credential fingerprint that changes only right after a response
 *     that set a cookie. The chain's first read after the mint (flash slot 0) anchors only through that same-object
 *     JSON co-location, never through a page that merely shows the canary. A planted row anchors on the owner's read.
 *   - `canaryCustody`: before the probe, no other principal (anonymous included) was shown or typed the canary.
 *   - `ancestorScopedShareVeto`: a veto-only scan of the canary's JSON node and its ancestor chain (never sibling
 *     subtrees) through the caller's share-flag predicate; it can refute, never confirm.
 *   - `cleanGrantWindow`: no possibly-committed mutation by ANY principal between the last non-entitlement proof and
 *     the probe (unordered or straddling counts as inside). A grant need not be victim-side or name the node: the
 *     prober redeeming a pre-window invitation token in its own tenant grants access just the same.
 *   - `outsiderControl` / `sameOwnerReadPlane`: the mandatory wire control and the owner read plane live in
 *     `object-binding-controls.ts` (re-exported here).
 *
 * Pure and synchronous: no I/O, clocks, randomness, env, or module-level mutable state.
 */
import { parseWireJsonText } from '../../core/json/wire-json.ts'
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import type { AttestedObjectId } from '../../../shared/brands.ts'
import { KERNEL_JSON_WALK_MAX_DEPTH, KERNEL_JSON_WALK_MAX_NODES } from './bounded-json-walk.ts'
import { carriesCanaryBytes } from './canary-bytes.ts'
import { foldIdentityText, sameAttestedTenant } from './entity-handle.ts'
import type { TenantHandle } from './entity-handle.ts'
import { firstSight } from './first-sight.ts'
import type { PrincipalCustodyKey } from './first-sight.ts'
import { resolveScopedAddress, responseShowsKey } from './object-binding-scope.ts'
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
import type { BindingExchange, BindingRejection, BindingView } from './object-binding-types.ts'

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

type Json = unknown

/** The JSON objects on the path from the root to every scalar carrying the canary, or `null` past the walk ceilings. */
function canaryAncestors(root: Json, canary: string): readonly (readonly object[])[] | null {
  const out: (readonly object[])[] = []
  const stack: Array<readonly [Json, readonly object[]]> = [[root, []]]
  let nodes = 0
  while (stack.length > 0) {
    const [value, chain] = stack.pop()!
    if ((nodes += 1) > KERNEL_JSON_WALK_MAX_NODES || chain.length > KERNEL_JSON_WALK_MAX_DEPTH)
      return null
    if (Array.isArray(value)) {
      for (const item of value) stack.push([item, chain])
    } else if (value !== null && typeof value === 'object') {
      for (const v of Object.values(value)) stack.push([v, [...chain, value]])
    } else if (typeof value === 'string' && carriesCanaryBytes(value, canary)) {
      out.push(chain)
    }
  }
  return out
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

/**
 * Same JSON object holds a scalar equal (folded) to `key` and a scalar carrying the canary. A numeral the double cannot
 * carry (`12345678901234567891` reads `12345678901234567000`, `1.0` reads `1`) would bind a wire-distinct id, so such a
 * document co-locates nothing (fail closed, as `object-binding-graph.ts` / `object-binding-id-plane.ts` read it); with
 * none, every number's `String` reading is its exact wire numeral.
 */
function coLocatesInOneObject(
  view: BindingView,
  x: BindingExchange,
  key: string,
  canary: string,
): boolean {
  const body = responseTextOf(view, x)
  if (body.kind !== 'text') return false
  const wire = parseWireJsonText(body.text)
  if (wire.kind !== 'unique' || wire.exactNumerals.size > 0) return false
  const paths = canaryAncestors(wire.value, canary)
  if (paths === null) return false
  return paths.some(chain => {
    const node = chain.at(-1)
    return (
      node !== undefined &&
      Object.values(node).some(
        v => isScalar(v) && v !== null && foldIdentityText(String(v)) === key,
      )
    )
  })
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

/** The victim exchange that binds the canary to the node before the probe (see the module header). */
export function causalAnchor(
  view: BindingView,
  ledger: readonly BindingExchange[],
  origin: AnchorOrigin,
  probe: BindingExchange,
  key: AttestedObjectId,
  canary: string,
): BindingExchange | BindingRejection {
  if (origin.kind === 'db_planted_exclusive') {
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

export interface GrantWindow {
  /**
   * Where non-entitlement was last proved: the prober's own pre-probe denial, else the earliest owner mint of the node
   * or a parent scope (`null` = no total order among them: the whole pre-probe ledger).
   */
  readonly start: BindingExchange | null
  /** The anchor mints themselves (never refute their own window). */
  readonly mints: readonly BindingExchange[]
  readonly victimTenant: TenantHandle
  /** The node key and every scope anchor key. */
  readonly keys: readonly string[]
}

/**
 * Any possibly-committed mutation inside the window refutes the binding, whoever sent it (ported
 * `mutatedAfterControls`). Victim-side and key-naming mutations are not the only grants: a non-entitlement proof
 * cannot rule out a grant that is redeemed later (a pending invitation the prober accepts with a token-only body in its
 * own tenant), so a prober-side or third-party mutation counts too. Tenant and keys only name the reason.
 */
export function cleanGrantWindow(
  view: BindingView,
  ledger: readonly BindingExchange[],
  probe: BindingExchange,
  w: GrantWindow,
): BindingRejection | null {
  for (const m of ledger) {
    if (m === probe || w.mints.includes(m) || isReplaySafeReadMethod(m.request.method)) continue
    const s = statusOf(view, m)
    if (s >= 400 && s < 500) continue
    if (surelyBefore(view, probe, m) || (w.start !== null && surelyBefore(view, m, w.start)))
      continue
    const why =
      sameAttestedTenant(m.tenant, w.victimTenant) === 'same'
        ? 'a victim-side mutation'
        : w.keys.some(k => requestCarries(m.request, k) !== 'absent')
          ? 'a mutation naming the node or a scope anchor'
          : 'a non-victim mutation (it may redeem a pending grant)'
    return rejected(
      'intervening_share_or_grant',
      `${why} inside the grant window may have shared the node`,
    )
  }
  return null
}

export { outsiderControl, sameOwnerReadPlane } from './object-binding-controls.ts'

/** Scope anchors verified as the victim's and never served (2xx) to a non-owner of the prober's tenant pre-probe. */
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
