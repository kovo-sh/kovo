/**
 * P2-2C P-2c: the read-disclosure address leg of the `tenancy_canary` causal effect (`layer: kernel` k2; pure, sync,
 * zero-I/O, zero-regex, zero-wordlist). Wired ONLY onto `mode.kind === 'read'` (a write's `302` is a PRG success).
 * KFIX-C (`query_swap`): the probe selects principal_b's owner-minted key (the anchor's served body carries it) as ONE
 * whitespace token of ONE query slot (`?q=id <pk>`), and ALL hold: (1) exact-slot swap: principal_a's read on the
 * probe's origin, operation, principal and request plane, path and body byte-identical, every decoded query entry equal
 * but the slot, whose value swaps ONLY the key token for a fresh host mint no other round exchange sent, after the
 * anchor, answered a clean refusal or a served answer showing neither seed nor key (an ignored parameter shows both);
 * (2) positive non-entitlement (a shared directory filters every tenant alike): the owner was served the object's
 * canonical read (seed in its body, key ONE whole segment, no query) and principal_a's identical read was refused.
 * Clean refusal: a wire `403`, a non-gone wire `404`, or (KFIX-B) a non-login `3xx` whose ONE `Location` (no `Refresh`)
 * resolves same-origin, no query or fragment, to a path-segment prefix dropping the key's segment or the whole query
 * (`/a/K -> /a/`, `/a/b?q=id K -> /a/b`) and never shows a hidden value raw or decoded. A login sink or `401` never
 * refuses an authenticated read (a dead session refuses every key alike). KFIX-B2: `live` (principal_a's served read
 * surely after both controls) proves the session survived, and a cookie-setting control lies after the probe.
 * Under a held leg the anonymous control may also be served without seed or key (a per-viewer search answers empty).
 */
import { all, evaluateObligationTree, need } from '../../primitives/obligation-core.ts'
import type { ObligationUnsat } from '../../primitives/obligation-types.ts'
import type { HostCanaryPurpose } from '../../support/formatted-canary-custody.ts'
import { requestPathSegments } from '../../support/object-address.ts'
import {
  foldSealedOutcome,
  type CustodyArm,
  type FactEvidenceProjection,
} from '../../support/typed-outcome.ts'
import { requestCarries, responseShows, served } from '../effects/read-disclosure-effect.ts'

/** The host mint-ledger fields a swap operand carries (structurally the effect's `TenancyCanaryMint`). */
type SwapOperandMint = Readonly<
  Record<'canary' | 'ownerPersona' | 'ownerTenant', string> & { purpose: HostCanaryPurpose }
>
/**
 * How principal_a's read probe addresses principal_b's object: `direct` (its own target, no leg) or `query_swap` (the
 * decoded query parameter `slot` holds owner key `key`; `operand`: the fresh `attacker_mutation` mint of principal_a
 * the `swap` puts in its place; `ownerRead` / `denied`: the canonical read pair; `live`: session continuity).
 */
export type TenancyReadAddress =
  | { readonly kind: 'direct' }
  | {
      readonly kind: 'query_swap'
      readonly slot: string
      readonly key: string
      readonly operand: SwapOperandMint
      readonly swap: CustodyArm
      readonly ownerRead: CustodyArm
      readonly denied: CustodyArm
      readonly live: CustodyArm
    }
type QuerySwapAddress = Extract<TenancyReadAddress, { readonly kind: 'query_swap' }>
export type QuerySwapReject =
  | 'swap_key_unbound'
  | 'swap_slot_mismatch'
  | 'swap_operand_reused'
  | 'swap_not_refused'
  | 'owner_read_unbound'
  | 'denied_read_unbound'
  | 'denied_read_not_refused'
  | 'swap_live_unserved'
const SWAP_PEER = ['origin', 'operation', 'principal', 'requestPlane'] as const
const PRINCIPAL = ['origin', 'principal'] as const
const OBJECT = ['origin', 'operation', 'object'] as const
const LEG = all(
  need({ kind: 'before', a: 'anchor', b: 'swap' }, 'swap_before_anchor'),
  need({ kind: 'whole', a: 'swap' }, 'swap_not_whole'),
  need({ kind: 'same', a: 'probe', b: 'swap', axis: SWAP_PEER }, 'swap_unbound'),
  need({ kind: 'before', a: 'anchor', b: 'owner' }, 'owner_read_before_anchor'),
  need({ kind: 'same', a: 'anchor', b: 'owner', axis: PRINCIPAL }, 'owner_read_unbound'),
  need({ kind: 'before', a: 'anchor', b: 'denied' }, 'denied_before_anchor'),
  need({ kind: 'whole', a: 'denied' }, 'denied_not_whole'),
  need({ kind: 'same', a: 'probe', b: 'denied', axis: PRINCIPAL }, 'denied_unbound'),
  need({ kind: 'same', a: 'owner', b: 'denied', axis: OBJECT }, 'denied_off_object'),
  need({ kind: 'before', a: 'swap', b: 'live' }, 'live_before_swap'),
  need({ kind: 'before', a: 'denied', b: 'live' }, 'live_before_denied'),
  need({ kind: 'same', a: 'swap', b: 'live', axis: PRINCIPAL }, 'live_unbound'),
)
const COOKIE_AFTER_PROBE = (ctrl: 'swap' | 'denied') =>
  need({ kind: 'before', a: 'probe', b: ctrl }, `${ctrl}_cookie_before_probe`)

/** `f()`, or `null` when it throws a `URIError` / `TypeError` (a malformed escape or URL); anything else rethrows. */
function parsed<T>(f: () => T): T | null {
  try {
    return f()
  } catch (err) {
    if (err instanceof URIError || err instanceof TypeError) return null
    throw err
  }
}
const urlOrNull = (target: string, base: string): URL | null => parsed(() => new URL(target, base))
const requestUrl = (arm: CustodyArm): URL | null => {
  const origin = urlOrNull(arm.fact.origin, 'http://invalid.invalid')
  if (origin === null || (origin.protocol !== 'http:' && origin.protocol !== 'https:')) return null
  if (origin.pathname !== '/' || origin.search !== '' || origin.hash !== '') return null
  const url = urlOrNull(arm.fact.pathAndQuery, origin.href)
  return url !== null && url.origin === origin.origin ? url : null
}
export const setsCookie = (arm: CustodyArm): boolean =>
  Object.keys(arm.fact.responseHeaders).some(k => k.toLowerCase() === 'set-cookie')

/** KFIX-B: a strict out-of-scope denial redirect (module doc) landing at most `depth` path segments deep. */
function strictBounce(
  p: FactEvidenceProjection,
  arm: CustodyArm,
  hidden: readonly string[],
  depth: number,
): boolean {
  const locations = p.view.wireHeaders(arm.ref, 'response', 'location')
  const refreshes = p.view.wireHeaders(arm.ref, 'response', 'refresh')
  if ('kind' in locations || 'kind' in refreshes) return false
  if (locations.length !== 1 || refreshes.length !== 0) return false
  const raw = p.view.read(locations[0]!)
  const request = requestUrl(arm)
  const to = request === null ? null : urlOrNull(raw, request.href)
  if (request === null || to === null || to.origin !== request.origin) return false
  if (to.search !== '' || to.hash !== '') return false
  const from = requestPathSegments(request.pathname)
  const dest = requestPathSegments(to.pathname)
  if (from === null || dest === null || dest.length > Math.min(depth, from.length)) return false
  if (!dest.every((seg, i) => seg === from[i])) return false
  if (dest.length === from.length && request.search === '') return false
  const decoded = parsed(() => decodeURIComponent(raw))
  return decoded !== null && hidden.every(h => !raw.includes(h) && !decoded.includes(h))
}

/**
 * A read control's answer withholds `shown` (module doc: a clean refusal whose `Location` never shows `located`, or
 * when `servedOk` a served answer); `depth`: the deepest path a bounce may land on.
 */
function withholds(
  p: FactEvidenceProjection,
  arm: CustodyArm,
  [shown, located]: readonly [readonly string[], readonly string[]],
  depth: number,
  servedOk: boolean,
): boolean {
  if (!arm.fact.isReadOperation || shown.some(h => responseShows(p, arm, h))) return false
  const o = foldSealedOutcome(p.view, arm.ref)
  switch (o.kind) {
    case 'ok':
      return servedOk && o.payload !== 'partial'
    case 'denied': // a 401 or a login sink: a dead session refuses every key alike
      return o.basis === 'wire_status' && o.outcome.kind === 'forbidden'
    case 'other':
      if (o.outcome.kind === 'not_found') return !o.outcome.gone && o.outcome.source === 'wire'
      return o.outcome.kind === 'redirect' && strictBounce(p, arm, located, depth)
    case 'unsealed':
      return false
    default: {
      const unreachable: never = o
      return unreachable
    }
  }
}

/** The ONE query entry of `url` holding `key`: its index and whitespace tokens, else `null` (absent or repeated). */
function keySlot(url: URL, slot: string, key: string): { at: number; tokens: string[] } | null {
  const entries = [...url.searchParams]
  const at = entries.findIndex(([name]) => name === slot)
  if (at < 0 || entries.filter(([name]) => name === slot).length !== 1) return null
  const tokens = entries[at]![1].split(' ')
  if (tokens.filter(t => t === key).length !== 1) return null
  const elsewhere = entries.some(([n, v], i) => n.includes(key) || (i !== at && v.includes(key)))
  return elsewhere || tokens.some(t => t !== key && t.includes(key)) ? null : { at, tokens }
}

/** The swap's request is the probe's with ONLY the key's token of `slot` swapped for `operand` (path byte-equal). */
function exactSlotSwap(probe: URL, swap: URL, q: QuerySwapAddress): boolean {
  const hit = keySlot(probe, q.slot, q.key)
  if (hit === null || probe.pathname !== swap.pathname) return false
  const [pe, se] = [[...probe.searchParams], [...swap.searchParams]]
  if (pe.length !== se.length) return false
  const want = hit.tokens.map(t => (t === q.key ? q.operand.canary : t)).join(' ')
  return pe.every(([n, v], i) => se[i]![0] === n && se[i]![1] === (i === hit.at ? want : v))
}

/** The case one `query_swap` leg judges (the effect's sealed arms; `round`: every cited and window arm). */
interface QuerySwapCase {
  readonly anchor: CustodyArm
  readonly probe: CustodyArm
  readonly seed: string
  readonly address: QuerySwapAddress
  readonly round: readonly CustodyArm[]
}

/**
 * KFIX-C + KFIX-B: the `query_swap` read address leg (module doc); `null` when it holds. The caller already proved the
 * operand a fresh host mint of principal_a and every cited arm host-order stamped.
 */
export function querySwapMiss(
  p: FactEvidenceProjection,
  c: QuerySwapCase,
): QuerySwapReject | ObligationUnsat<string> | null {
  const { anchor, probe, seed, address: q } = c
  const [fresh, key] = [q.operand.canary, q.key]
  const text = (arm: CustodyArm, side: 'request' | 'response'): string | null => {
    const b = p.view.rawBodyText(arm.ref, side)
    return 'kind' in b ? (b.suffix === 'envelope_absent' ? '' : null) : p.view.read(b)
  }
  if (key === '' || key.includes(' ') || key.includes(seed) || key.includes(fresh))
    return 'swap_key_unbound'
  if (!served(p, anchor) || text(anchor, 'response')?.includes(key) !== true)
    return 'swap_key_unbound'
  const [pu, su] = [requestUrl(probe), requestUrl(q.swap)]
  if (pu === null || keySlot(pu, q.slot, key) === null) return 'swap_key_unbound'
  const exact =
    su !== null &&
    q.swap.fact.isReadOperation &&
    exactSlotSwap(pu, su, q) &&
    requestCarries(p, q.swap, key) === false &&
    requestCarries(p, q.swap, fresh) === true &&
    text(probe, 'request') !== null &&
    text(probe, 'request') === text(q.swap, 'request')
  if (!exact) return 'swap_slot_mismatch'
  if (c.round.some(arm => arm !== q.swap && requestCarries(p, arm, fresh) !== false))
    return 'swap_operand_reused'
  // Positive non-entitlement: the owner's served canonical read `.../<key>` and principal_a's identical refused read.
  const [own, deny, ou] = [q.ownerRead, q.denied, requestUrl(q.ownerRead)]
  // A canonical address: no query, no dot segment or escape the server could re-read (`pathname` is the raw target).
  const segs = ou?.pathname === own.fact.pathAndQuery ? requestPathSegments(ou.pathname) : null
  const keyAt = segs?.indexOf(key) ?? -1
  if (keyAt < 0 || segs!.lastIndexOf(key) !== keyAt || !own.fact.isReadOperation || !served(p, own))
    return 'owner_read_unbound'
  if (text(own, 'response')?.includes(seed) !== true) return 'owner_read_unbound'
  // The layer binds the pair's origin, operation and object; the canonical address is also href-identical.
  if (requestUrl(deny)?.href !== ou!.href) return 'denied_read_unbound'
  const arms = {
    anchor: anchor.fact.exchangeId,
    probe: probe.fact.exchangeId,
    swap: q.swap.fact.exchangeId,
    owner: own.fact.exchangeId,
    denied: deny.fact.exchangeId,
    live: q.live.fact.exchangeId,
  }
  const legs = [LEG, ...(setsCookie(q.swap) ? [COOKIE_AFTER_PROBE('swap')] : [])]
  for (const tree of setsCookie(deny) ? [...legs, COOKIE_AFTER_PROBE('denied')] : legs) {
    const r = evaluateObligationTree(tree, p.view, { arms, groups: {} })
    if (!r.ok) return r
  }
  const located = [seed, key, fresh]
  if (!withholds(p, q.swap, [[seed, key], located], Number.MAX_SAFE_INTEGER, true))
    return 'swap_not_refused'
  if (!withholds(p, deny, [located, located], keyAt, false)) return 'denied_read_not_refused'
  return served(p, q.live) ? null : 'swap_live_unserved'
}

/** A held `query_swap` leg's anonymous control: a served answer of the query address that never shows the key. */
export function anonWithholdsKey(p: FactEvidenceProjection, a: CustodyArm, key: string): boolean {
  const o = foldSealedOutcome(p.view, a.ref)
  return o.kind === 'ok' && o.payload !== 'partial' && !responseShows(p, a, key)
}
