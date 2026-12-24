/**
 * OB-B1: the earlier-parent-mint guards of the bound-object selector (`selectBoundObjectLeg`'s arm 3, the host-custody
 * successor of the legacy `roundParentMinted`), plus the structural helpers the selector shares with them. Every guard
 * reads host custody structurally (sealed wire, host order, broker generation), never key or value vocabulary, and
 * every guard is veto polarity: it can only refuse a promotion, never buy one.
 *
 * Pure and synchronous: no I/O, clocks, randomness, env, or module-level mutable state.
 */
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { parseWireJsonText } from '../../core/json/wire-json.ts'
import type { AttestedObjectId } from '../../../shared/brands.ts'
import { requestTextPlanes } from './body-presence.ts'
import { leafVisitor, walkJsonBounded } from './bounded-json-walk.ts'
import { carriesToken, isDecimalIntKey } from './carries-token.ts'
import { foldIdentityText } from './entity-handle.ts'
import type { PrincipalCustodyKey } from './first-sight.ts'
import { jsonRecordsHolding } from './object-binding-containment.ts'
import type { JsonRecord } from './object-binding-containment.ts'
import { requestPathSegments } from './object-address.ts'
import type { AddressRequest } from './object-address-planes.ts'
import { resolveScopedAddress, responseShowsKey } from './object-binding-scope.ts'
import type { ScopedAddress } from './object-binding-scope.ts'
import {
  isSuccess,
  requestCarries,
  responseCarries,
  responseTextOf,
  statusOf,
  surelyBefore,
} from './object-binding-types.ts'
import type { BindingExchange, BindingView } from './object-binding-types.ts'
import { isValidBaselineObjectId } from './value-provenance.ts'

/** The host custody the parent guards read (a structural subset of `ObjectBindingLegsCase`). */
export interface ParentGuardCase {
  readonly view: BindingView
  readonly ledger: readonly BindingExchange[]
  readonly probe: BindingExchange
  readonly owner: PrincipalCustodyKey
  readonly nodeMint: BindingExchange | null
  readonly shows: readonly BindingExchange[]
}

/** `x` ran under the current broker generation: only such an exchange credits a mint or an issued id. */
export const credits = (x: BindingExchange): boolean => x.generation === 'current'

/** `x` is a 2xx owner exchange of a non-replay-safe method: a create or other write (never a read). */
export const isOwnerWrite = (c: ParentGuardCase, x: BindingExchange): boolean =>
  x.principal === c.owner &&
  !isReplaySafeReadMethod(x.request.method) &&
  isSuccess(statusOf(c.view, x))

/** The address carries the container as a path slot whose static prefix is exactly `mint`'s request path (`same`). */
export function collectionOf(
  at: ScopedAddress,
  mint: BindingExchange,
): 'same' | 'other' | 'unplaced' {
  const prefix = at.target.plane === 'path' ? at.target.fullStaticPrefix : null
  const path = requestPathSegments(mint.request.target)
  if (prefix === null || path === null) return 'unplaced'
  return path.length === prefix.length && path.every((s, i) => s === prefix[i]) ? 'same' : 'other'
}

/**
 * `at` places `v` under `mint`'s own collection; a high-entropy id the address carries off the path plane (a GraphQL or
 * JSON body argument) has no collection to compare and cannot collide across collections, so it is placed too.
 */
const placedUnderMint = (at: ScopedAddress, v: string, mint: BindingExchange): boolean => {
  const placed = collectionOf(at, mint)
  return placed === 'same' || (placed === 'unplaced' && isValidBaselineObjectId(v))
}

/** The owner exchanges that credit custody before the probe: current generation, surely before the probe. */
const ownerIssuers = (c: ParentGuardCase): readonly BindingExchange[] =>
  c.ledger.filter(x => x.principal === c.owner && credits(x) && surelyBefore(c.view, x, c.probe))

/**
 * Arm 3 guards (legacy `roundParentMinted`, every guard read structurally, never from key or value vocabulary):
 *   - the parent mint is a current-generation owner 2xx write (a read never mints, a superseded one never credits);
 *   - the node's own owner create addresses the parent under the parent mint's collection (`anchorNestsUnder`: a
 *     create inside the parent, never a server-attached FK);
 *   - same collection (small-int cross-collection, echo-not-a-mint): the probe carries `v` as a path slot whose static
 *     prefix is exactly the mint's own request path (`POST /lists` -> `/lists/<v>`);
 *   - own created record (echo-not-a-mint, public / shared parent mint): ONE record of the mint's JSON response holds
 *     `v`, and every other scalar leaf of that record is one the owner's create request sent;
 *   - clean custody (pre-anchor parent mutation, public settings readback, unseen before): no exchange not surely after
 *     the probe, bar the mint, the node's mint / `shows` exchanges and the probe, carries `v`;
 *   - attested served records (`servedRecordsAttested`): the probe's own records of `v`, and those of every owner 2xx
 *     exchange surely after it (legacy post-probe public / shared readback veto), declare nothing the owner did not;
 *   - issued probe ids (unissued / shared parent FK): every other probe value slot and query key is one a current owner
 *     exchange surely before the probe sent or was served (token-exact for a decimal value).
 */
export function roundParentSound(
  c: ParentGuardCase,
  v: string,
  key: AttestedObjectId,
  mint: BindingExchange,
  at: ScopedAddress,
): boolean {
  return (
    isOwnerWrite(c, mint) &&
    credits(mint) &&
    anchorNestsUnder(c, key, v, mint) &&
    placedUnderMint(at, v, mint) &&
    ownCreatedRecord(c, v, mint) &&
    cleanParentCustody(c, v, mint) &&
    servedRecordsAttested(c, v, mint) &&
    issuedProbeSlots(c, v, at)
  )
}

/** The node's own owner create addresses the parent `key` under the parent mint's collection (legacy anchor guard). */
function anchorNestsUnder(
  c: ParentGuardCase,
  key: AttestedObjectId,
  v: string,
  mint: BindingExchange,
): boolean {
  if (c.nodeMint === null || !isOwnerWrite(c, c.nodeMint)) return false
  const at = resolveScopedAddress(c.nodeMint.request, key, [])
  return at.kind === 'scoped' && placedUnderMint(at, v, mint)
}

/** The ONE record of `mint`'s JSON response holding `v` carries no scalar leaf beside `v` its request did not send. */
function ownCreatedRecord(c: ParentGuardCase, v: string, mint: BindingExchange): boolean {
  const holders = jsonRecordsHolding(c.view, mint.ref, v)
  if (holders === null || holders.length !== 1) return false
  let defaulted = false
  const walk = walkJsonBounded(
    holders[0],
    leafVisitor(leaf => {
      const text = String(leaf)
      defaulted ||= foldIdentityText(text) !== v && requestCarries(mint.request, text) !== 'present'
    }),
  )
  return walk.kind === 'complete' && !defaulted
}

/** No exchange not surely after the probe, bar the mint, the node's mint / `shows` and the probe, carries `v`. */
function cleanParentCustody(c: ParentGuardCase, v: string, mint: BindingExchange): boolean {
  const exempt = new Set([mint.ref, c.probe.ref, ...c.shows.map(x => x.ref)])
  if (c.nodeMint !== null) exempt.add(c.nodeMint.ref)
  return c.ledger.every(
    x =>
      exempt.has(x.ref) ||
      surelyBefore(c.view, c.probe, x) ||
      (requestCarries(x.request, v) === 'absent' && responseCarries(c.view, x, v) === 'absent'),
  )
}

const pairKey = (key: string, value: unknown): string =>
  `${typeof value}\u0000${key}\u0000${String(value)}`

/** Every `(key, scalar)` pair of one complete unique-key JSON text (`null`: no lossless reading, or a cut walk). */
function jsonPairs(text: string): ReadonlySet<string> | null {
  const doc = parseWireJsonText(text)
  if (doc.kind !== 'unique') return null
  const pairs = new Set<string>()
  const walk = walkJsonBounded(
    doc.value,
    leafVisitor((value, k) => void pairs.add(pairKey(k, value))),
  )
  return walk.kind === 'complete' ? pairs : null
}

/**
 * The `(key, scalar)` pairs `x` attests for `v` itself: its JSON request body when `x` is the parent mint or its request
 * addresses `v`, and the pairs of its JSON response records holding `v` (`recordPairs`, a cut record attests nothing). A pair `x` sent or was served for some
 * other object (an unrelated owner read serving a `visibility: public` profile, say) never attests `v`'s audience.
 */
function objectPairs(
  c: ParentGuardCase,
  x: BindingExchange,
  v: string,
  mint: BindingExchange,
): string[] {
  const addresses = x.ref === mint.ref || requestCarries(x.request, v) === 'present'
  const sent = addresses && typeof x.request.body === 'string' ? jsonPairs(x.request.body) : null
  const served = (jsonRecordsHolding(c.view, x.ref, v) ?? []).flatMap(r => recordPairs(r) ?? [])
  return [...(sent ?? []), ...served]
}

/**
 * Every `(key, scalar)` pair of every record holding `v` that the probe, or any owner 2xx exchange surely after the
 * probe, served was attested FOR `v` (`objectPairs`) by a current owner exchange surely before the probe (the
 * `ownCreatedRecord` doctrine on the probe side and past it): a record that declares an attribute the owner never wrote or saw before the probe (a
 * server-defaulted visibility, say, first shown by a post-probe owner readback) is an audience the kernel cannot read,
 * so it never promotes. `cleanParentCustody` already vetoes any exchange not surely after the probe that carries `v`,
 * and the selector's `foreign_held` veto any non-owner exchange holding it; this closes the owner window past the
 * probe. A bodiless response declares nothing; any other response carrying `v` without a complete lossless JSON
 * reading vetoes. QA `c60-dec6be3e92`: every scalar leaf of the record's whole subtree counts (`recordPairs`), so an
 * audience nested in an object or array (`sharing: { visibility }`) is a declaration too; a cut walk vetoes.
 */
function servedRecordsAttested(c: ParentGuardCase, v: string, mint: BindingExchange): boolean {
  const attested = new Set(ownerIssuers(c).flatMap(x => objectPairs(c, x, v, mint)))
  const later = c.ledger.filter(
    x =>
      x.principal === c.owner &&
      surelyBefore(c.view, c.probe, x) &&
      isSuccess(statusOf(c.view, x)) &&
      responseCarries(c.view, x, v) !== 'absent',
  )
  return [c.probe, ...later].every(x => {
    if (responseTextOf(c.view, x).kind === 'absent') return true
    const holders = jsonRecordsHolding(c.view, x.ref, v)
    return (
      holders !== null && holders.every(r => recordPairs(r)?.every(p => attested.has(p)) === true)
    )
  })
}

/**
 * Every `(nearest key, scalar)` pair of one record's whole subtree (nested objects and arrays walked like `jsonPairs`,
 * an object entry's `null` included); `null` on a walk cut by the node or depth budget.
 */
function recordPairs(r: JsonRecord): string[] | null {
  const pairs: string[] = []
  const walk = walkJsonBounded(
    r,
    leafVisitor((value, k) => void pairs.push(pairKey(k, value)), {
      onEntry: (k, value) => {
        if (value === null) pairs.push(pairKey(k, null))
        return 'descend'
      },
    }),
  )
  return walk.kind === 'complete' ? pairs : null
}

/** The raw request planes of `req` carry the decimal `token` bounded as a whole token (`false`: unreadable). */
function requestCarriesToken(req: AddressRequest, token: string): boolean {
  return requestTextPlanes(req)?.some(p => carriesToken(p, token)) === true
}

/** `x` sent or was served `value`: token-exact (the int-key plane) for a decimal value, any encoding otherwise. */
function issuedBy(c: ParentGuardCase, x: BindingExchange, value: string): boolean {
  if (isDecimalIntKey(value))
    return requestCarriesToken(x.request, value) || responseShowsKey(c.view, x, value) === 'present'
  return (
    requestCarries(x.request, value) === 'present' ||
    responseCarries(c.view, x, value) === 'present'
  )
}

/**
 * Every probe value slot and query key other than `v` was sent or served by a current owner exchange before the probe.
 * A `graphql_document` slot carries no value of its own (its inline literals are their own slots, and a document
 * with a value outside them never lifts: `object-address-planes.ts`), so only its lifted literals must be issued.
 */
function issuedProbeSlots(c: ParentGuardCase, v: string, at: ScopedAddress): boolean {
  const owned = ownerIssuers(c)
  const values = [
    ...at.slots.flatMap(s =>
      s.valueType === 'graphql_document' ? [] : [{ folded: s.folded, exact: s.exact }],
    ),
    ...at.queryKeys.map(k => ({ folded: k, exact: k })),
  ]
  return values.every(s => s.folded === v || owned.some(x => issuedBy(c, x, s.exact)))
}
