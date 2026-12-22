/**
 * OB-W1B: the multi-hop `contained_in` chain proof of the k2 object-binding graph (pure k2 support).
 *
 * A `contained_in` claim names the node's containers innermost first: node -> hops[0].container -> hops[1].container
 * -> ... Each hop `child -> container` binds only on the owner's own create `edge` that put the child inside it:
 *   - the edge is an owner (principal_b custody key) non-replay-safe 2xx exchange surely before the probe whose request
 *     addresses the container as a path slot (`POST /<container path>/...`), never names the child, and whose response
 *     shows the child (the edge minted it); hop 0's edge is the node's own mint;
 *   - an intermediate child (a container itself) first-sights as the owner's server mint at exactly that edge, and the
 *     outermost container first-sights as an owner server mint surely before its child's edge.
 * The edge shows the child losslessly: its complete, unique-key, numeral-exact JSON response holds the child as a direct
 * scalar member of exactly ONE object (`jsonRecordsHolding`; never a substring of some text), or (a Post-Redirect-Get
 * edge, `prgLocation`) its sole same-origin `Location` nests the child as the terminal path slot under the container
 * (`/<...>/<container>/<...>/<child>`). An HTML page, a cut body or a second holder never shows it.
 * Any hop that does not hold is a broken chain (`victim_anchor_unverified`): a missing middle hop never bridges.
 * Every container on the chain must be fresh and private to principal_b: first sighted as public, as the prober's own
 * mint or on two objects / principals, or shown in any 2xx response to a non-owner (anonymous included) before the
 * probe, it is a shared intermediate container (`shared_container_entitled`), so nothing below it is proved private.
 *
 * A verified chain yields the container mints (they open the grant window and stand for fresh principal_b-owned containers
 * exactly like verified path scope anchors) and every container key (the grant-window keys).
 *
 * Lossless JSON enclosure (the one home; `object-binding-audience.ts` / `object-binding-graph.ts` read it here):
 *   - `canaryAncestors`: the objects on the path from the root to every scalar carrying the canary;
 *   - `coLocatesInOneObject`: one JSON object holds a scalar equal (folded) to the key and a scalar carrying the canary;
 *   - `canonicalRecord`: the ONE record holding the canonical id as a direct scalar member, the canary in its subtree.
 * A numeral the double cannot carry (`12345678901234567891`, `1.0`) or a duplicate key encloses nothing (fail closed).
 *
 * Pure and synchronous: no I/O, clocks, randomness, env, or module-level mutable state.
 */
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { parseWireJsonText } from '../../core/json/wire-json.ts'
import type { AttestedExchangeRef, AttestedObjectId } from '../../../shared/brands.ts'
import {
  KERNEL_JSON_WALK_MAX_DEPTH,
  KERNEL_JSON_WALK_MAX_NODES,
  leafVisitor,
  walkJsonBounded,
} from './bounded-json-walk.ts'
import { carriesCanaryBytes } from './canary-bytes.ts'
import { foldIdentityText, objectBindingKey, victimPrivateObjectHandle } from './entity-handle.ts'
import { firstSight } from './first-sight.ts'
import type { PrincipalCustodyKey } from './first-sight.ts'
import { resolveScopedAddress, responseShowsKey } from './object-binding-scope.ts'
import type { ContainmentHop, ScopeAnchorClaim } from './object-binding-scope.ts'
import {
  exchangeOf,
  isSuccess,
  rejected,
  requestCarries,
  responseTextOf,
  statusOf,
  surelyBefore,
} from './object-binding-types.ts'
import type { BindingExchange, BindingRejection, BindingView } from './object-binding-types.ts'
import { foldRequestHeaders } from './object-address-planes.ts'
import { exchangeIsPostRedirectGet } from './typed-outcome.ts'

type Json = unknown
export type JsonRecord = Readonly<Record<string, unknown>>

const isScalar = (v: unknown): v is string | number | boolean | null =>
  v === null || typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean'

/** Direct scalar members of `rec` (booleans never name an object). */
export const directScalars = (rec: JsonRecord): string[] =>
  Object.values(rec).flatMap(v =>
    typeof v === 'string' || typeof v === 'number' ? [String(v)] : [],
  )

/** The JSON objects on the path from the root to every scalar carrying the canary, or `null` past the walk ceilings. */
export function canaryAncestors(root: Json, canary: string): readonly (readonly object[])[] | null {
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

/**
 * OB-W2A prep 7: some string carrying the canary sits under a JSON array of `root` (a listing that may hold other
 * records beside the canary's), `null` past the walk ceilings.
 */
export function canaryListed(root: Json, canary: string): boolean | null {
  const stack: Array<readonly [Json, boolean, number]> = [[root, false, 0]]
  let nodes = 0
  while (stack.length > 0) {
    const [value, listed, depth] = stack.pop()!
    if ((nodes += 1) > KERNEL_JSON_WALK_MAX_NODES || depth > KERNEL_JSON_WALK_MAX_DEPTH) return null
    if (Array.isArray(value)) for (const item of value) stack.push([item, true, depth + 1])
    else if (value !== null && typeof value === 'object')
      for (const v of Object.values(value)) stack.push([v, listed, depth + 1])
    else if (listed && typeof value === 'string' && carriesCanaryBytes(value, canary)) return true
  }
  return false
}

/**
 * Same JSON object holds a scalar equal (folded) to `key` and a scalar carrying the canary. A numeral the double cannot
 * carry (`12345678901234567891` reads `12345678901234567000`, `1.0` reads `1`) would bind a wire-distinct id, so such a
 * document co-locates nothing (fail closed); with none, every number's `String` reading is its exact wire numeral.
 */
export function coLocatesInOneObject(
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

/**
 * Every object of `ref`'s complete, unique-key, numeral-exact JSON response holding `key` (folded) as a direct scalar
 * member; `null` on a cut / lossy / non-JSON body or a walk past the budget.
 */
export function jsonRecordsHolding(
  view: BindingView,
  ref: AttestedExchangeRef,
  key: string,
): JsonRecord[] | null {
  const body = view.rawBodyText(ref, 'response')
  if ('kind' in body) return null
  const wire = parseWireJsonText(view.read(body))
  if (wire.kind !== 'unique' || wire.exactNumerals.size > 0) return null
  const holders: JsonRecord[] = []
  const walk = walkJsonBounded(
    wire.value,
    leafVisitor(() => undefined, {
      onObjectEnd: obj => {
        if (directScalars(obj).some(v => foldIdentityText(v) === key)) holders.push(obj)
      },
    }),
  )
  return walk.kind === 'complete' ? holders : null
}

/** `rec`'s subtree spells `canary` in some scalar leaf (a walk past the budget never credits). */
function recordCarries(rec: JsonRecord, canary: string): boolean {
  let hit = false
  const walk = walkJsonBounded(
    rec,
    leafVisitor(x => void (hit ||= typeof x !== 'boolean' && String(x).includes(canary))),
  )
  return hit && walk.kind === 'complete'
}

/**
 * The ONE record of `ref`'s complete, unique-key, numeral-exact JSON body holding `canonical` as a direct scalar member
 * and `canary` in its subtree; `null` on a cut / lossy / non-JSON body, a walk past the budget, or zero or >= 2 records.
 */
export function canonicalRecord(
  view: BindingView,
  ref: AttestedExchangeRef,
  canonical: string,
  canary: string,
): JsonRecord | null {
  const holders = jsonRecordsHolding(view, ref, canonical)
  if (holders === null || holders.length !== 1) return null
  return recordCarries(holders[0]!, canary) ? holders[0]! : null
}

/**
 * The sole recorded `Location` of `x` when `x` answered a Post-Redirect-Get (`exchangeIsPostRedirectGet`: a same-origin,
 * non-login-sink 302 / 303 that is not a canonical-path move of `x`'s request target), else `null` (no, or >= 2,
 * `Location` values never name one redirect target).
 */
export function prgLocation(view: BindingView, x: BindingExchange): string | null {
  const lines = view.wireHeaders(x.ref, 'response', 'location')
  if ('kind' in lines || lines.length !== 1) return null
  const location = view.read(lines[0]!)
  const prg = exchangeIsPostRedirectGet({
    status: statusOf(view, x),
    origin: x.origin,
    pathAndQuery: x.request.target,
    responseHeaders: { location },
  })
  return prg ? location : null
}

/** The edge's PRG `Location` addresses `child` as its terminal path slot under `container`. */
function locationNests(
  edge: BindingExchange,
  location: string,
  container: AttestedObjectId,
  child: AttestedObjectId,
): boolean {
  let url: URL
  try {
    const base = new URL(edge.request.target, edge.origin)
    url = new URL(location.trim(), base)
    if (url.origin !== base.origin) return false
  } catch {
    return false
  }
  const at = resolveScopedAddress(
    {
      method: 'GET',
      target: `${url.pathname}${url.search}`,
      headers: foldRequestHeaders({}),
      attestedAuthHeaders: [],
      body: null,
    },
    child,
    [{ kind: 'parent_scope', value: container }],
  )
  return (
    at.kind === 'scoped' &&
    at.target.plane === 'path' &&
    at.actionTail.length === 0 &&
    at.scopes.length === 1 &&
    at.scopes[0]!.carrier.plane === 'path'
  )
}

/** A verified chain: `none` = no `contained_in` claim was made. */
export type ContainmentProof =
  | { readonly kind: 'none' }
  | {
      readonly kind: 'chain'
      /** Every container key, innermost first. */
      readonly containers: readonly AttestedObjectId[]
      /** The owner mints of every container (each intermediate edge plus the outermost container's mint). */
      readonly mints: readonly BindingExchange[]
    }

export interface ContainmentCase {
  readonly view: BindingView
  readonly ledger: readonly BindingExchange[]
  readonly probe: BindingExchange
  readonly owner: PrincipalCustodyKey
  readonly node: AttestedObjectId
  /** The node's own owner mint (`null` = the node was not minted on the wire: no chain can start). */
  readonly nodeMint: BindingExchange | null
  readonly claims: readonly ScopeAnchorClaim[]
}

const broken = (i: number, why: string): BindingRejection =>
  rejected('victim_anchor_unverified', `contained_in hop ${i} is broken: ${why}`)

/** Hop `i`'s owner create edge put `child` inside `container`, or the reason it does not. */
function hopEdge(
  c: ContainmentCase,
  i: number,
  edge: BindingExchange | null,
  child: AttestedObjectId,
  container: AttestedObjectId,
): BindingRejection | null {
  if (edge === null) return broken(i, 'edge is not a sealed ledger exchange')
  const ok = isSuccess(statusOf(c.view, edge))
  const prg = ok ? null : prgLocation(c.view, edge)
  if (
    edge.principal !== c.owner ||
    isReplaySafeReadMethod(edge.request.method) ||
    (!ok && prg === null) ||
    !surelyBefore(c.view, edge, c.probe)
  )
    return broken(i, 'edge is not an owner create before the probe')
  const at = resolveScopedAddress(edge.request, container, [])
  if (at.kind !== 'scoped' || at.target.plane !== 'path')
    return broken(i, 'edge does not address the container as a path slot')
  if (requestCarries(edge.request, child) !== 'absent')
    return broken(i, 'edge request names the child')
  const shown =
    prg !== null
      ? locationNests(edge, prg, container, child)
      : jsonRecordsHolding(c.view, edge.ref, child)?.length === 1
  if (!shown) return broken(i, 'edge response does not losslessly show the child')
  return null
}

/** A container first-sighted as a fresh owner mint at `at` (`null`: any owner exchange), else why not. */
function freshContainer(
  c: ContainmentCase,
  prior: readonly BindingExchange[],
  key: AttestedObjectId,
  at: BindingExchange | null,
): BindingExchange | BindingRejection {
  const sight = firstSight(c.view, key, prior, c.probe.principal ?? '')
  if (
    sight.kind === 'observer_owns_mint' ||
    sight.kind === 'public' ||
    sight.kind === 'value_collision'
  )
    return rejected(
      'shared_container_entitled',
      `a contained_in container first sighted as ${sight.kind}`,
    )
  const mint = sight.kind === 'server_minted' ? exchangeOf(c.ledger, sight.at) : null
  if (
    sight.kind !== 'server_minted' ||
    sight.owner !== c.owner ||
    mint === null ||
    (at !== null && mint !== at)
  )
    return rejected(
      'victim_anchor_unverified',
      `a contained_in container first sighted as ${sight.kind}`,
    )
  const shown = c.ledger.some(
    x =>
      x !== c.probe &&
      x.principal !== c.owner &&
      !surelyBefore(c.view, c.probe, x) &&
      isSuccess(statusOf(c.view, x)) &&
      responseShowsKey(c.view, x, key) !== 'absent',
  )
  return shown
    ? rejected('shared_container_entitled', 'a contained_in container was shown to a non-owner')
    : mint
}

/** Verifies the node's `contained_in` chain (see the module header); at most one chain claim binds. */
export function verifyContainment(c: ContainmentCase): ContainmentProof | BindingRejection {
  const chains = c.claims.flatMap(a => (a.kind === 'contained_in' ? [a.hops] : []))
  if (chains.length === 0) return { kind: 'none' }
  const hops: readonly ContainmentHop[] = chains[0]!
  if (chains.length > 1 || hops.length === 0)
    return rejected(
      'probe_target_object_mismatch',
      'exactly one non-empty contained_in chain binds',
    )
  const keys = hops.flatMap(h => objectBindingKey(victimPrivateObjectHandle(h.container)) ?? [])
  if (keys.length !== hops.length)
    return rejected('victim_anchor_unverified', 'a contained_in container has no identity')
  if (new Set<string>([c.node, ...keys]).size !== keys.length + 1)
    return rejected('probe_target_object_mismatch', 'a contained_in chain repeats an object')
  const prior = c.ledger.filter(x => surelyBefore(c.view, x, c.probe))
  const mints: BindingExchange[] = []
  for (const [i, hop] of hops.entries()) {
    const edge = exchangeOf(c.ledger, hop.edge)
    const child = i === 0 ? c.node : keys[i - 1]!
    if (i === 0 && (c.nodeMint === null || edge !== c.nodeMint))
      return broken(0, 'the first edge is not the node mint')
    const gap = hopEdge(c, i, edge, child, keys[i]!)
    if (gap !== null) return gap
    if (i > 0) {
      const minted = freshContainer(c, prior, child, edge)
      if ('kind' in minted) return minted
      mints.push(minted)
    }
  }
  const outer = freshContainer(c, prior, keys.at(-1)!, null)
  if ('kind' in outer) return outer
  const lastEdge = exchangeOf(c.ledger, hops.at(-1)!.edge)!
  if (!surelyBefore(c.view, outer, lastEdge))
    return broken(hops.length - 1, 'the outermost container was not minted before its child')
  return { kind: 'chain', containers: keys, mints: [...mints, outer] }
}
