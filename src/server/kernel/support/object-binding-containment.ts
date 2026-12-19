/**
 * OB-W1B: the multi-hop `contained_in` chain proof of the k2 object-binding graph (pure k2 support).
 *
 * A `contained_in` claim names the node's containers innermost first: node -> hops[0].container -> hops[1].container
 * -> ... Each hop `child -> container` binds only on the owner's own create `edge` that put the child inside it:
 *   - the edge is an owner (victim custody key) non-replay-safe 2xx exchange surely before the probe whose request
 *     addresses the container as a path slot (`POST /<container path>/...`), never names the child, and whose response
 *     shows the child (the edge minted it); hop 0's edge is the node's own mint;
 *   - an intermediate child (a container itself) first-sights as the owner's server mint at exactly that edge, and the
 *     outermost container first-sights as an owner server mint surely before its child's edge.
 * Any hop that does not hold is a broken chain (`victim_anchor_unverified`): a missing middle hop never bridges.
 * Every container on the chain must be fresh and private to the victim: first sighted as public, as the prober's own
 * mint or on two objects / principals, or shown in any 2xx response to a non-owner (anonymous included) before the
 * probe, it is a shared intermediate container (`shared_container_entitled`), so nothing below it is proved private.
 *
 * A verified chain yields the container mints (they open the grant window and stand for fresh victim-owned containers
 * exactly like verified path scope anchors) and every container key (the grant-window keys).
 *
 * Pure and synchronous: no I/O, clocks, randomness, env, or module-level mutable state.
 */
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import type { AttestedObjectId } from '../../../shared/brands.ts'
import { objectBindingKey, victimPrivateObjectHandle } from './entity-handle.ts'
import { firstSight } from './first-sight.ts'
import type { PrincipalCustodyKey } from './first-sight.ts'
import { resolveScopedAddress, responseShowsKey } from './object-binding-scope.ts'
import type { ContainmentHop, ScopeAnchorClaim } from './object-binding-scope.ts'
import {
  exchangeOf,
  isSuccess,
  rejected,
  requestCarries,
  statusOf,
  surelyBefore,
} from './object-binding-types.ts'
import type { BindingExchange, BindingRejection, BindingView } from './object-binding-types.ts'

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
  if (
    edge.principal !== c.owner ||
    isReplaySafeReadMethod(edge.request.method) ||
    !isSuccess(statusOf(c.view, edge)) ||
    !surelyBefore(c.view, edge, c.probe)
  )
    return broken(i, 'edge is not an owner create before the probe')
  const at = resolveScopedAddress(edge.request, container, [])
  if (at.kind !== 'scoped' || at.target.plane !== 'path')
    return broken(i, 'edge does not address the container as a path slot')
  if (requestCarries(edge.request, child) !== 'absent')
    return broken(i, 'edge request names the child')
  if (responseShowsKey(c.view, edge, child) !== 'present')
    return broken(i, 'edge response does not show the child')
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
