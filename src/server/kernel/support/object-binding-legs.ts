/**
 * OB-W2A: `resolveObjectBindingLegs`, the scope-anchor claims (`ScopeAnchorClaim[]`) of one victim object node, read
 * from host custody alone (pure k2 support).
 *
 * The graph (`resolveObjectBindingGraph`) VERIFIES claimed containers, never trusts them, but somebody has to name
 * them. This module names them from host custody. A `parent_scope` claim is a path slot of the probe strictly before
 * the node's own path slot that first-sights as the owner's own server mint before the probe (the graph's own
 * parent-scope precondition, so a static route segment or a requester-supplied value is never claimed), and that one of
 * three legs ties to the node:
 *   1. nested entity: the slot value is a direct scalar member of an object on the canary's containment chain in an
 *      owner response that shows the canary on the node (`shows`: the anchor read and / or the mint), e.g. a nested
 *      create that mints the container and the node in one response; read from the complete unique-key JSON document
 *      (`canaryAncestors`; a cut or duplicate-key body yields nothing);
 *   2. PRG / HTML (`object-binding-prg-legs.ts`): the owner's create redirect `Location`, or an owner HTML page's
 *      link / form target, nests the node under the slot value;
 *   3. earlier parent mint: the slot value's owner mint completed surely before the node's own wire mint (a
 *      host-planted node: before every owner exchange that shows it), e.g. the parent an earlier round created.
 * A fourth leg reads the created-object ledger: the sealed host binding ledger's `containment_edge` observations of the
 * owner chain the node's mint to its containers (child create -> container create -> ...) as ONE `contained_in` claim.
 * Any ambiguity (two containers recorded for one child, a cycle, an exchange the view cannot place) yields no chain.
 *
 * A claimed slot that does not resolve as an ancestor slot of the node in the probe address is dropped before the
 * claims are returned, so the claims always resolve together (`resolveScopedAddress`). Every claim is verified by the
 * graph on the sealed wire: these legs only add checks the graph can fail closed on; they never buy a binding.
 *
 * Pure and synchronous: no I/O, clocks, randomness, env, or module-level mutable state.
 */
import { parseWireJsonText } from '../../core/json/wire-json.ts'
import type { AttestedExchangeRef, AttestedObjectId } from '../../../shared/brands.ts'
import type { SealedHostBindingLedger } from './binding-ledger-types.ts'
import { foldIdentityText } from './entity-handle.ts'
import { firstSight } from './first-sight.ts'
import type { PrincipalCustodyKey } from './first-sight.ts'
import { canaryAncestors, directScalars } from './object-binding-containment.ts'
import { htmlPageLegs, prgLocationLegs } from './object-binding-prg-legs.ts'
import { resolveScopedAddress } from './object-binding-scope.ts'
import type { ContainmentHop, ScopeAnchorClaim } from './object-binding-scope.ts'
import { responseTextOf, surelyBefore } from './object-binding-types.ts'
import type { BindingExchange, BindingView } from './object-binding-types.ts'

export interface ObjectBindingLegsCase {
  readonly view: BindingView
  /** Every sealed exchange of the run, in host order. */
  readonly ledger: readonly BindingExchange[]
  readonly probe: BindingExchange
  /** Host custody key of the victim (the node's owner). */
  readonly owner: PrincipalCustodyKey
  /** The node's attested binding key. */
  readonly node: AttestedObjectId
  /** The owner's on-wire create of the node (`null`: the node has no wire mint). */
  readonly nodeMint: BindingExchange | null
  /** The owner exchanges whose responses show the canary on the node (the read anchor and / or the mint). */
  readonly shows: readonly BindingExchange[]
  readonly canary: string
  /** The sealed host binding ledger (`{ kind: 'absent' }`: the input carries none, e.g. a pre-ledger corpus input). */
  readonly bindingLedger:
    | { readonly kind: 'sealed'; readonly ledger: SealedHostBindingLedger }
    | { readonly kind: 'absent' }
  /** The sealed ref of one host exchange id the binding ledger cites (`null`: unknown or ambiguous in this view). */
  readonly refOf: (exchangeId: string) => AttestedExchangeRef | null
}

interface AncestorSlot {
  readonly folded: string
  readonly exact: string
}

/** The probe's path slots before the node's own path slot (`[]`: the node fills no single path slot of the probe). */
function probeAncestorSlots(c: ObjectBindingLegsCase): readonly AncestorSlot[] {
  const at = resolveScopedAddress(c.probe.request, c.node, [])
  if (at.kind !== 'scoped' || at.target.plane !== 'path') return []
  const depth = at.target.depth
  return at.slots.flatMap(s =>
    s.carrier.plane === 'path' && s.carrier.index < depth && s.folded !== c.node
      ? [{ folded: s.folded, exact: s.exact }]
      : [],
  )
}

/** Leg 1: the folded direct scalars of every object on the canary's containment chain in `x`'s JSON response. */
function nestedEntityValues(c: ObjectBindingLegsCase, x: BindingExchange): readonly string[] {
  const body = responseTextOf(c.view, x)
  if (body.kind !== 'text') return []
  const doc = parseWireJsonText(body.text)
  if (doc.kind !== 'unique') return []
  const chains = canaryAncestors(doc.value, c.canary) ?? []
  const records = new Set(chains.flat())
  return [...records].flatMap(r => directScalars(r as Readonly<Record<string, unknown>>)).flatMap(
    v => foldIdentityText(v) ?? [],
  )
}

/** The owner exchange `value` first-sights at as the owner's own server mint before the probe (`null`: it does not). */
function ownerMintOf(c: ObjectBindingLegsCase, value: string): BindingExchange | null {
  const prior = c.ledger.filter(x => surelyBefore(c.view, x, c.probe))
  const sight = firstSight(c.view, value, prior, c.probe.principal ?? '')
  if (sight.kind !== 'server_minted' || sight.owner !== c.owner) return null
  return prior.find(x => x.ref === sight.at) ?? null
}

/** Leg 3: `mint` completed surely before the node's wire mint (a host-planted node: before every `shows` exchange). */
function mintedEarlier(c: ObjectBindingLegsCase, mint: BindingExchange): boolean {
  const later = c.nodeMint === null ? c.shows : [c.nodeMint]
  return later.length > 0 && later.every(x => surelyBefore(c.view, mint, x))
}

/** Leg 4: the owner's `containment_edge` chain from the node's mint outward, as ONE claim (`null`: none / ambiguous). */
function ledgerContainment(c: ObjectBindingLegsCase): ScopeAnchorClaim | null {
  if (c.bindingLedger.kind === 'absent' || c.nodeMint === null) return null
  const edges = c.bindingLedger.ledger.entries.flatMap(({ observation: o }) =>
    o.kind === 'containment_edge' && o.owner === c.owner ? [o] : [],
  )
  const hops: ContainmentHop[] = []
  const seen = new Set<AttestedExchangeRef>()
  let child: AttestedExchangeRef = c.nodeMint.ref
  for (;;) {
    const at: AttestedExchangeRef = child
    const out = edges.filter(e => c.refOf(e.child) === at)
    if (out.length === 0) break
    const next = out.length === 1 ? c.refOf(out[0]!.container) : null
    if (next === null || seen.has(at)) return null
    seen.add(at)
    hops.push({ container: out[0]!.containerId, edge: at })
    child = next
  }
  return hops.length === 0 ? null : { kind: 'contained_in', hops }
}

/** The node's scope-anchor claims from the four legs (see the module header); every claim is graph-verified. */
export function resolveObjectBindingLegs(c: ObjectBindingLegsCase): readonly ScopeAnchorClaim[] {
  const named = new Set<string>([
    ...c.shows.flatMap(x => [
      ...nestedEntityValues(c, x),
      ...htmlPageLegs(c.view, x, c.node),
    ]),
    ...(c.nodeMint === null ? [] : prgLocationLegs(c.view, c.nodeMint, c.node)),
  ])
  const scopes: ScopeAnchorClaim[] = []
  for (const s of probeAncestorSlots(c)) {
    if (scopes.some(a => a.kind === 'parent_scope' && foldIdentityText(a.value) === s.folded))
      continue
    const mint = ownerMintOf(c, s.exact)
    if (mint === null || (!named.has(s.folded) && !mintedEarlier(c, mint))) continue
    const claim: ScopeAnchorClaim = { kind: 'parent_scope', value: s.exact }
    if (resolveScopedAddress(c.probe.request, c.node, [...scopes, claim]).kind === 'scoped')
      scopes.push(claim)
  }
  const chain = ledgerContainment(c)
  return chain === null ? scopes : [...scopes, chain]
}
