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
 * OB-W2A prep 5: `selectBoundObjectLeg` picks the ONE object a probe binds from the same host custody and names the leg
 * that ties it to the owner (see its doc). It never confirms anything: the graph verifies the selection on the wire.
 *
 * Pure and synchronous: no I/O, clocks, randomness, env, or module-level mutable state.
 */
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { parseWireJsonText } from '../../core/json/wire-json.ts'
import type { AttestedExchangeRef, AttestedObjectId } from '../../../shared/brands.ts'
import type { SealedHostBindingLedger } from './binding-ledger-types.ts'
import { foldIdentityText, objectBindingKey, victimPrivateObjectHandle } from './entity-handle.ts'
import { firstSight } from './first-sight.ts'
import type { PrincipalCustodyKey } from './first-sight.ts'
import { carriesCanaryBytes } from './canary-bytes.ts'
import { canaryAncestors, directScalars } from './object-binding-containment.ts'
import { htmlPageLegs, prgCreatesNode, prgLocationLegs } from './object-binding-prg-legs.ts'
import { resolveScopedAddress } from './object-binding-scope.ts'
import type { ContainmentHop, ScopeAnchorClaim } from './object-binding-scope.ts'
import type { SlotRole } from './object-binding-types.ts'
import {
  isSuccess,
  requestCarries,
  responseCarries,
  responseTextOf,
  statusOf,
  surelyBefore,
} from './object-binding-types.ts'
import type { BindingExchange, BindingView } from './object-binding-types.ts'
import { foldStatus, outcomeIsDeniedOrNotFound } from './typed-outcome.ts'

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
  return [...records]
    .flatMap(r => directScalars(r as Readonly<Record<string, unknown>>))
    .flatMap(v => foldIdentityText(v) ?? [])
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

/** The folded container values the nested-entity, HTML and PRG legs name for the node (candidates, never claims). */
function namedContainers(c: ObjectBindingLegsCase): ReadonlySet<string> {
  return new Set<string>([
    ...c.shows.flatMap(x => [...nestedEntityValues(c, x), ...htmlPageLegs(c.view, x, c.node)]),
    ...(c.nodeMint === null ? [] : prgLocationLegs(c.view, c.nodeMint, c.node)),
  ])
}

/** The node's scope-anchor claims from the four legs (see the module header); every claim is graph-verified. */
export function resolveObjectBindingLegs(c: ObjectBindingLegsCase): readonly ScopeAnchorClaim[] {
  const named = namedContainers(c)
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

/** How the selected object is tied to the owner (provenance), read from host custody alone. */
export type BoundObjectLegKind =
  /** An owner exchange in `shows` holds the node, minted at `nodeMint` (or host-planted: `nodeMint === null`). */
  | 'shown_record'
  /** The owner's create answered a Post-Redirect-Get whose sole `Location` names the node as its terminal path slot. */
  | 'redirect_created'
  /** The sealed binding ledger records the owner's create of the node at `nodeMint` (`owner_create`). */
  | 'ledger_created'
  /** The object is an owner-minted container of the node (or the node itself) minted surely before `shows` / the mint. */
  | 'parent_mint'
  /** OB-W2A prep 6: the probe is a slot-free collection read whose served listing holds the node's canary record. */
  | 'listed_read'

/** Where the probe carries the selected object: one address slot, or no slot at all (`listing`: a collection read). */
export type BoundObjectAddress = SlotRole | { readonly plane: 'listing' }

export type BoundObjectVeto =
  /** The probe addresses neither the node nor exactly one leg-named container of it. */
  | 'not_addressed'
  /** Two or more leg-named containers are addressed by the probe: one probe never binds two objects. */
  | 'ambiguous'
  /** A non-owner exchange (bar the probe) served the selected container's id: it is not the owner's exclusive id. */
  | 'foreign_held'

/** The ONE object a probe binds, and its leg (`selected`), or why none binds (`vetoed`). */
export type BoundObjectLeg =
  | {
      readonly kind: 'selected'
      readonly leg: BoundObjectLegKind
      /** The selected object's binding key (the node itself, or a promoted container of it). */
      readonly node: AttestedObjectId
      /** The selected object's own owner mint (`null`: host-planted, no wire mint). */
      readonly nodeMint: BindingExchange | null
      /** The probe slot that carries the selected object (`path` depth, query key, body slot), or `listing`. */
      readonly address: BoundObjectAddress
      /** The selected object's scope-anchor claims (`resolveObjectBindingLegs` over the selection). */
      readonly anchors: readonly ScopeAnchorClaim[]
    }
  | { readonly kind: 'vetoed'; readonly veto: BoundObjectVeto; readonly detail: string }

/**
 * FP veto `foreign_held` (legacy R3-05 `foreignHeld`, custody polarity): some exchange other than the probe whose
 * principal is not the owner (a credential-free one included) carries `value` in its response body or its `Location`,
 * or its body is unreadable (fail closed). Sole exemption, as in the legacy veto: the BODY of a credential-free denial
 * (403 / 404 class) echoing a value its own request sent.
 */
function foreignHeld(c: ObjectBindingLegsCase, value: string): boolean {
  return c.ledger.some(x => {
    if (x.ref === c.probe.ref || (x.principal !== null && x.principal === c.owner)) return false
    const location = c.view.wireHeaders(x.ref, 'response', 'location')
    const inLocation =
      'kind' in location || location.some(l => carriesCanaryBytes(c.view.read(l), value))
    const echo =
      x.principal === null &&
      outcomeIsDeniedOrNotFound(foldStatus(statusOf(c.view, x))) &&
      requestCarries(x.request, value) === 'present'
    return inLocation || (!echo && responseCarries(c.view, x, value) !== 'absent')
  })
}

/** The node's mint leg: PRG `Location`, binding-ledger owner create, or the record an owner exchange shows. */
function mintLeg(c: ObjectBindingLegsCase): BoundObjectLegKind {
  const mint = c.nodeMint
  if (mint === null) return 'shown_record'
  if (prgCreatesNode(c.view, mint, c.node)) return 'redirect_created'
  const ledger = c.bindingLedger
  const created =
    ledger.kind === 'sealed' &&
    ledger.ledger.entries.some(
      ({ observation: o }) =>
        o.kind === 'owner_create' && o.owner === c.owner && c.refOf(o.create) === mint.ref,
    )
  return created ? 'ledger_created' : 'shown_record'
}

/**
 * OB-W2A prep 6 collection leg (the host-custody successor of the oracles' listed-canary target and id-less collection
 * page binding): the probe is a 2xx replay-safe read whose request carries neither the node, any leg-named container
 * nor the canary in any plane (a slot-free listing such as `GET /api/users` or `GET /leads/`), and its served response
 * holds the canary ON the node: the node is the canary itself (an id-less listed row), or an object on the canary's
 * containment chain in the probe's unique-key JSON spells the node in a direct scalar member (`listedCanaryTarget`: a
 * canary riding another listed record never ties). Every owner exchange that shows the node, and its mint, completed
 * surely before the probe, and no non-owner exchange bar the probe holds the node (`foreignHeld`). The collection
 * audience (a named third tenant's denial of the same listing) and canary custody stay the graph's and the oracle's.
 */
function listedRead(c: ObjectBindingLegsCase, named: ReadonlySet<string>): boolean {
  const p = c.probe
  const unnamed = [c.node, c.canary, ...named].every(v => requestCarries(p.request, v) === 'absent')
  const onNode =
    objectBindingKey(victimPrivateObjectHandle(c.canary)) === c.node ||
    nestedEntityValues(c, p).includes(c.node)
  const owned = [...c.shows, ...(c.nodeMint === null ? [] : [c.nodeMint])]
  return (
    isReplaySafeReadMethod(p.request.method) &&
    isSuccess(statusOf(c.view, p)) &&
    unnamed &&
    responseCarries(c.view, p, c.canary) === 'present' &&
    onNode &&
    owned.length > 0 &&
    owned.every(x => surelyBefore(c.view, x, p)) &&
    !foreignHeld(c, c.node)
  )
}

/**
 * OB-W2A prep 5: the pure k2 bound-object selector, the host-custody successor of the oracles' anchor binding
 * (nested-entity / round-parent promotion) and PRG id binding. In order:
 *   1. the probe addresses the node itself as ONE slot (path, query key, body): the node binds. Its leg is the PRG
 *      redirect that created it, the binding ledger's owner create, or the owner record that shows it; when the node does
 *      not first-sight as the owner's server mint AT `nodeMint` but does at an earlier owner exchange (an ancestor the
 *      legacy chain promoted), that earlier mint is its leg (`parent_mint`);
 *   2. otherwise the probe addresses exactly ONE leg-named container of the node (nested-entity, PRG `Location`, HTML
 *      link / form) that first-sights as the owner's server mint before the probe and was minted surely before the
 *      node: that container binds (`parent_mint`), unless a non-owner exchange holds its id (`foreign_held`);
 *   3. otherwise a slot-free collection read whose listing holds the node's canary record selects the node itself
 *      (`listed_read`, OB-W2A prep 6: see `listedRead`);
 *   4. anything else is vetoed (`not_addressed`, `ambiguous`).
 * The selection carries its own scope-anchor claims. Every other FP veto (canary custody, ancestor share flags, the
 * grant window, the outsider / third-tenant same-operation denial, per-tenant int collisions) is the graph's, run on the
 * selection: this selector only narrows what the graph is asked, never credits a binding.
 */
export function selectBoundObjectLeg(c: ObjectBindingLegsCase): BoundObjectLeg {
  const direct = resolveScopedAddress(c.probe.request, c.node, [])
  if (direct.kind === 'scoped') {
    const sight = c.nodeMint === null ? null : ownerMintOf(c, c.node)
    const earlier =
      sight !== null && sight.ref !== c.nodeMint?.ref && mintedEarlier(c, sight) ? sight : null
    const at = earlier === null ? c : { ...c, nodeMint: earlier }
    const leg = earlier === null ? mintLeg(c) : 'parent_mint'
    const anchors = resolveObjectBindingLegs(at)
    return {
      kind: 'selected',
      leg,
      node: c.node,
      nodeMint: at.nodeMint,
      address: direct.target,
      anchors,
    }
  }
  const named = namedContainers(c)
  const candidates = [...named].flatMap(v => {
    const key = v === c.node ? null : objectBindingKey(victimPrivateObjectHandle(v))
    const at = key === null ? null : resolveScopedAddress(c.probe.request, key, [])
    const mint = at?.kind === 'scoped' ? ownerMintOf(c, v) : null
    return key !== null && at?.kind === 'scoped' && mint !== null && mintedEarlier(c, mint)
      ? [{ key, mint, address: at.target }]
      : []
  })
  if (candidates.length === 0)
    return listedRead(c, named)
      ? {
          kind: 'selected',
          leg: 'listed_read',
          node: c.node,
          nodeMint: c.nodeMint,
          address: { plane: 'listing' },
          anchors: resolveObjectBindingLegs(c),
        }
      : { kind: 'vetoed', veto: 'not_addressed', detail: 'the probe addresses no leg-named object' }
  if (candidates.length > 1)
    return {
      kind: 'vetoed',
      veto: 'ambiguous',
      detail: 'the probe addresses two leg-named containers',
    }
  const [{ key, mint, address }] = candidates as [(typeof candidates)[number]]
  if (foreignHeld(c, key))
    return {
      kind: 'vetoed',
      veto: 'foreign_held',
      detail: 'a non-owner exchange holds the container id',
    }
  const anchors = resolveObjectBindingLegs({ ...c, node: key, nodeMint: mint })
  return { kind: 'selected', leg: 'parent_mint', node: key, nodeMint: mint, address, anchors }
}
