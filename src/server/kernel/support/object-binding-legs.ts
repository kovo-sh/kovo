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
 * OB R5: a ledger observation names its owner in host custody space, so it crosses into the kernel only through the
 * sealed `principals` custody of every exchange it cites (`ledgerOwnerRow`: the observation's owner, the kernel owner's
 * row, one recorded credential); the same crosswalk names the `ledger_created` and `list_bracketed` mint legs.
 * A probe path slot before the node that spells the PROBER's own host-attested tenant (distinct from the victim's) is
 * claimed as `prober_scope` (`proberScopeClaim`): it keys the swapped-scope slot and proves nothing victim-owned.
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
import { ledgerBracket, ledgerOwnerRow } from './object-binding-bracket.ts'
import { canaryAncestors, canaryListed, directScalars } from './object-binding-containment.ts'
import {
  collectionOf,
  credits,
  isOwnerWrite,
  roundParentSound,
} from './object-binding-parent-guards.ts'
import {
  htmlPageLegs,
  prgCreatesNode,
  prgLocationLegs,
  prgObjectLeg,
} from './object-binding-prg-legs.ts'
import type { PrgClaim, PrgLegCase } from './object-binding-prg-legs.ts'
import { proberScopeClaim, resolveScopedAddress } from './object-binding-scope.ts'
import { leafVisitor, walkJsonBounded } from './bounded-json-walk.ts'
import { planesWitnessAbsence } from './plane-decode.ts'
import type { ContainmentHop, ScopeAnchorClaim, ScopedAddress } from './object-binding-scope.ts'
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
  /**
   * OB-B1: the run's prior-run grant exchanges as a SECOND sealed view (never merged into this run's: the two timelines
   * stamp independent `seq`s). `unsealable`: the seal refused it, so every value reads as already sighted.
   */
  readonly priorRun:
    | { readonly kind: 'none' }
    | {
        readonly kind: 'sealed'
        readonly view: BindingView
        readonly ledger: readonly PriorRunExchange[]
      }
    | { readonly kind: 'unsealable' }
  /** OB-W2A prep 8: what the probe claims of the node, as the PRG leg reads it (`prgObjectLeg`). */
  readonly prg: PrgClaim
}

/** One sealed prior-run exchange, with the host's decoded JSON of a body the seal reads only as `pre_parsed_lossy`. */
export interface PriorRunExchange {
  readonly row: BindingExchange
  /** Veto weight only: a lossy decode can still SHOW a value, never prove it absent beyond what it carries. */
  readonly preParsed: { readonly kind: 'none' } | { readonly kind: 'json'; readonly value: unknown }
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

/**
 * The owner exchange `value` first-sights at as the owner's own server mint before the probe (`null`: it does not). A
 * superseded-generation exchange stays IN the first-sight window (dropping it would let a later current exchange pose
 * as the first mint) but never mints itself; a value any prior-run exchange sighted is never this run's mint.
 */
function ownerMintOf(c: ObjectBindingLegsCase, value: string): BindingExchange | null {
  const prior = c.ledger.filter(x => surelyBefore(c.view, x, c.probe))
  const sight = firstSight(c.view, value, prior, c.probe.principal ?? '')
  if (sight.kind !== 'server_minted' || sight.owner !== c.owner || priorSighted(c, value))
    return null
  const mint = prior.find(x => x.ref === sight.at) ?? null
  return mint !== null && credits(mint) ? mint : null
}

/**
 * OB-B1 (legacy prior-run custody, `timelineSightedValue`): some prior-run exchange, of ANY principal, shows `value` in
 * any decoded form (`planesWitnessAbsence`: percent / base64 / ... layers, a decode ceiling sights) in its request
 * planes, its response body (a `pre_parsed_lossy` one through the host's decoded JSON keys and leaves) or any response
 * header value; an unreadable plane sights (fail closed), and an unsealable prior run sights every value. The probe
 * exemption of `foreignHeld` never applies here: the probe is not a prior exchange.
 */
function priorSighted(c: ObjectBindingLegsCase, value: string): boolean {
  const p = c.priorRun
  if (p.kind !== 'sealed') return p.kind === 'unsealable'
  const needle = foldIdentityText(value)
  if (needle === null) return false
  const sights = (planes: readonly string[]): boolean =>
    !planesWitnessAbsence(planes, t => t.toLowerCase().includes(needle))
  return p.ledger.some(({ row: x, preParsed }) => {
    const req = x.request
    if (req.headers.kind === 'duplicate_key' || (req.body !== null && typeof req.body !== 'string'))
      return true
    const sent = [
      req.target,
      ...(req.body === null ? [] : [req.body]),
      ...req.headers.entries.values(),
    ]
    const body = responseTextOf(p.view, x)
    const served =
      body.kind === 'text'
        ? sights([body.text])
        : body.kind === 'unreadable' &&
          (preParsed.kind === 'none' || preParsedSights(preParsed.value, sights))
    return (
      sights(sent) || served || x.responseHeaderValues === null || sights(x.responseHeaderValues)
    )
  })
}

/** A pre-parsed JSON tree shows the needle in some key or non-boolean scalar leaf; a walk past the ceilings sights. */
function preParsedSights(root: unknown, sights: (planes: readonly string[]) => boolean): boolean {
  let hit = false
  const walk = walkJsonBounded(
    root,
    leafVisitor(x => void (hit ||= typeof x !== 'boolean' && sights([String(x)])), {
      onEntry: k => {
        hit ||= sights([k])
        return hit ? 'halt' : 'descend'
      },
    }),
  )
  return hit || walk.kind !== 'complete'
}

/** The PRG leg's case: this case with the row-carried header values (`PrgLegCase` still reads them as a function). */
const prgCase = (c: ObjectBindingLegsCase): PrgLegCase => ({
  ...c,
  responseHeaderValues: x => x.responseHeaderValues,
})

/** Leg 3: `mint` completed surely before the node's wire mint (a host-planted node: before every `shows` exchange). */
function mintedEarlier(c: ObjectBindingLegsCase, mint: BindingExchange): boolean {
  const later = c.nodeMint === null ? c.shows : [c.nodeMint]
  return later.length > 0 && later.every(x => surelyBefore(c.view, mint, x))
}

/** The sealed ledger's custody case over this legs case (`null`: the input carries no ledger). */
const custodyCase = (c: ObjectBindingLegsCase) =>
  c.bindingLedger.kind === 'absent' ? null : { ...c, sealed: c.bindingLedger.ledger }

/**
 * Leg 4: the owner's `containment_edge` chain from the node's mint outward, as ONE claim (`null`: none / ambiguous).
 * An edge is the owner's when its child crosses into the kernel as the owner's (`ledgerOwnerRow`); its container must
 * cross too, else the chain fails closed.
 */
function ledgerContainment(c: ObjectBindingLegsCase): ScopeAnchorClaim | null {
  const k = custodyCase(c)
  if (k === null || c.nodeMint === null) return null
  const edges = k.sealed.entries.flatMap(({ observation: o }) => {
    if (o.kind !== 'containment_edge') return []
    const child = ledgerOwnerRow(k, o.child, o.owner)?.ref ?? null
    const container = ledgerOwnerRow(k, o.container, o.owner)?.ref ?? null
    return child === null ? [] : [{ child, container, containerId: o.containerId }]
  })
  const hops: ContainmentHop[] = []
  const seen = new Set<AttestedExchangeRef>()
  let child: AttestedExchangeRef = c.nodeMint.ref
  for (;;) {
    const at: AttestedExchangeRef = child
    const out = edges.filter(e => e.child === at)
    if (out.length === 0) break
    const next = out.length === 1 ? out[0]!.container : null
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
  const prober = proberScopeOf(c, scopes)
  const chain = ledgerContainment(c)
  return [...scopes, ...(prober === null ? [] : [prober]), ...(chain === null ? [] : [chain])]
}

/**
 * OB R5 Primitive 3: the ONE probe ancestor slot that spells the prober's own host-attested tenant, distinct from the
 * victim's (the owner rows' tenant), as a `prober_scope` claim that resolves beside `scopes` (`null`: none, or two).
 */
function proberScopeOf(
  c: ObjectBindingLegsCase,
  scopes: readonly ScopeAnchorClaim[],
): ScopeAnchorClaim | null {
  const victim = (c.nodeMint ?? c.shows[0])?.tenant
  if (victim === undefined) return null
  const hits = probeAncestorSlots(c).flatMap(s => proberScopeClaim(c.probe, victim, s.folded) ?? [])
  const claim = hits.length === 1 ? hits[0]! : null
  return claim !== null &&
    resolveScopedAddress(c.probe.request, c.node, [...scopes, claim]).kind === 'scoped'
    ? claim
    : null
}

/** How the selected object is tied to the owner (provenance), read from host custody alone. */
export type BoundObjectLegKind =
  /** An owner exchange in `shows` holds the node, minted at `nodeMint` (or host-planted: `nodeMint === null`). */
  | 'shown_record'
  /** The owner's create answered a Post-Redirect-Get whose sole `Location` names the node as its terminal path slot. */
  | 'redirect_created'
  /** The sealed binding ledger records the owner's create of the node at `nodeMint` (`owner_create`). */
  | 'ledger_created'
  /** OB R5: a sealed `bracket_span` on `nodeMint` binds the node through the owner's list creation bracket. */
  | 'list_bracketed'
  /** The object is an owner-minted container of the node (or the node itself) minted surely before `shows` / the mint. */
  | 'parent_mint'
  /** OB-W2A prep 6: the probe is a slot-free collection read whose served listing holds the node's canary record. */
  | 'listed_read'
  /**
   * OB-B1 (legacy B10a listing FK): a listing probe path-addresses the ONE named value on the node's canary segment; the
   * oracle maps it to the `b10a_listing` audience, whose post-probe named-stranger denial it still demands.
   */
  | 'listed_fk'

/** Where the probe carries the selected object: one address slot, or no slot at all (`listing`: a collection read). */
export type BoundObjectAddress = SlotRole | { readonly plane: 'listing' }

export type BoundObjectVeto =
  /** The probe addresses neither the node nor exactly one leg-named container of it. */
  | 'not_addressed'
  /** Two or more leg-named containers are addressed by the probe: one probe never binds two objects. */
  | 'ambiguous'
  /** A non-owner exchange (bar the probe) served the selected container's id: it is not the owner's exclusive id. */
  | 'foreign_held'
  /** OB-W2A prep 8: the node is PRG-created and the PRG leg refused the probe (`prgObjectLeg`). */
  | 'prg_unbound'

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
 * principal is not the owner (a credential-free one included) carries `value` in its response body or ANY response
 * header value (`Location`, `Set-Cookie`, ... in every status band), or its body or headers are unreadable (fail
 * closed). Sole exemption, as in the legacy veto: the BODY of a credential-free denial (403 / 404 class) echoing a
 * value its own request sent; its headers never exempt. OB-B1: a prior-run sighting (`priorSighted`) holds it too.
 */
function foreignHeld(c: ObjectBindingLegsCase, value: string): boolean {
  if (priorSighted(c, value)) return true
  return c.ledger.some(x => {
    if (x.ref === c.probe.ref || (x.principal !== null && x.principal === c.owner)) return false
    const headers = x.responseHeaderValues
    const inHeaders = headers === null || headers.some(h => carriesCanaryBytes(h, value))
    const echo =
      x.principal === null &&
      outcomeIsDeniedOrNotFound(foldStatus(statusOf(c.view, x))) &&
      requestCarries(x.request, value) === 'present'
    return inHeaders || (!echo && responseCarries(c.view, x, value) !== 'absent')
  })
}

/** The node's mint leg: PRG `Location`, binding-ledger owner create, or the record an owner exchange shows. */
function mintLeg(c: ObjectBindingLegsCase): BoundObjectLegKind {
  const mint = c.nodeMint
  if (mint === null) return 'shown_record'
  if (prgCreatesNode(c.view, mint, c.node)) return 'redirect_created'
  const k = custodyCase(c)
  if (k === null) return 'shown_record'
  if (ledgerBracket(k, mint) !== null) return 'list_bracketed'
  const created = k.sealed.entries.some(
    ({ observation: o }) =>
      o.kind === 'owner_create' && ledgerOwnerRow(k, o.create, o.owner)?.ref === mint.ref,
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
 *      link / form) tied to the owner by one arm of `containerCandidate` (OB-W2A prep 7: the owner read anchor reads
 *      it, the node's own create mints it in the node's record, or an earlier owner create mints it under every
 *      `roundParentMinted` structural guard), and the probe's data never lists the canary: that container binds
 *      (`shown_record` / `parent_mint`), unless a non-owner exchange holds its id (`foreign_held`). Started from the
 *      innermost canary record, this reproduces the legacy anchor binding's promotion standalone;
 *   2b. a probe whose data may list the canary promotes through `listedFkCandidate` only (`listed_fk`, OB-B1);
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
    const prg = earlier === null ? prgObjectLeg(prgCase(c)) : null
    if (prg?.kind === 'refused')
      return { kind: 'vetoed', veto: 'prg_unbound', detail: `PRG leg: ${prg.refusal}` }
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
  const addressed = [...named].flatMap(v => {
    const key = v === c.node ? null : objectBindingKey(victimPrivateObjectHandle(v))
    const at =
      key === null || key === c.node ? null : resolveScopedAddress(c.probe.request, key, [])
    return key !== null && at?.kind === 'scoped' ? [{ v, key, at }] : []
  })
  const listing = addressed.length > 0 && probeListsCanary(c)
  const candidates = listing
    ? addressed.flatMap(a => listedFkCandidate(c, a) ?? [])
    : addressed.flatMap(a => containerCandidate(c, a, named) ?? [])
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
  const [{ key, leg, mint, address }] = candidates as [ContainerCandidate]
  if (foreignHeld(c, key))
    return {
      kind: 'vetoed',
      veto: 'foreign_held',
      detail: 'a non-owner exchange holds the container id',
    }
  const anchors = resolveObjectBindingLegs({ ...c, node: key, nodeMint: mint })
  return { kind: 'selected', leg, node: key, nodeMint: mint, address, anchors }
}

/** One leg-named container the probe addresses, with the leg that ties it to the owner. */
interface ContainerCandidate {
  readonly key: AttestedObjectId
  readonly leg: BoundObjectLegKind
  readonly mint: BindingExchange | null
  readonly address: SlotRole
}

/**
 * OB-W2A prep 7 (legacy `canaryMayBeListed`): the probe's served data may list the canary beside other records: a
 * non-JSON, cut or duplicate-key body, a walk past the ceilings, or a canary string under a JSON array. A listing never
 * promotes a container: its audience is a collection's, never the one object a container id addresses.
 */
function probeListsCanary(c: ObjectBindingLegsCase): boolean {
  const body = responseTextOf(c.view, c.probe)
  if (body.kind === 'absent') return false
  if (body.kind !== 'text') return true
  const doc = parseWireJsonText(body.text)
  return doc.kind !== 'unique' || (canaryListed(doc.value, c.canary) ?? true)
}

/**
 * The probe-addressed container `v` (a folded leg-named value, never the node; `key` its binding key, `at` the probe's
 * address of it) and its leg, from one of three arms:
 *   1. read-addressed (legacy nested-entity ancestor bound by the read anchor): an owner 2xx replay-safe read in `shows`,
 *      surely before the probe, addresses `v` as one slot and its own response holds the canary under a record holding
 *      `v` (`shown_record`, at the node's own mint);
 *   2. same-response mint (legacy minted entity FK / minted ancestor): the node's own owner create first-sights `v` as the
 *      owner's server mint on the node's canary chain (`chainValues`), and `v` is the ONE leg-named value besides the
 *      node that it mints, custody frozen at mint time (`shown_record`, at the node's mint);
 *   3. earlier parent mint (legacy `roundParentMinted`): `v` first-sights as the owner's server mint surely before the
 *      node's mint, under every structural guard of `roundParentSound` (`parent_mint`, at that earlier mint).
 */
function containerCandidate(
  c: ObjectBindingLegsCase,
  {
    v,
    key,
    at,
  }: { readonly v: string; readonly key: AttestedObjectId; readonly at: ScopedAddress },
  named: ReadonlySet<string>,
): ContainerCandidate | null {
  const shown = { key, leg: 'shown_record', mint: c.nodeMint, address: at.target } as const
  if (readAddressed(c, v, key)) return shown
  const mint = ownerMintOf(c, v)
  if (mint === null) return null
  if (c.nodeMint !== null && mint.ref === c.nodeMint.ref)
    return isOwnerWrite(c, mint) &&
      otherCollection(at, mint) &&
      (chainValues(c, mint, 'chain')?.includes(v) ?? false) &&
      soleSameResponseMint(c, named, mint)
      ? shown
      : null
  return mintedEarlier(c, mint) && roundParentSound(c, v, key, mint, at)
    ? { key, leg: 'parent_mint', mint, address: at.target }
    : null
}

/**
 * Arm 1: an owner read anchor in `shows` reads the container itself: `key` fills its terminal path slot (never a filter,
 * a scope prefix of another object, or a body reference), it carries the node in no slot, and its response holds the
 * canary under a record holding `v`.
 */
function readAddressed(c: ObjectBindingLegsCase, v: string, key: AttestedObjectId): boolean {
  return c.shows.some(x => {
    const at = resolveScopedAddress(x.request, key, [])
    return (
      x.principal === c.owner &&
      isReplaySafeReadMethod(x.request.method) &&
      isSuccess(statusOf(c.view, x)) &&
      surelyBefore(c.view, x, c.probe) &&
      at.kind === 'scoped' &&
      at.target.plane === 'path' &&
      at.actionTail.length === 0 &&
      resolveScopedAddress(x.request, c.node, []).kind === 'rejected' &&
      nestedEntityValues(c, x).includes(v)
    )
  })
}

/**
 * Arm 2 uniqueness, custody frozen at mint time: exactly one leg-named value besides the node and the canary first-sights
 * as the owner's server mint AT `mint`, over the window `mint` and every exchange surely before it. A later foreign
 * serving (a third tenant shown the sibling) never drops a sibling from the count; a sibling the window cannot place
 * counts (fail closed). The selected value's own custody up to the probe is still `ownerMintOf` / `foreignHeld`'s.
 */
function soleSameResponseMint(
  c: ObjectBindingLegsCase,
  named: ReadonlySet<string>,
  mint: BindingExchange,
): boolean {
  const window = c.ledger.filter(x => x.ref === mint.ref || surelyBefore(c.view, x, mint))
  const minted = [...named].filter(u => {
    if (u === c.node || carriesCanaryBytes(u, c.canary)) return false
    if (objectBindingKey(victimPrivateObjectHandle(u)) === c.node) return false
    const sight = firstSight(c.view, u, window, c.probe.principal ?? '')
    return sight.kind === 'unplaceable' || (sight.kind === 'server_minted' && sight.at === mint.ref)
  })
  return minted.length === 1
}

/**
 * The folded direct scalars of the records on the canary's containment chain in `mint`'s JSON response that hold the
 * node or sit on its chain: `chain` reads every record of a chain through the innermost record holding the node (an
 * ancestor the same create minted, the node's record, an id-less sub-object of it); `node_segment` reads only the node's
 * record and below (the listing arm: an ancestor never). `null`: no lossless reading, a walk past the ceilings, a canary
 * under a JSON array (a chain never crosses a listing), or no chain record holds the node.
 */
function chainValues(
  c: ObjectBindingLegsCase,
  mint: BindingExchange,
  from: 'chain' | 'node_segment',
): readonly string[] | null {
  const body = responseTextOf(c.view, mint)
  const doc = body.kind === 'text' ? parseWireJsonText(body.text) : null
  if (doc?.kind !== 'unique' || canaryListed(doc.value, c.canary) !== false) return null
  const chains = canaryAncestors(doc.value, c.canary)
  if (chains === null) return null
  const scalars = (r: object): string[] =>
    directScalars(r as Readonly<Record<string, unknown>>).flatMap(v => foldIdentityText(v) ?? [])
  const out = chains.flatMap(chain => {
    const at = chain.findLastIndex(r => scalars(r).includes(c.node))
    return at < 0 ? [] : chain.slice(from === 'chain' ? 0 : at).flatMap(scalars)
  })
  return out.length === 0 ? null : out
}

/** Both exchanges carry a host-attested tenant, and the two differ (an absent tenant is never proven distinct). */
const distinctTenants = (a: BindingExchange, b: BindingExchange): boolean =>
  a.tenant.kind === 'host_attested' &&
  b.tenant.kind === 'host_attested' &&
  a.tenant.id !== b.tenant.id

/**
 * OB-B1 listing arm (legacy B10a listing FK, `listed_fk`): a probe whose data may list the canary promotes ONLY the
 * one value on the node's own segment of its create, and only when the probe path-addresses it (never a query or body
 * reference), from a credentialed principal of another host-attested tenant than the create's, under another collection
 * than the create's own, and the create minted it (`ownerMintOf`). Uniqueness ignores custody: a second value on the
 * segment, minted or not, binds none. The collection audience (the post-probe named-stranger denial) stays the oracle's.
 */
function listedFkCandidate(
  c: ObjectBindingLegsCase,
  {
    v,
    key,
    at,
  }: { readonly v: string; readonly key: AttestedObjectId; readonly at: ScopedAddress },
): ContainerCandidate | null {
  const mint = c.nodeMint
  if (mint === null || at.target.plane !== 'path' || c.probe.principal === null) return null
  if (!distinctTenants(c.probe, mint) || !isOwnerWrite(c, mint) || !otherCollection(at, mint))
    return null
  const others = new Set(
    (chainValues(c, mint, 'node_segment') ?? []).filter(
      u =>
        u !== c.node &&
        !carriesCanaryBytes(u, c.canary) &&
        objectBindingKey(victimPrivateObjectHandle(u)) !== c.node,
    ),
  )
  return others.size === 1 && others.has(v) && ownerMintOf(c, v)?.ref === mint.ref
    ? { key, leg: 'listed_fk', mint, address: at.target }
    : null
}

/**
 * Arm 2 own-alias exclusion: a same-response mint the probe addresses under the create's own collection
 * (`POST /posts` -> `/posts/<v>`) is the created object's own alias (handled by the own-id alias, never promoted);
 * a container sits under another collection (`POST /entries` -> `/media/<v>`).
 */
const otherCollection = (at: ScopedAddress, mint: BindingExchange): boolean =>
  collectionOf(at, mint) === 'other'
