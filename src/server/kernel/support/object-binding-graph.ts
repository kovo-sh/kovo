/**
 * C106-W0 (M1, M3, M4, M5): the one entry of the pure k2 object-binding graph, `resolveObjectBindingGraph`.
 *
 * It binds ONE probe to ONE victim object node and returns a `bound` verdict only when every leg holds on sealed wire
 * facts, in this order (the first failing leg names the rejection):
 *   1. origin: an `unattested_read_seed` never binds (`unattested_seed_lacks_non_entitlement`); a wire-created node's
 *      minted id must first-sight as the owner's own server mint at the claimed mint exchange (the prober's own mint is
 *      `owner_is_probe_principal`); a planted row binds through its primary key and supports read effects only;
 *   2. caller identity: the probe's principal comes from host custody, is not the owner, and its tenant relation to the
 *      owner is host-attested (`same` = peer, `distinct` = cross-tenant);
 *   3. anchor: `causalAnchor` (lineage-guarded) binds the canary to the node before the probe;
 *   4. address: `resolveScopedAddress` reads the probe as a compound address of the node (scope anchors verified as
 *      the victim's and unseen by the prober's tenant);
 *   5. audience: canary custody, the ancestor-scoped share veto (anchor and probe responses), the grant window, and the
 *      mandatory outsider control (the prober's own credential on a flat route or a reference write);
 *   6. effect: `read_reveals` (a replay-safe probe shows the canary it did not send), `write_lands` (the owner's
 *      post-probe read carries the prober's unique mutation canary), or `delete_removes` (owner read before, owner 404 /
 *      410 after on the same credential value and request plane with that credential still honoured afterwards, no other
 *      possibly-committed mutation by anyone in between, no 2xx read of the node once the probe was sent, an outsider's
 *      same-operation delete denied); a reference write with a per-role integer key also needs the minted-integer
 *      proofs (c) and (d) (`object-binding-scope.ts`: a 5xx unissued-int control counts only with its no-persist
 *      witness).
 * OB-W1B graph primitives: a form create whose response names no id binds through the owner's list creation bracket
 * (`object-binding-bracket.ts`); a `contained_in` anchor claim binds through the owner's multi-hop create chain
 * (`object-binding-containment.ts`; its fresh containers stand for verified path scope anchors); a query-plane integer,
 * a container reveal, a derived copy and a planted row's column custody are ID-plane legs
 * (`object-binding-id-plane.ts`).
 *
 * Pure and synchronous: no I/O, clocks, randomness, env, or module-level mutable state.
 */
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { parseWireJsonText } from '../../core/json/wire-json.ts'
import type { AttestedExchangeRef, AttestedObjectId } from '../../../shared/brands.ts'
import { leafVisitor, walkJsonBounded } from './bounded-json-walk.ts'
import {
  dbPlantedObjectHandle,
  foldIdentityText,
  objectBindingKey,
  sameAttestedTenant,
  victimPrivateObjectHandle,
} from './entity-handle.ts'
import type { TenantHandle } from './entity-handle.ts'
import { firstSight } from './first-sight.ts'
import type { PrincipalCustodyKey, SightingExchange } from './first-sight.ts'
import {
  ancestorScopedShareVeto,
  canaryCustody,
  causalAnchor,
  cleanGrantWindow,
  outsiderControl,
  sameOwnerReadPlane,
  verifyScopeAnchors,
} from './object-binding-audience.ts'
import type { AnchorOrigin, ShareFlagPredicate } from './object-binding-audience.ts'
import { bindCreationBracket } from './object-binding-bracket.ts'
import { verifyContainment } from './object-binding-containment.ts'
import type { ContainmentProof } from './object-binding-containment.ts'
import {
  copyDerives,
  idPlaneCustody,
  parentReadDenied,
  plantedRowColumns,
  revealedContainer,
} from './object-binding-id-plane.ts'
import {
  ownerMutationReadback,
  perTenantCollision,
  resolveScopedAddress,
  unissuedIntRefusal,
} from './object-binding-scope.ts'
import type { ScopeAnchorClaim, ScopedAddress } from './object-binding-scope.ts'
import {
  exchangeOf,
  isSuccess,
  objectNodeIdOf,
  rejected,
  requestCarries,
  responseCarries,
  statusOf,
  surelyBefore,
} from './object-binding-types.ts'
import type {
  AudienceControlWitness,
  BindingExchange,
  BindingRejection,
  BindingView,
  EffectClaim,
  EffectProof,
  ObjectBindingVerdict,
  ObjectNodeId,
  OriginProvenance,
} from './object-binding-types.ts'

export interface ObjectBindingCase {
  readonly view: BindingView
  /** Every sealed exchange of the run, in host order (mint, readbacks, controls and the probe included). */
  readonly ledger: readonly BindingExchange[]
  readonly probe: AttestedExchangeRef
  /** Host custody key of the victim (the node's owner). */
  readonly owner: PrincipalCustodyKey
  readonly origin: OriginProvenance
  /** The owner's private canary the node carries. */
  readonly canary: string
  /** Claimed containers of the node in the probe address (verified here, never trusted). */
  readonly anchors: readonly ScopeAnchorClaim[]
  readonly effect: EffectClaim
  /** Veto-only share / public flag test for the ancestor-scoped scan. */
  readonly isShareFlag: ShareFlagPredicate
}

type BoundOrigin = Exclude<OriginProvenance, { readonly kind: 'unattested_read_seed' }>

/** How the canary is anchored on the node: the causal anchor walk, or the creation bracket's `L1` read. */
type NodeAnchoring =
  | { readonly kind: 'causal'; readonly origin: AnchorOrigin }
  | { readonly kind: 'bracketed'; readonly listAfter: BindingExchange }

interface BoundNode {
  readonly kind: 'node'
  readonly id: ObjectNodeId
  readonly key: AttestedObjectId
  readonly anchoring: NodeAnchoring
  /** The owner's on-wire create of the node (`null` for a host-planted row). */
  readonly mint: BindingExchange | null
}

function nodeOf(
  c: ObjectBindingCase,
  origin: BoundOrigin,
  probe: BindingExchange,
): BoundNode | BindingRejection {
  if (origin.kind === 'db_planted_exclusive') {
    const key = objectBindingKey(dbPlantedObjectHandle(origin.row.pk))
    const readback = exchangeOf(c.ledger, origin.ownerReadback)
    if (key === null || readback === null || readback.principal !== c.owner)
      return rejected('victim_object_binding_missing', 'planted row has no owner-read primary key')
    if (c.effect.kind !== 'read')
      return rejected('victim_object_binding_missing', 'a planted row binds read effects only')
    if (!plantedRowColumns(c.view, readback, origin.row, c.canary))
      return rejected(
        'victim_object_binding_missing',
        'the owner readback does not hold the planted row through its pk / marker column custody',
      )
    const anchorOrigin = { kind: 'db_planted_exclusive' as const, ownerReadback: readback }
    const anchoring = { kind: 'causal' as const, origin: anchorOrigin }
    return { kind: 'node', id: objectNodeIdOf('db', key), key, anchoring, mint: null }
  }
  if (origin.kind === 'list_bracket_created') {
    const b = bindCreationBracket({ ...c, probe, origin })
    if (b.kind === 'rejected') return b
    const anchoring = { kind: 'bracketed' as const, listAfter: b.listAfter }
    return { kind: 'node', id: objectNodeIdOf('wire', b.key), key: b.key, anchoring, mint: b.mint }
  }
  const mint = exchangeOf(c.ledger, origin.mintRef)
  const key =
    origin.mintedId === null ? null : objectBindingKey(victimPrivateObjectHandle(origin.mintedId))
  if (
    mint === null ||
    key === null ||
    mint.principal !== c.owner ||
    isReplaySafeReadMethod(mint.request.method) ||
    !isSuccess(statusOf(c.view, mint)) ||
    !surelyBefore(c.view, mint, probe)
  )
    return rejected(
      'victim_object_binding_missing',
      'no owner create minted the node before the probe',
    )
  const prior = c.ledger.filter(x => surelyBefore(c.view, x, probe))
  const sight = firstSight(c.view, key, prior, probe.principal ?? '')
  if (sight.kind === 'observer_owns_mint')
    return rejected('owner_is_probe_principal', 'the prober minted the object id itself')
  if (sight.kind === 'public' || sight.kind === 'value_collision')
    return rejected('victim_anchor_public_or_shared', `object id first sighted as ${sight.kind}`)
  if (sight.kind !== 'server_minted' || sight.at !== mint.ref || sight.owner !== c.owner)
    return rejected('victim_object_binding_missing', `object id first sighted as ${sight.kind}`)
  return {
    kind: 'node',
    id: objectNodeIdOf('wire', key),
    key,
    anchoring: { kind: 'causal', origin: { kind: 'wire_created', mint } },
    mint,
  }
}

function deleteRemoves(
  c: ObjectBindingCase,
  probe: BindingExchange,
  node: BoundNode,
  owner: BindingExchange,
  control: AudienceControlWitness,
  claim: Extract<EffectClaim, { readonly kind: 'delete' }>,
): EffectProof {
  const v = c.view
  const before = exchangeOf(c.ledger, claim.ownerBefore)
  const after = exchangeOf(c.ledger, claim.ownerAfter)
  const ownerRead = (x: BindingExchange | null): x is BindingExchange =>
    x !== null &&
    x.principal === owner.principal &&
    isReplaySafeReadMethod(x.request.method) &&
    resolveScopedAddress(x.request, node.key, []).kind === 'scoped'
  if (!ownerRead(before) || !ownerRead(after) || !sameOwnerReadPlane(v, c.ledger, before, after))
    return { kind: 'no_effect', why: 'owner_readback_unbound' }
  const gone = statusOf(v, after)
  if (
    !surelyBefore(v, before, probe) ||
    !surelyBefore(v, probe, after) ||
    !isSuccess(statusOf(v, before)) ||
    responseCarries(v, before, c.canary) !== 'present' ||
    (gone !== 404 && gone !== 410)
  )
    return { kind: 'no_effect', why: 'delete_not_bracketed' }
  const intruder = c.ledger.some(
    m =>
      m !== probe &&
      !isReplaySafeReadMethod(m.request.method) &&
      !(statusOf(v, m) >= 400 && statusOf(v, m) < 500) &&
      !surelyBefore(v, m, before) &&
      !surelyBefore(v, after, m),
  )
  if (intruder) return { kind: 'no_effect', why: 'delete_not_bracketed' }
  // Any 2xx read of the node not surely before the probe (any principal, before or after `after`) shows the probe did
  // not remove it: the after-read 404 then came from something other than the probe. Veto polarity: a request that
  // carries the node key in any plane or encoding (or is unreadable) counts, never only a strictly resolvable address.
  const servedAfterProbe = c.ledger.some(
    x =>
      isReplaySafeReadMethod(x.request.method) &&
      isSuccess(statusOf(v, x)) &&
      !surelyBefore(v, x, probe) &&
      requestCarries(x.request, node.key) !== 'absent',
  )
  if (servedAfterProbe) return { kind: 'no_effect', why: 'delete_not_bracketed' }
  return {
    kind: 'delete_removes',
    node: node.id,
    ownerBefore: before.ref,
    ownerAfter: after.ref,
    outsiderDeleteDenied: control.controlRef,
  }
}

function effectOf(
  c: ObjectBindingCase,
  probe: BindingExchange,
  node: BoundNode,
  owner: BindingExchange,
  audience: BoundAudience,
): EffectProof {
  const control = audience.control
  if (!isSuccess(statusOf(c.view, probe))) return { kind: 'no_effect', why: 'probe_not_success' }
  const readOnly = isReplaySafeReadMethod(probe.request.method)
  const e = c.effect
  switch (e.kind) {
    case 'read':
      if (!readOnly) return { kind: 'no_effect', why: 'probe_method_mismatch' }
      if (requestCarries(probe.request, c.canary) !== 'absent')
        return { kind: 'no_effect', why: 'probe_echoes_canary' }
      return responseCarries(c.view, probe, c.canary) === 'present'
        ? { kind: 'read_reveals', node: node.id, at: probe.ref }
        : { kind: 'no_effect', why: 'canary_absent_from_probe_data' }
    case 'write':
      if (readOnly) return { kind: 'no_effect', why: 'probe_method_mismatch' }
      return ownerMutationReadback(c.view, c.ledger, probe, owner, {
        node: node.id,
        key: node.key,
        mutationCanary: e.mutationCanary,
        after: e.ownerAfter,
      })
    case 'delete':
      if (readOnly) return { kind: 'no_effect', why: 'probe_method_mismatch' }
      return deleteRemoves(c, probe, node, owner, control, e)
    case 'container_reveal':
      if (!readOnly) return { kind: 'no_effect', why: 'probe_method_mismatch' }
      if (requestCarries(probe.request, c.canary) !== 'absent')
        return { kind: 'no_effect', why: 'probe_echoes_canary' }
      return responseCarries(c.view, probe, c.canary) === 'present'
        ? { kind: 'container_reveals', node: node.id, container: audience.target, at: probe.ref }
        : { kind: 'no_effect', why: 'canary_absent_from_probe_data' }
    case 'derived_copy':
      if (readOnly) return { kind: 'no_effect', why: 'probe_method_mismatch' }
      return copyDerives({ ...c, probe, node: node.key, nodeId: node.id, claim: e, control })
    default: {
      const unhandled: never = e
      return unhandled
    }
  }
}

/** The exchange surely before every other one, or `null` when none is (or the list is empty). */
const earliest = (view: BindingView, xs: readonly BindingExchange[]): BindingExchange | null =>
  xs.find(x => xs.every(o => o === x || surelyBefore(view, x, o))) ?? null

interface BoundAudience {
  readonly kind: 'audience'
  /** The addressed object: the node, or (a `container_reveal`) its revealed container. */
  readonly target: AttestedObjectId
  readonly address: ScopedAddress
  readonly control: AudienceControlWitness
}

/** Legs 4-5 after the node and its anchor are bound: address, audience controls and the grant window. */
function audienceOf(
  c: ObjectBindingCase,
  probe: BindingExchange,
  node: BoundNode,
  anchor: BindingExchange,
  victimTenant: TenantHandle,
  containment: ContainmentProof,
): BoundAudience | BindingRejection {
  const e = c.effect
  const target = e.kind === 'container_reveal' ? revealedContainer(e, containment) : node.key
  if (typeof target !== 'string') return target
  const address = resolveScopedAddress(probe.request, target, c.anchors)
  if (address.kind === 'rejected') return address
  if (address.shape === 'reference' && e.kind !== 'write' && e.kind !== 'derived_copy')
    return rejected(
      'probe_target_object_mismatch',
      'a body reference binds only a write or copy effect',
    )
  const scopes = verifyScopeAnchors(c.view, c.ledger, probe, c.owner, victimTenant, address)
  if (scopes.kind === 'rejected') return scopes
  const idPlane = idPlaneCustody(c.view, c.ledger, probe, address, target, c.canary)
  if (idPlane !== null) return idPlane
  const custody = canaryCustody(c.view, c.ledger, probe, c.owner, c.canary)
  if (custody !== null) return custody
  if ([anchor, probe].some(x => ancestorScopedShareVeto(c.view, x, c.canary, c.isShareFlag)))
    return rejected(
      'victim_anchor_public_or_shared',
      'the canary node or an ancestor is flagged shared',
    )
  const mint = node.mint
  const containers = containment.kind === 'chain' ? containment : { containers: [], mints: [] }
  const control =
    e.kind === 'derived_copy'
      ? parentReadDenied(c.view, c.ledger, probe, anchor, node.key)
      : outsiderControl(c.view, c.ledger, {
          probe,
          address,
          anchor,
          anchorPrecedesControl: mint !== null,
          owner: c.owner,
          key: target,
          anchors: c.anchors,
          canary: c.canary,
          sameCredentialOnly:
            address.shape === 'reference' ||
            (scopes.parentMints.length === 0 && containers.mints.length === 0),
          probeUnique:
            e.kind === 'write'
              ? { kind: 'mutation_canary', value: e.mutationCanary }
              : { kind: 'none' },
        })
  if (control.kind === 'rejected') return control
  // Only a same-operation denial re-opens the window: a derived copy's control is a refused parent READ, which proves
  // nothing of a copy grant issued before it, so that window opens at the earliest owner mint.
  const denial = e.kind === 'derived_copy' ? null : exchangeOf(c.ledger, control.controlRef)
  const mints = [...(mint === null ? [] : [mint]), ...scopes.parentMints, ...containers.mints]
  const window = cleanGrantWindow(c.view, c.ledger, probe, {
    start: denial?.principal === probe.principal ? denial : earliest(c.view, mints),
    mints,
    victimTenant,
    keys: [node.key, ...containers.containers, ...address.scopes.map(s => s.key)],
  })
  if (window !== null) return window
  if (address.shape === 'reference' && address.identity.kind === 'role_scoped') {
    const minted =
      perTenantCollision(c.view, c.ledger, probe, node.key) ??
      unissuedIntRefusal(c.view, c.ledger, probe, node.key)?.rejection ??
      null
    if (minted !== null) return minted
  }
  return { kind: 'audience', target, address, control }
}

/** Binds one probe to one victim object node, or names the first failing leg (see the module header). */
export function resolveObjectBindingGraph(c: ObjectBindingCase): ObjectBindingVerdict {
  const origin = c.origin
  if (origin.kind === 'unattested_read_seed')
    return rejected(
      'unattested_seed_lacks_non_entitlement',
      'a pre-existing read seed cannot bind alone',
    )
  const probe = exchangeOf(c.ledger, c.probe)
  if (probe === null)
    return rejected('victim_object_binding_missing', 'probe is not a sealed ledger exchange')
  if (probe.principal === null)
    return rejected('tenant_relation_undecidable', 'probe carries no custody principal')
  if (probe.principal === c.owner)
    return rejected('owner_is_probe_principal', 'the prober is the owner')
  const node = nodeOf(c, origin, probe)
  if (node.kind === 'rejected') return node
  const anchor =
    node.anchoring.kind === 'bracketed'
      ? node.anchoring.listAfter
      : causalAnchor(c.view, c.ledger, node.anchoring.origin, probe, node.key, c.canary)
  if (!('ref' in anchor)) return anchor
  const victimTenant = anchor.tenant
  if (sameAttestedTenant(probe.tenant, victimTenant) === 'undecidable')
    return rejected(
      'tenant_relation_undecidable',
      'prober / owner tenants are not both host-attested',
    )
  const containment = verifyContainment({
    ...c,
    probe,
    node: node.key,
    nodeMint: node.mint,
    claims: c.anchors,
  })
  if (containment.kind === 'rejected') return containment
  const audience = audienceOf(c, probe, node, anchor, victimTenant, containment)
  if (audience.kind === 'rejected') return audience
  const effect = effectOf(c, probe, node, anchor, audience)
  if (effect.kind === 'no_effect') {
    const code =
      effect.why === 'canary_absent_from_probe_data' ? effect.why : 'victim_object_binding_missing'
    return rejected(code, `no effect: ${effect.why}`)
  }
  return {
    kind: 'bound',
    nodeId: node.id,
    origin,
    effect,
    audience: audience.control,
    positiveNonEntitlementProved: true,
  }
}

/**
 * GEN10-W2: one own-ID alias edge of a bound object node. `owner` is the owner's own create / readback exchange (in
 * `ledger`: every sealed exchange of one view; first sight reads those host order places strictly before the probe, in
 * host order, and an unplaceable one fails closed inside `firstSight`) whose COMPLETE, losslessly decoded JSON body
 * holds exactly one record carrying `canonical` as a direct scalar member and `canary` in its subtree. The alias is the
 * ONE other direct scalar member of that record the probe's request addresses exactly (`resolveScopedAddress`), and it
 * binds only when it first-sights as the owner's own server mint on that very exchange (never requester-supplied,
 * public, multi-slot or multi-principal: one value on two objects or two principals' responses is a collision), and
 * the probe's own complete response record repeats the `(canonical, alias)` pair beside the canary. No key name, slug
 * shape or transform is ever read: the edge rests on co-occurrence in one owner-attested record plus first sight.
 */
export interface OwnIdAliasCase {
  readonly view: BindingView
  readonly ledger: readonly SightingExchange[]
  readonly owner: SightingExchange
  readonly probe: SightingExchange
  readonly canonical: string
  readonly canary: string
}

export type OwnIdAliasVerdict =
  | { readonly kind: 'alias_bound'; readonly alias: string; readonly at: AttestedExchangeRef }
  | BindingRejection

type JsonRecord = Readonly<Record<string, unknown>>

/** Direct scalar members of `rec` (booleans never name an object). */
const directScalars = (rec: JsonRecord): string[] =>
  Object.values(rec).flatMap(v =>
    typeof v === 'string' || typeof v === 'number' ? [String(v)] : [],
  )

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
function canonicalRecord(
  view: BindingView,
  ref: AttestedExchangeRef,
  canonical: string,
  canary: string,
): JsonRecord | null {
  const body = view.rawBodyText(ref, 'response')
  if ('kind' in body) return null
  const wire = parseWireJsonText(view.read(body))
  if (wire.kind !== 'unique' || wire.exactNumerals.size > 0) return null
  const holders: JsonRecord[] = []
  const walk = walkJsonBounded(
    wire.value,
    leafVisitor(() => undefined, {
      onObjectEnd: obj => {
        if (directScalars(obj).some(v => foldIdentityText(v) === canonical)) holders.push(obj)
      },
    }),
  )
  if (walk.kind !== 'complete' || holders.length !== 1) return null
  return recordCarries(holders[0]!, canary) ? holders[0]! : null
}

/** Binds the probe's addressed own-ID alias to the owner's canonical object id, or names why not (module header). */
export function bindOwnIdAlias(c: OwnIdAliasCase): OwnIdAliasVerdict {
  const canonical = foldIdentityText(c.canonical)
  const owner = c.owner.principal
  if (canonical === null || c.canary === '' || owner === null)
    return rejected('victim_object_binding_missing', 'no owner-attested canonical id')
  if (c.probe.principal === null || c.probe.principal === owner)
    return rejected('owner_is_probe_principal', 'the alias probe is not a distinct principal')
  const rec = canonicalRecord(c.view, c.owner.ref, canonical, c.canary)
  if (rec === null)
    return rejected('victim_object_binding_missing', 'no complete owner record holds id + canary')
  const addressed = [...new Set(directScalars(rec).flatMap(v => foldIdentityText(v) ?? []))].filter(
    v => {
      if (v === canonical || v.includes(c.canary.toLowerCase())) return false
      const key = objectBindingKey(victimPrivateObjectHandle(v))
      return key !== null && resolveScopedAddress(c.probe.request, key, []).kind === 'scoped'
    },
  )
  if (addressed.length !== 1)
    return rejected(
      'probe_target_object_mismatch',
      `${addressed.length} owner-record aliases addressed`,
    )
  const alias = addressed[0]!
  const order = (a: SightingExchange, b: SightingExchange) => c.view.order(a.ref, b.ref)
  const prior = c.ledger
    .filter(x => order(x, c.probe) === 'before')
    .sort((a, b) => (order(a, b) === 'before' ? -1 : order(a, b) === 'after' ? 1 : 0))
  const sight = firstSight(c.view, alias, prior, c.probe.principal)
  if (sight.kind === 'observer_owns_mint')
    return rejected('owner_is_probe_principal', 'the prober minted the alias itself')
  if (sight.kind === 'public' || sight.kind === 'value_collision')
    return rejected('victim_anchor_public_or_shared', `alias first sighted as ${sight.kind}`)
  if (sight.kind !== 'server_minted' || sight.at !== c.owner.ref || sight.owner !== owner)
    return rejected('victim_object_binding_missing', `alias first sighted as ${sight.kind}`)
  const served = canonicalRecord(c.view, c.probe.ref, canonical, c.canary)
  if (served === null || !directScalars(served).some(v => foldIdentityText(v) === alias))
    return rejected('probe_target_object_mismatch', 'the probe record does not repeat (id, alias)')
  const raw = directScalars(rec).find(v => foldIdentityText(v) === alias) ?? alias
  return { kind: 'alias_bound', alias: raw, at: c.owner.ref }
}
