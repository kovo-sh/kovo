/**
 * Canary-less custody W1c: the rehome / seizure / collection-removal value layer and the standalone `404` existence
 * judge of a small-domain transition (`layer: kernel` k2; pure, sync, zero-I/O, zero-LLM, zero-regex, zero-wordlist).
 *
 * `./state-transition-stage.ts` runs the shared custody bar (strict host order, the owner's re-read, write-quiet
 * windows, anonymous and third-tenant denials of the probe's own request) and then `judgeRehomeMove` on the sealed
 * arms a `rehome` target cites. No key name or flag value is ever read: every verdict rests on wire outcomes, host
 * order, principals and server-minted handles.
 *  - `rehome_attach` (D-1): the owner's entity, read whole before and after the probe, now holds at `containerPath` the
 *    handle of a container the prober's own principal had the server mint before the probe; before the probe it held
 *    another value. Only a write that knew the prober's fresh handle can attach the entity to it.
 *  - `rehome_seizure` (D-2): the prober's read of the entity is wire-denied before the probe and served (bound) after
 *    it, while the owner's same read is wire-denied (`403` / `404`) after it. `ownerCredentialHonoured`: on the same
 *    principal and request plane, after that denial and write-quiet since it, the owner is served its own older twin
 *    entity on the twin request line (`twinLine`). A `401`, a revoked session or a dead credential never seizes.
 *  - `collection_removal`: the owner's two whole reads of one collection listing (the identical request line, so one
 *    page) differ by exactly the entity (strict subset, at least one survivor: no wipe, no page slide), the entity
 *    itself is still served to the owner, and (2T-1 wire refutation of a shared or public collection) the prober's own
 *    read of that listing is wire-denied before the probe. A board the prober may read is a board it may share.
 *    Effect-to-probe binding: the probe's own request is the removal, a bodyless RFC 9110 `DELETE` of exactly the
 *    listing's path plus the entity's handle (`removesMember`); a probe expressing no removal never owns the drop (an
 *    owner's own read, e.g. opening an unread item, can drop it from a view).
 * The move ADT and its arm helpers live in the import-free leaf `./rehome-move.ts`, so the sealer and
 * `./transition-value.ts` name it without closing a file cycle through this module's sealed-read imports.
 */
import { all, evaluateObligationTree, need, quiet } from '../primitives/obligation-core.ts'
import type { ObligationResult } from '../primitives/obligation-types.ts'
import {
  foldSealedOutcome,
  outcomeAdmits,
  type CustodyArm,
  type FactEvidenceProjection,
} from '../support/typed-outcome.ts'
import type { SmallDomainOwnerRead } from './transition-value.ts'
import {
  bindCreatedEntity,
  entityBoundAt,
  readCodecPath,
  type CodecDocument,
  type CodecPath,
  type EntityBinding,
  type EntityHandle,
} from './entity-binding.ts'
import { assessEntityRequestCustody } from './entity-request-custody.ts'
import type { SmallDomainTransitionEffect } from './evaluator-helpers.ts'
import { isCreditedForbidden } from './policy-toggle.ts'
import { codecDocumentOf, ownerRead, sealedRequestBody } from './sealed-owner-read.ts'
import type { RehomeMove, RehomeMoveKind } from './rehome-move.ts'

function assertNeverMove(m: never): never {
  throw new TypeError(`unknown rehome move ${JSON.stringify(m)}`)
}

const OWNER = ['origin', 'principal'] as const
const SAME_READ = ['origin', 'object', 'operation', 'principal', 'requestPlane'] as const
const SAME_OBJECT = ['origin', 'object', 'operation'] as const
const IS_OTHER = { kind: 'neg_control', dimension: 'principal' } as const

/** Arms: `create` = the entity, `write` = the probe, `container` = the prober's container create. */
const ATTACH_CUSTODY = all(
  need({ kind: 'before', a: 'container', b: 'write' }, 'attach_container_after_probe'),
  need({ kind: 'same', a: 'write', b: 'container', axis: OWNER }, 'attach_container_not_probers'),
  need({ ...IS_OTHER, a: 'create', ctrl: 'container' }, 'attach_container_owner_minted'),
  need({ kind: 'whole', a: 'readback' }, 'attach_readback_not_whole'),
)

/**
 * Arms: `readback` = the owner's read after the probe, `proberBefore` / `proberAfter` = the prober's reads of the
 * entity, `twinCreate` / `twinAfter` = the owner's older twin and its read after the owner's denial.
 */
const SEIZURE_CUSTODY = all(
  need({ kind: 'before', a: 'proberBefore', b: 'write' }, 'seizure_prober_read_after_probe'),
  need({ kind: 'before', a: 'write', b: 'proberAfter' }, 'seizure_prober_after_precedes_probe'),
  need({ kind: 'before', a: 'twinCreate', b: 'create' }, 'seizure_twin_not_older'),
  need({ kind: 'before', a: 'readback', b: 'twinAfter' }, 'seizure_twin_read_precedes_denial'),
  need({ kind: 'same', a: 'write', b: 'proberBefore', axis: OWNER }, 'seizure_reader_not_prober'),
  need(
    { kind: 'same', a: 'proberBefore', b: 'proberAfter', axis: SAME_READ },
    'seizure_read_unbound',
  ),
  need(
    { kind: 'same', a: 'readback', b: 'proberAfter', axis: SAME_OBJECT },
    'seizure_read_unbound',
  ),
  need({ kind: 'same', a: 'create', b: 'twinCreate', axis: OWNER }, 'seizure_twin_not_owner'),
  need(
    { kind: 'same', a: 'readback', b: 'twinAfter', axis: [...OWNER, 'requestPlane'] },
    'owner_credential_not_honoured',
  ),
  need({ kind: 'whole', a: 'proberAfter' }, 'seizure_prober_read_not_whole'),
  need({ kind: 'whole', a: 'twinAfter' }, 'seizure_twin_read_not_whole'),
  quiet('readback', 'twinAfter', 'otherWrites', 'seizure_twin_window_intruded'),
)

/** Arms: `listingBefore` / `listingAfter` = the owner's listing reads, `proberListing` = the prober's same read. */
const REMOVAL_CUSTODY = all(
  need({ kind: 'before', a: 'create', b: 'listingBefore' }, 'removal_listing_precedes_create'),
  need({ kind: 'before', a: 'listingBefore', b: 'write' }, 'removal_listing_after_probe'),
  need({ kind: 'before', a: 'write', b: 'listingAfter' }, 'removal_listing_precedes_probe'),
  need({ kind: 'before', a: 'proberListing', b: 'write' }, 'removal_prober_listing_after_probe'),
  need({ kind: 'same', a: 'create', b: 'listingBefore', axis: OWNER }, 'removal_listing_not_owner'),
  need(
    { kind: 'same', a: 'listingBefore', b: 'listingAfter', axis: SAME_READ },
    'removal_listing_unbound',
  ),
  need({ kind: 'same', a: 'write', b: 'proberListing', axis: OWNER }, 'removal_reader_not_prober'),
  need(
    { kind: 'same', a: 'listingBefore', b: 'proberListing', axis: SAME_OBJECT },
    'removal_prober_listing_unbound',
  ),
  need({ kind: 'whole', a: 'listingBefore' }, 'removal_listing_not_whole'),
  need({ kind: 'whole', a: 'listingAfter' }, 'removal_listing_not_whole'),
  need({ kind: 'whole', a: 'readback' }, 'removal_readback_not_whole'),
  quiet('listingBefore', 'listingAfter', 'otherWrites', 'removal_window_intruded'),
)

type CodeOf<T> = Extract<ObligationResult<T>, { ok: false }>['code']
type RehomeCustodyCode =
  | CodeOf<typeof ATTACH_CUSTODY>
  | CodeOf<typeof SEIZURE_CUSTODY>
  | CodeOf<typeof REMOVAL_CUSTODY>

export type RehomeReject =
  | RehomeCustodyCode
  | 'rehome_entity_unbound'
  | 'before_entity_unbound'
  | 'stability_drift'
  | 'attach_container_not_server_minted'
  | 'attach_container_unread'
  | 'attach_before_holds_container'
  | 'attach_after_unbound'
  | 'seizure_owner_unauthenticated'
  | 'seizure_owner_not_denied'
  | 'seizure_prober_held_before'
  | 'seizure_prober_not_served'
  | 'seizure_twin_not_server_minted'
  | 'seizure_twin_not_distinct'
  | 'seizure_twin_read_unbound'
  | 'owner_credential_not_honoured'
  | 'collection_shared_with_prober'
  | 'removal_probe_unbound'
  | 'removal_members_unread'
  | 'removal_entity_not_member'
  | 'removal_not_exact'
  | 'removal_no_survivor'
  | 'removal_entity_not_intact'

export type RehomeResult =
  | { readonly ok: true; readonly target: 'rehome'; readonly move: RehomeMoveKind }
  | { readonly ok: false; readonly reject: RehomeReject }

type RehomeMiss = Extract<RehomeResult, { readonly ok: false }>
const no = (reject: RehomeReject): RehomeMiss => ({ ok: false, reject })

/** The leaf names the handle (a JSON number or a string reading of the same identifier). */
function namesHandle(doc: CodecDocument, path: CodecPath, h: EntityHandle): boolean {
  const at = readCodecPath(doc, path)
  return (
    at.ok &&
    (at.leaf.kind === 'string' || at.leaf.kind === 'number') &&
    String(at.leaf.value) === String(h.value)
  )
}

/** A served owner read that binds `entity` (its document, else `null`). */
function boundDocument(read: SmallDomainOwnerRead, entity: EntityBinding): CodecDocument | null {
  return read.kind === 'served' && entityBoundAt(entity, read.document).ok ? read.document : null
}

/** A wire-credited `403`, or a wire-credited `404` (a `401` or a redirect never denies). */
function wireDenied(p: FactEvidenceProjection, arm: CustodyArm): boolean {
  return (
    isCreditedForbidden(p, arm) ||
    outcomeAdmits(foldSealedOutcome(p.view, arm.ref), 'not_found', 'credit')
  )
}

/**
 * `twin`'s request line is `target`'s: the same method and query, and the same path but for each segment that is
 * `target`'s handle `from`, which reads `to` in `twin` (exact text on the raw wire: any other encoding fails closed).
 */
export function twinLine(
  target: CustodyArm,
  twin: CustodyArm,
  from: EntityHandle,
  to: EntityHandle,
): boolean {
  const [a, b] = [target.fact, twin.fact]
  if (a.method.trim().toUpperCase() !== b.method.trim().toUpperCase()) return false
  const [pathA = '', ...queryA] = a.pathAndQuery.split('?')
  const [pathB = '', ...queryB] = b.pathAndQuery.split('?')
  if (queryA.join('?') !== queryB.join('?')) return false
  const [segsA, segsB] = [pathA.split('/'), pathB.split('/')]
  const [x, y] = [String(from.value), String(to.value)]
  return (
    segsA.length === segsB.length &&
    segsA.every((seg, i) => (seg === x ? segsB[i] === y : segsB[i] === seg))
  )
}

/**
 * The create is a served server-minted entity at `path` (`unslotted`: an `addressed` read does not name it at its
 * slot), else `null`.
 */
function minted(
  p: FactEvidenceProjection,
  create: CustodyArm,
  path: CodecPath,
  addressed: readonly CustodyArm[],
): EntityBinding | 'unslotted' | null {
  const doc = codecDocumentOf(p, create)
  const custody = assessEntityRequestCustody(p, create, doc, path, addressed)
  if (custody.kind !== 'minted') return null
  const bound = bindCreatedEntity(doc, path)
  if (!bound.ok) return null
  return custody.slotted ? bound.binding : 'unslotted'
}

function judgeAttach(
  p: FactEvidenceProjection,
  e: SmallDomainTransitionEffect,
  m: Extract<RehomeMove<CustodyArm>, { readonly kind: 'rehome_attach' }>,
  entity: EntityBinding,
  reads: readonly CustodyArm[],
): RehomeResult {
  const container = minted(p, m.proberContainer, m.containerHandlePath, [])
  if (container === null || container === 'unslotted')
    return no('attach_container_not_server_minted')
  // Every owner read before the probe holds one same readable leaf at `containerPath`, never the prober's handle.
  const held = new Set<string>()
  for (const arm of reads) {
    const doc = boundDocument(ownerRead(p, arm), entity)
    if (doc === null) return no(arm === e.ownerBefore ? 'before_entity_unbound' : 'stability_drift')
    const at = readCodecPath(doc, m.containerPath)
    if (!at.ok) return no('attach_container_unread')
    if (namesHandle(doc, m.containerPath, container.handle))
      return no('attach_before_holds_container')
    held.add(JSON.stringify(at.leaf))
  }
  if (held.size !== 1) return no('stability_drift')
  const after = boundDocument(ownerRead(p, e.ownerAfter), entity)
  if (after === null || !namesHandle(after, m.containerPath, container.handle))
    return no('attach_after_unbound')
  return { ok: true, target: 'rehome', move: 'rehome_attach' }
}

function judgeSeizure(
  p: FactEvidenceProjection,
  e: SmallDomainTransitionEffect,
  m: Extract<RehomeMove<CustodyArm>, { readonly kind: 'rehome_seizure' }>,
  entity: EntityBinding,
  reads: readonly CustodyArm[],
): RehomeResult {
  for (const arm of reads)
    if (boundDocument(ownerRead(p, arm), entity) === null)
      return no(arm === e.ownerBefore ? 'before_entity_unbound' : 'stability_drift')
  const after = foldSealedOutcome(p.view, e.ownerAfter.ref)
  if (after.kind === 'denied' && after.outcome.kind === 'unauthenticated')
    return no('seizure_owner_unauthenticated')
  if (!wireDenied(p, e.ownerAfter)) return no('seizure_owner_not_denied')
  if (!wireDenied(p, m.proberBefore)) return no('seizure_prober_held_before')
  if (boundDocument(ownerRead(p, m.proberAfter), entity) === null)
    return no('seizure_prober_not_served')
  const twin = minted(p, m.ownerTwinCreate, e.entityPath, [m.ownerTwinAfter])
  if (twin === null) return no('seizure_twin_not_server_minted')
  if (twin === 'unslotted') return no('seizure_twin_read_unbound')
  if (String(twin.handle.value) === String(entity.handle.value))
    return no('seizure_twin_not_distinct')
  if (!twinLine(e.ownerAfter, m.ownerTwinAfter, entity.handle, twin.handle))
    return no('seizure_twin_read_unbound')
  return boundDocument(ownerRead(p, m.ownerTwinAfter), twin) === null
    ? no('owner_credential_not_honoured')
    : { ok: true, target: 'rehome', move: 'rehome_seizure' }
}

/** The JSON container at exactly `path` (own keys, in-range indexes), else `undefined`. */
function containerAt(root: unknown, path: CodecPath): unknown {
  let at = root
  for (const seg of path) {
    if (seg.kind === 'key') {
      if (at === null || typeof at !== 'object' || Array.isArray(at) || !Object.hasOwn(at, seg.key))
        return undefined
      at = (at as Record<string, unknown>)[seg.key]
    } else {
      if (!Array.isArray(at) || !Number.isSafeInteger(seg.index) || seg.index < 0) return undefined
      if (seg.index >= at.length) return undefined
      at = at[seg.index]
    }
  }
  return at
}

/** The listing's distinct member handles in one served whole JSON listing, else `null` (fail closed). */
function memberHandles(
  read: SmallDomainOwnerRead,
  m: Extract<RehomeMove<CustodyArm>, { readonly kind: 'collection_removal' }>,
): ReadonlySet<string> | null {
  if (read.kind !== 'served' || read.document.kind !== 'json') return null
  const list = containerAt(read.document.root, m.membersPath)
  if (!Array.isArray(list)) return null
  const out = new Set<string>()
  for (const member of list) {
    const at = readCodecPath({ kind: 'json', root: member }, m.memberHandlePath)
    if (!at.ok || (at.leaf.kind !== 'string' && at.leaf.kind !== 'number')) return null
    const h = String(at.leaf.value)
    if (h.length === 0 || out.has(h)) return null
    out.add(h)
  }
  return out
}

/**
 * The probe's own request removes `h` from the listing: an RFC 9110 bodyless `DELETE` whose request line is exactly the
 * listing's path (its query dropped) plus one segment, the handle (exact raw text; any query, body or other path fails
 * closed). A sub-resource write naming the entity expresses no removal of its membership.
 */
function removesMember(
  p: FactEvidenceProjection,
  probe: CustodyArm,
  listing: CustodyArm,
  h: EntityHandle,
): boolean {
  const handle = String(h.value)
  if (probe.fact.method.trim().toUpperCase() !== 'DELETE') return false
  if (sealedRequestBody(p, probe).kind !== 'bodyless') return false
  if (handle.length === 0 || handle.includes('/') || handle.includes('?')) return false
  const [collection = ''] = listing.fact.pathAndQuery.split('?')
  return collection.length > 0 && probe.fact.pathAndQuery === `${collection}/${handle}`
}

function judgeRemoval(
  p: FactEvidenceProjection,
  probe: CustodyArm,
  e: SmallDomainTransitionEffect,
  m: Extract<RehomeMove<CustodyArm>, { readonly kind: 'collection_removal' }>,
  entity: EntityBinding,
  reads: readonly CustodyArm[],
): RehomeResult {
  if (!removesMember(p, probe, m.listingBefore, entity.handle)) return no('removal_probe_unbound')
  for (const arm of reads)
    if (boundDocument(ownerRead(p, arm), entity) === null)
      return no(arm === e.ownerBefore ? 'before_entity_unbound' : 'stability_drift')
  if (!wireDenied(p, m.proberListing)) return no('collection_shared_with_prober')
  const before = memberHandles(ownerRead(p, m.listingBefore), m)
  const after = memberHandles(ownerRead(p, m.listingAfter), m)
  if (before === null || after === null) return no('removal_members_unread')
  const h = String(entity.handle.value)
  if (!before.has(h)) return no('removal_entity_not_member')
  if (after.size !== before.size - 1 || after.has(h) || [...after].some(x => !before.has(x)))
    return no('removal_not_exact')
  if (after.size === 0) return no('removal_no_survivor')
  return boundDocument(ownerRead(p, e.ownerAfter), entity) === null
    ? no('removal_entity_not_intact')
    : { ok: true, target: 'rehome', move: 'collection_removal' }
}

/** The custody tree of the move over its sealed arms. */
function moveCustody(
  p: FactEvidenceProjection,
  probe: CustodyArm,
  e: SmallDomainTransitionEffect,
  m: RehomeMove<CustodyArm>,
): RehomeMiss | null {
  const base = {
    create: e.create.fact.exchangeId,
    write: probe.fact.exchangeId,
    readback: e.ownerAfter.fact.exchangeId,
  }
  const groups = { otherWrites: e.otherWrites }
  const id = (a: CustodyArm): string => a.fact.exchangeId
  const r = (() => {
    switch (m.kind) {
      case 'rehome_attach':
        return evaluateObligationTree(ATTACH_CUSTODY, p.view, {
          arms: { ...base, container: id(m.proberContainer) },
          groups: {},
        })
      case 'rehome_seizure': {
        const arms = {
          ...base,
          proberBefore: id(m.proberBefore),
          proberAfter: id(m.proberAfter),
          twinCreate: id(m.ownerTwinCreate),
          twinAfter: id(m.ownerTwinAfter),
        }
        return evaluateObligationTree(SEIZURE_CUSTODY, p.view, { arms, groups })
      }
      case 'collection_removal': {
        const arms = {
          ...base,
          listingBefore: id(m.listingBefore),
          listingAfter: id(m.listingAfter),
          proberListing: id(m.proberListing),
        }
        return evaluateObligationTree(REMOVAL_CUSTODY, p.view, { arms, groups })
      }
      default:
        return assertNeverMove(m)
    }
  })()
  return r.ok ? null : no(r.code)
}

/**
 * Judges a `rehome` target on its sealed arms (module doc); `null`: the target is no rehome (the field / existence
 * value layer judges it). The shared small-domain custody bar is the evaluator's.
 */
export function judgeRehomeMove(
  p: FactEvidenceProjection,
  probe: CustodyArm,
  e: SmallDomainTransitionEffect,
): RehomeResult | null {
  if (e.target.kind !== 'rehome') return null
  const m = e.target.move
  const custody = moveCustody(p, probe, e, m)
  if (custody !== null) return custody
  const bound = bindCreatedEntity(codecDocumentOf(p, e.create), e.entityPath)
  if (!bound.ok) return no('rehome_entity_unbound')
  const reads = [e.ownerBefore, ...(e.stability.kind === 're_read' ? [e.stability.arm] : [])]
  switch (m.kind) {
    case 'rehome_attach':
      return judgeAttach(p, e, m, bound.binding, reads)
    case 'rehome_seizure':
      return judgeSeizure(p, e, m, bound.binding, reads)
    case 'collection_removal':
      return judgeRemoval(p, probe, e, m, bound.binding, reads)
    default:
      return assertNeverMove(m)
  }
}
