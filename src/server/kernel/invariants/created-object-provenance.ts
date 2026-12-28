/**
 * c60-68c21e90c7: the in-run creation veto of the authorization assessors. A peer's 403 on an object the probe's own
 * principal created in this run is the app working, so it proves no role or tenant gate the probe crossed.
 *
 * Veto polarity throughout: the creation counts unless host order proves it came after the target, and the transcript
 * window is read in host order only (a transcript-only creation has no citation position).
 *
 * Pure and synchronous: no I/O, clocks, randomness, or module-level mutable state.
 */
import { isAnonymousActor } from '../../proof-kernel/publicness.ts'
import { foldStatus, outcomeIsClientRejection, outcomeIsOk } from '../support/typed-outcome.ts'
import type { ImpactStep } from '../ir/oracle-invariants-types.ts'
import { selfReadJsonReadings } from './authorization-step-readings.ts'
import {
  type HostOrderOf,
  pathAddressesResource,
  requestMayNameId,
  sameImpactPrincipal,
  stepMayNameId,
} from './impact-step-binding.ts'
import { isUnknownDerivedPrincipal, stepMayMutate } from './oracle-invariants-1.ts'
import { ROUTE_PREFIX_OR_VERSION_RE } from './oracle-invariants-2.ts'

/** The caller's object-id readers, injected so this leaf never imports the assessor modules that import it. */
export interface ObjectIdReaders {
  /** Every resource id a JSON value carries (`resourceIdsInJson`). */
  readonly idsOf: (json: unknown) => ReadonlySet<string>
  /** The own root id of one record (`rootOwnId`). */
  readonly rootId: (json: unknown) => string | null
  /** The request target names one object, not a collection or page (`isObjectScopedRequest`). */
  readonly objectScoped: (target: { readonly pathAndQuery: string }) => boolean
}

const decodeSegment = (segment: string): string => {
  try {
    return decodeURIComponent(segment)
  } catch (err) {
    if (err instanceof URIError) return segment // an undecodable segment is compared as sent
    throw err
  }
}

const pathSegments = (path: string): readonly string[] =>
  path.split('/').filter(Boolean).map(decodeSegment)
/** Decoded path segments of a request target (query and fragment dropped). */
const segmentsOf = (target: string | undefined): readonly string[] =>
  pathSegments((target ?? '').split('?')[0]!.split('#')[0]!)
/** Decoded path segments of a `Location` value, absolute or relative. */
const locationSegments = (value: string): readonly string[] => {
  const base = 'http://location.invalid'
  return URL.canParse(value, base) ? pathSegments(new URL(value, base).pathname) : []
}
const targetSegments = (s: ImpactStep): readonly string[] => segmentsOf(s.pathAndQuery ?? s.route)
const sameSegments = (a: readonly string[], b: readonly string[]): boolean =>
  a.length === b.length && a.every((seg, i) => seg === b[i])

/** The object id a creation's `Location` / `Content-Location` names: a 2xx's last segment, else only an id-like one. */
function locationIds(w: ImpactStep, ids: ObjectIdReaders): readonly string[] {
  return Object.entries(w.responseHeaders ?? {}).flatMap(([name, value]) => {
    const header = name.trim().toLowerCase()
    if (header !== 'location' && header !== 'content-location') return []
    const segments = locationSegments(value)
    const id = segments.at(-1)
    if (id === undefined) return []
    // A redirect that names a page (`POST /login` -> `/admin`) created nothing.
    const idLike = ids.objectScoped({ pathAndQuery: `/${segments.slice(-2).join('/')}` })
    return outcomeIsOk(foldStatus(w.status)) || idLike ? [id] : []
  })
}

/** Every object id the step's response names, over every reading of its body. */
const servedIds = (w: ImpactStep, ids: ObjectIdReaders): ReadonlySet<string> =>
  new Set([
    ...selfReadJsonReadings(w).flatMap(json => [...ids.idsOf(json)]),
    ...locationIds(w, ids),
  ])

/** The write may have been accepted (a 4xx never creates). */
const mayHaveLanded = (w: ImpactStep): boolean =>
  stepMayMutate(w) && !outcomeIsClientRejection(foldStatus(w.status))

/** `w` posts to the collection that holds `id` on the target's path (`/notes` for `/notes/1001`). */
function writesTargetCollection(w: ImpactStep, target: ImpactStep, id: string): boolean {
  const at = targetSegments(target)
  const idAt = at.lastIndexOf(id)
  return sameSegments(targetSegments(w), idAt < 0 ? at : at.slice(0, idAt))
}

/** A `POST` that provably only created another record: a 201 whose own id its request path does not hold. */
function createdAnotherRecord(s: ImpactStep, id: string, ids: ObjectIdReaders): boolean {
  if (s.method.toUpperCase() !== 'POST' || s.status !== 201) return false
  const minted = [...selfReadJsonReadings(s).map(ids.rootId), ...locationIds(s, ids)]
  const at = targetSegments(s)
  return minted.length > 0 && minted.every(m => m !== null && m !== id && !at.includes(m))
}

/**
 * `s` writes to an item above the collection that holds `id` (`/projects/50` for `/projects/50/notes/n-1`), or to one
 * segment below that item (`/projects/50/delete`). A route prefix (`/api`, `/v1`) or its direct child is no item.
 */
function writesAncestorItem(s: ImpactStep, target: ImpactStep, id: string): boolean {
  const at = targetSegments(target)
  const collectionAt = at.lastIndexOf(id) - 1
  const path = targetSegments(s)
  return at.some(
    (item, i) =>
      i >= 1 &&
      i < collectionAt &&
      !ROUTE_PREFIX_OR_VERSION_RE.test(item) &&
      !ROUTE_PREFIX_OR_VERSION_RE.test(at[i - 1]!) &&
      (path.length === i + 1 || path.length === i + 2) &&
      sameSegments(path.slice(0, i + 1), at.slice(0, i + 1)),
  )
}

/**
 * The landed write `s` may have removed the object `id` without naming it: any `DELETE` may cascade, and so may a write
 * to an item above it (an archive, a delete action), unless that write is a creation.
 */
const mayCascadeTo = (
  s: ImpactStep,
  target: ImpactStep,
  id: string,
  ids: ObjectIdReaders,
): boolean =>
  s.method.toUpperCase() === 'DELETE' ||
  (writesAncestorItem(s, target, id) &&
    !createShaped(s, target, id) &&
    !createdAnotherRecord(s, id, ids))

/**
 * `w` may have minted `id` again after its peer creation `p`, so `p` proves nothing about the object `w` returned:
 *   - `w` is a creation on the target's own collection just as `p` is, whatever removed the first object (a cascade or a
 *     bulk delete names no id) or numbered the two alike; a response whose own root id is another record's is none;
 *   - `w` returned the one record `id` on another route, either to a collection of the same name (`/teams/6/notes` for
 *     `/notes/1001`) or after a write that may have cascaded; a comment that shares the note's number is none; or
 *   - a write that names `id` may have landed in between: a delete by path, query or action reads like any other write.
 */
function mayMintAgain(
  window: readonly ImpactStep[],
  p: ImpactStep,
  w: ImpactStep,
  target: ImpactStep,
  id: string,
  hostOrder: HostOrderOf<ImpactStep>,
  ids: ObjectIdReaders,
): boolean {
  const roots = [...selfReadJsonReadings(w).map(ids.rootId), ...locationIds(w, ids)]
  const at = targetSegments(target)
  const sameName = targetSegments(w).at(-1) === at[at.lastIndexOf(id) - 1]
  if (writesTargetCollection(w, target, id) && roots.includes(null)) return true
  if (roots.includes(id) && (writesTargetCollection(w, target, id) || sameName)) return true
  return window.some(
    s =>
      s !== p &&
      s !== w &&
      mayHaveLanded(s) &&
      hostOrder(s, p) !== 'before' &&
      hostOrder(w, s) !== 'before' &&
      (requestMayNameId(s, id, ids.idsOf) ||
        (roots.includes(id) && mayCascadeTo(s, target, id, ids))),
  )
}

/** `w` has the shape of a creation under `id`: a `POST` to the target's collection or a `PUT` to the item itself. */
function createShaped(w: ImpactStep, target: ImpactStep, id: string): boolean {
  const method = w.method.toUpperCase()
  return method === 'POST'
    ? writesTargetCollection(w, target, id)
    : method === 'PUT' && targetSegments(w).at(-1) === id
}

/**
 * The client-chosen `id` may have been free when `w` sent it: a landed write that names it and is no creation of it (a
 * delete by path, query or action, or a `PATCH` that renames or soft-deletes), or one that may have cascaded to it, is
 * not provably after `w`, and no peer provably created `id` again in between.
 */
function mayBeFreedBefore(
  window: readonly ImpactStep[],
  peers: readonly ImpactStep[],
  w: ImpactStep,
  target: ImpactStep,
  id: string,
  hostOrder: HostOrderOf<ImpactStep>,
  ids: ObjectIdReaders,
): boolean {
  const created = (s: ImpactStep): boolean =>
    mayHaveLanded(s) && createShaped(s, target, id) && servedIds(s, ids).has(id)
  return window.some(
    r =>
      r !== w &&
      r !== target &&
      mayHaveLanded(r) &&
      !created(r) &&
      hostOrder(w, r) !== 'before' &&
      (requestMayNameId(r, id, ids.idsOf) || mayCascadeTo(r, target, id, ids)) &&
      !peers.some(p => created(p) && hostOrder(r, p) === 'before' && hostOrder(p, w) === 'before'),
  )
}

/**
 * The target's object is `id`: its path names it, or an argument does where the path names no other object (attaching
 * one's own note to `/projects/2002` acts on the project), or on the very collection `w` wrote.
 */
function targetNamesId(
  target: ImpactStep,
  w: ImpactStep,
  id: string,
  ids: ObjectIdReaders,
): boolean {
  if (pathAddressesResource(target.pathAndQuery ?? target.route, id)) return true
  const at = targetSegments(target)
  return (
    (sameSegments(at, targetSegments(w)) ||
      !ids.objectScoped({ pathAndQuery: `/${at.join('/')}` })) &&
    requestMayNameId(target, id, ids.idsOf)
  )
}

/**
 * True when the target acts on an object its own principal created in this run: an accepted write by that principal, not
 * provably after the target, minted an id the target addresses, or the whole served record is so minted. `window` is the
 * full host transcript (else the cited steps).
 */
export function probeCreatedTarget(
  target: ImpactStep,
  window: readonly ImpactStep[],
  hostOrder: HostOrderOf<ImpactStep>,
  readers: ObjectIdReaders,
): boolean {
  if (isAnonymousActor(target.actor) || isUnknownDerivedPrincipal(target.actor)) return false
  const peers = window.filter(s => !sameImpactPrincipal(s, target))
  const minted = (w: ImpactStep, id: string): boolean => {
    // A peer that provably created the object first owns it, unless this principal's write may have minted the id again.
    const peerCreated = peers.some(
      p =>
        mayHaveLanded(p) &&
        hostOrder(p, w) === 'before' &&
        writesTargetCollection(p, target, id) &&
        servedIds(p, readers).has(id) &&
        !mayMintAgain(window, p, w, target, id, hostOrder, readers),
    )
    if (peerCreated) return false
    if (!requestMayNameId(w, id, readers.idsOf)) return true
    // A client-chosen id: only a create-shaped write (never an update of an existing object), of an id no peer named
    // before or one a removal may have freed.
    return (
      createShaped(w, target, id) &&
      (!peers.some(p => hostOrder(w, p) !== 'before' && stepMayNameId(p, id, readers.idsOf)) ||
        mayBeFreedBefore(window, peers, w, target, id, hostOrder, readers))
    )
  }
  const own = window
    .filter(
      w =>
        w !== target &&
        w.id !== target.id &&
        sameImpactPrincipal(w, target) &&
        mayHaveLanded(w) &&
        hostOrder(target, w) !== 'before',
    )
    .map(w => ({ w, ids: [...servedIds(w, readers)].filter(id => minted(w, id)) }))
  if (own.some(({ w, ids }) => ids.some(id => targetNamesId(target, w, id, readers)))) return true
  const ownIds = new Set(own.flatMap(({ ids }) => ids))
  return selfReadJsonReadings(target).some(json => {
    const root = readers.rootId(json)
    if (root !== null) return ownIds.has(root)
    const ids = [...readers.idsOf(json)]
    return ids.length > 0 && ids.every(id => ownIds.has(id))
  })
}
