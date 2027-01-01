/**
 * c60-68c21e90c7: the in-run creation veto of the authorization assessors. A peer's 403 on an object the probe's own
 * principal created in this run is the app working, so it proves no role or tenant gate the probe crossed.
 *
 * Veto polarity throughout: the creation counts unless host order proves it came after the target, and the transcript
 * window is read in host order only (a transcript-only creation has no citation position). A broken `%` escape keeps every
 * reading a server may give it, except where a match weakens the veto (a peer's claim, an id the client chose): there it
 * compares as sent. So another reading only ever adds a creation, never takes one away. A creation found only in another
 * reading must hold in that reading too: an update of a colleague's file is no creation of it, however it is spelled.
 *
 * Pure and synchronous: no I/O, clocks, randomness, or module-level mutable state.
 */
import { isAnonymousActor } from '../../proof-kernel/publicness.ts'
import { foldStatus, outcomeIsClientRejection, outcomeIsOk } from '../support/typed-outcome.ts'
import type { ImpactStep } from '../ir/oracle-invariants-types.ts'
import { selfReadJsonReadings } from './authorization-step-readings.ts'
import {
  type HostOrderOf,
  type MatchPolarity,
  pathAddressesResource,
  requestMayNameId,
  sameImpactPrincipal,
  segmentReadings,
  stepMayNameId,
} from './impact-step-binding.ts'
import { isUnknownDerivedPrincipal, stepMayMutate } from './oracle-invariants-1.ts'

/** The caller's object-id readers, injected so this leaf never imports the assessor modules that import it. */
export interface ObjectIdReaders {
  /** Every resource id a JSON value carries (`resourceIdsInJson`). */
  readonly idsOf: (json: unknown) => ReadonlySet<string>
  /** The own root id of one record (`rootOwnId`). */
  readonly rootId: (json: unknown) => string | null
  /** The request target names one object, not a collection or page (`isObjectScopedRequest`). */
  readonly objectScoped: (target: { readonly pathAndQuery: string }) => boolean
}

/** One path segment: every reading it has under the polarity it was read with (`segmentReadings`). */
type Segment = ReturnType<typeof segmentReadings>

const pathSegments = (path: string, polarity: MatchPolarity): readonly Segment[] =>
  path
    .split('/')
    .filter(Boolean)
    .map(s => segmentReadings(s, polarity))
/** Decoded path segments of a `Location` value, absolute or relative. */
const locationSegments = (value: string, polarity: MatchPolarity): readonly Segment[] => {
  const base = 'http://location.invalid'
  return URL.canParse(value, base) ? pathSegments(new URL(value, base).pathname, polarity) : []
}
/** Decoded path segments of a request target (query and fragment dropped). */
const targetSegments = (s: ImpactStep, polarity: MatchPolarity = 'veto'): readonly Segment[] =>
  pathSegments((s.pathAndQuery ?? s.route ?? '').split('?')[0]!.split('#')[0]!, polarity)
const sameSegment = (a: Segment, b: Segment): boolean => a.some(reading => b.includes(reading))
const sameSegments = (a: readonly Segment[], b: readonly Segment[]): boolean =>
  a.length === b.length && a.every((seg, i) => sameSegment(seg, b[i]!))
/**
 * Where the target's path may hold `id`: its last segment that names it as sent and, for a veto, also the last that names
 * it in another reading (a later file name must not move the collection away from the real one). `-1`: nowhere.
 */
const idPositions = (
  target: ImpactStep,
  id: string,
  polarity: MatchPolarity,
): readonly number[] => {
  const last = (p: MatchPolarity): number =>
    targetSegments(target, p).findLastIndex(seg => seg.includes(id))
  return polarity === 'credit' ? [last('credit')] : [...new Set([last('credit'), last('veto')])]
}
/** Every path the segments spell, a segment with fewer readings repeating its first. */
const spelledPaths = (segments: readonly Segment[]): readonly string[] =>
  Array.from(
    { length: Math.max(1, ...segments.map(s => s.length)) },
    (_, i) => `/${segments.map(s => s[i] ?? s[0]).join('/')}`,
  )

/** The object id a creation's `Location` / `Content-Location` names: a 2xx's last segment, else only an id-like one. */
function locationIds(
  w: ImpactStep,
  ids: ObjectIdReaders,
  polarity: MatchPolarity,
): readonly string[] {
  return Object.entries(w.responseHeaders ?? {}).flatMap(([name, value]) => {
    const header = name.trim().toLowerCase()
    if (header !== 'location' && header !== 'content-location') return []
    const segments = locationSegments(value, polarity)
    const last = segments.at(-1)
    if (last === undefined) return []
    // A redirect that names a page (`POST /login` -> `/admin`) created nothing.
    const idLike = spelledPaths(segments.slice(-2)).some(pathAndQuery =>
      ids.objectScoped({ pathAndQuery }),
    )
    return outcomeIsOk(foldStatus(w.status)) || idLike ? last : []
  })
}

/** Every object id the step's response names, over every reading of its body. */
const servedIds = (
  w: ImpactStep,
  ids: ObjectIdReaders,
  polarity: MatchPolarity,
): ReadonlySet<string> =>
  new Set([
    ...selfReadJsonReadings(w).flatMap(json => [...ids.idsOf(json)]),
    ...locationIds(w, ids, polarity),
  ])

/** The write may have been accepted (a 4xx never creates). */
const mayHaveLanded = (w: ImpactStep): boolean =>
  stepMayMutate(w) && !outcomeIsClientRejection(foldStatus(w.status))

/** `w` posts to the collection that holds `id` on the target's path (`/notes` for `/notes/1001`). */
function writesTargetCollection(
  w: ImpactStep,
  target: ImpactStep,
  id: string,
  polarity: MatchPolarity,
): boolean {
  const [at, path] = [targetSegments(target, polarity), targetSegments(w, polarity)]
  return idPositions(target, id, polarity).some(idAt =>
    sameSegments(path, idAt < 0 ? at : at.slice(0, idAt)),
  )
}

/**
 * `segment` is a route prefix (`/api`, `/v1`), so what follows it is no object: the injected reader takes a prefixed slug
 * for an object under every other segment.
 */
const isRoutePrefix = (segment: Segment, ids: ObjectIdReaders): boolean =>
  segment.every(s => !ids.objectScoped({ pathAndQuery: `/${encodeURIComponent(s)}/ab_abc` }))

/**
 * `s` writes to an item above the collection that holds `id` (`/projects/50` for `/projects/50/notes/n-1`), or to one
 * segment below that item (`/projects/50/delete`). A route prefix (`/api`, `/v1`) or its direct child is no item.
 */
function writesAncestorItem(
  s: ImpactStep,
  target: ImpactStep,
  id: string,
  ids: ObjectIdReaders,
): boolean {
  const at = targetSegments(target)
  const collectionAt = Math.max(...idPositions(target, id, 'veto')) - 1
  const path = targetSegments(s)
  return at.some(
    (item, i) =>
      i >= 1 &&
      i < collectionAt &&
      !isRoutePrefix(item, ids) &&
      !isRoutePrefix(at[i - 1]!, ids) &&
      (path.length === i + 1 || path.length === i + 2) &&
      sameSegments(path.slice(0, i + 1), at.slice(0, i + 1)),
  )
}

/**
 * The landed write `s` may have removed the object `id` without naming it: any `DELETE` may cascade, and so may a write
 * to an item above it (an archive, a delete action), unless it posts to the collection of `id`. No wire fact tells a creation
 * in another collection of that item from an action on it, so both count.
 */
const mayCascadeTo = (
  s: ImpactStep,
  target: ImpactStep,
  id: string,
  ids: ObjectIdReaders,
): boolean =>
  s.method.toUpperCase() === 'DELETE' ||
  (writesAncestorItem(s, target, id, ids) && !createShaped(s, target, id, 'credit'))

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
  const roots = [...selfReadJsonReadings(w).map(ids.rootId), ...locationIds(w, ids, 'veto')]
  const at = targetSegments(target)
  const own = targetSegments(w).at(-1)
  const sameName = idPositions(target, id, 'veto').some(idAt => {
    const held = at[idAt - 1]
    return own && held ? sameSegment(own, held) : own === held
  })
  const collection = writesTargetCollection(w, target, id, 'veto')
  if (collection && roots.includes(null)) return true
  if (roots.includes(id) && (collection || sameName)) return true
  return window.some(
    s =>
      s !== p &&
      s !== w &&
      mayHaveLanded(s) &&
      hostOrder(s, p) !== 'before' &&
      hostOrder(w, s) !== 'before' &&
      (requestMayNameId(s, id, ids.idsOf, 'veto') ||
        (roots.includes(id) && mayCascadeTo(s, target, id, ids))),
  )
}

/** `w` has the shape of a creation under `id`: a `POST` to the target's collection or a `PUT` to the item itself. */
function createShaped(
  w: ImpactStep,
  target: ImpactStep,
  id: string,
  polarity: MatchPolarity,
): boolean {
  const method = w.method.toUpperCase()
  return method === 'POST'
    ? writesTargetCollection(w, target, id, polarity)
    : method === 'PUT' && !!targetSegments(w, polarity).at(-1)?.includes(id)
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
  read: MatchPolarity,
): boolean {
  const created = (s: ImpactStep): boolean =>
    mayHaveLanded(s) && createShaped(s, target, id, read) && servedIds(s, ids, read).has(id)
  return window.some(
    r =>
      r !== w &&
      r !== target &&
      mayHaveLanded(r) &&
      !created(r) &&
      hostOrder(w, r) !== 'before' &&
      (requestMayNameId(r, id, ids.idsOf, 'veto') || mayCascadeTo(r, target, id, ids)) &&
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
  polarity: MatchPolarity,
): boolean {
  if (pathAddressesResource(target.pathAndQuery ?? target.route, id, polarity)) return true
  const at = targetSegments(target, polarity)
  return (
    (sameSegments(at, targetSegments(w, polarity)) ||
      spelledPaths(at).some(pathAndQuery => !ids.objectScoped({ pathAndQuery }))) &&
    requestMayNameId(target, id, ids.idsOf, polarity)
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
  // `read`: how the addresses are read. `veto` also takes a write to the object's own address as one that names it.
  const minted = (w: ImpactStep, id: string, read: MatchPolarity): boolean => {
    // A peer that provably created the object first owns it, unless this principal's write may have minted the id again.
    const peerCreated = peers.some(
      p =>
        mayHaveLanded(p) &&
        hostOrder(p, w) === 'before' &&
        writesTargetCollection(p, target, id, read) &&
        servedIds(p, readers, read).has(id) &&
        !mayMintAgain(window, p, w, target, id, hostOrder, readers),
    )
    if (peerCreated) return false
    const chosen =
      requestMayNameId(w, id, readers.idsOf, 'credit') ||
      pathAddressesResource(w.pathAndQuery ?? w.route, id, read)
    if (!chosen) return true
    // A client-chosen id: only a create-shaped write (never an update of an existing object), of an id no peer named
    // before or one a removal may have freed.
    return (
      createShaped(w, target, id, 'veto') &&
      (!peers.some(
        p => hostOrder(w, p) !== 'before' && stepMayNameId(p, id, readers.idsOf, read),
      ) ||
        mayBeFreedBefore(window, peers, w, target, id, hostOrder, readers, read))
    )
  }
  const writes = window.filter(
    w =>
      w !== target &&
      w.id !== target.id &&
      sameImpactPrincipal(w, target) &&
      mayHaveLanded(w) &&
      hostOrder(target, w) !== 'before',
  )
  const own = (['credit', 'veto'] as const).flatMap(read =>
    writes.map(w => ({
      ...{ w, read },
      ids: [...servedIds(w, readers, read)].filter(id => minted(w, id, read)),
    })),
  )
  if (own.some(({ w, read, ids }) => ids.some(id => targetNamesId(target, w, id, readers, read))))
    return true
  const ownIds = new Set(own.flatMap(({ ids }) => ids))
  return selfReadJsonReadings(target).some(json => {
    const root = readers.rootId(json)
    if (root !== null) return ownIds.has(root)
    const ids = [...readers.idsOf(json)]
    return ids.length > 0 && ids.every(id => ownIds.has(id))
  })
}
