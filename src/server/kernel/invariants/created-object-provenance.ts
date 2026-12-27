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
import type { ImpactStep } from '../ir/oracle-invariants-types.ts'
import { selfReadJsonReadings } from './authorization-step-readings.ts'
import {
  type HostOrderOf,
  pathAddressesResource,
  requestMayNameId,
  sameImpactPrincipal,
  stepMayNameId,
} from './impact-step-binding.ts'
import { isDenied, isUnknownDerivedPrincipal, stepMayMutate } from './oracle-invariants-1.ts'
import { isObjectScopedRequest, rootOwnId } from './oracle-invariants-2.ts'
import { resourceIdsInJson } from './oracle-invariants-3.ts'

const decodeSegment = (segment: string): string => {
  try {
    return decodeURIComponent(segment)
  } catch (err) {
    if (err instanceof URIError) return segment // an undecodable segment is compared as sent
    throw err
  }
}

/** Decoded path segments of a request target or `Location` value (origin, query and fragment dropped). */
function segmentsOf(target: string | undefined): readonly string[] {
  const bare = (target ?? '').trim().split(/[?#]/)[0]!
  const path = bare.replace(/^(?:[a-z][a-z0-9+.-]*:)?\/\/[^/]*/i, '')
  return path.split('/').filter(Boolean).map(decodeSegment)
}
const targetSegments = (s: ImpactStep): readonly string[] => segmentsOf(s.pathAndQuery ?? s.route)
const sameSegments = (a: readonly string[], b: readonly string[]): boolean =>
  a.length === b.length && a.every((seg, i) => seg === b[i])

/** The object id a creation's `Location` / `Content-Location` names: a 201's last segment, else only an id-like one. */
function locationIds(w: ImpactStep): readonly string[] {
  return Object.entries(w.responseHeaders ?? {}).flatMap(([name, value]) => {
    if (!['location', 'content-location'].includes(name.trim().toLowerCase())) return []
    const segments = segmentsOf(value)
    const id = segments.at(-1)
    if (id === undefined) return []
    // A redirect that names a page (`POST /login` -> `/admin`) created nothing.
    const idLike = isObjectScopedRequest({ pathAndQuery: `/${segments.slice(-2).join('/')}` })
    return w.status === 201 || idLike ? [id] : []
  })
}

/** Every object id the step's response names, over every reading of its body. */
const servedIds = (w: ImpactStep): ReadonlySet<string> =>
  new Set([
    ...selfReadJsonReadings(w).flatMap(json => [...resourceIdsInJson(json)]),
    ...locationIds(w),
  ])

/** The write may have been accepted (a 4xx never creates; `isDenied` covers the typed refusals). */
const mayHaveLanded = (w: ImpactStep): boolean =>
  stepMayMutate(w) &&
  !isDenied(w.status) &&
  !(w.status !== null && w.status >= 400 && w.status < 500)

/** `w` posts to the collection that holds `id` on the target's path (`/notes` for `/notes/1001`). */
function writesTargetCollection(w: ImpactStep, target: ImpactStep, id: string): boolean {
  const at = targetSegments(target)
  const idAt = at.lastIndexOf(id)
  return sameSegments(targetSegments(w), idAt < 0 ? at : at.slice(0, idAt))
}

/**
 * The target's object is `id`: its path names it, or an argument does where the path names no other object (attaching
 * one's own note to `/projects/2002` acts on the project), or on the very collection `w` wrote.
 */
function targetNamesId(target: ImpactStep, w: ImpactStep, id: string): boolean {
  if (pathAddressesResource(target.pathAndQuery ?? target.route, id)) return true
  const at = targetSegments(target)
  return (
    (sameSegments(at, targetSegments(w)) ||
      !isObjectScopedRequest({ pathAndQuery: `/${at.join('/')}` })) &&
    requestMayNameId(target, id, resourceIdsInJson)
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
): boolean {
  if (isAnonymousActor(target.actor) || isUnknownDerivedPrincipal(target.actor)) return false
  const peers = window.filter(s => !sameImpactPrincipal(s, target))
  const minted = (w: ImpactStep, id: string): boolean => {
    // A peer that provably created the object first owns it, whatever this principal's later write returned.
    const peerCreated = peers.some(
      p =>
        mayHaveLanded(p) &&
        hostOrder(p, w) === 'before' &&
        writesTargetCollection(p, target, id) &&
        servedIds(p).has(id),
    )
    if (peerCreated) return false
    if (!requestMayNameId(w, id, resourceIdsInJson)) return true
    // A client-chosen id: only a create-shaped write (never an update of an existing object), unseen by any peer before.
    const method = w.method.toUpperCase()
    const creates =
      method === 'POST'
        ? writesTargetCollection(w, target, id)
        : (method === 'PUT' || w.status === 201) && targetSegments(w).at(-1) === id
    return (
      creates &&
      !peers.some(p => hostOrder(w, p) !== 'before' && stepMayNameId(p, id, resourceIdsInJson))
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
    .map(w => ({ w, ids: [...servedIds(w)].filter(id => minted(w, id)) }))
  if (own.some(({ w, ids }) => ids.some(id => targetNamesId(target, w, id)))) return true
  const ownIds = new Set(own.flatMap(({ ids }) => ids))
  return selfReadJsonReadings(target).some(json => {
    const root = rootOwnId(json)
    if (root !== null) return ownIds.has(root)
    const ids = [...resourceIdsInJson(json)]
    return ids.length > 0 && ids.every(id => ownIds.has(id))
  })
}
