/**
 * The parent collection of an item path (`layer: verify`, pure, structural: no segment or parameter name is ever read).
 * Two derivations, never interchangeable, both keeping the item's scoping query (`withParentCollectionQuery`):
 *   - {@link slugSafeParentCollectionOf}: the leaf IS the item, whatever it spells (a slug is an item id), so a refuter
 *     never misses a listing because the id does not look like one;
 *   - {@link idScopedParentCollectionOf}: the item is the id at the leaf or right above one trailing segment (an id by
 *     shape, or one the target itself served as a primary id), so an RBAC witness of `/items/<id>/<action>` reads
 *     `/items` and a static leaf names no collection.
 */
import type { RecordedRequestExchange } from '../../../core/ports/recorded-exchange.ts'
import {
  collectCollectionItemPrimaryIds,
  readOwnPrimaryId,
} from '../../../kernel/support/rbac-wire-premise-kit.ts'
import { carrierOf } from '../../inline/live-dynamic-soft-denial-proof.ts'
import { norm } from '../../inline/live-dynamic-role-premises-helpers.ts'
import type { SameOriginTranscript } from '../prove-host-ports.ts'
import { isHttp2xx } from '../prove-request-targets.ts'
import { isConcreteIdValue } from '../../inline/role-premise-coverage.ts'
import { withParentCollectionQuery } from '../parent-collection-query.ts'

/** `<collection>` of a REST item `<collection>/<item>`, its scoping query kept; null for a root / single-segment path. */
export function slugSafeParentCollectionOf(pathAndQuery: string): string | null {
  if (pathAndQuery.includes('#')) return null
  const at = pathAndQuery.indexOf('?')
  const segs = (at < 0 ? pathAndQuery : pathAndQuery.slice(0, at)).replace(/\/+$/, '').split('/')
  const item = segs.at(-1) ?? ''
  if (segs.length <= 2 || item === '') return null
  const query = at < 0 ? '' : pathAndQuery.slice(at + 1)
  return withParentCollectionQuery(segs.slice(0, -1).join('/'), query, item)
}

declare const observedPrimaryId: unique symbol
/** A primary id (normalized) the target served in a recorded `2xx` response; only the host harvest below mints one. */
export type ObservedPrimaryId = string & { readonly [observedPrimaryId]: true }

type ServedRead = Pick<
  RecordedRequestExchange,
  'origin' | 'status' | 'responseJson' | 'responseBody'
>

/**
 * The primary ids `origin` served in a recorded `2xx` response: collection items and a document's own id. Read from the
 * run's same-origin transcript and the round itself (a truncated transcript still leaves the round's own reads).
 */
export function observedPrimaryIdsOf(
  origin: string,
  transcript: SameOriginTranscript,
  round: readonly ServedRead[],
): ReadonlySet<ObservedPrimaryId> {
  const ids = new Set<ObservedPrimaryId>()
  const run: readonly ServedRead[] = transcript.kind === 'complete' ? transcript.exchanges : []
  for (const ex of [...run, ...round.filter(e => e.origin === origin)]) {
    if (!isHttp2xx(ex.status)) continue
    const { json } = carrierOf(ex.responseJson, ex.responseBody)
    const served = collectCollectionItemPrimaryIds(json)
    if (json !== null && typeof json === 'object' && !Array.isArray(json)) {
      const own = readOwnPrimaryId(json as Record<string, unknown>)
      if (own !== null) served.add(own)
    }
    for (const id of served) ids.add(norm(id) as ObservedPrimaryId)
  }
  return ids
}

/** Where an item path's collection lies and which fact named the item, or `none` (nothing is sent). */
export type ParentCollectionResolution =
  | {
      readonly kind: 'collection'
      readonly path: string
      readonly via: 'observed_primary_id' | 'concrete_id_shape'
    }
  | { readonly kind: 'none' }

/** `segment` decoded; `null` for a malformed escape. */
function decodedSegment(segment: string): string | null {
  try {
    return decodeURIComponent(segment)
  } catch {
    return null
  }
}

/**
 * The path above the item's id, where that id is the leaf (`/api/items/it_7` -> `/api/items`) or sits right before one
 * trailing segment (`/api/items/it_7/<tail>` -> `/api/items`, whatever the tail spells). An id-shaped segment decides
 * first; without one, a segment the target served as a primary id (`/api/items/some-slug`) does, and only then are the
 * recorded responses read. `none`: no such id, or
 * no segment left above it. The RBAC resolver re-checks what the witness pair proves about the probe.
 */
export function idScopedParentCollectionOf(
  pathAndQuery: string,
  observedIdsOf: () => ReadonlySet<ObservedPrimaryId>,
): ParentCollectionResolution {
  const wire = pathAndQuery.split('#', 1)[0] ?? ''
  const at = wire.indexOf('?')
  const path = (at < 0 ? wire : wire.slice(0, at)).split('/').filter(seg => seg !== '')
  const observed = (): ((id: string) => boolean) => {
    const served: ReadonlySet<string> = observedIdsOf()
    return id => served.has(norm(id))
  }
  const rules = [
    ['concrete_id_shape', () => isConcreteIdValue],
    ['observed_primary_id', observed],
  ] as const
  for (const [via, ruleOf] of rules) {
    const names = ruleOf()
    const isItem = (segment: string | undefined): segment is string => {
      const id = segment === undefined ? null : decodedSegment(segment)
      return id !== null && names(id)
    }
    const idAt = isItem(path.at(-1)) ? path.length - 1 : path.length - 2
    const item = path[idAt]
    if (idAt <= 0 || !isItem(item)) continue
    const query = at < 0 ? '' : wire.slice(at + 1)
    const collection = `/${path.slice(0, idAt).join('/')}`
    return { kind: 'collection', path: withParentCollectionQuery(collection, query, item), via }
  }
  return { kind: 'none' }
}
