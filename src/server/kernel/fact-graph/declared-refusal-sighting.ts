/**
 * Anonymous REST refusals that still serve the probe's record (VETO polarity, pure: zero I/O, zero clock, zero module
 * state).
 *
 * `200 { success: false, error: 'UNAUTHORIZED', x: { .. } }` alone cannot say whether `x` is response metadata or the
 * record, and no member name decides it. The probe's own answer does: a scalar beside the error that the probe was served too,
 * member name and exact value, is record data the anonymous caller already had. Metadata of this one reply (a request id,
 * a timestamp) repeats nothing. Any one repeated scalar counts, and a body that cannot be read whole repeats (fail closed).
 *
 * Two repeats are not the record: the path the anonymous caller itself requested, and a scalar the app also puts, at the
 * same place and with the same value, in a 401/403 refusal of a different route (envelope metadata). A 401/403 of the same
 * route, for this object or another, may leak the record too, and a 2xx reply on another path may hold a sibling record:
 * neither proves an envelope. With no such 401/403 in the graph the repeat stands (fail closed).
 */
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import { ENVELOPE_SLOT_FOLD, isErrorMember } from '../../protocol/operation-ir.ts'
import { isAuthRefusal } from '../support/auth-refusal.ts'
import { collectJsonLeavesBounded } from '../support/bounded-json-walk.ts'
import { isIdSegment } from '../support/id-segment.ts'
import { requestPathSegments } from '../support/object-address.ts'
import { sealedResponseJsonReadings } from '../support/principal-planes.ts'
import type { EvidenceFactGraph, FactExchange, PublicVetoFact } from './types.ts'

const leafKey = (key: string, value: string | number | boolean): string =>
  JSON.stringify([key, value])

/** Every scalar the probe was served, keyed with its nearest member name, over every sealed reading; `null`: not read whole. */
function servedLeaves(probe: FactExchange): ReadonlyMap<string, string> | null {
  const sealed = sealedResponseJsonReadings(probe)
  if (sealed.kind === 'cut') return null
  const leaves = new Map<string, string>()
  for (const reading of sealed.readings) {
    const read = collectJsonLeavesBounded(reading)
    if (read.kind === 'exhausted') return null
    for (const { key, value } of read.value)
      leaves.set(leafKey(key, value), String(value).toLowerCase())
  }
  return leaves
}

/**
 * What a reply holds beside its error members: every object and list, and each root scalar the envelope grammar does not
 * name (a record may be spread flat beside `success: false`; `status` / `path` / `message` describe the reply itself).
 */
const besideError = (json: unknown): object =>
  typeof json !== 'object' || json === null || Array.isArray(json)
    ? {}
    : Object.fromEntries(
        Object.entries(json).filter(
          ([k, v]) =>
            !isErrorMember(k) &&
            ((typeof v === 'object' && v !== null) || !ENVELOPE_SLOT_FOLD.has(k.toLowerCase())),
        ),
      )

/** A request path's segments, decoded and case-folded, less any `;` parameter or `.` format suffix; `null`: ambiguous. */
function routeSegments(f: FactExchange): readonly string[] | null {
  const segments = requestPathSegments(f.pathAndQuery)
  const ambiguous = (s: string): boolean =>
    s === '.' || s === '..' || s.includes('/') || s.includes('\\') || s.includes('%')
  if (segments === null || segments.some(ambiguous)) return null
  return segments.map(s => s.split(';', 1)[0]!.split('.', 1)[0]!.toLowerCase())
}

/**
 * Whether two requests provably address different routes: some segment differs and neither spelling of it is an object id
 * (by shape, or one the graph or the probe's own answer names). A path that cannot be read proves nothing.
 */
function differentRoute(
  a: FactExchange,
  b: FactExchange,
  isObjectName: (segment: string) => boolean,
): boolean {
  const [x, y] = [routeSegments(a), routeSegments(b)]
  if (x === null || y === null) return false
  const isId = (s: string): boolean =>
    normalizePathTemplate(`/${s}`) === '/:id' || isIdSegment(s) || isObjectName(s)
  return x.length !== y.length || x.some((s, i) => s !== y[i] && !isId(s) && !isId(y[i]!))
}

interface AuthRefusal {
  readonly exchange: FactExchange
  /** Every scalar of the reply by full member path. */
  readonly leaves: ReadonlySet<string>
}
/** The 401/403 refusals of a route other than the probe's; one that cannot be read whole says nothing. */
function otherRouteRefusals(
  graph: EvidenceFactGraph,
  probe: FactExchange,
  isObjectName: (segment: string) => boolean,
): readonly AuthRefusal[] {
  return graph.exchanges.flatMap(f => {
    if (f.origin !== probe.origin || f.status === null || !isAuthRefusal(f.status)) return []
    if (!differentRoute(f, probe, isObjectName)) return []
    const sealed = sealedResponseJsonReadings(f)
    if (sealed.kind === 'cut') return []
    const leaves = new Set<string>()
    for (const reading of sealed.readings) {
      const read = collectJsonLeavesBounded(reading)
      if (read.kind === 'exhausted') return []
      for (const l of read.value) leaves.add(leafKey(l.path, l.value))
    }
    return [{ exchange: f, leaves }]
  })
}

/**
 * Whether some reading of `sighting` repeats, beside its error, a scalar the probe was served (`null`: none does). A reply
 * that cannot be read whole repeats, and its unseen rest may name any object (`linksTruncated`).
 */
function servedLeafRepeat(
  sighting: FactExchange,
  served: ReadonlyMap<string, string> | null,
  refused: readonly AuthRefusal[],
): Pick<PublicVetoFact, 'linksTruncated'> | null {
  const sealed = sealedResponseJsonReadings(sighting)
  if (sealed.kind === 'cut') return { linksTruncated: true }
  const walks = sealed.readings.map(reading => collectJsonLeavesBounded(besideError(reading)))
  if (walks.some(w => w.kind === 'exhausted')) return { linksTruncated: true }
  const requested = [sighting.pathAndQuery, sighting.pathAndQuery.split('?', 1)[0]]
  const repeats = walks.some(
    w =>
      w.kind === 'ok' &&
      w.value.some(
        ({ path, key, value }) =>
          served === null ||
          (served.has(leafKey(key, value)) &&
            !requested.some(p => p === value) &&
            !refused.some(r => r.leaves.has(leafKey(path, value)))),
      ),
  )
  return repeats ? { linksTruncated: false } : null
}

/**
 * The public sightings of `probe`'s record inside anonymous REST replies that read as bare refusals (`isBareRefusal`,
 * owned by `predicates.ts`), which the graph itself minted no veto for. Each is scoped like any other sighting, and no
 * scope orders one by its raw position: only the sealed view orders exchanges.
 */
export function declaredRefusalSightings(
  graph: EvidenceFactGraph,
  probe: FactExchange,
  isBareRefusal: (f: FactExchange) => boolean,
): readonly PublicVetoFact[] {
  const credentialPlane = graph.exchanges.some(f => f.hasAuthHeaders)
  const anonymous = (f: FactExchange): boolean =>
    f.canonicalActor === null || (f.isReadOperation && !f.hasAuthHeaders && credentialPlane)
  const refusals = graph.exchanges.filter(
    f => f !== probe && f.origin === probe.origin && anonymous(f) && isBareRefusal(f),
  )
  if (refusals.length === 0) return []
  const minted = new Set(graph.publicVetoes.map(v => v.exchangeId))
  const served = servedLeaves(probe)
  const servedValues = new Set(served?.values())
  const isObjectName = (segment: string): boolean =>
    graph.objectIds.has(segment) || servedValues.has(segment)
  const refused = otherRouteRefusals(graph, probe, isObjectName)
  return refusals.flatMap(f => {
    if (minted.has(f.exchangeId)) return []
    // The sighting may name the record from its own route: a 401/403 of that route proves no envelope either.
    const beside = refused.filter(r => differentRoute(r.exchange, f, isObjectName))
    const repeat = servedLeafRepeat(f, served, beside)
    return repeat === null ? [] : [{ ...f, ...repeat, isSubstantive: true }]
  })
}
