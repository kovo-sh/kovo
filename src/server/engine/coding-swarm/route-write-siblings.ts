/**
 * PULSE10-P0 S1: method-exact write-sibling joins over the route ledger's raw coverage lists (Harness Law 3: raw host
 * facts, complete, never a gate or a cap). A read operation's write siblings are the discovered state-changing
 * `METHOD /template`s on its own `normalizeRouteShape` (a collection also reaches its `/{id}` item shape) that no
 * explore round sent and no prove named (`unprobedRoutes`), one row per method: a `POST /x` sent never silences an
 * unsent `DELETE /x/{id}` or `PATCH /x/{id}`, and a read-only view with no discovered write method has none.
 */
import { extractRouteFamily, normalizeRouteShape } from '../../core/coverage/obligation-priority.ts'
import { canonicalMethod, isStateChangingMethod } from '../../core/http/method-semantics.ts'
import {
  type DeclaredTemplateIndex,
  matchDeclaredWriteSiblings,
  sentAsOf,
} from './declared-template-index.ts'

/** The method of one `METHOD /template[ oracle]` op. */
const methodOf = (op: string): string => op.slice(0, Math.max(0, op.indexOf(' ')))

/** The `/template` of one `METHOD /template[ oracle]` op (the prove thrash tally appends ` <oracle>`). */
export const templateOf = (op: string): string => op.slice(op.indexOf(' ') + 1).split(' ', 1)[0]!

/** `true` when the op's method is state-changing (anything but a safe `GET` / `HEAD` / `OPTIONS` / `TRACE`). */
export const isStateChangingOp = (op: string): boolean => isStateChangingMethod(methodOf(op))

/** The `/shape` of one `METHOD /template[ oracle]` op. */
export const opShapeOf = (op: string): string => normalizeRouteShape(templateOf(op))

/**
 * A single-stratum live write foothold: one stratum's `2xx` on a state-changing op whose `/shape` carries an object-id
 * segment (`{id}`, the canonical route normalizer's fold): raw method + status, no path vocabulary.
 */
export const isLiveWriteFoothold = (op: string, strata2xx: readonly string[]): boolean =>
  strata2xx.length === 1 && isStateChangingOp(op) && opShapeOf(op).split('/').includes('{id}')

/** Exact-method route family key (`PATCH /x`): a settled `GET` or `POST` never retires the family's `DELETE`. */
export const methodFamilyOf = (method: string, template: string): string =>
  `${canonicalMethod(method)} ${extractRouteFamily(template, undefined)}`

/** The shapes a read on `template` shares write siblings with: its own and, for a collection, its `/{id}` item. */
export function writeSiblingShapesOf(template: string): readonly string[] {
  const shape = normalizeRouteShape(template)
  if (shape.endsWith('/{id}')) return [shape]
  return [shape, `${shape === '/' ? '' : shape}/{id}`]
}

/** Discovered-but-unsent state-changing ops (`unprobedRoutes` rows) on a read's sibling shapes, ledger order. */
export function unsentWriteSiblingsOf(
  readTemplate: string,
  unprobedRoutes: readonly string[],
): string[] {
  const shapes = new Set(writeSiblingShapesOf(readTemplate))
  return unprobedRoutes.filter(op => isStateChangingOp(op) && shapes.has(opShapeOf(op)))
}

/** The live foothold a read's unsent write siblings inherit. */
export interface WriteFootholdJoin {
  /** The first concrete, scrubbed canonical-target path of the read that answered `2xx` (`null`: none recorded). */
  readonly liveExemplar: string | null
  readonly unsentWriteSiblings: readonly string[]
  /** Concrete writes already sent that a template-joined sibling matches: the template stays unprobed all the same. */
  readonly sentAs: readonly string[]
}

/**
 * Join one live read with its unsent write siblings, ledger order: the exact-shape ones and those whose declared
 * template its concrete path instantiates (`templateJoined`, `matchDeclaredWriteSiblings`).
 */
export function writeFootholdJoinOf(
  read: { readonly pathTemplate: string; readonly liveExemplar: string | null },
  unprobedRoutes: readonly string[],
  index: DeclaredTemplateIndex,
  sentOps: readonly string[],
): { readonly join: WriteFootholdJoin; readonly templateJoined: readonly string[] } {
  const exact = new Set(unsentWriteSiblingsOf(read.pathTemplate, unprobedRoutes))
  const templateJoined = matchDeclaredWriteSiblings(read.pathTemplate, index).filter(
    op => !exact.has(op),
  )
  const all = new Set([...exact, ...templateJoined])
  return {
    join: {
      liveExemplar: read.liveExemplar,
      unsentWriteSiblings: unprobedRoutes.filter(op => all.has(op)),
      sentAs: sentAsOf(templateJoined, sentOps, index),
    },
    templateJoined,
  }
}

/**
 * The concrete path a tapped hop proves live (`null`: not a `2xx`, answered by a lab fork, or a host-owned value was
 * scrubbed out of it, so the path is no longer sendable).
 */
export function liveExemplarOf(
  hop: {
    readonly origin: string
    readonly wireRoute: string
    readonly status: number
    readonly fork: { readonly kind: 'canonical' | 'fork' }
  },
  targetOrigin: string,
): string | null {
  if (hop.status < 200 || hop.status >= 300 || hop.fork.kind !== 'canonical') return null
  if (hop.wireRoute.split('/').includes(':id')) return null
  return hop.origin === targetOrigin ? hop.wireRoute : `${hop.origin}${hop.wireRoute}`
}

/** Live wire statuses that attest a route exists (`2xx`, RFC 9110 `401` / `403`); a `404` never does. */
export const isLiveRouteStatus = (status: number): boolean =>
  (status >= 200 && status < 300) || status === 401 || status === 403

/**
 * Whether the wire answers of an explored route retire it from `unprobedRoutes`. A read needs one live answer or a
 * redirect: a missing id, a malformed query or a crash read nothing. A state-changing route every sighting of which was a
 * `4xx` (a malformed body, a refused persona, a missing id) never reached its effect, so it stays owed.
 */
export const wireRetiresRoute = (e: ObservedRouteEntry): boolean => {
  const write = isStateChangingMethod(e.method)
  return [...e.sightings.values()].some(({ status }) =>
    write ? status < 400 || status >= 500 : status < 400 || isLiveRouteStatus(status),
  )
}

/** One persona's redirect answer on a write (raw: a sign-in bounce and a post-redirect-get success look alike). */
interface RedirectSighting {
  readonly persona: string
  readonly status: number
  readonly locationTemplate: string | null
}

/** One state-changing operation answered `3xx` and never `2xx`, no prove settled: where each answer pointed. */
export interface RedirectedWrite {
  readonly op: string
  readonly sightings: readonly RedirectSighting[]
}

const isRedirect = ({ status }: { readonly status: number }): boolean =>
  status >= 300 && status < 400

/** Every {@link RedirectedWrite} of the ledger's routes, first-seen order; a `2xx` or a settled prove retires one. */
export function redirectedWritesOf(
  routes: Iterable<
    readonly [
      string,
      { readonly method: string; readonly sightings: ReadonlyMap<string, RedirectSighting> },
    ]
  >,
  settled: (op: string) => boolean,
): RedirectedWrite[] {
  const out: RedirectedWrite[] = []
  for (const [op, e] of routes) {
    if (!isStateChangingMethod(e.method) || settled(op)) continue
    const all = [...e.sightings.values()]
    if (all.some(s => s.status >= 200 && s.status < 300)) continue
    const sightings = all.filter(isRedirect).map(({ persona, status, locationTemplate }) => ({
      persona,
      status,
      locationTemplate,
    }))
    if (sightings.length > 0) out.push({ op, sightings })
  }
  return out
}

/** The first sighting per redirect destination of a write that sent two or more personas to different ones, else `[]`. */
export function redirectDestinationSplitOf<S extends RedirectSighting>(
  method: string,
  sightings: Iterable<S>,
): S[] {
  if (!isStateChangingMethod(method)) return []
  const first = new Map<string, S>()
  for (const s of sightings)
    if (isRedirect(s) && s.locationTemplate !== null && !first.has(s.locationTemplate))
      first.set(s.locationTemplate, s)
  const split = [...first.values()]
  return new Set(split.map(s => s.persona)).size >= 2 ? split : []
}

/** One wire-observed `GET` id route with no state-changing method sent on its shape (a `RouteStrataGap` row). */
export interface ObservedReadOnlyIdRouteGap {
  readonly kind: 'observed_read_only_id_route'
  readonly op: string
}

/** The structural view of one route ledger entry this join reads (method, template, per-sighting status). */
interface ObservedRouteEntry {
  readonly method: string
  readonly pathTemplate: string
  readonly sightings: ReadonlyMap<string, { readonly status: number }>
}

/** The id-route write method classes whose wire send retires a spec-less read-only id route (update and delete). */
const ID_WRITE_CLASSES: readonly (readonly string[])[] = [['PUT', 'PATCH'], ['DELETE']]

/**
 * RECALL-UNLOCK S1 + W3-2: the spec-less write-sibling fact (`observed_read_only_id_routes`). On a shape with no
 * discovered write route (the caller drops the others) the method-exact join above is vacuous, so the raw wire fact is
 * every live-`2xx`
 * `GET` on an object-id shape (`{id}` segment, the canonical route normalizer's fold) whose shape no prove named a
 * state-changing op on and on which explore rounds have not yet sent BOTH an update (`PUT` / `PATCH`) and a `DELETE`
 * (any status): method-exact, so a refused `PATCH` never silences an unsent `DELETE`. One row per shape, ledger order.
 */
export function observedReadOnlyIdRoutesOf(
  routes: Iterable<ObservedRouteEntry>,
  provedOps: Iterable<string>,
): ObservedReadOnlyIdRouteGap[] {
  const entries = [...routes]
  const proved = new Set([...provedOps].filter(isStateChangingOp).map(opShapeOf))
  const sentMethods = new Map<string, Set<string>>()
  for (const e of entries) {
    if (!isStateChangingMethod(e.method)) continue
    const shape = normalizeRouteShape(e.pathTemplate)
    sentMethods.set(shape, (sentMethods.get(shape) ?? new Set()).add(e.method))
  }
  const covered = (shape: string): boolean => {
    const sent = sentMethods.get(shape)
    return proved.has(shape) || ID_WRITE_CLASSES.every(c => c.some(m => sent?.has(m) === true))
  }
  const seen = new Set<string>()
  const out: ObservedReadOnlyIdRouteGap[] = []
  for (const e of entries) {
    const shape = normalizeRouteShape(e.pathTemplate)
    if (e.method !== 'GET' || seen.has(shape) || covered(shape)) continue
    if (!shape.split('/').includes('{id}')) continue
    if (![...e.sightings.values()].some(s => s.status >= 200 && s.status < 300)) continue
    seen.add(shape)
    out.push({ kind: 'observed_read_only_id_route', op: `GET ${e.pathTemplate}` })
  }
  return out
}
