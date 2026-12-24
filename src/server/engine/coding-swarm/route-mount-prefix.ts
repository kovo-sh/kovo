/**
 * Mounted app / servlet context-path reconciliation for the route ledger's `unprobedRoutes` telemetry: a repo
 * declared-spec route spelled without the deployment mount (`/api/v1/items/{id}`) is the same operation the wire probed
 * under the mount (`/app-context/api/v1/items/{id}`). Pure shape arithmetic over `METHOD /shape` keys
 * (`normalizeRouteShape`: every id placeholder is `{id}`); no config parser, no framework vocabulary.
 */
import { normalizeRouteShape } from '../../core/coverage/obligation-priority.ts'
import {
  inferObservedLiveMountPrefixes,
  inferSpecProbeMountPrefixes,
  type MountPrefixEvidence,
} from '../../core/url/mount-prefix.ts'
import { isLiveRouteStatus, isStateChangingOp } from './route-write-siblings.ts'

// The observed live mount-prefix primitive lives in `core` (shared with Phase-0 runtime spec discovery).
export {
  expandMountPrefixAncestors,
  inferObservedLiveMountPrefixes,
  type MountPrefixEvidence,
} from '../../core/url/mount-prefix.ts'

/**
 * Observed mount prefixes of the run's non-round wire evidence: the boot evidence (`bootMountEvidenceOf`: floor and
 * Phase-0 vault live pathnames, the target pathname) and the attested persona auth pathnames (`auth_path`).
 */
export const bootMountPrefixesOf = (
  authPaths: readonly string[],
  evidence: readonly MountPrefixEvidence[],
): string[] => inferObservedLiveMountPrefixes(withAuthPaths(authPaths, evidence))

const withAuthPaths = (
  authPaths: readonly string[],
  evidence: readonly MountPrefixEvidence[],
): MountPrefixEvidence[] => [
  ...evidence,
  ...authPaths.map(path => ({ kind: 'auth_path' as const, path })),
]

/** The ledger's explored operations by `METHOD /template` (the sighting statuses are all this module reads). */
type SightedRoutes = ReadonlyMap<
  string,
  { readonly sightings: ReadonlyMap<string, { readonly status: number }> }
>

/** `METHOD /template` of every explored route with a live sighting. */
const liveOpsOf = (routes: SightedRoutes): string[] =>
  [...routes]
    .filter(([, e]) => [...e.sightings.values()].some(s => isLiveRouteStatus(s.status)))
    .map(([op]) => op)

const liveShapeEvidenceOf = (liveOps: readonly string[]): MountPrefixEvidence[] =>
  liveOps.map(op => ({ kind: 'live_shape' as const, path: op.slice(op.indexOf(' ') + 1) }))

/**
 * The mount prefixes `probeMountSpecs` walks, each on its own: those of the explored live routes, then those of the boot
 * evidence and attested auth pathnames (`inferSpecProbeMountPrefixes`; a declared route is never evidence).
 */
export const specProbePrefixesOf = (
  routes: SightedRoutes,
  authPaths: readonly string[],
  evidence: readonly MountPrefixEvidence[],
): string[] => [
  ...new Set([
    ...inferSpecProbeMountPrefixes(liveShapeEvidenceOf(liveOpsOf(routes))),
    ...inferSpecProbeMountPrefixes(withAuthPaths(authPaths, evidence)),
  ]),
]

/** The path of each `METHOD path` op key, in order (a cross-origin `METHOD https://...` key is no mount evidence). */
export const opPathsOf = (ops: Iterable<string>): string[] =>
  [...ops].map(op => op.slice(op.indexOf(' ') + 1)).filter(path => path.startsWith('/'))

/** `METHOD /shape` of one `METHOD /template` key (every id placeholder syntax folds to `{id}`). */
export function routeShapeKeyOf(op: string): string {
  const at = op.indexOf(' ')
  return `${op.slice(0, at)} ${normalizeRouteShape(op.slice(at + 1))}`
}

/** The `/`-joined leading-segment prefixes of a `/shape` (`/a/b/c` -> `/a`, `/a/b`), never the whole path. */
function leadingPrefixesOf(path: string): string[] {
  const segments = path.split('/').filter(Boolean)
  return segments.slice(0, -1).map((_, i) => `/${segments.slice(0, i + 1).join('/')}`)
}

/**
 * The `(mount prefix, prefix-stripped METHOD /shape)` pairs a probed shape key also covers under a mounted context
 * path: each split after a leading run of LITERAL segments (a mount is static: never an `{id}` segment) that no declared
 * route itself spells (`mapPrefixes`: the spec named that prefix, so it is a route segment, not a stripped mount) and
 * whose suffix keeps a literal segment (a bare `/{id}` suffix would cover every route).
 */
function mountSplitsOf(
  shapeKey: string,
  mapPrefixes: ReadonlySet<string>,
): { readonly prefix: string; readonly suffix: string }[] {
  const at = shapeKey.indexOf(' ')
  const path = shapeKey.slice(at + 1)
  if (!path.startsWith('/')) return [] // a cross-origin key is never a mount of the target
  const segments = path.split('/').filter(Boolean)
  const out: { readonly prefix: string; readonly suffix: string }[] = []
  for (let i = 1; i < segments.length && segments[i - 1] !== '{id}'; i++) {
    const prefix = `/${segments.slice(0, i).join('/')}`
    if (mapPrefixes.has(prefix)) continue
    const rest = segments.slice(i)
    if (rest.every(s => s === '{id}')) break
    out.push({ prefix, suffix: `${shapeKey.slice(0, at)} /${rest.join('/')}` })
  }
  return out
}

/** Every leading prefix (and, `withPaths`, every whole path) any declared-spec route spells. */
function mapSpelledPrefixesOf(mapShapes: ReadonlySet<string>, withPaths: boolean): Set<string> {
  const mapPaths = [...mapShapes].map(k => k.slice(k.indexOf(' ') + 1))
  return new Set([...(withPaths ? mapPaths : []), ...mapPaths.flatMap(leadingPrefixesOf)])
}

/**
 * The declared-spec shape keys (`mapShapes`) a probed shape key covers once its mount prefix is stripped: the prefix is
 * a leading run of literal segments no declared route spells itself, and the suffix keeps a literal segment.
 */
function mountStrippedShapesOf(
  coveredShapes: readonly string[],
  mapShapes: ReadonlySet<string>,
): ReadonlySet<string> {
  const mapPrefixes = mapSpelledPrefixesOf(mapShapes, false)
  const out = new Set<string>()
  for (const key of coveredShapes)
    for (const { suffix } of mountSplitsOf(key, mapPrefixes))
      if (mapShapes.has(suffix)) out.add(suffix)
  return out
}

/**
 * The live deployment mount prefix `P` (`/ctx`) the repo declared spec omits, inferred from wire / served-spec shape
 * keys (`mountedShapes`): the one prefix no declared route spells under which two or more distinct mounted
 * `METHOD /shape` keys are `P + <a declared shape>`, strictly more than any competing prefix (a tie, or one
 * uncorroborated match, is `null`: never guessed). Pure shape arithmetic, no config parser, no framework vocabulary.
 */
export function inferDominantMountPrefix(
  mountedShapes: Iterable<string>,
  mapShapes: ReadonlySet<string>,
): string | null {
  // A prefix the spec spells as a whole route (`GET /ctx`) is a route segment too, never an inferred mount.
  const mapPrefixes = mapSpelledPrefixesOf(mapShapes, true)
  const byPrefix = new Map<string, Set<string>>()
  for (const key of new Set(mountedShapes))
    for (const { prefix, suffix } of mountSplitsOf(key, mapPrefixes)) {
      if (!mapShapes.has(suffix)) continue
      const keys = byPrefix.get(prefix) ?? new Set<string>()
      byPrefix.set(prefix, keys.add(key))
    }
  const ranked = [...byPrefix].map(([p, keys]) => ({ p, n: keys.size })).sort((a, b) => b.n - a.n)
  const [top, next] = ranked
  if (top === undefined || top.n < 2) return null // one match has no second route to corroborate it
  return next !== undefined && next.n === top.n ? null : top.p
}

function declaredMountProjection(
  mountEvidence: readonly string[],
  coveredShapes: readonly string[],
  mapShapes: ReadonlySet<string>,
): (op: string) => string {
  const wireShapes = new Set([
    ...coveredShapes,
    ...mountEvidence.map(routeShapeKeyOf).filter(k => !mapShapes.has(k)),
  ])
  const prefix = inferDominantMountPrefix(wireShapes, mapShapes)
  if (prefix === null) return op => op
  return op => {
    const key = routeShapeKeyOf(op)
    if (!mapShapes.has(key) || wireShapes.has(key)) return op
    const at = op.indexOf(' ')
    return `${op.slice(0, at)} ${prefix}${op.slice(at + 1)}`
  }
}

/**
 * Whether a path template's own shape carries a discovered state-changing route: spelled the same, or a declared-spec
 * one the template covers once its mount prefix is stripped.
 */
export function discoveredWriteShapeMatcher(
  discovered: Iterable<string>,
  mapShapes: ReadonlySet<string>,
): (pathTemplate: string) => boolean {
  const writes = new Set([...discovered].filter(isStateChangingOp).map(routeShapeKeyOf))
  const methods = [...new Set([...writes].map(key => key.slice(0, key.indexOf(' '))))]
  const mapPrefixes = mapSpelledPrefixesOf(mapShapes, false)
  return pathTemplate =>
    methods.some(method => {
      const key = routeShapeKeyOf(`${method} ${pathTemplate}`)
      return (
        writes.has(key) ||
        mountSplitsOf(key, mapPrefixes).some(({ suffix }) => mapShapes.has(suffix))
      )
    })
}

/**
 * Whether the declared or served spec itself declares a path (any method): spelled the same (`specShapes`), or a
 * declared-spec one the path covers once its mount prefix is stripped.
 */
export function declaredPathMatcher(
  specShapes: ReadonlySet<string>,
  mapShapes: ReadonlySet<string>,
): (pathTemplate: string) => boolean {
  const specPaths = new Set(opPathsOf(specShapes))
  const mapPaths = new Set(opPathsOf(mapShapes))
  const mapPrefixes = mapSpelledPrefixesOf(mapShapes, false)
  return pathTemplate => {
    const key = routeShapeKeyOf(`GET ${pathTemplate}`)
    return (
      opPathsOf([key]).some(path => specPaths.has(path)) ||
      mountSplitsOf(key, mapPrefixes).some(({ suffix }) =>
        opPathsOf([suffix]).some(path => mapPaths.has(path)),
      )
    )
  }
}

/**
 * Discovered routes (declared-spec, browser wire-index, served-spec spellings) the run's probes have not retired
 * (`coveredShapes`, `operationShapeKeyOf` keys plus their bare transports; `wireShapes` is every shape sent or proved, the live mount evidence, retired or not), one
 * row per `METHOD /shape[operation]` in first-seen order. Shape-keyed (`normalizeRouteShape`): a declared `/x/{xId}` and a wire
 * `/x/:id` name one operation. A mounted app / servlet context path the declared spec omits: a probed `/ctx/api/x/{id}`
 * also covers the spec's `/api/x/{id}`, and an unprobed declared route is listed under the dominant inferred live mount
 * (`declaredMountProjection`), deduplicated against the mounted wire / served-spec spelling of the same operation.
 */
export function unprobedRoutesOf(o: {
  readonly discovered: readonly string[]
  /** The discovered ops whose spelling may attest the deployment mount (`mountEvidenceOf`). */
  readonly mountEvidence: readonly string[]
  readonly coveredShapes: readonly string[]
  readonly wireShapes: readonly string[]
  readonly mapShapes: ReadonlySet<string>
  readonly operationKeyOf: (op: string) => string
  readonly counter: (name: string) => void
}): string[] {
  const { discovered, coveredShapes, wireShapes, mapShapes, counter } = o
  const covered = new Set(coveredShapes)
  const mounted = mountStrippedShapesOf(coveredShapes, mapShapes)
  const project = declaredMountProjection(o.mountEvidence, wireShapes, mapShapes)
  return discovered.map(project).filter(op => {
    const key = o.operationKeyOf(op)
    if (covered.has(key)) return false
    if (mounted.has(key)) {
      counter('route_ledger.mount_suffix_covered')
      return false
    }
    covered.add(key) // first-seen spelling of a shape only
    return true
  })
}

/** A `404`-only explored route spelled without the dominant live prefix, and whether `prefix + path` answered live. */
export interface UnprefixedNotFoundRoute {
  readonly op: string
  readonly livePrefix: string
  /** `METHOD <prefix><path>` when the ledger holds a live sighting of that shape; `null`: the prefix is missing. */
  readonly mountedLive: string | null
}

/** Whether a `METHOD /path` op is spelled at or under one mount prefix. */
export function isUnderMountPrefix(op: string, prefix: string): boolean {
  const path = op.slice(op.indexOf(' ') + 1)
  return path === prefix || path.startsWith(`${prefix}/`)
}

/**
 * The route ledger's live base-prefix facts (`route-coverage.json`): the dominant prefix of every same-origin explored
 * route with a live sighting, each `404`-only route that omits it (with the live mounted spelling, if any), and the
 * unprobed routes ordered by them: under the live prefix, then the rest, then the unprefixed `404`-only ones (each group
 * in ledger order; an ordering only, no row is dropped).
 */
export function observedLivePrefixCoverageOf(
  routes: SightedRoutes,
  notFoundOnly: readonly { readonly op: string }[],
  unprobed: readonly string[],
): {
  readonly unprobedRoutes: readonly string[]
  readonly observedLivePrefixes: string[]
  readonly unprefixedNotFoundOnly: UnprefixedNotFoundRoute[]
} {
  const liveOps = liveOpsOf(routes)
  const liveShapes = new Set(liveOps.map(routeShapeKeyOf))
  const observedLivePrefixes = inferObservedLiveMountPrefixes(liveShapeEvidenceOf(liveOps))
  const [livePrefix] = observedLivePrefixes
  if (livePrefix === undefined)
    return { unprobedRoutes: unprobed, observedLivePrefixes, unprefixedNotFoundOnly: [] }
  const unprefixedNotFoundOnly = notFoundOnly.flatMap(({ op }): UnprefixedNotFoundRoute[] => {
    const at = op.indexOf(' ')
    const path = op.slice(at + 1)
    if (!path.startsWith('/') || isUnderMountPrefix(op, livePrefix)) return []
    const mounted = `${op.slice(0, at)} ${livePrefix}${path}`
    return [
      { op, livePrefix, mountedLive: liveShapes.has(routeShapeKeyOf(mounted)) ? mounted : null },
    ]
  })
  const deadShapes = new Set(unprefixedNotFoundOnly.map(r => routeShapeKeyOf(r.op)))
  const groupOf = (op: string): number =>
    isUnderMountPrefix(op, livePrefix) ? 0 : deadShapes.has(routeShapeKeyOf(op)) ? 2 : 1
  const unprobedRoutes = [0, 1, 2].flatMap(g => unprobed.filter(op => groupOf(op) === g))
  return { unprobedRoutes, observedLivePrefixes, unprefixedNotFoundOnly }
}
