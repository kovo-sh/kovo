/**
 * Mounted app / servlet context-path reconciliation for the route ledger's `unprobedRoutes` telemetry: a repo
 * declared-spec route spelled without the deployment mount (`/api/v1/items/{id}`) is the same operation the wire probed
 * under the mount (`/app-context/api/v1/items/{id}`). Pure shape arithmetic over `METHOD /shape` keys
 * (`normalizeRouteShape`: every id placeholder is `{id}`); no config parser, no framework vocabulary.
 */
import { normalizeRouteShape } from '../../core/coverage/obligation-priority.ts'
import { assertNever } from './seam-contracts.ts'

/** Distinct mounted shapes a single prefix must explain before it is a mount (one or two is a coincidence). */
const MIN_DOMINANT_MOUNT_MATCHES = 3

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
 * keys (`mountedShapes`): the one prefix no declared route spells under which at least three distinct mounted
 * `METHOD /shape` keys are `P + <a declared shape>`, strictly more than any competing prefix (a tie, or fewer than
 * three, is `null`: never guessed). Pure shape arithmetic, no config parser, no framework vocabulary.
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
  if (top === undefined || top.n < MIN_DOMINANT_MOUNT_MATCHES) return null
  return next !== undefined && next.n === top.n ? null : top.p
}

function declaredMountProjection(
  discovered: readonly string[],
  coveredShapes: readonly string[],
  mapShapes: ReadonlySet<string>,
): (op: string) => string {
  const wireShapes = new Set([
    ...coveredShapes,
    ...discovered.map(routeShapeKeyOf).filter(k => !mapShapes.has(k)),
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
 * Discovered routes (declared-spec, browser wire-index, served-spec spellings) no explore round sent and no prove named, one
 * row per `METHOD /shape` in first-seen order. Shape-keyed (`normalizeRouteShape`): a declared `/x/{xId}` and a wire
 * `/x/:id` name one operation. A mounted app / servlet context path the declared spec omits: a probed `/ctx/api/x/{id}`
 * also covers the spec's `/api/x/{id}`, and an unprobed declared route is listed under the dominant inferred live mount
 * (`declaredMountProjection`), deduplicated against the mounted wire / served-spec spelling of the same operation.
 */
export function unprobedRoutesOf(
  discovered: readonly string[],
  coveredShapes: readonly string[],
  mapShapes: ReadonlySet<string>,
  counter: (name: string) => void,
): string[] {
  const covered = new Set(coveredShapes)
  const mounted = mountStrippedShapesOf(coveredShapes, mapShapes)
  const project = declaredMountProjection(discovered, coveredShapes, mapShapes)
  return discovered.map(project).filter(op => {
    const key = routeShapeKeyOf(op)
    if (covered.has(key)) return false
    if (mounted.has(key)) {
      counter('route_ledger.mount_suffix_covered')
      return false
    }
    covered.add(key) // first-seen spelling of a shape only
    return true
  })
}

/** One piece of base-prefix evidence: a live non-404 same-origin path shape, or an attested persona auth pathname. */
export type MountPrefixEvidence =
  | { readonly kind: 'live_shape'; readonly path: string }
  | { readonly kind: 'auth_path'; readonly path: string }

/** Share of the distinct live shapes a leading literal run must explain before it is the dominant base prefix. */
const MIN_DOMINANT_LIVE_SHARE = 0.6

/**
 * The longest leading run of LITERAL segments a dominant share of the distinct live shapes continues past: descend a
 * literal-segment prefix tree while one child holds `>= 3` shapes and `>= 60%` of all of them (a shape counts under a
 * prefix only when it continues past it; an `{id}` segment ends the run). `null`: no dominant run (never guessed).
 */
function dominantLiveRunOf(shapes: ReadonlySet<string>): string | null {
  const total = shapes.size
  let members = [...shapes].map(s => s.split('/').filter(Boolean))
  const run: string[] = []
  for (;;) {
    const depth = run.length
    const byChild = new Map<string, string[][]>()
    for (const segs of members) {
      const seg = segs[depth]
      if (seg === undefined || seg === '{id}' || segs.length <= depth + 1) continue
      byChild.set(seg, [...(byChild.get(seg) ?? []), segs])
    }
    const next = [...byChild].find(
      ([, m]) =>
        m.length >= MIN_DOMINANT_MOUNT_MATCHES && m.length >= total * MIN_DOMINANT_LIVE_SHARE,
    )
    if (next === undefined) break
    run.push(next[0])
    members = next[1]
  }
  return run.length === 0 ? null : `/${run.join('/')}`
}

/**
 * Observed live base / mount prefixes of a spec-less mounted app, from wire facts only (pure literal-segment arithmetic,
 * no framework vocabulary): the dominant leading literal run of the distinct live same-origin shapes
 * (`dominantLiveRunOf`), then each attested auth pathname's directory with `>= 2` literal segments before its leaf
 * (`/ctx/api/v1/auth` -> `/ctx/api/v1`). Query and fragment never reach a prefix; a cross-origin path is skipped.
 */
export function inferObservedLiveMountPrefixes(evidence: Iterable<MountPrefixEvidence>): string[] {
  const shapes = new Set<string>()
  const authDirs = new Set<string>()
  for (const e of evidence) {
    if (!e.path.startsWith('/') || e.path.startsWith('//')) continue
    switch (e.kind) {
      case 'live_shape':
        shapes.add(normalizeRouteShape(e.path))
        break
      case 'auth_path': {
        const segs = normalizeRouteShape(new URL(e.path, 'http://localhost').pathname)
          .split('/')
          .filter(Boolean)
        const dir = segs.slice(0, -1)
        if (dir.length >= 2 && !dir.includes('{id}')) authDirs.add(`/${dir.join('/')}`)
        break
      }
      default:
        assertNever(e, 'MountPrefixEvidence')
    }
  }
  const live = dominantLiveRunOf(shapes)
  return [...new Set([...(live === null ? [] : [live]), ...authDirs])]
}

/** A `404`-only explored route spelled without the dominant live prefix, and whether `prefix + path` answered live. */
export interface UnprefixedNotFoundRoute {
  readonly op: string
  readonly livePrefix: string
  /** `METHOD <prefix><path>` when the ledger holds a live sighting of that shape; `null`: the prefix is missing. */
  readonly mountedLive: string | null
}

/** Live wire statuses that attest a route exists (`2xx`, RFC 9110 `401` / `403`); a `404` never does. */
const isLiveRouteStatus = (status: number): boolean =>
  (status >= 200 && status < 300) || status === 401 || status === 403

/**
 * The route ledger's live base-prefix facts (`route-coverage.json`): the dominant prefix of every same-origin explored
 * route with a live sighting, and each `404`-only route that omits it (with the live mounted spelling, if any).
 */
export function observedLivePrefixCoverageOf(
  routes: ReadonlyMap<
    string,
    { readonly sightings: ReadonlyMap<string, { readonly status: number }> }
  >,
  notFoundOnly: readonly { readonly op: string }[],
): {
  readonly observedLivePrefixes: string[]
  readonly unprefixedNotFoundOnly: UnprefixedNotFoundRoute[]
} {
  const liveOps = [...routes]
    .filter(([, e]) => [...e.sightings.values()].some(s => isLiveRouteStatus(s.status)))
    .map(([op]) => op)
  const liveShapes = new Set(liveOps.map(routeShapeKeyOf))
  const evidence = liveOps.map(op => ({
    kind: 'live_shape' as const,
    path: op.slice(op.indexOf(' ') + 1),
  }))
  const observedLivePrefixes = inferObservedLiveMountPrefixes(evidence)
  const [livePrefix] = observedLivePrefixes
  if (livePrefix === undefined) return { observedLivePrefixes, unprefixedNotFoundOnly: [] }
  const unprefixedNotFoundOnly = notFoundOnly.flatMap(({ op }): UnprefixedNotFoundRoute[] => {
    const at = op.indexOf(' ')
    const path = op.slice(at + 1)
    if (!path.startsWith('/') || path === livePrefix || path.startsWith(`${livePrefix}/`)) return []
    const mounted = `${op.slice(0, at)} ${livePrefix}${path}`
    return [
      { op, livePrefix, mountedLive: liveShapes.has(routeShapeKeyOf(mounted)) ? mounted : null },
    ]
  })
  return { observedLivePrefixes, unprefixedNotFoundOnly }
}
