/**
 * Mounted app / servlet context-path reconciliation for the route ledger's `unprobedRoutes` telemetry: a Turn-0
 * repo-map route spelled without the deployment mount (`/api/v1/items/{id}`) is the same operation the wire probed
 * under the mount (`/app-context/api/v1/items/{id}`). Pure shape arithmetic over `METHOD /shape` keys
 * (`normalizeRouteShape`: every id placeholder is `{id}`); no config parser, no framework vocabulary.
 */

/** The `/`-joined leading-segment prefixes of a `/shape` (`/a/b/c` -> `/a`, `/a/b`), never the whole path. */
function leadingPrefixesOf(path: string): string[] {
  const segments = path.split('/').filter(Boolean)
  return segments.slice(0, -1).map((_, i) => `/${segments.slice(0, i + 1).join('/')}`)
}

/**
 * The prefix-stripped `METHOD /shape` keys a probed shape key also covers under a mounted context path: each suffix
 * left after dropping a leading run of LITERAL segments (a mount is static: never an `{id}` segment) that no repo-map
 * route itself spells (`mapPrefixes`: the map named that prefix, so it is a route segment, not a stripped mount) and
 * that keeps a literal segment (a bare `/{id}` suffix would cover every route).
 */
function mountSuffixesOf(shapeKey: string, mapPrefixes: ReadonlySet<string>): string[] {
  const at = shapeKey.indexOf(' ')
  const path = shapeKey.slice(at + 1)
  if (!path.startsWith('/')) return [] // a cross-origin key is never a mount of the target
  const segments = path.split('/').filter(Boolean)
  const out: string[] = []
  for (let i = 1; i < segments.length && segments[i - 1] !== '{id}'; i++) {
    if (mapPrefixes.has(`/${segments.slice(0, i).join('/')}`)) continue
    const rest = segments.slice(i)
    if (rest.every(s => s === '{id}')) break
    out.push(`${shapeKey.slice(0, at)} /${rest.join('/')}`)
  }
  return out
}

/**
 * The repo-map shape keys (`mapShapes`) a probed shape key covers once its mount prefix is stripped: the prefix is a
 * leading run of literal segments no repo-map route spells itself, and the suffix keeps a literal segment.
 */
export function mountStrippedShapesOf(
  coveredShapes: readonly string[],
  mapShapes: ReadonlySet<string>,
): ReadonlySet<string> {
  const mapPaths = [...mapShapes].map(k => k.slice(k.indexOf(' ') + 1))
  const mapPrefixes = new Set(mapPaths.flatMap(leadingPrefixesOf))
  const out = new Set<string>()
  for (const key of coveredShapes)
    for (const suffix of mountSuffixesOf(key, mapPrefixes))
      if (mapShapes.has(suffix)) out.add(suffix)
  return out
}
