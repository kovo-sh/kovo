/**
 * Route shape keys (`METHOD /shape`, `normalizeRouteShape`: every id placeholder is `{id}`), the verbatim subtractions over
 * them, and the observed mount prefixes the served-spec probe walks. No route is ever rewritten under a mount: a declared
 * or source route stays spelled as its document or code spells it, beside the live paths the wire answered.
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

/** Whether a path template's own shape carries a state-changing route of a complete spec (`specShapes`). */
export function discoveredWriteShapeMatcher(
  specShapes: ReadonlySet<string>,
): (pathTemplate: string) => boolean {
  const writes = new Set(
    [...specShapes].filter(isStateChangingOp).map(key => key.slice(key.indexOf(' ') + 1)),
  )
  return pathTemplate => writes.has(normalizeRouteShape(pathTemplate))
}

/** Whether the declared or served spec itself declares a path of this shape (any method). */
export function declaredPathMatcher(
  specShapes: ReadonlySet<string>,
): (pathTemplate: string) => boolean {
  const specPaths = new Set(opPathsOf(specShapes))
  return pathTemplate => specPaths.has(normalizeRouteShape(pathTemplate))
}

/**
 * Discovered routes the run's probes have not retired (`coveredShapes`: `operationShapeKeyOf` keys plus their bare
 * transports), verbatim, one row per `METHOD /shape[operation]` in first-seen order. Shape-keyed (`normalizeRouteShape`):
 * a declared `/x/{xId}` and a wire `/x/:id` name one operation; `/ctx/x/{id}` and `/x/{id}` are two.
 */
export function unprobedRoutesOf(o: {
  readonly discovered: Iterable<string>
  readonly coveredShapes: readonly string[]
  readonly operationKeyOf: (op: string) => string
}): string[] {
  const covered = new Set(o.coveredShapes)
  return [...o.discovered].filter(op => {
    const key = o.operationKeyOf(op)
    if (covered.has(key)) return false
    covered.add(key) // first-seen spelling of a shape only
    return true
  })
}
