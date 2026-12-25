/**
 * Route shape keys (`METHOD /shape`, `normalizeRouteShape`: every id placeholder is `{id}`), the verbatim subtractions over
 * them, and the base prefixes the attested auth pathnames show. No route is ever rewritten under a mount: a declared
 * or source route stays spelled as its document or code spells it, beside the live paths the wire answered.
 */
import { normalizeRouteShape } from '../../core/coverage/obligation-priority.ts'
import { inferObservedLiveMountPrefixes } from '../../core/url/mount-prefix.ts'
import { isStateChangingOp } from './route-write-siblings.ts'

/** The base prefixes the attested persona auth pathnames show (`auth_path` evidence only). */
export const authMountPrefixesOf = (authPaths: readonly string[]): string[] =>
  inferObservedLiveMountPrefixes(authPaths.map(path => ({ kind: 'auth_path' as const, path })))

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
